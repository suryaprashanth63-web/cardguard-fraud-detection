"""Flask backend API for the CardGuard Fraud Operations & Cybersecurity Console."""

from __future__ import annotations

import hmac
import io
import math
import re
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from flask import Flask, Response, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

import config
from db import get_db
from security_rules import (
    SlidingWindowRateLimiter,
    combine_risk_scores,
    evaluate_cyber_risk,
    normalize_country_code,
    validate_ip_address,
)

MODEL_PATH: Path = config.MODEL_PATH
FEATURE_COLUMNS = config.FEATURE_COLUMNS
THRESHOLD = config.BINARY_FRAUD_THRESHOLD

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB CSV upload limit

rate_limiter = SlidingWindowRateLimiter(
    max_requests=config.RATE_LIMIT_MAX_REQUESTS,
    window_seconds=config.RATE_LIMIT_WINDOW_SEC,
)

_model = None


def get_model():
    """Load and cache the trained scikit-learn pipeline."""
    global _model
    if _model is None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                f"Model file not found at '{MODEL_PATH}'. "
                "Run 'python train.py' (or 'python train.py --demo') first."
            )
        _model = joblib.load(MODEL_PATH)
    return _model


def _get_operator_context() -> tuple[str, str, str]:
    """Extract operator identity, role, and client IP from request headers."""
    actor = str(request.headers.get("X-Operator") or "analyst@local").strip()[:64] or "analyst@local"
    role = str(request.headers.get("X-Operator-Role") or "SOC Analyst").strip()
    if role not in config.VALID_OPERATOR_ROLES:
        role = "SOC Analyst"
    client_ip = request.remote_addr or "127.0.0.1"
    return actor, role, client_ip


def _require_write_permission() -> tuple[dict[str, str], int] | None:
    """Enforce RBAC so Read-Only Auditors cannot mutate cases or policies."""
    _, role, _ = _get_operator_context()
    if role == "Read-Only Auditor":
        return {"error": "Read-Only Auditor role cannot modify cases, rules, or records."}, 403
    return None


def _check_api_security() -> tuple[dict[str, Any], int] | None:
    """Enforce optional API key and per-IP sliding-window rate limit."""
    if config.API_KEY:
        provided = request.headers.get("X-API-Key", "")
        if not hmac.compare_digest(provided, config.API_KEY):
            return {"error": "Missing or invalid X-API-Key header."}, 401

    client_ip = request.remote_addr or "127.0.0.1"
    allowed, _ = rate_limiter.allow(client_ip)
    if not allowed:
        return {
            "error": "Rate limit exceeded. Too many prediction requests from this IP."
        }, 429
    return None


def parse_transaction_payload(payload: Any) -> tuple[dict[str, float], dict[str, Any]]:
    """Validate and split incoming JSON into model features and cyber/business metadata."""
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")

    features: dict[str, float] = {}
    for col in FEATURE_COLUMNS:
        raw = payload.get(col, 0.0)
        if raw is None or raw == "":
            features[col] = 0.0
            continue
        if isinstance(raw, bool):
            raise ValueError(f"'{col}' must be a number, not a boolean.")
        try:
            value = float(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"'{col}' must be a valid number.") from exc

        if not math.isfinite(value):
            raise ValueError(f"'{col}' must be a finite number.")
        features[col] = value

    if features["Amount"] < 0:
        raise ValueError("'Amount' cannot be negative.")
    if features["Time"] < 0:
        raise ValueError("'Time' cannot be negative.")

    merchant = str(payload.get("merchant") or "Manual Screening").strip()[:80] or "Manual Screening"
    channel = str(payload.get("channel") or "Online").strip()
    if channel not in config.VALID_CHANNELS:
        channel = "Online"

    raw_last4 = str(payload.get("card_last4") or "0000").strip()
    digits = re.sub(r"\D", "", raw_last4)
    card_last4 = digits[-4:].zfill(4) if digits else "0000"

    ip_address = validate_ip_address(payload.get("ip_address", "127.0.0.1"))
    country = normalize_country_code(payload.get("country", "US"))
    billing_country = normalize_country_code(payload.get("billing_country", country))

    try:
        failed_attempts = int(payload.get("failed_attempts_1h", 0) or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("'failed_attempts_1h' must be an integer.") from exc
    if failed_attempts < 0 or failed_attempts > 1000:
        raise ValueError("'failed_attempts_1h' must be between 0 and 1000.")

    metadata = {
        "merchant": merchant,
        "channel": channel,
        "card_last4": card_last4,
        "ip_address": ip_address,
        "country": country,
        "billing_country": billing_country,
        "is_vpn_or_tor": bool(payload.get("is_vpn_or_tor", False)),
        "is_new_device": bool(payload.get("is_new_device", False)),
        "failed_attempts_1h": failed_attempts,
    }
    return features, metadata


def classify_risk(probability: float, review_threshold: float, block_threshold: float) -> tuple[str, str]:
    """Map unified risk probability to operational risk level and decision."""
    if probability >= block_threshold:
        return "high", "Block"
    if probability >= review_threshold:
        return "medium", "Manual Review"
    return "low", "Approve"


def compute_top_signals(model: Any, features_df: pd.DataFrame, top_k: int = 5) -> list[dict[str, Any]]:
    """Rank input features by model importance weighted by standardized magnitude."""
    scaler = model.named_steps.get("scaler")
    classifier = model.named_steps.get("classifier")
    if scaler is None or classifier is None or not hasattr(classifier, "feature_importances_"):
        return []

    scaled = scaler.transform(features_df)[0]
    importances = classifier.feature_importances_
    raw_values = features_df.iloc[0]

    scored = []
    for idx, col in enumerate(FEATURE_COLUMNS):
        impact = float(importances[idx] * abs(scaled[idx]))
        scored.append(
            {
                "feature": col,
                "value": round(float(raw_values[col]), 4),
                "z_score": round(float(scaled[idx]), 2),
                "impact": round(impact, 4),
            }
        )

    scored.sort(key=lambda item: item["impact"], reverse=True)
    return scored[:top_k]


def score_and_build_record(
    model: Any,
    features: dict[str, float],
    metadata: dict[str, Any],
    settings: dict[str, float],
    recent_card_attempts: int = 0,
    include_signals: bool = True,
) -> dict[str, Any]:
    """Run hybrid ML + cybersecurity rule scoring and prepare a database record."""
    df = pd.DataFrame([features], columns=FEATURE_COLUMNS)
    ml_probability = round(float(model.predict_proba(df)[0, 1]), 4)
    cyber_risk_score, triggered_rules = evaluate_cyber_risk(
        metadata, features["Amount"], recent_card_attempts=recent_card_attempts
    )
    probability = combine_risk_scores(ml_probability, cyber_risk_score)
    risk_level, decision = classify_risk(
        probability, settings["review_threshold"], settings["block_threshold"]
    )
    top_signals = compute_top_signals(model, df) if include_signals else []

    return {
        "merchant": metadata["merchant"],
        "channel": metadata["channel"],
        "card_last4": metadata["card_last4"],
        "ip_address": metadata["ip_address"],
        "country": metadata["country"],
        "billing_country": metadata["billing_country"],
        "is_vpn_or_tor": metadata["is_vpn_or_tor"],
        "is_new_device": metadata["is_new_device"],
        "failed_attempts_1h": metadata["failed_attempts_1h"],
        "time_sec": features["Time"],
        "amount": features["Amount"],
        "ml_probability": ml_probability,
        "cyber_risk_score": cyber_risk_score,
        "probability": probability,
        "risk_level": risk_level,
        "decision": decision,
        "is_fraud": bool(probability >= THRESHOLD),
        "review_status": "pending",
        "notes": "",
        "triggered_rules": triggered_rules,
        "top_signals": top_signals,
        "features": features,
    }


@app.errorhandler(Exception)
def handle_api_exception(exc: Exception):
    """Return structured JSON errors for API routes instead of HTML 500 pages."""
    if isinstance(exc, HTTPException):
        if request.path.startswith("/api/"):
            return jsonify({"error": exc.description}), exc.code
        return exc
    if request.path.startswith("/api/"):
        return jsonify({"error": str(exc)}), 500
    raise exc


@app.get("/")
def index():
    """Render the main fraud operations & cybersecurity console."""
    return render_template("index.html")


@app.get("/health")
@app.get("/api/health")
def health():
    """Report server, model, database, and API security status."""
    db = get_db()
    return jsonify(
        {
            "status": "ok",
            "model_loaded": MODEL_PATH.exists(),
            "database_backend": db.backend_name,
            "supabase_configured": config.USE_SUPABASE,
            "api_key_enabled": bool(config.API_KEY),
            "rate_limit": f"{config.RATE_LIMIT_MAX_REQUESTS} req / {config.RATE_LIMIT_WINDOW_SEC}s",
        }
    )


@app.post("/predict")
@app.post("/api/predict")
def predict():
    """Score a single transaction using ML + cyber telemetry rules and persist to DB."""
    sec_err = _check_api_security()
    if sec_err:
        body, status = sec_err
        return jsonify(body), status

    payload = request.get_json(silent=True)
    try:
        features, metadata = parse_transaction_payload(payload)
        model = get_model()
        db = get_db()
        settings = db.get_settings()
        recent_attempts = db.count_recent_card_attempts(metadata["card_last4"], minutes=10)
    except ValueError as err:
        return jsonify({"error": str(err)}), 400
    except FileNotFoundError as err:
        return jsonify({"error": str(err)}), 500
    except Exception as err:
        return jsonify({"error": f"Database or scoring error: {err}"}), 500

    record = score_and_build_record(
        model,
        features,
        metadata,
        settings,
        recent_card_attempts=recent_attempts,
        include_signals=True,
    )

    should_save = bool(payload.get("save", True))
    if should_save:
        actor, role, client_ip = _get_operator_context()
        saved = db.insert_transaction(record)
        db.log_audit_event(
            actor=actor,
            role=role,
            action="SCREEN_TRANSACTION",
            target_ref=saved["reference_id"],
            source_ip=client_ip,
            details=(
                f"{saved['decision']} ({saved['probability'] * 100:.1f}% risk, "
                f"ML={saved['ml_probability'] * 100:.1f}%, Cyber={saved['cyber_risk_score'] * 100:.1f}%)"
            ),
        )
        return jsonify(saved)
    return jsonify(record)


@app.post("/api/batch-predict")
def batch_predict():
    """Screen a batch CSV file of transactions and persist results."""
    denied = _require_write_permission()
    if denied:
        body, status = denied
        return jsonify(body), status

    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "Please select a CSV file to upload."}), 400

    try:
        raw_bytes = uploaded.read()
        df = pd.read_csv(io.BytesIO(raw_bytes))
    except Exception as err:
        return jsonify({"error": f"Could not parse CSV file: {err}"}), 400

    if df.empty:
        return jsonify({"error": "The uploaded CSV file has no rows."}), 400
    if len(df) > 500:
        return jsonify({"error": "Batch screening is limited to 500 rows per upload."}), 400

    model_df = pd.DataFrame(index=df.index)
    for col in FEATURE_COLUMNS:
        if col in df.columns:
            series = pd.to_numeric(df[col], errors="coerce").fillna(0.0)
        else:
            series = 0.0
        model_df[col] = series

    if (model_df["Amount"] < 0).any() or (model_df["Time"] < 0).any():
        return jsonify({"error": "CSV contains negative 'Amount' or 'Time' values."}), 400

    try:
        model = get_model()
        db = get_db()
        settings = db.get_settings()
    except FileNotFoundError as err:
        return jsonify({"error": str(err)}), 500

    probs = model.predict_proba(model_df[FEATURE_COLUMNS])[:, 1]

    records: list[dict[str, Any]] = []
    for idx, prob_raw in enumerate(probs):
        ml_probability = round(float(prob_raw), 4)
        row_features = {col: float(model_df.iloc[idx][col]) for col in FEATURE_COLUMNS}

        raw_row = df.iloc[idx]
        merchant_val = (
            str(raw_row["merchant"]).strip()[:80]
            if "merchant" in df.columns and pd.notna(raw_row["merchant"])
            else f"Batch Row #{idx + 1}"
        )
        channel_val = (
            str(raw_row["channel"]).strip()
            if "channel" in df.columns and str(raw_row["channel"]).strip() in config.VALID_CHANNELS
            else "Online"
        )
        card_val = (
            re.sub(r"\D", "", str(raw_row["card_last4"]))[-4:].zfill(4)
            if "card_last4" in df.columns and pd.notna(raw_row["card_last4"])
            else "0000"
        )
        ip_val = (
            str(raw_row["ip_address"]).strip()
            if "ip_address" in df.columns and pd.notna(raw_row["ip_address"])
            else "127.0.0.1"
        )
        country_val = (
            str(raw_row["country"]).strip().upper()[:2]
            if "country" in df.columns and pd.notna(raw_row["country"])
            else "US"
        )
        billing_val = (
            str(raw_row["billing_country"]).strip().upper()[:2]
            if "billing_country" in df.columns and pd.notna(raw_row["billing_country"])
            else country_val
        )
        vpn_val = bool(raw_row["is_vpn_or_tor"]) if "is_vpn_or_tor" in df.columns and pd.notna(raw_row["is_vpn_or_tor"]) else False
        new_dev_val = bool(raw_row["is_new_device"]) if "is_new_device" in df.columns and pd.notna(raw_row["is_new_device"]) else False
        failed_val = int(raw_row["failed_attempts_1h"]) if "failed_attempts_1h" in df.columns and pd.notna(raw_row["failed_attempts_1h"]) else 0

        telemetry = {
            "card_last4": card_val,
            "channel": channel_val,
            "ip_address": ip_val,
            "country": country_val,
            "billing_country": billing_val,
            "is_vpn_or_tor": vpn_val,
            "is_new_device": new_dev_val,
            "failed_attempts_1h": failed_val,
        }
        cyber_score, triggered_rules = evaluate_cyber_risk(telemetry, row_features["Amount"])
        probability = combine_risk_scores(ml_probability, cyber_score)
        risk_level, decision = classify_risk(
            probability, settings["review_threshold"], settings["block_threshold"]
        )

        records.append(
            {
                "merchant": merchant_val,
                "channel": channel_val,
                "card_last4": card_val,
                "ip_address": ip_val,
                "country": country_val,
                "billing_country": billing_val,
                "is_vpn_or_tor": vpn_val,
                "is_new_device": new_dev_val,
                "failed_attempts_1h": failed_val,
                "time_sec": row_features["Time"],
                "amount": row_features["Amount"],
                "ml_probability": ml_probability,
                "cyber_risk_score": cyber_score,
                "probability": probability,
                "risk_level": risk_level,
                "decision": decision,
                "is_fraud": bool(probability >= THRESHOLD),
                "review_status": "pending",
                "notes": f"Uploaded via {uploaded.filename}",
                "triggered_rules": triggered_rules,
                "top_signals": [],
                "features": row_features,
            }
        )

    saved_records = db.insert_transactions_bulk(records)
    actor, role, client_ip = _get_operator_context()
    db.log_audit_event(
        actor=actor,
        role=role,
        action="BATCH_CSV_SCREEN",
        target_ref=uploaded.filename,
        source_ip=client_ip,
        details=f"Screened {len(saved_records)} rows",
    )

    summary = {
        "total": len(saved_records),
        "high_risk": sum(1 for r in saved_records if r["risk_level"] == "high"),
        "medium_risk": sum(1 for r in saved_records if r["risk_level"] == "medium"),
        "low_risk": sum(1 for r in saved_records if r["risk_level"] == "low"),
        "rows": saved_records,
    }
    return jsonify(summary)


@app.get("/api/transactions")
def list_transactions():
    """Return filtered transaction history from the active database."""
    risk_level = request.args.get("risk_level", "all")
    review_status = request.args.get("review_status", "all")
    search = request.args.get("search", "")
    try:
        limit = min(500, max(1, int(request.args.get("limit", 100))))
    except ValueError:
        limit = 100

    db = get_db()
    items = db.list_transactions(
        limit=limit,
        risk_level=risk_level,
        review_status=review_status,
        search=search,
    )
    return jsonify({"transactions": items, "backend": db.backend_name})


@app.get("/api/transactions/<int:tx_id>")
def get_transaction(tx_id: int):
    """Fetch full details for a single transaction."""
    db = get_db()
    item = db.get_transaction(tx_id)
    if not item:
        return jsonify({"error": "Transaction not found."}), 404
    return jsonify(item)


@app.patch("/api/transactions/<int:tx_id>")
def update_transaction(tx_id: int):
    """Update analyst review status and notes for a transaction."""
    denied = _require_write_permission()
    if denied:
        body, status = denied
        return jsonify(body), status

    payload = request.get_json(silent=True) or {}
    review_status = payload.get("review_status")
    if review_status not in config.VALID_REVIEW_STATUSES:
        return (
            jsonify(
                {
                    "error": f"review_status must be one of: {', '.join(config.VALID_REVIEW_STATUSES)}"
                }
            ),
            400,
        )

    notes = payload.get("notes")
    if notes is not None:
        notes = str(notes).strip()[:500]

    db = get_db()
    updated = db.update_transaction_review(tx_id, review_status, notes=notes)
    if not updated:
        return jsonify({"error": "Transaction not found."}), 404

    actor, role, client_ip = _get_operator_context()
    db.log_audit_event(
        actor=actor,
        role=role,
        action="CASE_REVIEW_UPDATED",
        target_ref=updated["reference_id"],
        source_ip=client_ip,
        details=f"Status set to {review_status}",
    )
    return jsonify(updated)


@app.delete("/api/transactions/<int:tx_id>")
def delete_transaction(tx_id: int):
    """Delete a stored transaction record."""
    denied = _require_write_permission()
    if denied:
        body, status = denied
        return jsonify(body), status

    db = get_db()
    existing = db.get_transaction(tx_id)
    if not existing:
        return jsonify({"error": "Transaction not found."}), 404

    db.delete_transaction(tx_id)
    actor, role, client_ip = _get_operator_context()
    db.log_audit_event(
        actor=actor,
        role=role,
        action="CASE_DELETED",
        target_ref=existing["reference_id"],
        source_ip=client_ip,
        details=f"Deleted transaction for {existing['merchant']}",
    )
    return jsonify({"deleted": True, "id": tx_id})


@app.delete("/api/transactions")
def clear_all_transactions():
    """Clear stored transaction history (Senior Fraud Lead only)."""
    actor, role, client_ip = _get_operator_context()
    if role != "Senior Fraud Lead":
        return (
            jsonify({"error": "Only Senior Fraud Lead role can clear transaction history."}),
            403,
        )

    db = get_db()
    removed = db.clear_transactions()
    db.log_audit_event(
        actor=actor,
        role=role,
        action="QUEUE_CLEARED",
        target_ref="transactions",
        source_ip=client_ip,
        details=f"Cleared {removed} transaction records",
    )
    return jsonify({"cleared": removed})


@app.get("/api/stats")
def get_stats():
    """Return aggregate dashboard KPIs."""
    db = get_db()
    stats = db.get_stats()
    stats["database_backend"] = db.backend_name
    return jsonify(stats)


@app.get("/api/settings")
def get_settings():
    """Return current operational risk thresholds."""
    db = get_db()
    settings = db.get_settings()
    settings["database_backend"] = db.backend_name
    settings["supabase_configured"] = config.USE_SUPABASE
    settings["api_key_enabled"] = bool(config.API_KEY)
    settings["rate_limit"] = f"{config.RATE_LIMIT_MAX_REQUESTS} req / {config.RATE_LIMIT_WINDOW_SEC}s"
    return jsonify(settings)


@app.put("/api/settings")
def update_settings():
    """Validate and persist updated risk thresholds."""
    denied = _require_write_permission()
    if denied:
        body, status = denied
        return jsonify(body), status

    payload = request.get_json(silent=True) or {}
    try:
        review = float(payload.get("review_threshold"))
        block = float(payload.get("block_threshold"))
    except (TypeError, ValueError):
        return jsonify({"error": "Thresholds must be valid numbers."}), 400

    if not (0.05 <= review < block <= 0.99):
        return (
            jsonify(
                {
                    "error": "Thresholds must satisfy 0.05 <= review_threshold < block_threshold <= 0.99."
                }
            ),
            400,
        )

    db = get_db()
    updated = db.update_settings(round(review, 2), round(block, 2))
    actor, role, client_ip = _get_operator_context()
    db.log_audit_event(
        actor=actor,
        role=role,
        action="POLICY_THRESHOLDS_UPDATED",
        target_ref="app_settings",
        source_ip=client_ip,
        details=f"review={updated['review_threshold']}, block={updated['block_threshold']}",
    )
    return jsonify(updated)


@app.get("/api/audit-logs")
def get_audit_logs():
    """Return immutable security & analyst audit trail."""
    try:
        limit = min(300, max(1, int(request.args.get("limit", 100))))
    except ValueError:
        limit = 100
    db = get_db()
    return jsonify({"logs": db.list_audit_logs(limit=limit)})


@app.post("/api/seed-demo")
def seed_demo_transactions():
    """Run realistic sample transactions (ML + cyber telemetry) and save to DB."""
    denied = _require_write_permission()
    if denied:
        body, status = denied
        return jsonify(body), status

    samples = [
        {"merchant": "Third Wave Coffee", "channel": "POS", "card_last4": "4242", "ip_address": "103.21.124.88", "country": "IN", "billing_country": "IN", "is_vpn_or_tor": False, "is_new_device": False, "failed_attempts_1h": 0, "Time": 1420, "Amount": 420.0, "V1": -0.4, "V2": 0.5, "V3": 1.1, "V4": -0.2},
        {"merchant": "Reliance Digital Online", "channel": "Online", "card_last4": "8819", "ip_address": "185.220.101.4", "country": "NL", "billing_country": "IN", "is_vpn_or_tor": True, "is_new_device": True, "failed_attempts_1h": 4, "Time": 406, "Amount": 5290.0, "V1": -3.4, "V2": 3.1, "V3": -4.5, "V4": 3.4, "V10": -4.1, "V12": -4.6, "V14": -5.4, "V17": -4.8},
        {"merchant": "Namma Metro Pass", "channel": "POS", "card_last4": "1904", "ip_address": "49.36.142.19", "country": "IN", "billing_country": "IN", "is_vpn_or_tor": False, "is_new_device": False, "failed_attempts_1h": 0, "Time": 5820, "Amount": 340.0, "V1": 0.2, "V2": -0.1, "V3": 0.8, "V14": 0.3},
        {"merchant": "Malabar Luxury Jewels", "channel": "Online", "card_last4": "7731", "ip_address": "91.132.147.22", "country": "RU", "billing_country": "IN", "is_vpn_or_tor": True, "is_new_device": True, "failed_attempts_1h": 2, "Time": 29100, "Amount": 14800.0, "V1": -0.8, "V2": 0.7, "V3": -0.9, "V14": -0.6},
        {"merchant": "Apollo Pharmacy", "channel": "POS", "card_last4": "4242", "ip_address": "103.21.124.88", "country": "IN", "billing_country": "IN", "is_vpn_or_tor": False, "is_new_device": False, "failed_attempts_1h": 0, "Time": 11400, "Amount": 489.0, "V1": 0.6, "V2": 0.2, "V3": 0.4, "V12": 0.6},
        {"merchant": "IndoGlobal Wire Desk", "channel": "Wire / Transfer", "card_last4": "5510", "ip_address": "45.83.220.9", "country": "DE", "billing_country": "IN", "is_vpn_or_tor": False, "is_new_device": True, "failed_attempts_1h": 3, "Time": 64200, "Amount": 8900.0, "V1": -1.8, "V2": 1.5, "V3": -2.1, "V10": -2.2, "V14": -2.6, "V17": -2.3},
        {"merchant": "DMart Superstore", "channel": "POS", "card_last4": "3021", "ip_address": "117.204.51.12", "country": "IN", "billing_country": "IN", "is_vpn_or_tor": False, "is_new_device": False, "failed_attempts_1h": 0, "Time": 41200, "Amount": 1164.0, "V1": -0.2, "V2": 0.4, "V3": 0.9, "V14": 0.1},
        {"merchant": "HDFC ATM Withdrawal #14", "channel": "ATM", "card_last4": "6608", "ip_address": "104.244.72.115", "country": "IN", "billing_country": "IN", "is_vpn_or_tor": True, "is_new_device": True, "failed_attempts_1h": 5, "Time": 83100, "Amount": 4000.0, "V1": -3.1, "V2": 2.9, "V3": -4.2, "V4": 3.0, "V10": -3.9, "V12": -4.3, "V14": -5.1, "V17": -4.6},
    ]

    try:
        model = get_model()
        db = get_db()
        settings = db.get_settings()
    except FileNotFoundError as err:
        return jsonify({"error": str(err)}), 500

    records: list[dict[str, Any]] = []
    for item in samples:
        features, metadata = parse_transaction_payload(item)
        records.append(score_and_build_record(model, features, metadata, settings))

    saved = db.insert_transactions_bulk(records)
    actor, role, client_ip = _get_operator_context()
    db.log_audit_event(
        actor=actor,
        role=role,
        action="SEED_DEMO_CASES",
        target_ref="transactions",
        source_ip=client_ip,
        details=f"Scored and stored {len(saved)} sample cases",
    )
    return jsonify({"inserted": len(saved), "transactions": saved})


@app.get("/api/sample-csv")
def download_sample_csv():
    """Return a ready-to-upload sample CSV matching creditcard.csv + cyber telemetry columns."""
    rows = [
        {"merchant": "Zomato Order", "channel": "Online", "card_last4": "4412", "ip_address": "103.21.124.88", "country": "IN", "billing_country": "IN", "is_vpn_or_tor": False, "is_new_device": False, "failed_attempts_1h": 0, "Time": 3600, "Amount": 490.0, "V1": -0.3, "V2": 0.4, "V3": 0.9, "V4": -0.2, "V10": 0.2, "V12": 0.4, "V14": 0.1, "V17": 0.05},
        {"merchant": "SwiftCrypto Desk", "channel": "Online", "card_last4": "9012", "ip_address": "185.220.101.4", "country": "NL", "billing_country": "IN", "is_vpn_or_tor": True, "is_new_device": True, "failed_attempts_1h": 4, "Time": 8120, "Amount": 17400.0, "V1": -3.3, "V2": 3.0, "V3": -4.3, "V4": 3.2, "V10": -4.0, "V12": -4.4, "V14": -5.2, "V17": -4.6},
        {"merchant": "Corner Bakery", "channel": "POS", "card_last4": "1189", "ip_address": "49.36.142.19", "country": "IN", "billing_country": "IN", "is_vpn_or_tor": False, "is_new_device": False, "failed_attempts_1h": 0, "Time": 14200, "Amount": 145.0, "V1": 0.5, "V2": -0.2, "V3": 0.7, "V4": 0.1, "V10": 0.3, "V12": 0.2, "V14": 0.2, "V17": 0.1},
    ]
    full_rows = []
    for row in rows:
        item = {
            "merchant": row["merchant"],
            "channel": row["channel"],
            "card_last4": row["card_last4"],
            "ip_address": row["ip_address"],
            "country": row["country"],
            "billing_country": row["billing_country"],
            "is_vpn_or_tor": row["is_vpn_or_tor"],
            "is_new_device": row["is_new_device"],
            "failed_attempts_1h": row["failed_attempts_1h"],
            "Time": row["Time"],
        }
        for i in range(1, 29):
            item[f"V{i}"] = row.get(f"V{i}", 0.0)
        item["Amount"] = row["Amount"]
        full_rows.append(item)

    csv_text = pd.DataFrame(full_rows).to_csv(index=False)
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=sample_transactions.csv"},
    )


if __name__ == "__main__":
    get_model()
    get_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
