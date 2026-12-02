"""Database repository supporting local SQLite and Supabase REST API."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests

import config


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def generate_reference_id() -> str:
    """Create a short human-readable transaction reference ID."""
    return f"TXN-{uuid.uuid4().hex[:8].upper()}"


class SQLiteStore:
    """Local SQLite persistence stored in data/fraud_ops.db."""

    backend_name = "sqlite"

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                create table if not exists transactions (
                    id integer primary key autoincrement,
                    reference_id text not null unique,
                    created_at text not null,
                    merchant text not null default 'Manual Screening',
                    channel text not null default 'Online',
                    card_last4 text not null default '0000',
                    ip_address text not null default '127.0.0.1',
                    country text not null default 'US',
                    billing_country text not null default 'US',
                    is_vpn_or_tor integer not null default 0,
                    is_new_device integer not null default 0,
                    failed_attempts_1h integer not null default 0,
                    time_sec real not null default 0,
                    amount real not null default 0,
                    ml_probability real not null default 0,
                    cyber_risk_score real not null default 0,
                    probability real not null,
                    risk_level text not null,
                    decision text not null,
                    is_fraud integer not null default 0,
                    review_status text not null default 'pending',
                    notes text not null default '',
                    triggered_rules text not null default '[]',
                    top_signals text not null default '[]',
                    features text not null default '{}'
                )
                """
            )
            # Safe forward migration for existing local SQLite databases
            existing_cols = {
                row["name"]
                for row in conn.execute("pragma table_info(transactions)").fetchall()
            }
            migrations = {
                "ip_address": "text not null default '127.0.0.1'",
                "country": "text not null default 'US'",
                "billing_country": "text not null default 'US'",
                "is_vpn_or_tor": "integer not null default 0",
                "is_new_device": "integer not null default 0",
                "failed_attempts_1h": "integer not null default 0",
                "ml_probability": "real not null default 0",
                "cyber_risk_score": "real not null default 0",
                "triggered_rules": "text not null default '[]'",
            }
            for col_name, col_def in migrations.items():
                if col_name not in existing_cols:
                    conn.execute(f"alter table transactions add column {col_name} {col_def}")

            conn.execute(
                """
                create index if not exists idx_transactions_created_at
                on transactions (created_at desc)
                """
            )
            conn.execute(
                """
                create index if not exists idx_transactions_card_created
                on transactions (card_last4, created_at desc)
                """
            )
            conn.execute(
                """
                create table if not exists app_settings (
                    id integer primary key check (id = 1),
                    review_threshold real not null,
                    block_threshold real not null,
                    updated_at text not null
                )
                """
            )
            conn.execute(
                """
                insert or ignore into app_settings (id, review_threshold, block_threshold, updated_at)
                values (1, ?, ?, ?)
                """,
                (
                    config.DEFAULT_REVIEW_THRESHOLD,
                    config.DEFAULT_BLOCK_THRESHOLD,
                    _utc_now_iso(),
                ),
            )
            conn.execute(
                """
                create table if not exists audit_logs (
                    id integer primary key autoincrement,
                    created_at text not null,
                    actor text not null,
                    role text not null,
                    action text not null,
                    target_ref text not null default '',
                    source_ip text not null default '127.0.0.1',
                    details text not null default ''
                )
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "reference_id": row["reference_id"],
            "created_at": row["created_at"],
            "merchant": row["merchant"],
            "channel": row["channel"],
            "card_last4": row["card_last4"],
            "ip_address": row["ip_address"],
            "country": row["country"],
            "billing_country": row["billing_country"],
            "is_vpn_or_tor": bool(row["is_vpn_or_tor"]),
            "is_new_device": bool(row["is_new_device"]),
            "failed_attempts_1h": int(row["failed_attempts_1h"] or 0),
            "time_sec": row["time_sec"],
            "amount": row["amount"],
            "ml_probability": float(row["ml_probability"] or row["probability"]),
            "cyber_risk_score": float(row["cyber_risk_score"] or 0.0),
            "probability": row["probability"],
            "risk_level": row["risk_level"],
            "decision": row["decision"],
            "is_fraud": bool(row["is_fraud"]),
            "review_status": row["review_status"],
            "notes": row["notes"],
            "triggered_rules": json.loads(row["triggered_rules"] or "[]"),
            "top_signals": json.loads(row["top_signals"] or "[]"),
            "features": json.loads(row["features"] or "{}"),
        }

    def _insert_sql_params(self, record: dict[str, Any]) -> tuple[Any, ...]:
        created_at = record.get("created_at") or _utc_now_iso()
        reference_id = record.get("reference_id") or generate_reference_id()
        return (
            reference_id,
            created_at,
            record.get("merchant", "Manual Screening"),
            record.get("channel", "Online"),
            record.get("card_last4", "0000"),
            record.get("ip_address", "127.0.0.1"),
            record.get("country", "US"),
            record.get("billing_country", "US"),
            1 if record.get("is_vpn_or_tor") else 0,
            1 if record.get("is_new_device") else 0,
            int(record.get("failed_attempts_1h", 0)),
            float(record.get("time_sec", 0.0)),
            float(record.get("amount", 0.0)),
            float(record.get("ml_probability", record["probability"])),
            float(record.get("cyber_risk_score", 0.0)),
            float(record["probability"]),
            record["risk_level"],
            record["decision"],
            1 if record.get("is_fraud") else 0,
            record.get("review_status", "pending"),
            record.get("notes", ""),
            json.dumps(record.get("triggered_rules", [])),
            json.dumps(record.get("top_signals", [])),
            json.dumps(record.get("features", {})),
        )

    _INSERT_SQL = """
        insert into transactions (
            reference_id, created_at, merchant, channel, card_last4,
            ip_address, country, billing_country, is_vpn_or_tor,
            is_new_device, failed_attempts_1h, time_sec, amount,
            ml_probability, cyber_risk_score, probability, risk_level,
            decision, is_fraud, review_status, notes,
            triggered_rules, top_signals, features
        ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """

    def insert_transaction(self, record: dict[str, Any]) -> dict[str, Any]:
        with self._connect() as conn:
            cursor = conn.execute(self._INSERT_SQL, self._insert_sql_params(record))
            row = conn.execute(
                "select * from transactions where id = ?", (cursor.lastrowid,)
            ).fetchone()
        return self._row_to_dict(row)

    def insert_transactions_bulk(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not records:
            return []
        saved: list[dict[str, Any]] = []
        with self._connect() as conn:
            for record in records:
                cursor = conn.execute(self._INSERT_SQL, self._insert_sql_params(record))
                row = conn.execute(
                    "select * from transactions where id = ?", (cursor.lastrowid,)
                ).fetchone()
                saved.append(self._row_to_dict(row))
        return saved

    def count_recent_card_attempts(self, card_last4: str, minutes: int = 10) -> int:
        if not card_last4 or card_last4 == "0000":
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(timespec="seconds")
        with self._connect() as conn:
            row = conn.execute(
                "select count(*) as cnt from transactions where card_last4 = ? and created_at >= ?",
                (card_last4, cutoff),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def list_transactions(
        self,
        limit: int = 100,
        risk_level: str | None = None,
        review_status: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if risk_level and risk_level != "all":
            clauses.append("risk_level = ?")
            params.append(risk_level)
        if review_status and review_status != "all":
            clauses.append("review_status = ?")
            params.append(review_status)
        if search:
            term = f"%{search.strip()}%"
            clauses.append(
                "(reference_id like ? or merchant like ? or card_last4 like ? or ip_address like ?)"
            )
            params.extend([term, term, term, term])

        where_sql = f"where {' and '.join(clauses)}" if clauses else ""
        sql = f"select * from transactions {where_sql} order by id desc limit ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_transaction(self, tx_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("select * from transactions where id = ?", (tx_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def update_transaction_review(
        self, tx_id: int, review_status: str, notes: str | None = None
    ) -> dict[str, Any] | None:
        with self._connect() as conn:
            if notes is None:
                conn.execute(
                    "update transactions set review_status = ? where id = ?",
                    (review_status, tx_id),
                )
            else:
                conn.execute(
                    "update transactions set review_status = ?, notes = ? where id = ?",
                    (review_status, notes, tx_id),
                )
            row = conn.execute("select * from transactions where id = ?", (tx_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def delete_transaction(self, tx_id: int) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("delete from transactions where id = ?", (tx_id,))
        return cursor.rowcount > 0

    def clear_transactions(self) -> int:
        with self._connect() as conn:
            cursor = conn.execute("delete from transactions")
        return cursor.rowcount

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            summary = conn.execute(
                """
                select
                    count(*) as total_count,
                    coalesce(sum(case when risk_level = 'high' then 1 else 0 end), 0) as high_risk_count,
                    coalesce(sum(case when risk_level = 'medium' then 1 else 0 end), 0) as medium_risk_count,
                    coalesce(sum(case when risk_level = 'low' then 1 else 0 end), 0) as low_risk_count,
                    coalesce(sum(case when review_status = 'pending' and risk_level != 'low' then 1 else 0 end), 0) as pending_review_count,
                    coalesce(sum(case when review_status = 'confirmed_fraud' then 1 else 0 end), 0) as confirmed_fraud_count,
                    coalesce(sum(case when is_vpn_or_tor = 1 or country != billing_country or failed_attempts_1h >= 3 then 1 else 0 end), 0) as cyber_alert_count,
                    coalesce(sum(case when risk_level in ('medium', 'high') then amount else 0 end), 0.0) as flagged_volume,
                    coalesce(avg(probability), 0.0) as avg_probability
                from transactions
                """
            ).fetchone()
        return {
            "total_count": summary["total_count"],
            "high_risk_count": summary["high_risk_count"],
            "medium_risk_count": summary["medium_risk_count"],
            "low_risk_count": summary["low_risk_count"],
            "pending_review_count": summary["pending_review_count"],
            "confirmed_fraud_count": summary["confirmed_fraud_count"],
            "cyber_alert_count": summary["cyber_alert_count"],
            "flagged_volume": round(float(summary["flagged_volume"]), 2),
            "avg_probability": round(float(summary["avg_probability"]), 4),
        }

    def get_settings(self) -> dict[str, float]:
        with self._connect() as conn:
            row = conn.execute("select * from app_settings where id = 1").fetchone()
        if not row:
            return {
                "review_threshold": config.DEFAULT_REVIEW_THRESHOLD,
                "block_threshold": config.DEFAULT_BLOCK_THRESHOLD,
            }
        return {
            "review_threshold": float(row["review_threshold"]),
            "block_threshold": float(row["block_threshold"]),
        }

    def update_settings(self, review_threshold: float, block_threshold: float) -> dict[str, float]:
        with self._connect() as conn:
            conn.execute(
                """
                update app_settings
                set review_threshold = ?, block_threshold = ?, updated_at = ?
                where id = 1
                """,
                (review_threshold, block_threshold, _utc_now_iso()),
            )
        return {
            "review_threshold": review_threshold,
            "block_threshold": block_threshold,
        }

    def log_audit_event(
        self,
        actor: str,
        role: str,
        action: str,
        target_ref: str = "",
        source_ip: str = "127.0.0.1",
        details: str = "",
    ) -> dict[str, Any]:
        created_at = _utc_now_iso()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                insert into audit_logs (created_at, actor, role, action, target_ref, source_ip, details)
                values (?, ?, ?, ?, ?, ?, ?)
                """,
                (created_at, actor, role, action, target_ref, source_ip, details),
            )
            row = conn.execute(
                "select * from audit_logs where id = ?", (cursor.lastrowid,)
            ).fetchone()
        return dict(row)

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "select * from audit_logs order by id desc limit ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]


class SupabaseStore:
    """Supabase PostgreSQL persistence via the Supabase REST API."""

    backend_name = "supabase"

    def __init__(self, url: str, key: str) -> None:
        clean_url = url.strip().rstrip("/")
        clean_key = key.strip()
        self.base_url = f"{clean_url}/rest/v1"
        self.headers = {
            "apikey": clean_key,
            "Content-Type": "application/json",
            "Prefer": "return=representation",
        }
        # Legacy Supabase JWT keys (eyJ...) require Bearer auth; modern sb_secret_/sb_publishable_ keys must only use apikey.
        if clean_key.count(".") == 2 and not clean_key.startswith("sb_"):
            self.headers["Authorization"] = f"Bearer {clean_key}"

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        resp = requests.request(
            method,
            f"{self.base_url}/{path}",
            headers=self.headers,
            timeout=10,
            **kwargs,
        )
        if not resp.ok:
            raise RuntimeError(f"Supabase error ({resp.status_code}): {resp.text}")
        if not resp.text:
            return None
        return resp.json()

    def _normalize_row(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "reference_id": row["reference_id"],
            "created_at": row["created_at"],
            "merchant": row.get("merchant", "Manual Screening"),
            "channel": row.get("channel", "Online"),
            "card_last4": row.get("card_last4", "0000"),
            "ip_address": row.get("ip_address", "127.0.0.1"),
            "country": row.get("country", "US"),
            "billing_country": row.get("billing_country", "US"),
            "is_vpn_or_tor": bool(row.get("is_vpn_or_tor", False)),
            "is_new_device": bool(row.get("is_new_device", False)),
            "failed_attempts_1h": int(row.get("failed_attempts_1h", 0)),
            "time_sec": float(row.get("time_sec", 0.0)),
            "amount": float(row.get("amount", 0.0)),
            "ml_probability": float(row.get("ml_probability", row["probability"])),
            "cyber_risk_score": float(row.get("cyber_risk_score", 0.0)),
            "probability": float(row["probability"]),
            "risk_level": row["risk_level"],
            "decision": row["decision"],
            "is_fraud": bool(row.get("is_fraud")),
            "review_status": row.get("review_status", "pending"),
            "notes": row.get("notes", ""),
            "triggered_rules": row.get("triggered_rules") or [],
            "top_signals": row.get("top_signals") or [],
            "features": row.get("features") or {},
        }

    def _build_payload(self, record: dict[str, Any]) -> dict[str, Any]:
        return {
            "reference_id": record.get("reference_id") or generate_reference_id(),
            "created_at": record.get("created_at") or _utc_now_iso(),
            "merchant": record.get("merchant", "Manual Screening"),
            "channel": record.get("channel", "Online"),
            "card_last4": record.get("card_last4", "0000"),
            "ip_address": record.get("ip_address", "127.0.0.1"),
            "country": record.get("country", "US"),
            "billing_country": record.get("billing_country", "US"),
            "is_vpn_or_tor": bool(record.get("is_vpn_or_tor", False)),
            "is_new_device": bool(record.get("is_new_device", False)),
            "failed_attempts_1h": int(record.get("failed_attempts_1h", 0)),
            "time_sec": float(record.get("time_sec", 0.0)),
            "amount": float(record.get("amount", 0.0)),
            "ml_probability": float(record.get("ml_probability", record["probability"])),
            "cyber_risk_score": float(record.get("cyber_risk_score", 0.0)),
            "probability": float(record["probability"]),
            "risk_level": record["risk_level"],
            "decision": record["decision"],
            "is_fraud": bool(record.get("is_fraud")),
            "review_status": record.get("review_status", "pending"),
            "notes": record.get("notes", ""),
            "triggered_rules": record.get("triggered_rules", []),
            "top_signals": record.get("top_signals", []),
            "features": record.get("features", {}),
        }

    def insert_transaction(self, record: dict[str, Any]) -> dict[str, Any]:
        rows = self._request("POST", "transactions", json=self._build_payload(record))
        return self._normalize_row(rows[0])

    def insert_transactions_bulk(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not records:
            return []
        payload = [self._build_payload(r) for r in records]
        rows = self._request("POST", "transactions", json=payload)
        return [self._normalize_row(r) for r in rows]

    def count_recent_card_attempts(self, card_last4: str, minutes: int = 10) -> int:
        if not card_last4 or card_last4 == "0000":
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(timespec="seconds")
        rows = self._request(
            "GET",
            "transactions",
            params={
                "select": "id",
                "card_last4": f"eq.{card_last4}",
                "created_at": f"gte.{cutoff}",
            },
        )
        return len(rows or [])

    def list_transactions(
        self,
        limit: int = 100,
        risk_level: str | None = None,
        review_status: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {
            "select": "*",
            "order": "id.desc",
            "limit": limit,
        }
        if risk_level and risk_level != "all":
            params["risk_level"] = f"eq.{risk_level}"
        if review_status and review_status != "all":
            params["review_status"] = f"eq.{review_status}"
        if search:
            q = search.strip()
            params["or"] = (
                f"(reference_id.ilike.*{q}*,merchant.ilike.*{q}*,"
                f"card_last4.ilike.*{q}*,ip_address.ilike.*{q}*)"
            )
        rows = self._request("GET", "transactions", params=params)
        return [self._normalize_row(r) for r in rows]

    def get_transaction(self, tx_id: int) -> dict[str, Any] | None:
        rows = self._request("GET", "transactions", params={"id": f"eq.{tx_id}", "limit": 1})
        return self._normalize_row(rows[0]) if rows else None

    def update_transaction_review(
        self, tx_id: int, review_status: str, notes: str | None = None
    ) -> dict[str, Any] | None:
        patch: dict[str, Any] = {"review_status": review_status}
        if notes is not None:
            patch["notes"] = notes
        rows = self._request("PATCH", "transactions", params={"id": f"eq.{tx_id}"}, json=patch)
        return self._normalize_row(rows[0]) if rows else None

    def delete_transaction(self, tx_id: int) -> bool:
        rows = self._request("DELETE", "transactions", params={"id": f"eq.{tx_id}"})
        return bool(rows)

    def clear_transactions(self) -> int:
        rows = self._request("DELETE", "transactions", params={"id": "gt.0"})
        return len(rows or [])

    def get_stats(self) -> dict[str, Any]:
        rows = self.list_transactions(limit=1000)
        total_count = len(rows)
        high_risk = [r for r in rows if r["risk_level"] == "high"]
        med_risk = [r for r in rows if r["risk_level"] == "medium"]
        low_risk = [r for r in rows if r["risk_level"] == "low"]
        pending_review = [
            r for r in rows if r["review_status"] == "pending" and r["risk_level"] != "low"
        ]
        confirmed = [r for r in rows if r["review_status"] == "confirmed_fraud"]
        cyber_alerts = [
            r
            for r in rows
            if r["is_vpn_or_tor"]
            or r["country"] != r["billing_country"]
            or r["failed_attempts_1h"] >= 3
        ]
        flagged_volume = sum(r["amount"] for r in rows if r["risk_level"] in ("medium", "high"))
        avg_prob = sum(r["probability"] for r in rows) / total_count if total_count else 0.0
        return {
            "total_count": total_count,
            "high_risk_count": len(high_risk),
            "medium_risk_count": len(med_risk),
            "low_risk_count": len(low_risk),
            "pending_review_count": len(pending_review),
            "confirmed_fraud_count": len(confirmed),
            "cyber_alert_count": len(cyber_alerts),
            "flagged_volume": round(flagged_volume, 2),
            "avg_probability": round(avg_prob, 4),
        }

    def get_settings(self) -> dict[str, float]:
        rows = self._request("GET", "app_settings", params={"id": "eq.1", "limit": 1})
        if not rows:
            return {
                "review_threshold": config.DEFAULT_REVIEW_THRESHOLD,
                "block_threshold": config.DEFAULT_BLOCK_THRESHOLD,
            }
        return {
            "review_threshold": float(rows[0]["review_threshold"]),
            "block_threshold": float(rows[0]["block_threshold"]),
        }

    def update_settings(self, review_threshold: float, block_threshold: float) -> dict[str, float]:
        self._request(
            "PATCH",
            "app_settings",
            params={"id": "eq.1"},
            json={
                "review_threshold": review_threshold,
                "block_threshold": block_threshold,
                "updated_at": _utc_now_iso(),
            },
        )
        return {
            "review_threshold": review_threshold,
            "block_threshold": block_threshold,
        }

    def log_audit_event(
        self,
        actor: str,
        role: str,
        action: str,
        target_ref: str = "",
        source_ip: str = "127.0.0.1",
        details: str = "",
    ) -> dict[str, Any]:
        rows = self._request(
            "POST",
            "audit_logs",
            json={
                "created_at": _utc_now_iso(),
                "actor": actor,
                "role": role,
                "action": action,
                "target_ref": target_ref,
                "source_ip": source_ip,
                "details": details,
            },
        )
        return rows[0]

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        return self._request(
            "GET",
            "audit_logs",
            params={"select": "*", "order": "id.desc", "limit": limit},
        )


_db_instance: SQLiteStore | SupabaseStore | None = None


def get_db() -> SQLiteStore | SupabaseStore:
    """Return the configured database repository (Supabase or local SQLite)."""
    global _db_instance
    if _db_instance is None:
        if config.USE_SUPABASE:
            _db_instance = SupabaseStore(config.SUPABASE_URL, config.SUPABASE_KEY)
        else:
            _db_instance = SQLiteStore(config.LOCAL_DB_PATH)
    return _db_instance


def reset_db_cache() -> None:
    """Reset cached database instance (used in tests)."""
    global _db_instance
    _db_instance = None
