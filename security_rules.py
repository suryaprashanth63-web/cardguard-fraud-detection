"""Cybersecurity telemetry rules, hybrid risk scoring, and API rate limiting."""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import defaultdict, deque
from typing import Any


def validate_ip_address(raw_ip: Any) -> str:
    """Validate and normalize an IPv4 or IPv6 address."""
    text = str(raw_ip or "127.0.0.1").strip()
    if not text:
        return "127.0.0.1"
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{text}'.") from exc


def normalize_country_code(raw_code: Any, default: str = "US") -> str:
    """Normalize a 2-letter ISO country code."""
    code = str(raw_code or default).strip().upper()
    if len(code) != 2 or not code.isalpha():
        raise ValueError(f"Country code must be 2 letters (got '{raw_code}').")
    return code


def evaluate_cyber_risk(
    telemetry: dict[str, Any],
    amount: float,
    recent_card_attempts: int = 0,
) -> tuple[float, list[dict[str, Any]]]:
    """
    Evaluate cybersecurity telemetry and velocity signals.

    Returns (cyber_risk_score in [0.0, 1.0], list of triggered rule dicts).
    """
    score = 0.0
    rules: list[dict[str, Any]] = []

    is_vpn_or_tor = bool(telemetry.get("is_vpn_or_tor"))
    is_new_device = bool(telemetry.get("is_new_device"))
    country = telemetry.get("country", "US")
    billing_country = telemetry.get("billing_country", "US")
    failed_attempts = int(telemetry.get("failed_attempts_1h", 0))
    channel = telemetry.get("channel", "Online")

    if is_vpn_or_tor:
        weight = 0.35
        score += weight
        rules.append(
            {
                "code": "ANONYMIZER_EXIT_NODE",
                "severity": "high",
                "weight": weight,
                "detail": f"Connection from VPN / Tor exit node ({telemetry.get('ip_address', 'unknown')})",
            }
        )

    if country != billing_country:
        weight = 0.25
        score += weight
        rules.append(
            {
                "code": "GEO_BILLING_MISMATCH",
                "severity": "medium",
                "weight": weight,
                "detail": f"IP geolocation ({country}) differs from card billing country ({billing_country})",
            }
        )

    if is_new_device and amount >= 250.0:
        weight = 0.22
        score += weight
        rules.append(
            {
                "code": "NEW_DEVICE_HIGH_VALUE",
                "severity": "medium",
                "weight": weight,
                "detail": f"Unrecognized device fingerprint on ₹{amount:,.2f} {channel} transaction",
            }
        )
    elif is_new_device:
        weight = 0.10
        score += weight
        rules.append(
            {
                "code": "NEW_DEVICE_FINGERPRINT",
                "severity": "low",
                "weight": weight,
                "detail": "Transaction initiated from a previously unseen device fingerprint",
            }
        )

    if failed_attempts >= 3:
        weight = 0.30 if failed_attempts >= 5 else 0.18
        score += weight
        rules.append(
            {
                "code": "CREDENTIAL_BRUTE_FORCE",
                "severity": "high" if failed_attempts >= 5 else "medium",
                "weight": weight,
                "detail": f"{failed_attempts} failed authentication/CVV attempts in the last hour",
            }
        )

    if recent_card_attempts >= 3:
        weight = 0.28
        score += weight
        rules.append(
            {
                "code": "CARD_TESTING_VELOCITY",
                "severity": "high",
                "weight": weight,
                "detail": f"{recent_card_attempts} recent transactions on card ending in {telemetry.get('card_last4', '0000')} within 10 minutes",
            }
        )

    return round(min(1.0, score), 4), rules


def combine_risk_scores(ml_probability: float, cyber_risk_score: float) -> float:
    """
    Combine ML model probability and cyber telemetry score into unified risk.

    Preserves strong alerts from either signal without diluting clear fraud.
    """
    blended = 0.65 * ml_probability + 0.55 * cyber_risk_score
    combined = max(ml_probability, cyber_risk_score, blended)
    return round(min(1.0, max(0.0, combined)), 4)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter per client IP."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        """Record a request for `key` and return (allowed, remaining_quota)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False, 0
            bucket.append(now)
            return True, self.max_requests - len(bucket)

    def reset(self) -> None:
        """Clear recorded request windows (used in tests)."""
        with self._lock:
            self._hits.clear()
