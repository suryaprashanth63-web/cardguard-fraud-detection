"""Application configuration and environment settings."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

MODEL_PATH = BASE_DIR / "model" / "fraud_model.joblib"
LOCAL_DB_PATH = BASE_DIR / "data" / "fraud_ops.db"

SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_KEY = os.getenv("SUPABASE_KEY", "").strip()
USE_SUPABASE = bool(SUPABASE_URL and SUPABASE_KEY)

# Optional API key for programmatic /predict calls (leave blank for open local testing)
API_KEY = os.getenv("CARDGUARD_API_KEY", "").strip()

# Sliding-window rate limit for prediction endpoints
RATE_LIMIT_MAX_REQUESTS = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "60"))
RATE_LIMIT_WINDOW_SEC = int(os.getenv("RATE_LIMIT_WINDOW_SEC", "60"))

FEATURE_COLUMNS = ["Time"] + [f"V{i}" for i in range(1, 29)] + ["Amount"]

DEFAULT_REVIEW_THRESHOLD = 0.35
DEFAULT_BLOCK_THRESHOLD = 0.70
BINARY_FRAUD_THRESHOLD = 0.50

VALID_CHANNELS = ("Online", "POS", "ATM", "Wire / Transfer")
VALID_REVIEW_STATUSES = ("pending", "confirmed_fraud", "false_positive")
VALID_OPERATOR_ROLES = ("SOC Analyst", "Senior Fraud Lead", "Read-Only Auditor")
