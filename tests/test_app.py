"""Tests for the CardGuard fraud & cybersecurity detection API."""

from __future__ import annotations

import io
import tempfile
import unittest
from pathlib import Path

import app as fraud_app
import config
import db as fraud_db
import train


class FraudOpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        tmp_path = Path(cls._tmpdir.name)
        cls.model_path = tmp_path / "test_model.joblib"
        cls.db_path = tmp_path / "test_ops.db"

        df = train.generate_demo_dataset(n_samples=600, random_state=42)
        train.train_and_evaluate(df, cls.model_path)

        fraud_app.MODEL_PATH = cls.model_path
        fraud_app._model = None

        config.USE_SUPABASE = False
        config.LOCAL_DB_PATH = cls.db_path
        config.API_KEY = ""
        fraud_db.reset_db_cache()

        fraud_app.app.config["TESTING"] = True
        cls.client = fraud_app.app.test_client()

    @classmethod
    def tearDownClass(cls) -> None:
        fraud_db.reset_db_cache()
        cls._tmpdir.cleanup()

    def setUp(self) -> None:
        fraud_app.rate_limiter.reset()
        fraud_app.rate_limiter.max_requests = 60
        config.API_KEY = ""

    def test_index_and_health(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"CardGuard", resp.data)

        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        data = health.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["model_loaded"])
        self.assertEqual(data["database_backend"], "sqlite")

    def test_cyber_telemetry_rules_and_audit_log(self) -> None:
        # Clean ML features, but severe cyber anomalies (VPN/Tor + Geo mismatch + 5 failed auths)
        payload = {
            "merchant": "Nordic Watches",
            "channel": "Online",
            "card_last4": "7731",
            "ip_address": "185.220.101.4",
            "country": "NL",
            "billing_country": "US",
            "is_vpn_or_tor": True,
            "is_new_device": True,
            "failed_attempts_1h": 5,
            "Time": 3600,
            "Amount": 650.0,
        }
        resp = self.client.post(
            "/api/predict",
            json=payload,
            headers={"X-Operator": "sec_lead@local", "X-Operator-Role": "Senior Fraud Lead"},
        )
        self.assertEqual(resp.status_code, 200)
        tx = resp.get_json()
        self.assertGreaterEqual(tx["cyber_risk_score"], 0.8)
        self.assertEqual(tx["decision"], "Block")
        codes = {r["code"] for r in tx["triggered_rules"]}
        self.assertIn("ANONYMIZER_EXIT_NODE", codes)
        self.assertIn("GEO_BILLING_MISMATCH", codes)
        self.assertIn("CREDENTIAL_BRUTE_FORCE", codes)

        logs = self.client.get("/api/audit-logs").get_json()["logs"]
        self.assertTrue(any(l["target_ref"] == tx["reference_id"] for l in logs))

    def test_predict_persists_and_review_workflow(self) -> None:
        payload = {
            "merchant": "Apex Electronics",
            "channel": "Online",
            "card_last4": "8819",
            "Time": 406,
            "Amount": 529.0,
            "V1": -3.4,
            "V2": 3.1,
            "V3": -4.5,
            "V4": 3.4,
            "V10": -4.1,
            "V12": -4.6,
            "V14": -5.4,
            "V17": -4.8,
        }
        resp = self.client.post("/api/predict", json=payload)
        self.assertEqual(resp.status_code, 200)
        tx = resp.get_json()
        self.assertTrue(tx["is_fraud"])
        self.assertEqual(tx["decision"], "Block")

        tx_id = tx["id"]
        # Read-Only Auditor cannot mutate
        forbidden = self.client.patch(
            f"/api/transactions/{tx_id}",
            json={"review_status": "confirmed_fraud"},
            headers={"X-Operator-Role": "Read-Only Auditor"},
        )
        self.assertEqual(forbidden.status_code, 403)

        # SOC Analyst can update
        patch = self.client.patch(
            f"/api/transactions/{tx_id}",
            json={"review_status": "confirmed_fraud", "notes": "Confirmed with cardholder"},
        )
        self.assertEqual(patch.status_code, 200)
        self.assertEqual(patch.get_json()["review_status"], "confirmed_fraud")

        deleted = self.client.delete(f"/api/transactions/{tx_id}")
        self.assertEqual(deleted.status_code, 200)

        # Only Senior Fraud Lead can clear all history
        denied_clear = self.client.delete(
            "/api/transactions", headers={"X-Operator-Role": "SOC Analyst"}
        )
        self.assertEqual(denied_clear.status_code, 403)
        lead_clear = self.client.delete(
            "/api/transactions", headers={"X-Operator-Role": "Senior Fraud Lead"}
        )
        self.assertEqual(lead_clear.status_code, 200)

    def test_rate_limit_and_api_key(self) -> None:
        config.API_KEY = "secret-test-key"
        unauth = self.client.post("/api/predict", json={"Time": 100, "Amount": 10, "save": False})
        self.assertEqual(unauth.status_code, 401)

        fraud_app.rate_limiter.max_requests = 2
        headers = {"X-API-Key": "secret-test-key"}
        self.assertEqual(
            self.client.post("/api/predict", json={"Time": 100, "Amount": 10, "save": False}, headers=headers).status_code,
            200,
        )
        self.assertEqual(
            self.client.post("/api/predict", json={"Time": 100, "Amount": 10, "save": False}, headers=headers).status_code,
            200,
        )
        limited = self.client.post(
            "/api/predict", json={"Time": 100, "Amount": 10, "save": False}, headers=headers
        )
        self.assertEqual(limited.status_code, 429)

    def test_predict_validation_errors(self) -> None:
        resp = self.client.post("/api/predict", json={"Time": 100, "Amount": -5})
        self.assertEqual(resp.status_code, 400)
        resp2 = self.client.post("/api/predict", json={"ip_address": "not-an-ip", "Time": 10, "Amount": 10})
        self.assertEqual(resp2.status_code, 400)

    def test_batch_csv_upload_and_stats(self) -> None:
        csv_content = (
            "merchant,channel,card_last4,ip_address,country,billing_country,is_vpn_or_tor,Time,V1,V2,V3,V14,Amount\n"
            "Coffee Shop,POS,4242,73.44.19.102,US,US,False,1000,-0.2,0.3,0.9,0.1,12.5\n"
            "Wire Desk,Online,9911,185.220.101.4,NL,US,True,500,-3.4,3.1,-4.5,-5.4,950.0\n"
        ).encode("utf-8")
        resp = self.client.post(
            "/api/batch-predict",
            data={"file": (io.BytesIO(csv_content), "batch.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        summary = resp.get_json()
        self.assertEqual(summary["total"], 2)

        stats = self.client.get("/api/stats").get_json()
        self.assertGreaterEqual(stats["total_count"], 2)

    def test_settings_update(self) -> None:
        bad = self.client.put("/api/settings", json={"review_threshold": 0.8, "block_threshold": 0.5})
        self.assertEqual(bad.status_code, 400)
        ok = self.client.put("/api/settings", json={"review_threshold": 0.30, "block_threshold": 0.75})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()["review_threshold"], 0.3)

    def test_load_dataset_missing_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            train.load_dataset(Path(self._tmpdir.name) / "missing.csv")

    def test_supabase_store_key_headers(self) -> None:
        modern = fraud_db.SupabaseStore("https://demo.supabase.co/", "sb_secret_abc123")
        self.assertEqual(modern.base_url, "https://demo.supabase.co/rest/v1")
        self.assertEqual(modern.headers["apikey"], "sb_secret_abc123")
        self.assertNotIn("Authorization", modern.headers)

        legacy = fraud_db.SupabaseStore("https://demo.supabase.co", "eyJaaa.bbb.ccc")
        self.assertEqual(legacy.headers["Authorization"], "Bearer eyJaaa.bbb.ccc")


if __name__ == "__main__":
    unittest.main()
