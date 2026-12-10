"""Automated unittest suite for AgentGuard Mini (8 tests, zero third-party deps).

Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_agentguard_mini.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import agentguard_mini as agm  # noqa: E402


class TestAgentGuardMini(unittest.TestCase):
    def test_01_has_exactly_15_rules(self) -> None:
        self.assertEqual(len(agm.MINI_RULES), 15)
        self.assertEqual(len({r.rule_id for r in agm.MINI_RULES}), 15)

    def test_02_luhn_credit_card_valid_and_invalid(self) -> None:
        self.assertTrue(agm.luhn_check("4242-4242-4242-4242"))
        self.assertFalse(agm.luhn_check("4242-4242-4242-4243"))
        rep = agm.scan_text("Card 4242 4242 4242 4242 vs invalid 4242 4242 4242 4243")
        self.assertEqual(rep["summary_by_category"].get("CREDIT_CARD"), 1)

    def test_03_pii_ssn_ein_email_phone(self) -> None:
        text = "SSN 123-45-6789 EIN 12-3456789 email ops@example.com phone +1-555-234-5678"
        rep = agm.scan_text(text)
        cats = rep["summary_by_category"]
        self.assertEqual(cats.get("US_SSN"), 1)
        self.assertEqual(cats.get("US_EIN"), 1)
        self.assertEqual(cats.get("EMAIL"), 1)
        self.assertEqual(cats.get("PHONE"), 1)

    def test_04_cloud_and_api_secrets(self) -> None:
        aws = "AKIA" + "IOSFODNN7EXAMPLE"
        stripe = "sk_" + "test_" + "51DummySecretExample123456"
        openai = "sk-proj-" + "DummyOpenAIKeyExample12345678"
        gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        gcp = "AIza" + "SyDummyKeyExample1234567890abcdef12"
        slack = "xoxb-" + "1234567890-1234567890-DummyToken"
        rep = agm.scan_text(f"{aws} {stripe} {openai} {gh} {gcp} {slack}")
        cats = rep["summary_by_category"]
        for expected in ["AWS_ACCESS_KEY", "STRIPE_KEY", "LLM_API_KEY", "GITHUB_TOKEN", "GCP_API_KEY", "SLACK_TOKEN"]:
            self.assertIn(expected, cats)

    def test_05_jwt_pem_and_database_uri(self) -> None:
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.DummySignatureValue12345"
        pem = "-----BEGIN " + "RSA PRIVATE KEY-----"
        db = "postgresql://demo:pass123@db.example.internal:5432/prod"
        rep = agm.scan_text(f"{jwt}\n{pem}\n{db}")
        cats = rep["summary_by_category"]
        self.assertIn("JWT_TOKEN", cats)
        self.assertIn("PRIVATE_KEY_PEM", cats)
        self.assertIn("DATABASE_URI", cats)

    def test_06_clean_text_returns_zero_findings(self) -> None:
        rep = agm.scan_text("Clean documentation paragraph with no credentials.")
        self.assertEqual(rep["total_findings"], 0)

    def test_07_directory_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "prompt.txt").write_text("Contact lead@example.com", encoding="utf-8")
            rep = agm.scan_directory(td)
            self.assertEqual(rep["files_scanned"], 1)
            self.assertEqual(rep["total_findings"], 1)

    def test_08_cli_subprocess_rules_and_fail_exit_code(self) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        r1 = subprocess.run(
            [sys.executable, "-B", str(ROOT / "agentguard_mini.py"), "--rules"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(json.loads(r1.stdout)["rule_count"], 15)

        r2 = subprocess.run(
            [
                sys.executable, "-B", str(ROOT / "agentguard_mini.py"),
                "--text", "Notify security@example.com", "--fail-on-findings",
            ],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(r2.returncode, 2)
        self.assertEqual(json.loads(r2.stdout)["total_findings"], 1)


if __name__ == "__main__":
    unittest.main()
