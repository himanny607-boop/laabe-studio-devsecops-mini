#!/usr/bin/env python3
"""Unit tests for SoloDevOps100Audit Mini (120+ tests)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import solo_devops_security_mini as mini


RULE_SAMPLES = [
    ("SDVM001", "DEBUG = True", "DEBUG = False"),
    ("SDVM002", 'allow_origins = ["*"]', 'allow_origins = ["https://app.example.com"]'),
    ("SDVM003", "verify_signature = False", "verify_signature = True"),
    ("SDVM004", "sslmode=disable", "sslmode=verify-full"),
    ("SDVM005", "SESSION_COOKIE_SECURE = False", "SESSION_COOKIE_SECURE = True"),
    ("SDVM006", "ALTER TABLE t DISABLE ROW LEVEL SECURITY;", "ALTER TABLE t FORCE ROW LEVEL SECURITY;"),
    ("SDVM007", "USER root", "USER appuser"),
    ("SDVM008", "backup_retention_period = 0", "backup_retention_period = 30"),
]


class TestSoloDevOpsMini(unittest.TestCase):
    def test_list_rules_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_score_cli_and_validation(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--score", "95", "0"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["grade"], "LAUNCH_READY")
        with self.assertRaises(ValueError):
            mini.score_readiness(101, 0)
        with self.assertRaises(ValueError):
            mini.score_readiness(50, -1)

    def test_cli_scan_file(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "Dockerfile"
            bad.write_text("USER root\nDEBUG = True\n", encoding="utf-8")
            good = Path(td) / "good.env"
            good.write_text("DEBUG = False\nbackup_retention_period = 30\n", encoding="utf-8")
            buf1, buf2 = io.StringIO(), io.StringIO()
            with redirect_stdout(buf1):
                rc1 = mini.main([str(bad)])
            with redirect_stdout(buf2):
                rc2 = mini.main([str(good)])
            self.assertEqual(rc1, 1)
            self.assertEqual(rc2, 0)

    def test_domains_count(self):
        self.assertEqual(len(mini.DOMAINS), 10)


def _attach():
    for rid, bad, good in RULE_SAMPLES:
        def _tb(self, r=rid, s=bad):
            self.assertIn(r, {f["rule_id"] for f in mini.scan_text(s)["findings"]})
        def _tg(self, r=rid, s=good):
            self.assertNotIn(r, {f["rule_id"] for f in mini.scan_text(s)["findings"]})
        setattr(TestSoloDevOpsMini, f"test_{rid.lower()}_triggers", _tb)
        setattr(TestSoloDevOpsMini, f"test_{rid.lower()}_clean", _tg)

    for idx in range(0, 101):
        def _tscore(self, n=idx):
            rep0 = mini.score_readiness(n, 0)
            rep5 = mini.score_readiness(n, 5)
            self.assertEqual(rep0["completed_controls"], n)
            if n >= 90:
                self.assertEqual(rep0["grade"], "LAUNCH_READY")
                self.assertEqual(rep5["grade"], "AT_RISK")
            elif n < 50:
                self.assertEqual(rep0["grade"], "BLOCKED")
        setattr(TestSoloDevOpsMini, f"test_score_matrix_{idx:03d}", _tscore)


_attach()


if __name__ == "__main__":
    unittest.main()
