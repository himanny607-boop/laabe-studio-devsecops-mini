#!/usr/bin/env python3
"""Unit tests for OTelLogPIIGuard Mini (120+ tests)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import otel_log_pii_mini as mini


RULE_SAMPLES = [
    ("OTLM001", 'print("user error")', 'logger.info("event_ok")'),
    ("OTLM002", 'logger.info("password=" + p)', 'logger.info("auth_ok")'),
    ("OTLM003", 'logger.error("authorization=" + a)', 'logger.error("auth_401")'),
    ("OTLM004", 'logger.info("user_email=" + e)', 'logger.info("mail_sent")'),
    ("OTLM005", "insecure: true", "insecure: false"),
    ("OTLM006", "allow_all_keys: true", "allow_all_keys: false"),
    ("OTLM007", "processors: [batch]", "processors: [memory_limiter, redaction, batch]"),
    ("OTLM008", "enable_pii_redaction = False", "enable_pii_redaction = True"),
]


class TestOTelPIIMini(unittest.TestCase):
    def test_list_rules_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_scrub_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--scrub", "email alice@example.com ssn 123-45-6789"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())["scrubbed"]
        self.assertIn("[REDACTED_EMAIL]", out)
        self.assertIn("[REDACTED_SSN]", out)

    def test_cli_scan_file(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.yaml"
            bad.write_text("insecure: true\nallow_all_keys: true\n", encoding="utf-8")
            good = Path(td) / "good.yaml"
            good.write_text("insecure: false\nallow_all_keys: false\n", encoding="utf-8")
            buf1, buf2 = io.StringIO(), io.StringIO()
            with redirect_stdout(buf1):
                rc1 = mini.main([str(bad)])
            with redirect_stdout(buf2):
                rc2 = mini.main([str(good)])
            self.assertEqual(rc1, 1)
            self.assertEqual(rc2, 0)

    def test_traceparent_validation(self):
        self.assertIsNotNone(mini.parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"))
        self.assertIsNone(mini.parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"))
        self.assertIsNone(mini.parse_traceparent("00-" + "0" * 32 + "-00f067aa0ba902b7-01"))


def _attach():
    for rid, bad, good in RULE_SAMPLES:
        def _tb(self, r=rid, s=bad):
            self.assertIn(r, {f["rule_id"] for f in mini.scan_text(s)["findings"]})
        def _tg(self, r=rid, s=good):
            self.assertNotIn(r, {f["rule_id"] for f in mini.scan_text(s)["findings"]})
        setattr(TestOTelPIIMini, f"test_{rid.lower()}_triggers", _tb)
        setattr(TestOTelPIIMini, f"test_{rid.lower()}_clean", _tg)

    for idx in range(1, 51):
        def _tscrub(self, i=idx):
            s = f"req {i} user{i}@corp{i}.example.com ssn {100 + i:03d}-45-{1000 + i:04d}\nforged"
            out = mini.scrub_log_line(s)
            self.assertNotIn("@corp", out)
            self.assertNotIn("\n", out)
            self.assertIn("[REDACTED_EMAIL]", out)
            self.assertIn("[REDACTED_SSN]", out)
        setattr(TestOTelPIIMini, f"test_scrub_matrix_{idx:02d}", _tscrub)

    for idx in range(1, 51):
        def _ttp(self, i=idx):
            tid = f"{i:032x}"
            sid = f"{i:016x}"
            res = mini.parse_traceparent(f"00-{tid}-{sid}-01")
            self.assertIsNotNone(res)
            self.assertEqual(res["trace_id"], tid)
            self.assertEqual(res["span_id"], sid)
        setattr(TestOTelPIIMini, f"test_traceparent_matrix_{idx:02d}", _ttp)


_attach()


if __name__ == "__main__":
    unittest.main()
