#!/usr/bin/env python3
"""Unit tests for WebhookHMACDLQ Mini (LS-169 MIT Companion)."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import webhook_hmac_dlq_mini as mod

POS = {
    "WHKM001": "if signature == expected:",
    "WHKM002": "hmac.new(k, b, hashlib.sha1)",
    "WHKM003": "verify_signature = False",
    "WHKM004": "hmac.new(k, json.dumps(d).encode(), hashlib.sha256)",
    "WHKM005": "tolerance_seconds = 3600",
    "WHKM006": "PROCESSED_EVENTS = set()",
    "WHKM007": "dlq_enabled = False",
    "WHKM008": "print(webhook_secret)",
}
NEG = {
    "WHKM001": "if hmac.compare_digest(signature, expected):",
    "WHKM002": "hmac.new(k, b, hashlib.sha256)",
    "WHKM003": "verify_signature = True",
    "WHKM004": "hmac.new(k, raw_body, hashlib.sha256)",
    "WHKM005": "tolerance_seconds = 300",
    "WHKM006": "store = SQLiteStore('idem.db')",
    "WHKM007": "dlq_enabled = True",
    "WHKM008": "print(event_id)",
}


class TestWebhookMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"WHKM{i:03d}" for i in range(1, 9)])

    def test_cli_list_rules_and_scan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mod.main(["--list-rules", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "bad.py"
            f.write_text("verify_signature = False\ndlq_enabled = False\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = mod.main(["--scan", str(f)])
            self.assertEqual(rc2, 1)
            self.assertEqual(json.loads(buf2.getvalue())["count"], 2)

    def test_verify_hmac_sha256_edge_cases(self) -> None:
        body = b'{"id":"evt_1"}'
        ts = 1790000000
        sig = hmac.new(b"test_key", f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
        self.assertTrue(mod.verify_hmac_sha256(body, "test_key", ts, f"v1={sig}", now=ts + 10)["valid"])
        self.assertFalse(mod.verify_hmac_sha256(body, "test_key", ts, sig, now=ts + 600)["valid"])
        self.assertFalse(mod.verify_hmac_sha256(b"tampered", "test_key", ts, sig, now=ts + 10)["valid"])


for _k, _v in POS.items():
    def _mkp(rid=_k, s=_v):
        def _t(self): self.assertIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestWebhookMini, f"test_pos_{_k}", _mkp())

for _k, _v in NEG.items():
    def _mkn(rid=_k, s=_v):
        def _t(self): self.assertNotIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestWebhookMini, f"test_neg_{_k}", _mkn())

for _i in range(1, 56):
    def _mk_ok(idx=_i):
        def _t(self):
            body = f'{{"evt":{idx}}}'.encode()
            sec = f"key_{idx:03d}"
            ts = 1790000000 + idx
            sig = hmac.new(sec.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
            res = mod.verify_hmac_sha256(body, sec, ts, sig, now=ts + (idx % 200))
            self.assertTrue(res["valid"])
        return _t
    setattr(TestWebhookMini, f"test_hmac_valid_case_{_i:02d}", _mk_ok())

for _j in range(1, 56):
    def _mk_replay(idx=_j):
        def _t(self):
            body = f'{{"evt":{idx}}}'.encode()
            sec = f"key_{idx:03d}"
            ts = 1790000000
            sig = hmac.new(sec.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
            res = mod.verify_hmac_sha256(body, sec, ts, sig, now=ts + 301 + idx)
            self.assertFalse(res["valid"])
            self.assertEqual(res["reason"], "replay_window_exceeded")
        return _t
    setattr(TestWebhookMini, f"test_hmac_replay_reject_{_j:02d}", _mk_replay())

if __name__ == "__main__":
    unittest.main()
