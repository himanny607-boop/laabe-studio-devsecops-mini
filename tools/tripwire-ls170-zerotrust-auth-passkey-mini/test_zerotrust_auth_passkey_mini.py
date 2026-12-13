#!/usr/bin/env python3
"""Unit tests for ZeroTrustAuthPasskey Mini (LS-170 170th Edition MIT Companion)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import zerotrust_auth_passkey_mini as mod

POS = {
    "ZTAM001": "alg = 'none'",
    "ZTAM002": "localStorage.setItem('jwt_token', t)",
    "ZTAM003": "userVerification: 'discouraged'",
    "ZTAM004": "code_challenge_method = 'plain'",
    "ZTAM005": "redirect_uri = 'https://*.example.com/cb'",
    "ZTAM006": "httpOnly: false",
    "ZTAM007": "refresh_reuse_detection = False",
    "ZTAM008": "password_hash_algo = 'md5'",
}
NEG = {
    "ZTAM001": "alg = 'EdDSA'",
    "ZTAM002": "res.cookie('__Host-sid', sid, { httpOnly: true })",
    "ZTAM003": "userVerification: 'required'",
    "ZTAM004": "code_challenge_method = 'S256'",
    "ZTAM005": "redirect_uri = 'https://app.example.com/cb'",
    "ZTAM006": "httpOnly: true",
    "ZTAM007": "refresh_reuse_detection = True",
    "ZTAM008": "password_hash_algo = 'argon2id'",
}


class TestZeroTrustMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"ZTAM{i:03d}" for i in range(1, 9)])

    def test_cli_list_and_scan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mod.main(["--list-rules", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "auth.ts"
            f.write_text("const m = { userVerification: 'discouraged', httpOnly: false };\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = mod.main(["--scan", str(f)])
            self.assertEqual(rc2, 1)
            self.assertEqual(json.loads(buf2.getvalue())["count"], 2)


for _k, _v in POS.items():
    def _mkp(rid=_k, s=_v):
        def _t(self): self.assertIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestZeroTrustMini, f"test_pos_{_k}", _mkp())

for _k, _v in NEG.items():
    def _mkn(rid=_k, s=_v):
        def _t(self): self.assertNotIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestZeroTrustMini, f"test_neg_{_k}", _mkn())

for _i in range(1, 58):
    def _mk_buf(idx=_i):
        def _t(self):
            res = mod.compute_jwks_buffers(access_ttl_sec=60 + idx * 14, jwks_cache_ttl_sec=60 + idx * 10)
            self.assertGreaterEqual(res["pre_publish_buffer_sec"], 600)
            self.assertGreaterEqual(res["grace_retire_buffer_sec"], 1800)
            self.assertEqual(res["zero_trust_ttl_ok"], 1)
        return _t
    setattr(TestZeroTrustMini, f"test_jwks_buffer_short_ttl_{_i:02d}", _mk_buf())

for _j in range(1, 57):
    def _mk_long(idx=_j):
        def _t(self):
            res = mod.compute_jwks_buffers(access_ttl_sec=960 + idx * 60, jwks_cache_ttl_sec=300)
            self.assertEqual(res["zero_trust_ttl_ok"], 0)
            self.assertGreater(res["grace_retire_buffer_sec"], 2000)
        return _t
    setattr(TestZeroTrustMini, f"test_jwks_buffer_long_ttl_warn_{_j:02d}", _mk_long())

if __name__ == "__main__":
    unittest.main()
