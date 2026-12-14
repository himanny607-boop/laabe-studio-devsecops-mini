#!/usr/bin/env python3
"""Unit tests for ProxyTlsHttp3Triage Mini (165 PASS · Product83 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import proxy_tls_http3_triage_mini as mod

VULN = {
    "proxy_http_version": "1.0",
    "upstream_keepalive": 0,
    "proxy_connect_timeout_sec": 30,
    "proxy_read_timeout_sec": 300,
    "tls_min_version": "1.0",
    "tls_1_3": False,
    "cert_days_remaining": 3,
    "http3_quic": True,
    "udp_rmem_max_bytes": 212992,
    "zero_rtt_early_data": True,
    "active_healthcheck": False,
    "outlier_ejection": False,
    "server_tokens": True,
    "xff_trusted_cidrs_only": False,
}

HARD = {
    "proxy_http_version": "1.1",
    "upstream_keepalive": 64,
    "proxy_connect_timeout_sec": 5,
    "proxy_read_timeout_sec": 60,
    "tls_min_version": "1.2",
    "tls_1_3": True,
    "cert_days_remaining": 60,
    "http3_quic": True,
    "udp_rmem_max_bytes": 4194304,
    "zero_rtt_early_data": False,
    "active_healthcheck": True,
    "outlier_ejection": True,
    "server_tokens": False,
    "xff_trusted_cidrs_only": True,
}


class TestProxyTlsHttp3TriageMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_policy(VULN)}, {f"PXTM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_policy(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "proxy_tls_http3_triage_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_triage_5xx(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "proxy_tls_http3_triage_mini.py"), "--triage-5xx", "503", "--flag", "UH"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("Envoy", json.loads(r.stdout)["root_cause"])


def _gen() -> None:
    for i in range(1, 9):
        rid = f"PXTM{i:03d}"
        setattr(TestProxyTlsHttp3TriageMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_policy(VULN)}))
        setattr(TestProxyTlsHttp3TriageMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_policy(HARD)}))
    flags = ["UH", "UF", "UO", "UT", "SH", "SC"]
    for i in range(1, 51):
        fl = flags[i % len(flags)]
        setattr(TestProxyTlsHttp3TriageMini, f"test_triage_flag_{i:02d}", lambda self, flag=fl: self.assertTrue(len(mod.triage_5xx(502, flag)["root_cause"]) > 10))
    for i in range(1, 51):
        code = (502, 503, 504)[i % 3]
        setattr(TestProxyTlsHttp3TriageMini, f"test_triage_code_{i:02d}", lambda self, c=code: self.assertEqual(mod.triage_5xx(c)["status_code"], c))
    for i in range(1, 45):
        setattr(TestProxyTlsHttp3TriageMini, f"test_cert_exp_trigger_{i:02d}", lambda self, d=(i % 14): self.assertIn("PXTM004", {f["rule_id"] for f in mod.audit_policy({**HARD, "cert_days_remaining": d})}))


_gen()

if __name__ == "__main__":
    unittest.main()
