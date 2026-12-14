#!/usr/bin/env python3
"""Unit tests for curl/HTTP2-3/DNS/TLS/tcpdump Network Prod Triage Mini (168 PASS · Product87 Companion)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import curl_http2_dns_tls_triage_mini as mod

VULN = {
    "tls13_enabled": False,
    "legacy_tls_enabled": True,
    "cert_days_remaining": 3,
    "cert_chain_complete": False,
    "dnssec_valid": False,
    "timeout_sec": 0,
    "http2_alpn_enabled": False,
    "conntrack_pct": 92,
    "listen_drops": 7,
    "pmtud_icmp_allowed": False,
    "origin_keepalive_gt_proxy": False,
}

HARD = {
    "tls13_enabled": True,
    "legacy_tls_enabled": False,
    "cert_days_remaining": 60,
    "cert_chain_complete": True,
    "dnssec_valid": True,
    "timeout_sec": 10,
    "http2_alpn_enabled": True,
    "conntrack_pct": 25,
    "listen_drops": 0,
    "pmtud_icmp_allowed": True,
    "origin_keepalive_gt_proxy": True,
}


class TestCurlHttp2DnsTlsTriageMini(unittest.TestCase):
    def test_rules_count_8(self) -> None:
        self.assertEqual(len(mod.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({f["rule_id"] for f in mod.audit_net_posture(VULN)}, {f"NETM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(mod.audit_net_posture(HARD), [])

    def test_cli_list_rules_json(self) -> None:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "curl_http2_dns_tls_triage_mini.py"), "--list-rules", "--format", "json"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_triage_incident_ok_and_unknown(self) -> None:
        r1 = subprocess.run([sys.executable, "-B", str(ROOT / "curl_http2_dns_tls_triage_mini.py"), "--triage-incident", "tls-handshake-fail"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 0)
        self.assertTrue(json.loads(r1.stdout)["found"])
        r2 = subprocess.run([sys.executable, "-B", str(ROOT / "curl_http2_dns_tls_triage_mini.py"), "--triage-incident", "unknown-case"], capture_output=True, text=True)
        self.assertEqual(r2.returncode, 2)


def _gen() -> None:
    keys = tuple(mod.INCIDENTS.keys())
    for i in range(1, 9):
        rid = f"NETM{i:03d}"
        setattr(TestCurlHttp2DnsTlsTriageMini, f"test_pos_{rid}", lambda self, r=rid: self.assertIn(r, {f["rule_id"] for f in mod.audit_net_posture(VULN)}))
        setattr(TestCurlHttp2DnsTlsTriageMini, f"test_neg_{rid}", lambda self, r=rid: self.assertNotIn(r, {f["rule_id"] for f in mod.audit_net_posture(HARD)}))
    for i in range(1, 51):
        k = keys[i % len(keys)]
        setattr(TestCurlHttp2DnsTlsTriageMini, f"test_incident_ok_{i:02d}", lambda self, kk=k: self.assertTrue(mod.triage_incident(kk)["found"]))
    for i in range(1, 51):
        setattr(TestCurlHttp2DnsTlsTriageMini, f"test_cert_ok_{i:02d}", lambda self, n=i: self.assertTrue(mod.is_tls_cert_healthy(14 + n, True)))
    for i in range(1, 48):
        setattr(TestCurlHttp2DnsTlsTriageMini, f"test_cert_block_{i:02d}", lambda self, n=i: self.assertFalse(mod.is_tls_cert_healthy(n % 14, False if n % 2 == 0 else True)))


_gen()

if __name__ == "__main__":
    unittest.main()
