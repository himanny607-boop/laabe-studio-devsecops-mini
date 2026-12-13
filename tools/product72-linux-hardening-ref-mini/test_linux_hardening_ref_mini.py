#!/usr/bin/env python3
"""Unit tests for LinuxHardeningRef Mini (Product72 MIT Companion)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import linux_hardening_ref_mini as mod

POS = {
    "LNXM001": "PermitRootLogin yes",
    "LNXM002": "PasswordAuthentication yes",
    "LNXM003": "kernel.randomize_va_space = 0",
    "LNXM004": "User=root",
    "LNXM005": "NoNewPrivileges=no",
    "LNXM006": "ssl_protocols TLSv1 TLSv1.1;",
    "LNXM007": "auto_https off",
    "LNXM008": "admin 0.0.0.0:2019",
}
NEG = {
    "LNXM001": "PermitRootLogin no",
    "LNXM002": "PasswordAuthentication no",
    "LNXM003": "kernel.randomize_va_space = 2",
    "LNXM004": "DynamicUser=yes",
    "LNXM005": "NoNewPrivileges=yes",
    "LNXM006": "ssl_protocols TLSv1.2 TLSv1.3;",
    "LNXM007": "email sec@example.com",
    "LNXM008": "admin localhost:2019",
}


class TestLinuxHardeningMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"LNXM{i:03d}" for i in range(1, 9)])

    def test_cli_list_and_scan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mod.main(["--list-rules", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "sshd_config"
            f.write_text("PermitRootLogin yes\nPasswordAuthentication yes\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = mod.main(["--scan", str(f)])
            self.assertEqual(rc2, 1)
            self.assertEqual(json.loads(buf2.getvalue())["count"], 2)


for _k, _v in POS.items():
    def _mkp(rid=_k, s=_v):
        def _t(self): self.assertIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestLinuxHardeningMini, f"test_pos_{_k}", _mkp())

for _k, _v in NEG.items():
    def _mkn(rid=_k, s=_v):
        def _t(self): self.assertNotIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestLinuxHardeningMini, f"test_neg_{_k}", _mkn())

_DIRECTIVES = [
    "DynamicUser=yes",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "CapabilityBoundingSet=",
    "SystemCallFilter=@system-service",
    "MemoryMax=512M",
]

for _mask in range(1, 111):
    def _mk_unit(m=_mask):
        def _t(self):
            lines = ["[Service]"] + [d for idx, d in enumerate(_DIRECTIVES) if (m >> (idx % 8)) & 1]
            res = mod.score_systemd_unit("\n".join(lines))
            self.assertGreaterEqual(res["score"], 0)
            self.assertLessEqual(res["score"], 100)
            self.assertEqual(res["hardened"], res["score"] >= 80)
        return _t
    setattr(TestLinuxHardeningMini, f"test_systemd_sandbox_matrix_{_mask:03d}", _mk_unit())

if __name__ == "__main__":
    unittest.main()
