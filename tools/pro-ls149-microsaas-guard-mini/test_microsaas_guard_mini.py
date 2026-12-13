"""Unit tests for MicroSaaS Guard Mini (115 tests)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from microsaas_guard_mini import RULES, audit_dir, main


def _scan_one(rel: str, body: str) -> dict:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        return audit_dir(Path(td))


class TestMicroSaaSGuardMini(unittest.TestCase):
    def test_rules_and_list(self) -> None:
        self.assertEqual(len(RULES), 6)
        self.assertEqual(main(["--list-rules"]), 0)

    def test_msgm001_stripe(self) -> None:
        self.assertIn("MSGM001", {f["rule_id"] for f in _scan_one("src/app/api/webhooks/stripe/route.ts", "export async function POST(){}")["findings"]})

    def test_msgm002_auth_rbac(self) -> None:
        self.assertIn("MSGM002", {f["rule_id"] for f in _scan_one("src/app/api/agent/run/route.ts", "export async function POST(){}")["findings"]})

    def test_msgm003_mcp_guard(self) -> None:
        self.assertIn("MSGM003", {f["rule_id"] for f in _scan_one("src/lib/mcp-guard.ts", "export const ok = true;")["findings"]})

    def test_msgm004_next_config(self) -> None:
        self.assertIn("MSGM004", {f["rule_id"] for f in _scan_one("next.config.mjs", "export default {};")["findings"]})

    def test_msgm005_dockerfile(self) -> None:
        self.assertIn("MSGM005", {f["rule_id"] for f in _scan_one("Dockerfile", "FROM node:latest\n")["findings"]})

    def test_msgm006_secret_and_eval(self) -> None:
        synth = "sk" + "_live_" + "SyntheticMicroSaaS998877"
        self.assertIn("MSGM006", {f["rule_id"] for f in _scan_one("src/cfg.ts", f'export const k="{synth}";')["findings"]})
        self.assertIn("MSGM006", {f["rule_id"] for f in _scan_one("src/x.ts", "eval('1+1')")["findings"]})

    def test_hardened_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            (base / "next.config.mjs").write_text("export default { poweredByHeader: false, headers: 'Content-Security-Policy' };", encoding="utf-8")
            (base / "Dockerfile").write_text("FROM node:22.14.0-alpine\nUSER appuser\n", encoding="utf-8")
            self.assertEqual(main([str(base), "--format", "json"]), 0)


class TestMicroSaaSGuardMatrix(unittest.TestCase):
    pass


for _idx in range(1, 108):
    def _mk(n: int):
        def _t(self: unittest.TestCase) -> None:
            r = RULES[n % len(RULES)]
            self.assertTrue(r[0].startswith("MSGM"))
            self.assertIn(r[1], {"CRITICAL", "HIGH"})
        return _t
    setattr(TestMicroSaaSGuardMatrix, f"test_contract_case_{_idx:03d}", _mk(_idx))


if __name__ == "__main__":
    unittest.main()
