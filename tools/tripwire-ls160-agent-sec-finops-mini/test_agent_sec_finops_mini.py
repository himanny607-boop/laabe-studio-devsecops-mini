"""Unit tests for AgentSecFinOps Mini (120 deterministic tests)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import agent_sec_finops_mini as mod

POS = [
    ("ASFM001", "npx -y @demo/mcp-srv"),
    ("ASFM002", '{"autoApprove": true}'),
    ("ASFM003", '{"allowedTools": ["*"]}'),
    ("ASFM004", '{"url": "http://remote.example/mcp"}'),
    ("ASFM005", '{"max_budget_usd": 0}'),
    ("ASFM006", '{"prompt_caching": false}'),
    ("ASFM007", '{"max_turns": 120}'),
    ("ASFM008", '{"edit_mode": "full_file"}'),
]

NEG = [
    ("ASFM001", "npx -y @demo/mcp-srv@1.4.2"),
    ("ASFM002", '{"autoApprove": false, "approval_policy": "interactive"}'),
    ("ASFM003", '{"allowedTools": ["read_file", "run_tests"]}'),
    ("ASFM004", '{"url": "https://remote.example/mcp"}'),
    ("ASFM005", '{"max_budget_usd": 5.0}'),
    ("ASFM006", '{"prompt_caching": true}'),
    ("ASFM007", '{"max_turns": 30, "max_retries": 3}'),
    ("ASFM008", '{"edit_mode": "unified_diff", "model_tiering": true}'),
]


class TestAgentSecFinOpsMini(unittest.TestCase):
    def test_rule_count_and_ids(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"ASFM{i:03d}" for i in range(1, 9)])

    def test_localhost_http_allowed(self) -> None:
        self.assertEqual(mod.audit_text('{"url": "http://localhost:8000/mcp"}'), [])

    def test_dangerously_skip_permissions(self) -> None:
        ids = {f["rule_id"] for f in mod.audit_text("claude --dangerously-skip-permissions")}
        self.assertIn("ASFM002", ids)

    def test_bash_wildcard(self) -> None:
        ids = {f["rule_id"] for f in mod.audit_text("allow: Bash(*)")}
        self.assertIn("ASFM003", ids)

    def test_latest_mcp_package(self) -> None:
        ids = {f["rule_id"] for f in mod.audit_text("npx -y mcp-demo@latest")}
        self.assertIn("ASFM001", ids)

    def test_max_retries_excessive(self) -> None:
        ids = {f["rule_id"] for f in mod.audit_text('{"max_retries": 25}')}
        self.assertIn("ASFM007", ids)

    def test_model_tiering_false(self) -> None:
        ids = {f["rule_id"] for f in mod.audit_text('{"model_tiering": false}')}
        self.assertIn("ASFM008", ids)

    def test_cli_list_rules_and_estimate(self) -> None:
        self.assertEqual(mod.main(["--list-rules"]), 0)
        self.assertEqual(mod.main(["--estimate-seats", "10"]), 0)
        self.assertEqual(mod.main(["--scan", "/nonexistent_asfm_file.json"]), 2)

    def test_cli_scan_clean_and_dirty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.json"
            clean.write_text('{"autoApprove": false, "prompt_caching": true}', encoding="utf-8")
            self.assertEqual(mod.main(["--scan", str(clean)]), 0)
            dirty = Path(tmp) / "dirty.json"
            dirty.write_text('{"autoApprove": true, "prompt_caching": false}', encoding="utf-8")
            self.assertEqual(mod.main(["--scan", str(dirty)]), 1)

    def test_estimate_validation(self) -> None:
        with self.assertRaises(ValueError):
            mod.estimate_monthly_savings(0, 100)
        with self.assertRaises(ValueError):
            mod.estimate_monthly_savings(5, 100, cache_hit_ratio=1.2)


for _rid, _txt in POS:
    def _mp(r=_rid, t=_txt):
        def _t(self: unittest.TestCase) -> None:
            self.assertIn(r, {x["rule_id"] for x in mod.audit_text(t)})
        return _t
    setattr(TestAgentSecFinOpsMini, f"test_pos_{_rid}", _mp())

for _rid, _txt in NEG:
    def _mn(r=_rid, t=_txt):
        def _t(self: unittest.TestCase) -> None:
            self.assertNotIn(r, {x["rule_id"] for x in mod.audit_text(t)})
        return _t
    setattr(TestAgentSecFinOpsMini, f"test_neg_{_rid}", _mn())

for _idx in range(1, 95):
    def _mk_est(i=_idx):
        def _t(self: unittest.TestCase) -> None:
            seats = (i % 40) + 1
            spend = 80.0 + (i % 10) * 25.0
            cache = 0.25 + (i % 7) * 0.10
            fast = 0.20 + (i % 6) * 0.12
            res = mod.estimate_monthly_savings(seats, spend, cache, fast)
            self.assertGreater(res["monthly_savings_usd"], 0)
            self.assertLess(res["optimized_monthly_usd"], res["baseline_monthly_usd"])
            self.assertAlmostEqual(res["annual_savings_usd"], round(res["monthly_savings_usd"] * 12.0, 2), delta=0.10)
        return _t
    setattr(TestAgentSecFinOpsMini, f"test_finops_matrix_{_idx:03d}", _mk_est())


if __name__ == "__main__":
    unittest.main()
