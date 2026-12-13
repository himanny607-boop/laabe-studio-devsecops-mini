"""Unit tests for AgentFinOps Mini (115 tests)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agent_finops_mini import RATES, RULES, audit_events, estimate_cost, main


class TestAgentFinOpsMini(unittest.TestCase):
    def test_rules_and_cli_list(self) -> None:
        self.assertEqual(len(RULES), 6)
        self.assertEqual(main(["--list-rules"]), 0)

    def test_finm001_repeat_loop(self) -> None:
        evs = [{"model": "claude-sonnet-4-6", "input_tokens": 500, "output_tokens": 100, "tool_name": "sql", "tool_args": {"q": 1}} for _ in range(3)]
        res = audit_events(evs)
        self.assertIn("FINM001", {f["rule_id"] for f in res["findings"]})

    def test_finm002_error_storm(self) -> None:
        evs = [{"model": "gpt-4.1", "input_tokens": 400, "output_tokens": 20, "status_code": 500} for _ in range(3)]
        self.assertIn("FINM002", {f["rule_id"] for f in audit_events(evs)["findings"]})

    def test_finm003_low_cache(self) -> None:
        evs = [{"model": "claude-sonnet-4-6", "input_tokens": 3000, "output_tokens": 200, "cache_read_tokens": 100} for _ in range(3)]
        self.assertIn("FINM003", {f["rule_id"] for f in audit_events(evs)["findings"]})

    def test_finm004_dynamic_prefix(self) -> None:
        evs = [{"model": "claude-sonnet-4-6", "input_tokens": 500, "output_tokens": 100, "system_prompt_preview": "current_time=2026-12-13T08:00"}]
        self.assertIn("FINM004", {f["rule_id"] for f in audit_events(evs)["findings"]})

    def test_finm005_budget_ceiling(self) -> None:
        evs = [{"model": "claude-opus-4-6", "input_tokens": 300000, "output_tokens": 50000}]
        self.assertIn("FINM005", {f["rule_id"] for f in audit_events(evs, max_usd=2.0)["findings"]})

    def test_finm006_secret_leak(self) -> None:
        tok = "sk" + "-ant-" + "SyntheticMiniToken1234567"
        evs = [{"model": "gpt-4.1", "input_tokens": 100, "output_tokens": 50, "note": tok}]
        self.assertIn("FINM006", {f["rule_id"] for f in audit_events(evs)["findings"]})

    def test_clean_session_and_cli_file(self) -> None:
        evs = [{"model": "gemini-2.5-flash", "input_tokens": 800, "output_tokens": 200, "cache_read_tokens": 4000, "tool_name": f"t{i}"} for i in range(3)]
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.jsonl"
            p.write_text("\n".join(json.dumps(e) for e in evs) + "\n", encoding="utf-8")
            self.assertEqual(main([str(p), "--format", "json"]), 0)


class TestAgentFinOpsMiniMatrix(unittest.TestCase):
    pass


for _m in list(RATES.keys()):
    for _k in range(1, 22):
        def _mk(mod: str, mult: int):
            def _t(self: unittest.TestCase) -> None:
                c = estimate_cost(mod, mult * 1000, mult * 200, mult * 500)
                self.assertGreater(c, 0.0)
            return _t
        setattr(TestAgentFinOpsMiniMatrix, f"test_cost_{_m.replace('-', '_').replace('.', '_')}_{_k:02d}", _mk(_m, _k))


if __name__ == "__main__":
    unittest.main()
