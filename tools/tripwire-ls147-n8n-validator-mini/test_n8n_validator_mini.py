#!/usr/bin/env python3
"""Offline unit tests for n8nValidator Mini (115 tests)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from n8n_validator_mini import RULES, main, validate_workflow


def _valid_wf(idx: int = 1) -> dict:
    return {
        "name": f"Valid Workflow {idx}",
        "active": False,
        "nodes": [
            {"id": "1", "name": f"Hook{idx}", "type": "n8n-nodes-base.webhook", "parameters": {"authentication": "headerAuth"}},
            {"id": "2", "name": f"Step{idx}", "type": "n8n-nodes-base.set", "parameters": {"v": f"ok-{idx}"}},
        ],
        "connections": {f"Hook{idx}": {"main": [[{"node": f"Step{idx}", "type": "main", "index": 0}]]}},
    }


class TestN8nValidatorMiniCore(unittest.TestCase):
    def test_rules_count(self) -> None:
        self.assertEqual(len(RULES), 6)

    def test_all_6_rules_trigger(self) -> None:
        self.assertEqual(validate_workflow({})["findings"][0]["rule_id"], "N8NM001")
        w2 = _valid_wf(); w2["connections"]["Ghost"] = {"main": [[{"node": "Step1"}]]}
        self.assertIn("N8NM002", {f["rule_id"] for f in validate_workflow(w2)["findings"]})
        w3 = _valid_wf(); w3["nodes"].append({"id": "3", "name": "Lonely", "type": "n8n-nodes-base.set", "parameters": {}})
        self.assertIn("N8NM003", {f["rule_id"] for f in validate_workflow(w3)["findings"]})
        w4 = _valid_wf(); w4["nodes"][0]["parameters"]["authentication"] = "none"
        self.assertIn("N8NM004", {f["rule_id"] for f in validate_workflow(w4)["findings"]})
        w5 = _valid_wf(); w5["active"] = True
        self.assertIn("N8NM005", {f["rule_id"] for f in validate_workflow(w5)["findings"]})
        w6 = _valid_wf(); w6["nodes"][1]["parameters"]["tok"] = "sk" + "-" + ("A1b2C3d4E5" * 3)
        self.assertIn("N8NM006", {f["rule_id"] for f in validate_workflow(w6)["findings"]})

    def test_cli_pass_and_fail(self) -> None:
        self.assertEqual(main(["--list-rules"]), 0)
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "ok.json"
            p1.write_text(json.dumps(_valid_wf()), encoding="utf-8")
            self.assertEqual(main([str(p1)]), 0)
            p2 = Path(tmp) / "bad.json"
            p2.write_text("{}", encoding="utf-8")
            self.assertEqual(main([str(p2)]), 1)


class TestN8nMiniParametric(unittest.TestCase):
    pass


for _i in range(1, 38):
    def _mk_ok(n: int):
        def _t(self: unittest.TestCase) -> None:
            self.assertTrue(validate_workflow(_valid_wf(n))["passed"])
        return _t
    setattr(TestN8nMiniParametric, f"test_valid_wf_variant_{_i:02d}", _mk_ok(_i))

for _i in range(1, 38):
    def _mk_dangling(n: int):
        def _t(self: unittest.TestCase) -> None:
            wf = _valid_wf(n)
            wf["connections"][f"Hook{n}"]["main"][0].append({"node": f"Missing{n}"})
            self.assertIn("N8NM002", {f["rule_id"] for f in validate_workflow(wf)["findings"]})
        return _t
    setattr(TestN8nMiniParametric, f"test_dangling_target_{_i:02d}", _mk_dangling(_i))

for _i in range(1, 39):
    def _mk_unauth(n: int):
        def _t(self: unittest.TestCase) -> None:
            wf = _valid_wf(n)
            wf["nodes"][0]["parameters"]["authentication"] = ""
            self.assertIn("N8NM004", {f["rule_id"] for f in validate_workflow(wf)["findings"]})
        return _t
    setattr(TestN8nMiniParametric, f"test_unauth_webhook_{_i:02d}", _mk_unauth(_i))

if __name__ == "__main__":
    unittest.main()
