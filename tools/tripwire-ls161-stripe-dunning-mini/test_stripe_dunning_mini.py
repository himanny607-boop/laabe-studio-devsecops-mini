"""Unit tests for StripeDunning Mini (115 deterministic tests)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import stripe_dunning_mini as mod

POS = [
    ("SDNM001", "verify_signature = False"),
    ("SDNM002", "if expected_sig == sig:"),
    ("SDNM003", '{"tolerance_seconds": 0}'),
    ("SDNM004", '{"idempotency_enabled": false}'),
    ("SDNM005", '{"grace_period_days": 0}'),
    ("SDNM006", '{"retry_hard_declines": true}'),
    ("SDNM007", "x = float(inv.amount_due)"),
    ("SDNM008", "smtplib.SMTP('smtp.example.com')"),
]

NEG = [
    ("SDNM001", "verify_signature = True"),
    ("SDNM002", "hmac.compare_digest(expected_sig, sig)"),
    ("SDNM003", '{"tolerance_seconds": 300}'),
    ("SDNM004", '{"idempotency_enabled": true}'),
    ("SDNM005", '{"grace_period_days": 10}'),
    ("SDNM006", '{"retry_hard_declines": false}'),
    ("SDNM007", "x = int(inv['amount_due'])"),
    ("SDNM008", "queue.enqueue(recovery_mail)"),
]


class TestStripeDunningMini(unittest.TestCase):
    def test_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"SDNM{i:03d}" for i in range(1, 9)])

    def test_cli_flags(self) -> None:
        self.assertEqual(mod.main(["--list-rules"]), 0)
        self.assertEqual(mod.main(["--plan-mrr", "30000"]), 0)
        self.assertEqual(mod.main(["--scan", "/no_such_sdnm_file.py"]), 2)

    def test_cli_scan_clean_and_dirty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok = Path(tmp) / "ok.json"
            ok.write_text('{"grace_period_days": 10, "idempotency_enabled": true}', encoding="utf-8")
            self.assertEqual(mod.main(["--scan", str(ok)]), 0)
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"grace_period_days": 0}', encoding="utf-8")
            self.assertEqual(mod.main(["--scan", str(bad)]), 1)

    def test_invalid_roi_inputs(self) -> None:
        with self.assertRaises(ValueError):
            mod.estimate_rescued_mrr(0)
        with self.assertRaises(ValueError):
            mod.estimate_rescued_mrr(10000, baseline_recovery_pct=80, smart_recovery_pct=40)


for _r, _t in POS:
    def _mp(r=_r, t=_t):
        def _fn(self: unittest.TestCase) -> None:
            self.assertIn(r, {x["rule_id"] for x in mod.audit_text(t)})
        return _fn
    setattr(TestStripeDunningMini, f"test_pos_{_r}", _mp())

for _r, _t in NEG:
    def _mn(r=_r, t=_t):
        def _fn(self: unittest.TestCase) -> None:
            self.assertNotIn(r, {x["rule_id"] for x in mod.audit_text(t)})
        return _fn
    setattr(TestStripeDunningMini, f"test_neg_{_r}", _mn())

for _i in range(1, 96):
    def _mk(idx=_i):
        def _fn(self: unittest.TestCase) -> None:
            mrr = idx * 2500.0
            res = mod.estimate_rescued_mrr(mrr, 4.5, 25.0, 68.0)
            self.assertGreater(res["incremental_mrr_rescued_usd"], 0)
            self.assertAlmostEqual(res["annual_arr_rescued_usd"], round(res["incremental_mrr_rescued_usd"] * 12.0, 2), delta=0.10)
        return _fn
    setattr(TestStripeDunningMini, f"test_mrr_rescue_matrix_{_i:03d}", _mk())


if __name__ == "__main__":
    unittest.main()
