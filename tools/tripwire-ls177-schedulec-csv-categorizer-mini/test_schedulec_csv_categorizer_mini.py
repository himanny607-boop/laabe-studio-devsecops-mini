#!/usr/bin/env python3
"""Unit tests for ScheduleCCSVCategorizer Mini (LS-177 MIT Companion — 134 PASS)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import schedulec_csv_categorizer_mini as mod

POS = {
    "SCAM001": "2027-01-05,Netflix Family Plan,-22.99",
    "SCAM002": "2027-01-06,Starbucks Client Coffee,-18.00",
    "SCAM003": "2027-01-07,Upwork Freelance Dev,-700.00",
    "SCAM004": "2027-01-08,ATM Cash Withdrawal,-100.00",
    "SCAM005": "2027-01-09,IRS USATAXPYMT,-900.00",
    "SCAM006": "2027-01-10,Owner Draw Checking,-500.00",
    "SCAM007": "2027-01-11,Comcast Internet Bill,-89.00",
    "SCAM008": "2027-01-12,Wire Acct 1234567890,-250.00",
}
NEG = {
    "SCAM001": "2027-01-05,AWS Cloud Hosting,-120.00",
    "SCAM002": "2027-01-06,Cloudflare Pro Plan,-20.00",
    "SCAM003": "2027-01-07,Staples Office Paper,-35.00",
    "SCAM004": "2027-01-08,GitHub Team Plan,-40.00",
    "SCAM005": "2027-01-09,Vercel Hosting,-20.00",
    "SCAM006": "2027-01-10,Google Ads Campaign,-200.00",
    "SCAM007": "2027-01-11,Delta Air Business Flight,-350.00",
    "SCAM008": "2027-01-12,Anthropic API Usage,-80.00",
}


class TestScheduleCMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"SCAM{i:03d}" for i in range(1, 9)])

    def test_disclaimer_present(self) -> None:
        self.assertIn("NOT tax", mod.DISCLAIMER)

    def test_cli_list_and_scan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(mod.main(["--list-rules", "--json"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "bank.csv"
            f.write_text("Date,Description,Amount\n2027-01-05,Netflix,-22.99\n2027-01-06,Starbucks,-12.00\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                self.assertEqual(mod.main(["--scan", str(f)]), 1)
            out = json.loads(buf2.getvalue())
            self.assertEqual(out["count"], 2)
            self.assertIn("NOT tax", out["disclaimer"])

    def test_clean_business_csv(self) -> None:
        self.assertEqual(mod.scan_text("2027-01-05,AWS Cloud Hosting,-99.00\n"), [])


for _k, _v in POS.items():
    def _mkp(rid=_k, s=_v):
        def _t(self): self.assertIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestScheduleCMini, f"test_pos_{_k}", _mkp())

for _k, _v in NEG.items():
    def _mkn(rid=_k, s=_v):
        def _t(self): self.assertNotIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestScheduleCMini, f"test_neg_{_k}", _mkn())

for _i in range(1, 58):
    def _mk_full(idx=_i):
        def _t(self):
            res = mod.classify_line_mini(f"AWS Cloud Invoice #{idx}", -float(idx * 10))
            self.assertEqual(res["line"], "Line 27a")
            self.assertAlmostEqual(res["estimated_deductible_usd"], float(idx * 10), places=2)
        return _t
    setattr(TestScheduleCMini, f"test_full_deduct_matrix_{_i:02d}", _mk_full())

for _j in range(1, 58):
    def _mk_meal(idx=_j):
        def _t(self):
            res = mod.classify_line_mini(f"Starbucks Client Meeting #{idx}", -float(idx * 2))
            self.assertEqual(res["line"], "Line 24b")
            self.assertAlmostEqual(res["estimated_deductible_usd"], float(idx), places=2)
        return _t
    setattr(TestScheduleCMini, f"test_meal_half_matrix_{_j:02d}", _mk_meal())

if __name__ == "__main__":
    unittest.main()
