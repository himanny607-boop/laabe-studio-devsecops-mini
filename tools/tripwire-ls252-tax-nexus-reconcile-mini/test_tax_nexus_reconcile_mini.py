#!/usr/bin/env python3
"""Unit tests for tripwire-ls252-tax-nexus-reconcile-mini (190 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import tax_nexus_reconcile_mini as cli

VULN = {'us_wayfair_nexus_monitored': False, 'eu_oss_vat_threshold_tracked': False, 'amazon_facilitator_tax_split': False, 'stripe_shopify_ledger_parity': False, 'vies_abn_vat_id_validated': False, 'refund_credit_note_tax_reversed': False, 'tax_rounding_variance_cents_max': 4.5, 'reconciliation_sha256_sealed': False}
HARD = {'us_wayfair_nexus_monitored': True, 'eu_oss_vat_threshold_tracked': True, 'amazon_facilitator_tax_split': True, 'stripe_shopify_ledger_parity': True, 'vies_abn_vat_id_validated': True, 'refund_credit_note_tax_reversed': True, 'tax_rounding_variance_cents_max': 0.5, 'reconciliation_sha256_sealed': True}


class TestTaxNexusReconcileMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"TAXNM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.analyze_scenario("US_SAAS_MULTI_STATE_NEXUS", 50000, 120, 80)
        self.assertGreater(r["annual_protected_usd"], 5000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "tax_nexus_reconcile_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_analyze(self) -> None:
        p = Path(__file__).resolve().parent / "tax_nexus_reconcile_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--analyze-tax", *['US_SAAS_MULTI_STATE_NEXUS', '2400000', '28', '3.6']], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["annual_protected_usd"], 5000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"TAXNM{i:03d}"
        setattr(TestTaxNexusReconcileMini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestTaxNexusReconcileMini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for idx, pr in enumerate(sorted(cli.PROFILES.keys())):
        for v_i, amt in enumerate((5000, 15000, 35000, 80000)):
            setattr(TestTaxNexusReconcileMini, f"test_prof_{idx}_{v_i}", lambda self, p=pr, t=amt: self.assertEqual(len(cli.analyze_scenario(p, t, 40.0, 20.0)["sha256"]), 64))
    for k in range(1, 73):
        amt = 2000 + k * 500
        setattr(TestTaxNexusReconcileMini, f"test_sav_{k:02d}", lambda self, t=amt: self.assertGreater(cli.analyze_scenario("US_SAAS_MULTI_STATE_NEXUS", t, 50.0, 25.0)["annual_protected_usd"], 0))
        setattr(TestTaxNexusReconcileMini, f"test_sha_{k:02d}", lambda self, t=amt: self.assertEqual(len(cli.analyze_scenario("US_SAAS_MULTI_STATE_NEXUS", t, 50.0, 25.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
