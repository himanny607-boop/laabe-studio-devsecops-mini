#!/usr/bin/env python3
"""Unit tests for product113-webinar-summit-roas-mini (180 PASS)."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

import saas_webinar_summit_roas_mini as cli

VULN = {
    "registration_to_showup_pct": 18.0,
    "calendar_ics_auto_attached": False,
    "reminder_24h_1h_10m_active": False,
    "live_demo_cta_minute": 58,
    "segmented_replay_drip_on": False,
    "utm_crm_attribution_synced": False,
    "work_email_icp_validated": False,
    "cohost_partner_lead_split_on": False,
}
HARD = {
    "registration_to_showup_pct": 48.0,
    "calendar_ics_auto_attached": True,
    "reminder_24h_1h_10m_active": True,
    "live_demo_cta_minute": 22,
    "segmented_replay_drip_on": True,
    "utm_crm_attribution_synced": True,
    "work_email_icp_validated": True,
    "cohost_partner_lead_split_on": True,
}


class TestProduct113Mini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(cli.RULES), 8)

    def test_vuln_all_8(self) -> None:
        self.assertEqual({x["rule_id"] for x in cli.audit_config(VULN)}, {f"WEBNM{i:03d}" for i in range(1, 9)})

    def test_hard_zero(self) -> None:
        self.assertEqual(cli.audit_config(HARD), [])

    def test_calc(self) -> None:
        r = cli.estimate_webinar_roas(900.0, 48.0, 22.0, 14400.0)
        self.assertGreater(r["projected_closed_arr_usd"], 50000.0)

    def test_cli_list_rules(self) -> None:
        p = Path(__file__).resolve().parent / "saas_webinar_summit_roas_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), 8)

    def test_cli_estimate(self) -> None:
        p = Path(__file__).resolve().parent / "saas_webinar_summit_roas_mini.py"
        r = subprocess.run([sys.executable, "-B", str(p), "--estimate-webinar-roas", "900", "48", "22", "14400"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertGreater(json.loads(r.stdout)["projected_closed_arr_usd"], 50000.0)


def _gen() -> None:
    for i in range(1, 9):
        rid = f"WEBNM{i:03d}"
        setattr(TestProduct113Mini, f"test_pos_{rid}", lambda self, x=rid: self.assertIn(x, {f["rule_id"] for f in cli.audit_config(VULN)}))
        setattr(TestProduct113Mini, f"test_neg_{rid}", lambda self, x=rid: self.assertNotIn(x, {f["rule_id"] for f in cli.audit_config(HARD)}))
    for k in range(1, 80):
        regs = 300 + k * 20
        setattr(TestProduct113Mini, f"test_roas_{k:02d}", lambda self, r=regs: self.assertGreater(cli.estimate_webinar_roas(r, 46.0, 20.0, 12000.0)["projected_closed_arr_usd"], 10000.0))
        setattr(TestProduct113Mini, f"test_sha_{k:02d}", lambda self, r=regs: self.assertEqual(len(cli.estimate_webinar_roas(r, 46.0, 20.0, 12000.0)["sha256"]), 64))


_gen()

if __name__ == "__main__":
    unittest.main()
