#!/usr/bin/env python3
"""Unit tests for PlaywrightFlakeGuard Mini (>=120 tests)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import playwright_flakeguard_mini as m

POS: dict[str, list[str]] = {
    "PWFM001": ["await page.waitForTimeout(1000);", "page.waitForTimeout(500)", "await page.waitForTimeout(30000);"],
    "PWFM002": ["await page.goto('/x', { waitUntil: 'networkidle' });", "waitUntil: 'networkidle'", "page.waitForLoadState('networkidle')"],
    "PWFM003": ["btn.click({ force: true })", "el.fill('x', { force: true })", "locator.check({ force: true })"],
    "PWFM004": ["test.only('login', async () => {})", "forbidOnly: false", "test.only('cart', fn)"],
    "PWFM005": ["trace: 'on'", "video: 'on'", 'trace: "on"'],
    "PWFM006": ["await expect(page).toHaveScreenshot('a.png');", "expect(p).toHaveScreenshot()", 'expect(p).toHaveScreenshot("home.png")'],
    "PWFM007": ["run: npx playwright test", "npx playwright test --reporter=html", "npx playwright test e2e/"],
    "PWFM008": ["ignoreHTTPSErrors: true", "use: { ignoreHTTPSErrors: true }", "ignoreHTTPSErrors : true"],
}

NEG: dict[str, list[str]] = {
    "PWFM001": ["await expect(el).toBeVisible();", "await page.waitForSelector('.ok');", "const timeout = 1000;"],
    "PWFM002": ["waitUntil: 'domcontentloaded'", "waitUntil: 'load'", "page.waitForResponse('/api')"],
    "PWFM003": ["btn.click()", "el.fill('x')", "force: false"],
    "PWFM004": ["forbidOnly: !!process.env.CI", "test('login', async () => {})", "test.describe('s', () => {})"],
    "PWFM005": ["trace: 'on-first-retry'", "video: 'retain-on-failure'", "trace: 'off'"],
    "PWFM006": ["expect(page).toHaveScreenshot('a.png', { animations: 'disabled' })", "toHaveText('ok')", "screenshot()"],
    "PWFM007": ["npx playwright test --shard=1/4", "npx playwright test --shard=2/4", "echo playwright"],
    "PWFM008": ["ignoreHTTPSErrors: false", "strictTLS: true", "baseURL: 'https://app.example.com'"],
}


class TestRules(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(m.RULES), 8)
        self.assertEqual([r.rule_id for r in m.RULES], [f"PWFM{i:03d}" for i in range(1, 9)])


def _attach() -> None:
    for rid, samples in POS.items():
        for i, s in enumerate(samples, start=1):
            def mk_p(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertIn(r, [x["rule_id"] for x in m.scan_text(txt, "a.spec.ts")])
                return _t
            def mk_c(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_text("// " + txt, "a.spec.ts")])
                return _t
            def mk_h(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_text("# " + txt, "ci.yml")])
                return _t
            setattr(TestRules, f"test_{rid}_pos_{i}", mk_p())
            setattr(TestRules, f"test_{rid}_slash_comment_{i}", mk_c())
            setattr(TestRules, f"test_{rid}_hash_comment_{i}", mk_h())

    for rid, samples in NEG.items():
        for i, s in enumerate(samples, start=1):
            def mk_n(r=rid, txt=s):
                def _t(self: unittest.TestCase) -> None:
                    self.assertNotIn(r, [x["rule_id"] for x in m.scan_text(txt, "clean.ts")])
                return _t
            setattr(TestRules, f"test_{rid}_clean_{i}", mk_n())

    for idx, (t, sec, sh) in enumerate([(60, 10, 2), (120, 12, 4), (200, 8, 4), (300, 15, 6), (400, 9, 8), (50, 6, 5), (100, 10, 1), (240, 5, 3), (180, 11, 4), (500, 12, 10)], start=1):
        def mk_sh(tests=t, avg=sec, shards=sh):
            def _t(self: unittest.TestCase) -> None:
                res = m.estimate_shard_speedup(tests, avg, shards)
                self.assertGreaterEqual(res["serial_minutes"], res["sharded_minutes"])
                self.assertEqual(res["shards"], shards)
            return _t
        setattr(TestRules, f"test_shard_speedup_{idx:02d}", mk_sh())

    for idx, bad in enumerate([(0, 10, 2), (-1, 10, 2), (10, 0, 2), (10, -5, 2), (10, 10, 0), (10, 10, -2)], start=1):
        def mk_b(b=bad):
            def _t(self: unittest.TestCase) -> None:
                with self.assertRaises(ValueError):
                    m.estimate_shard_speedup(*b)
            return _t
        setattr(TestRules, f"test_shard_invalid_{idx:02d}", mk_b())


_attach()


class TestCLI(unittest.TestCase):
    def test_list_rules_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main(["--list-rules"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_calc_shards_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main(["--calc-shards", "120", "10", "4"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["wall_time_saved_pct"], 75.0)

    def test_scan_file_and_fail_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.spec.ts"
            p.write_text("await page.waitForTimeout(1000);\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = m.main([str(p), "--fail-on-findings"])
            self.assertEqual(rc, 1)
            self.assertEqual(len(json.loads(buf.getvalue())["findings"]), 1)

    def test_scan_clean_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ok.spec.ts"
            p.write_text("await expect(page.getByText('ok')).toBeVisible();\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = m.main([td, "--fail-on-findings"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["score"], 100)

    def test_missing_path_returns_2(self) -> None:
        self.assertEqual(m.main(["/nonexistent_pwfm_xyz"]), 2)

    def test_no_args_prints_help(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(m.main([]), 0)
        self.assertIn("usage", buf.getvalue().lower())

    def test_score_bounds(self) -> None:
        self.assertEqual(m.compute_score([]), 100)
        self.assertEqual(m.compute_score([{"severity": "CRITICAL"}] * 8), 0)

    def test_score_high_deduction(self) -> None:
        self.assertEqual(m.compute_score([{"severity": "HIGH"}]), 88)

    def test_score_medium_deduction(self) -> None:
        self.assertEqual(m.compute_score([{"severity": "MEDIUM"}]), 94)

    def test_multi_line_scan_line_numbers(self) -> None:
        res = m.scan_text("const a = 1;\nawait page.waitForTimeout(500);\n", "x.ts")
        self.assertEqual(res[0]["line"], 2)


if __name__ == "__main__":
    unittest.main()
