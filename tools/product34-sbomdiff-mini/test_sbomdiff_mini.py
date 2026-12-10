"""Automated unit test suite for Product34 SBOMDiff Mini (30 tests)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import sbomdiff_mini as mini

ROOT_DIR = Path(__file__).resolve().parent


def _write_cdx(td: str, name: str, components: list[dict]) -> Path:
    p = Path(td) / name
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components}), encoding="utf-8")
    return p


def _good_comp(name="httpx", version="0.27.2", lic="MIT", sha="a" * 64, purl=None):
    return {
        "name": name,
        "version": version,
        "purl": purl if purl is not None else f"pkg:pypi/{name}@{version}",
        "licenses": [{"license": {"id": lic}}] if lic else [],
        "hashes": [{"alg": "SHA-256", "content": sha}] if sha else [],
    }


class TestSBOMDiffMini(unittest.TestCase):
    def test_01_version_and_sku(self):
        self.assertEqual(mini.__version__, "1.0.0")
        self.assertEqual(mini.__sku__, "Product34")

    def test_02_mini_rules_catalog_has_8_rules(self):
        self.assertEqual(len(mini.MINI_RULES), 8)
        self.assertEqual(mini.MINI_RULES[0][0], "SBM001")
        self.assertEqual(mini.MINI_RULES[-1][0], "SBM008")

    def test_03_parse_ver_standard_and_v_prefix(self):
        self.assertEqual(mini._parse_ver("2.32.3"), (2, 32, 3, 1))
        self.assertEqual(mini._parse_ver("v1.0.0-rc.1"), (1, 0, 0, 0))
        self.assertIsNone(mini._parse_ver("latest"))

    def test_04_is_unpinned_detection(self):
        for bad in ("", "*", "latest", "^1.0.0", "~2.0.0", ">=1.0"):
            self.assertTrue(mini._is_unpinned(bad))
        self.assertFalse(mini._is_unpinned("1.2.3"))

    def test_05_license_helpers(self):
        self.assertTrue(mini._is_strong_copyleft("AGPL-3.0-only"))
        self.assertTrue(mini._is_strong_copyleft("GPL-3.0"))
        self.assertTrue(mini._is_strong_copyleft("SSPL-1.0"))
        self.assertTrue(mini._is_permissive("Apache-2.0"))
        self.assertTrue(mini._is_permissive("MIT"))

    def test_06_sample_clean_fixtures_score_100_grade_a(self):
        rep = mini.run_mini_diff(ROOT_DIR / "sample_baseline_cdx.json", ROOT_DIR / "sample_clean_target_cdx.json")
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A")
        self.assertEqual(len(rep.findings), 0)
        self.assertEqual(len(rep.upgraded), 2)

    def test_07_sample_insecure_fixtures_trigger_all_8_rules(self):
        rep = mini.run_mini_diff(ROOT_DIR / "sample_baseline_cdx.json", ROOT_DIR / "sample_target_cdx.json")
        ids = {f.rule_id for f in rep.findings}
        self.assertEqual(ids, {"SBM001", "SBM002", "SBM003", "SBM004", "SBM005", "SBM006", "SBM007", "SBM008"})
        self.assertEqual(rep.grade, "F")

    def test_08_sbm001_silent_downgrade(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [_good_comp(version="2.0.0")])
            t = _write_cdx(td, "t.json", [_good_comp(version="1.9.9")])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM001", {f.rule_id for f in rep.findings})
            self.assertEqual(len(rep.downgraded), 1)

    def test_09_sbm002_same_version_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [_good_comp(sha="a" * 64)])
            t = _write_cdx(td, "t.json", [_good_comp(sha="f" * 64)])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM002", {f.rule_id for f in rep.findings})

    def test_10_sbm003_strong_copyleft_added(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [])
            t = _write_cdx(td, "t.json", [_good_comp(lic="SSPL-1.0")])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM003", {f.rule_id for f in rep.findings})
            self.assertEqual(len(rep.added), 1)

    def test_11_sbm003_not_reflagged_if_already_in_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [_good_comp(lic="GPL-3.0-only")])
            t = _write_cdx(td, "t.json", [_good_comp(lic="GPL-3.0-only")])
            rep = mini.run_mini_diff(b, t)
            self.assertNotIn("SBM003", {f.rule_id for f in rep.findings})

    def test_12_sbm004_permissive_to_copyleft_drift(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [_good_comp(lic="MIT")])
            t = _write_cdx(td, "t.json", [_good_comp(lic="AGPL-3.0-only")])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM004", {f.rule_id for f in rep.findings})

    def test_13_sbm005_missing_license(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [])
            t = _write_cdx(td, "t.json", [_good_comp(lic="")])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM005", {f.rule_id for f in rep.findings})

    def test_14_sbm005_noassertion_license(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [])
            t = _write_cdx(td, "t.json", [_good_comp(lic="NOASSERTION")])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM005", {f.rule_id for f in rep.findings})

    def test_15_sbm006_missing_hash(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [])
            t = _write_cdx(td, "t.json", [_good_comp(sha="")])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM006", {f.rule_id for f in rep.findings})

    def test_16_sbm006_weak_md5_hash_only(self):
        with tempfile.TemporaryDirectory() as td:
            comp = _good_comp(sha="")
            comp["hashes"] = [{"alg": "MD5", "content": "d41d8cd98f00b204e9800998ecf8427e"}]
            b = _write_cdx(td, "b.json", [])
            t = _write_cdx(td, "t.json", [comp])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM006", {f.rule_id for f in rep.findings})

    def test_17_sbm007_missing_purl(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [])
            t = _write_cdx(td, "t.json", [_good_comp(purl="")])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM007", {f.rule_id for f in rep.findings})

    def test_18_sbm008_major_upgrade(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [_good_comp(version="1.5.0")])
            t = _write_cdx(td, "t.json", [_good_comp(version="2.0.0")])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM008", {f.rule_id for f in rep.findings})

    def test_19_sbm008_unpinned_version(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [])
            t = _write_cdx(td, "t.json", [_good_comp(version="latest")])
            rep = mini.run_mini_diff(b, t)
            self.assertIn("SBM008", {f.rule_id for f in rep.findings})

    def test_20_removed_component_tracked(self):
        with tempfile.TemporaryDirectory() as td:
            b = _write_cdx(td, "b.json", [_good_comp(name="oldlib")])
            t = _write_cdx(td, "t.json", [])
            rep = mini.run_mini_diff(b, t)
            self.assertEqual(rep.removed, ["oldlib@0.27.2"])

    def test_21_expression_license_supported(self):
        with tempfile.TemporaryDirectory() as td:
            comp = _good_comp()
            comp["licenses"] = [{"expression": "Apache-2.0"}]
            b = _write_cdx(td, "b.json", [comp])
            t = _write_cdx(td, "t.json", [comp])
            rep = mini.run_mini_diff(b, t)
            self.assertEqual(len(rep.findings), 0)

    def test_22_format_text_contains_upgrade_funnel(self):
        rep = mini.run_mini_diff(ROOT_DIR / "sample_baseline_cdx.json", ROOT_DIR / "sample_target_cdx.json")
        txt = mini.format_report(rep, "text")
        self.assertIn("LS-55", txt)
        self.assertIn("LS-56", txt)
        self.assertIn("LS-57", txt)

    def test_23_format_json_valid(self):
        rep = mini.run_mini_diff(ROOT_DIR / "sample_baseline_cdx.json", ROOT_DIR / "sample_target_cdx.json")
        data = json.loads(mini.format_report(rep, "json"))
        self.assertEqual(data["sku"], "Product34")
        self.assertGreater(data["total_findings"], 5)

    def test_24_format_markdown_valid(self):
        rep = mini.run_mini_diff(ROOT_DIR / "sample_baseline_cdx.json", ROOT_DIR / "sample_target_cdx.json")
        md = mini.format_report(rep, "markdown")
        self.assertIn("# SBOMDiff Mini", md)
        self.assertIn("| Severity | Rule |", md)

    def test_25_cli_strict_fails_on_insecure_returns_2(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT_DIR / "sample_baseline_cdx.json"), str(ROOT_DIR / "sample_target_cdx.json"), "--strict"])
        self.assertEqual(rc, 2)

    def test_26_cli_strict_passes_on_clean_returns_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT_DIR / "sample_baseline_cdx.json"), str(ROOT_DIR / "sample_clean_target_cdx.json"), "--strict"])
        self.assertEqual(rc, 0)

    def test_27_cli_rules_and_version_flags(self):
        buf1 = io.StringIO()
        with redirect_stdout(buf1):
            self.assertEqual(mini.main(["--rules"]), 0)
        self.assertIn("SBM008", buf1.getvalue())

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            self.assertEqual(mini.main(["--version"]), 0)
        self.assertIn("Product34", buf2.getvalue())

    def test_28_cli_missing_args_returns_1(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(mini.main([]), 1)

    def test_29_cli_missing_file_returns_1(self):
        err = io.StringIO()
        with redirect_stderr(err):
            rc = mini.main(["/no/such/a.json", "/no/such/b.json"])
        self.assertEqual(rc, 1)
        self.assertIn("ERROR:", err.getvalue())

    def test_30_non_cyclonedx_file_raises_helpful_error(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "spdx.json"
            p.write_text('{"spdxVersion": "SPDX-2.3", "packages": []}', encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                mini.load_cyclonedx(p)
            self.assertIn("LS-55", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
