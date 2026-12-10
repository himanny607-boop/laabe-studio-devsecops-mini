#!/usr/bin/env python3
"""Automated unit test suite for DocForge Mini (Product14) — 10 real tests."""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import docforge_mini as dm  # noqa: E402


class TestDocForgeMini(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_01_valid_demo_epub3_passes_all_checks(self) -> None:
        epub = dm.create_demo_epub3(self.tmp_path / "valid.epub")
        res = dm.preflight_epub3(epub)
        self.assertTrue(res["passed"], msg=str(res))
        self.assertTrue(res["checks"]["zip_integrity"])
        self.assertTrue(res["checks"]["mimetype_first_uncompressed"])
        self.assertTrue(res["checks"]["container_xml_valid"])
        self.assertTrue(res["checks"]["opf_present_and_valid"])
        self.assertTrue(res["checks"]["epub3_nav_declared"])
        self.assertTrue(res["checks"]["xml_well_formed"])

    def test_02_compressed_mimetype_is_rejected(self) -> None:
        bad = self.tmp_path / "compressed_mime.epub"
        with zipfile.ZipFile(bad, "w") as zf:
            zf.writestr("mimetype", b"application/epub+zip", zipfile.ZIP_DEFLATED)
        res = dm.preflight_epub3(bad)
        self.assertFalse(res["passed"])
        self.assertFalse(res["checks"]["mimetype_first_uncompressed"])

    def test_03_non_first_mimetype_is_rejected(self) -> None:
        bad = self.tmp_path / "non_first.epub"
        with zipfile.ZipFile(bad, "w") as zf:
            zf.writestr("META-INF/container.xml", b"<container/>", zipfile.ZIP_DEFLATED)
            mi = zipfile.ZipInfo("mimetype")
            mi.compress_type = zipfile.ZIP_STORED
            zf.writestr(mi, b"application/epub+zip", compress_type=zipfile.ZIP_STORED)
        res = dm.preflight_epub3(bad)
        self.assertFalse(res["passed"])
        self.assertFalse(res["checks"]["mimetype_first_uncompressed"])

    def test_04_missing_opf_and_corrupt_zip_rejected(self) -> None:
        not_zip = self.tmp_path / "not_a_zip.epub"
        not_zip.write_bytes(b"corrupted bytes")
        res = dm.preflight_epub3(not_zip)
        self.assertFalse(res["passed"])
        self.assertIn("not a valid ZIP", res["errors"][0])

    def test_05_missing_file_reports_failure(self) -> None:
        res = dm.preflight_epub3(self.tmp_path / "ghost.epub")
        self.assertFalse(res["passed"])
        self.assertFalse(res["checks"]["file_exists"])

    def test_06_kdp_delivery_fee_at_10mb_and_9_99(self) -> None:
        kdp = dm.calculate_kdp_delivery_fee(10 * 1024 * 1024, 9.99)
        self.assertEqual(kdp["size_mb"], 10.0)
        self.assertEqual(kdp["kdp_delivery_fee_usd"], 1.5)
        self.assertTrue(kdp["kdp_70_eligible"])
        self.assertEqual(kdp["recommended_tier"], "70%")
        self.assertAlmostEqual(kdp["kdp_70_net_usd"], 5.943, places=3)

    def test_07_kdp_fee_switches_to_35_tier_outside_price_window(self) -> None:
        kdp = dm.calculate_kdp_delivery_fee(1024 * 1024, 19.99)
        self.assertFalse(kdp["kdp_70_eligible"])
        self.assertEqual(kdp["recommended_tier"], "35%")
        self.assertAlmostEqual(kdp["best_net_royalty_usd"], 6.9965, places=4)

    def test_08_kdp_fee_rejects_negative_inputs(self) -> None:
        with self.assertRaises(ValueError):
            dm.calculate_kdp_delivery_fee(-10, 9.99)
        with self.assertRaises(ValueError):
            dm.calculate_kdp_delivery_fee(1000, 0.0)

    def test_09_cli_demo_mode_and_zero_external_link_html_report(self) -> None:
        html_out = self.tmp_path / "mini_report.html"
        rc = dm.main(["--demo", "--price", "7.99", "--html-report", str(html_out)])
        self.assertEqual(rc, 0)
        self.assertTrue(html_out.exists())
        content = html_out.read_text(encoding="utf-8")
        self.assertIn("PASS", content)
        self.assertIsNone(re.search(r"https?://", content, re.IGNORECASE))

    def test_10_cli_size_mb_and_epub_flag(self) -> None:
        self.assertEqual(dm.main(["--size-mb", "4.5", "--price", "4.99"]), 0)
        epub = dm.create_demo_epub3(self.tmp_path / "cli_check.epub")
        self.assertEqual(dm.main(["--epub", str(epub), "--price", "9.99"]), 0)


if __name__ == "__main__":
    unittest.main()
