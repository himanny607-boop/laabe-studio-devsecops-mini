#!/usr/bin/env python3
"""Automated unittest suite for ReleaseGate Mini (Product 17).

Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import zipfile

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import releasegate_mini as mini  # noqa: E402


class TestReleaseGateMini(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rg_mini_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_dir(self, name: str) -> Path:
        d = self.tmp / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "alpha.py").write_text("print('alpha')\n", encoding="utf-8")
        (d / "README.md").write_text("# Alpha\n", encoding="utf-8")
        return d

    def test_01_manifest_deterministic_and_sorted(self) -> None:
        d = self._make_dir("m1")
        res1 = mini.build_sha256_manifest(d)
        res2 = mini.build_sha256_manifest(d)
        self.assertEqual(res1["file_count"], 2)
        self.assertEqual(res1["bundle_fingerprint"], res2["bundle_fingerprint"])
        self.assertEqual([e["path"] for e in res1["entries"]], ["README.md", "alpha.py"])

    def test_02_manifest_skips_pyc_and_ds_store(self) -> None:
        d = self._make_dir("m2")
        (d / ".DS_Store").write_bytes(b"mac")
        (d / "cached.pyc").write_bytes(b"\x00\x01")
        res = mini.build_sha256_manifest(d)
        self.assertEqual(res["file_count"], 2)

    def test_03_zip_health_clean_zip_passes(self) -> None:
        zp = self.tmp / "clean.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr("tool.py", "print(1)\n")
            zf.writestr("LICENSE.txt", "MIT\n")
        res = mini.check_zip_health(zp)
        self.assertTrue(res["passed"])
        self.assertTrue(res["crc_ok"])
        self.assertEqual(res["file_count"], 2)

    def test_04_zip_health_flags_pyc_and_ds_store(self) -> None:
        zp = self.tmp / "dirty.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr("tool.py", "print(1)\n")
            zf.writestr(".DS_Store", b"junk")
            zf.writestr("__pycache__/tool.pyc", b"\x00")
        res = mini.check_zip_health(zp)
        self.assertFalse(res["passed"])
        self.assertTrue(any("OS_TEMP" in i for i in res["issues"]))
        self.assertTrue(any("FORBIDDEN_SUFFIX" in i for i in res["issues"]))
        self.assertTrue(any("JUNK_DIR" in i for i in res["issues"]))

    def test_05_zip_health_flags_path_traversal(self) -> None:
        zp = self.tmp / "bad_path.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr("../outside.txt", "oops")
        res = mini.check_zip_health(zp)
        self.assertFalse(res["passed"])
        self.assertTrue(any("PATH_TRAVERSAL" in i for i in res["issues"]))

    def test_06_zip_health_flags_empty_zip(self) -> None:
        zp = self.tmp / "empty.zip"
        with zipfile.ZipFile(zp, "w"):
            pass
        res = mini.check_zip_health(zp)
        self.assertFalse(res["passed"])
        self.assertIn("EMPTY_ARCHIVE", res["issues"])

    def test_07_zip_health_handles_invalid_zip(self) -> None:
        zp = self.tmp / "broken.zip"
        zp.write_bytes(b"not a zip")
        res = mini.check_zip_health(zp)
        self.assertFalse(res["passed"])
        self.assertFalse(res["crc_ok"])

    def test_08_diff_directories_identical_passes(self) -> None:
        a = self._make_dir("a")
        b = self.tmp / "b"
        shutil.copytree(a, b)
        res = mini.diff_directories(a, b)
        self.assertTrue(res["passed"])
        self.assertEqual(res["consistency_pct"], 100.0)
        self.assertEqual(res["identical_count"], 2)

    def test_09_diff_directories_detects_missing_and_extra(self) -> None:
        a = self._make_dir("a2")
        b = self.tmp / "b2"
        shutil.copytree(a, b)
        (a / "only_a.txt").write_text("a", encoding="utf-8")
        (b / "only_b.txt").write_text("b", encoding="utf-8")
        res = mini.diff_directories(a, b)
        self.assertFalse(res["passed"])
        self.assertEqual(res["only_in_a"], ["only_a.txt"])
        self.assertEqual(res["only_in_b"], ["only_b.txt"])

    def test_10_diff_directories_detects_content_mismatch(self) -> None:
        a = self._make_dir("a3")
        b = self.tmp / "b3"
        shutil.copytree(a, b)
        (b / "alpha.py").write_text("print('drifted')\n", encoding="utf-8")
        res = mini.diff_directories(a, b)
        self.assertFalse(res["passed"])
        self.assertEqual(res["mismatched"], ["alpha.py"])

    def test_11_run_demo_returns_passing_report(self) -> None:
        rep = mini.run_demo()
        self.assertTrue(rep["passed"])
        self.assertTrue(rep["zip_health"]["passed"])
        self.assertTrue(rep["mirror_diff"]["passed"])

    def test_12_render_markdown_summary_includes_all_sections(self) -> None:
        rep = mini.run_demo()
        md = mini.render_markdown_summary(rep)
        self.assertIn("# ReleaseGate Mini", md)
        self.assertIn("## SHA-256 Manifest", md)
        self.assertIn("## ZIP Integrity Check", md)
        self.assertIn("## Dual-Directory Mirror Diff", md)
        self.assertIn("https://laabe-studio.pages.dev/", md)

    def test_13_cli_demo_exports_json_md_and_sums(self) -> None:
        out_json = self.tmp / "demo.json"
        out_md = self.tmp / "demo.md"
        out_sums = self.tmp / "SHA256SUMS.txt"
        rc = mini.main(["--demo", "--out-json", str(out_json), "--out-md", str(out_md), "--out-sums", str(out_sums)])
        self.assertEqual(rc, 0)
        self.assertTrue(out_json.is_file())
        self.assertTrue(out_md.is_file())
        self.assertTrue(out_sums.is_file())
        payload = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertTrue(payload["passed"])

    def test_14_cli_compare_returns_exit_code_2_on_drift(self) -> None:
        a = self._make_dir("ca")
        b = self.tmp / "cb"
        shutil.copytree(a, b)
        self.assertEqual(mini.main(["--compare", str(a), str(b)]), 0)
        (b / "extra.txt").write_text("x", encoding="utf-8")
        self.assertEqual(mini.main(["--compare", str(a), str(b)]), 2)

    def test_15_cli_zip_check_exit_code_2_on_dirty_zip(self) -> None:
        zp = self.tmp / "dirty_cli.zip"
        with zipfile.ZipFile(zp, "w") as zf:
            zf.writestr("a.py", "1")
            zf.writestr("a.pyc", b"\x00")
        self.assertEqual(mini.main(["--zip", str(zp)]), 2)

    def test_16_cli_manifest_dir_writes_sums(self) -> None:
        d = self._make_dir("man")
        out_sums = self.tmp / "SUMS.txt"
        self.assertEqual(mini.main(["--manifest-dir", str(d), "--out-sums", str(out_sums)]), 0)
        text = out_sums.read_text(encoding="utf-8")
        self.assertIn("README.md", text)
        self.assertIn("alpha.py", text)

    def test_17_cli_missing_input_returns_1(self) -> None:
        self.assertEqual(mini.main(["--zip", str(self.tmp / "missing.zip")]), 1)

    def test_18_cli_no_args_returns_1(self) -> None:
        self.assertEqual(mini.main([]), 1)


if __name__ == "__main__":
    unittest.main()
