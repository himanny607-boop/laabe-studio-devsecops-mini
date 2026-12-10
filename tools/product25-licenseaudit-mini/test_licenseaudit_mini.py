"""Automated unit test suite for LicenseAudit Mini (24 tests)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import licenseaudit_mini as mini


class TestLicenseAuditMini(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_normalize_aliases(self) -> None:
        self.assertEqual(mini.normalize_spdx("MIT License"), "MIT")
        self.assertEqual(mini.normalize_spdx("Apache 2.0"), "Apache-2.0")
        self.assertEqual(mini.normalize_spdx("GPLv3"), "GPL-3.0-only")

    def test_02_normalize_trove_classifiers(self) -> None:
        self.assertEqual(
            mini.normalize_spdx("License :: OSI Approved :: BSD License"),
            "BSD-3-Clause",
        )
        self.assertEqual(
            mini.normalize_spdx("License :: OSI Approved :: Mozilla Public License 2.0"),
            "MPL-2.0",
        )

    def test_03_classify_permissive(self) -> None:
        norm, tier = mini.classify_spdx("MIT")
        self.assertEqual(norm, "MIT")
        self.assertEqual(tier, mini.RISK_PERMISSIVE)

    def test_04_classify_weak_copyleft(self) -> None:
        norm, tier = mini.classify_spdx("MPL-2.0")
        self.assertEqual(norm, "MPL-2.0")
        self.assertEqual(tier, mini.RISK_WEAK_COPYLEFT)

    def test_05_classify_strong_copyleft(self) -> None:
        norm, tier = mini.classify_spdx("AGPL-3.0-only")
        self.assertEqual(norm, "AGPL-3.0-only")
        self.assertEqual(tier, mini.RISK_STRONG_COPYLEFT)

    def test_06_classify_unknown_and_empty(self) -> None:
        self.assertEqual(mini.classify_spdx("")[1], mini.RISK_UNKNOWN)
        self.assertEqual(mini.classify_spdx("Custom-XYZ")[1], mini.RISK_UNKNOWN)

    def test_07_classify_or_picks_lower_risk(self) -> None:
        norm, tier = mini.classify_spdx("GPL-3.0-only OR MIT")
        self.assertEqual(norm, "GPL-3.0-only OR MIT")
        self.assertEqual(tier, mini.RISK_PERMISSIVE)

    def test_08_classify_slash_converts_to_or(self) -> None:
        norm, tier = mini.classify_spdx("MIT/Apache-2.0")
        self.assertEqual(norm, "MIT OR Apache-2.0")
        self.assertEqual(tier, mini.RISK_PERMISSIVE)

    def test_09_classify_and_picks_higher_risk(self) -> None:
        _, tier = mini.classify_spdx("MIT AND GPL-3.0-only")
        self.assertEqual(tier, mini.RISK_STRONG_COPYLEFT)

    def test_10_parse_package_json_runtime_and_dev(self) -> None:
        pkg = self.root / "package.json"
        pkg.write_text(
            json.dumps(
                {
                    "name": "web",
                    "version": "1.0.0",
                    "license": "MIT",
                    "dependencies": {"express": "^4.19.2"},
                    "devDependencies": {"vitest": "^2.0.0"},
                }
            ),
            encoding="utf-8",
        )
        r1 = mini.scan_path(pkg, include_dev=False)
        self.assertEqual(r1.total_dependencies, 2)
        r2 = mini.scan_path(pkg, include_dev=True)
        self.assertEqual(r2.total_dependencies, 3)

    def test_11_parse_package_json_with_lockfile(self) -> None:
        (self.root / "package.json").write_text(
            json.dumps({"name": "app", "dependencies": {"mini-lib": "1.0.0"}}),
            encoding="utf-8",
        )
        (self.root / "package-lock.json").write_text(
            json.dumps({"packages": {"node_modules/mini-lib": {"license": "ISC"}}}),
            encoding="utf-8",
        )
        rep = mini.scan_path(self.root)
        self.assertEqual(rep.items[0].license_id, "ISC")
        self.assertEqual(rep.items[0].source, "lockfile")

    def test_12_parse_requirements_txt_inline_spdx(self) -> None:
        req = self.root / "requirements.txt"
        req.write_text(
            "# comment\n-r other.txt\nhttpx==0.27.2 # spdx: BSD-3-Clause\ncopyleft-pkg==1.0 # license: GPL-3.0-only\n",
            encoding="utf-8",
        )
        rep = mini.scan_path(req)
        self.assertEqual(rep.total_dependencies, 2)
        self.assertEqual(rep.risk_counts[mini.RISK_STRONG_COPYLEFT], 1)
        self.assertFalse(rep.passed)

    def test_13_parse_pyproject_toml_pep621(self) -> None:
        pyp = self.root / "pyproject.toml"
        pyp.write_text(
            '[project]\nname = "demo"\nversion = "0.1.0"\nlicense = { text = "Apache-2.0" }\n'
            'dependencies = ["fastapi>=0.115.0", "certifi>=2024.8.30"]\n'
            '[project.optional-dependencies]\ndev = ["pytest>=8.0"]\n',
            encoding="utf-8",
        )
        rep = mini.scan_path(pyp, include_dev=True)
        self.assertEqual(rep.total_dependencies, 4)
        self.assertEqual(rep.risk_counts[mini.RISK_WEAK_COPYLEFT], 1)

    def test_14_no_hints_keeps_unknown_as_noassertion(self) -> None:
        req = self.root / "requirements.txt"
        req.write_text("requests==2.32.0\n", encoding="utf-8")
        rep = mini.scan_path(req, use_hints=False)
        self.assertEqual(rep.items[0].license_id, "NOASSERTION")
        self.assertEqual(rep.risk_counts[mini.RISK_UNKNOWN], 1)

    def test_15_strict_mode_fails_on_weak_copyleft(self) -> None:
        req = self.root / "requirements.txt"
        req.write_text("certifi==2024.8.30 # spdx: MPL-2.0\n", encoding="utf-8")
        self.assertTrue(mini.scan_path(req, strict=False).passed)
        self.assertFalse(mini.scan_path(req, strict=True).passed)

    def test_16_strict_mode_fails_on_unknown(self) -> None:
        req = self.root / "requirements.txt"
        req.write_text("internal-unlisted==1.0.0\n", encoding="utf-8")
        self.assertTrue(mini.scan_path(req, strict=False).passed)
        self.assertFalse(mini.scan_path(req, strict=True).passed)

    def test_17_clean_permissive_project_scores_100_grade_a(self) -> None:
        req = self.root / "requirements.txt"
        req.write_text("fastapi==0.115.0 # spdx: MIT\nrequests==2.32.0 # spdx: Apache-2.0\n", encoding="utf-8")
        rep = mini.scan_path(req, strict=True)
        self.assertEqual(rep.score, 100.0)
        self.assertEqual(rep.grade, "A")
        self.assertTrue(rep.passed)

    def test_18_discover_skips_node_modules(self) -> None:
        (self.root / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
        nm = self.root / "node_modules" / "foo"
        nm.mkdir(parents=True)
        (nm / "package.json").write_text('{"name":"ignored"}', encoding="utf-8")
        found = mini.discover_manifests(self.root)
        self.assertEqual(len(found), 1)

    def test_19_unsupported_file_raises_value_error(self) -> None:
        bad = self.root / "notes.txt"
        bad.write_text("hi", encoding="utf-8")
        with self.assertRaises(ValueError):
            mini.discover_manifests(bad)

    def test_20_missing_path_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            mini.discover_manifests(self.root / "missing-dir")

    def test_21_format_text_includes_copyleft_alerts(self) -> None:
        req = self.root / "requirements.txt"
        req.write_text("pdf-lib==1.0 # spdx: AGPL-3.0-only\n", encoding="utf-8")
        txt = mini.format_text(mini.scan_path(req))
        self.assertIn("Copyleft Alerts:", txt)
        self.assertIn("AGPL-3.0-only", txt)

    def test_22_format_markdown_table(self) -> None:
        req = self.root / "requirements.txt"
        req.write_text("httpx==0.27.2 # spdx: BSD-3-Clause\n", encoding="utf-8")
        md = mini.format_markdown(mini.scan_path(req))
        self.assertIn("# LicenseAudit Mini", md)
        self.assertIn("| `httpx` |", md)

    def test_23_cli_json_stdout_and_exit_code(self) -> None:
        req = self.root / "requirements.txt"
        req.write_text("bad-gpl==1.0 # spdx: GPL-3.0-only\n", encoding="utf-8")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(req), "--format", "json"])
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["copyleft_alert_count"], 1)

    def test_24_cli_writes_markdown_output_file(self) -> None:
        req = self.root / "requirements.txt"
        req.write_text("fastapi==0.115.0 # spdx: MIT\n", encoding="utf-8")
        out_md = self.root / "report.md"
        rc = mini.main([str(req), "--format", "markdown", "--out", str(out_md), "--strict"])
        self.assertEqual(rc, 0)
        self.assertIn("Grade A", out_md.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
