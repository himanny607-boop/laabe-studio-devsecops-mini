"""Unit test suite for SitePulse Mini (Product20) — 22 comprehensive tests."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import sitepulse_mini as sm


GOOD_HOME = """<!DOCTYPE html>
<html lang="en">
<head>
  <title>Clean Mini Home — Static Audit</title>
  <meta name="description" content="A clean static page with Open Graph tags, canonical URL, and valid JSON-LD.">
  <link rel="canonical" href="https://mini.example.com/">
  <meta property="og:title" content="Clean Mini Home">
  <meta property="og:description" content="Clean OG metadata.">
  <meta property="og:image" content="https://mini.example.com/img.png">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","name":"Mini"}</script>
</head>
<body>
  <h1 id="top">Welcome</h1>
  <img src="banner.png" alt="Banner">
  <a href="/about.html#team">About</a>
  <a href="/sub/">Sub Folder</a>
  <a href="#top">Top</a>
  <a href="https://external.example.org">Ext</a>
  <a href="mailto:hi@mini.example.com">Mail</a>
</body>
</html>
"""

GOOD_ABOUT = """<!DOCTYPE html>
<html lang="en">
<head>
  <title>About Mini — Static Audit</title>
  <meta name="description" content="About page with clean structure and valid links.">
  <link rel="canonical" href="https://mini.example.com/about.html">
  <meta property="og:title" content="About">
  <meta property="og:description" content="About page.">
  <meta property="og:image" content="https://mini.example.com/img.png">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"AboutPage","name":"About"}</script>
</head>
<body>
  <h1 id="team">Team</h1>
  <a href="/">Home</a>
</body>
</html>
"""


class SitePulseMiniTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.site = self.root / "site"
        (self.site / "sub").mkdir(parents=True)
        (self.site / "index.html").write_text(GOOD_HOME, encoding="utf-8")
        (self.site / "about.html").write_text(GOOD_ABOUT, encoding="utf-8")
        (self.site / "sub" / "index.html").write_text(GOOD_ABOUT.replace('href="/"', 'href="../about"'), encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = sm.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_01_clean_site_passes_with_100(self) -> None:
        res = sm.audit_site(self.site)
        self.assertTrue(res["passed"])
        self.assertEqual(res["pages_scanned"], 3)
        self.assertEqual(res["average_seo_score"], 100.0)
        self.assertEqual(res["total_broken"], 0)
        self.assertEqual(res["external_links_seen"], 1)

    def test_02_single_file_audit_supported(self) -> None:
        res = sm.audit_site(self.site / "about.html")
        self.assertEqual(res["pages_scanned"], 1)
        self.assertTrue(res["passed"])

    def test_03_missing_title_and_meta_detected(self) -> None:
        (self.site / "bare.html").write_text("<html><body><p>Bare</p></body></html>", encoding="utf-8")
        res = sm.audit_site(self.site)
        self.assertFalse(res["passed"])
        bare = [p for p in res["pages"] if p["rel_path"] == "bare.html"][0]
        codes = {i["code"] for i in bare["issues"]}
        self.assertIn("missing_title", codes)
        self.assertIn("missing_meta_description", codes)
        self.assertIn("missing_h1", codes)

    def test_04_missing_canonical_penalized(self) -> None:
        (self.site / "nocan.html").write_text(GOOD_ABOUT.replace('rel="canonical"', 'rel="other"'), encoding="utf-8")
        res = sm.audit_site(self.site)
        page = [p for p in res["pages"] if p["rel_path"] == "nocan.html"][0]
        self.assertIn("missing_canonical", {i["code"] for i in page["issues"]})

    def test_05_incomplete_open_graph_detected(self) -> None:
        (self.site / "og.html").write_text(GOOD_ABOUT.replace('og:image', 'og:extra'), encoding="utf-8")
        res = sm.audit_site(self.site)
        page = [p for p in res["pages"] if p["rel_path"] == "og.html"][0]
        self.assertIn("incomplete_open_graph", {i["code"] for i in page["issues"]})

    def test_06_invalid_json_ld_syntax_detected(self) -> None:
        (self.site / "ld.html").write_text(
            GOOD_ABOUT.replace('{"@context":"https://schema.org","@type":"AboutPage","name":"About"}', "{bad"),
            encoding="utf-8",
        )
        res = sm.audit_site(self.site)
        self.assertFalse(res["passed"])
        page = [p for p in res["pages"] if p["rel_path"] == "ld.html"][0]
        self.assertIn("invalid_json_ld", {i["code"] for i in page["issues"]})

    def test_07_json_ld_missing_type_detected(self) -> None:
        (self.site / "ld2.html").write_text(
            GOOD_ABOUT.replace('"@type":"AboutPage",', ""),
            encoding="utf-8",
        )
        res = sm.audit_site(self.site)
        page = [p for p in res["pages"] if p["rel_path"] == "ld2.html"][0]
        self.assertIn("invalid_json_ld", {i["code"] for i in page["issues"]})

    def test_08_multiple_h1_flagged(self) -> None:
        (self.site / "h1.html").write_text(GOOD_ABOUT.replace("</body>", "<h1>Second</h1></body>"), encoding="utf-8")
        res = sm.audit_site(self.site)
        page = [p for p in res["pages"] if p["rel_path"] == "h1.html"][0]
        self.assertIn("multiple_h1", {i["code"] for i in page["issues"]})

    def test_09_missing_img_alt_flagged(self) -> None:
        (self.site / "img.html").write_text(GOOD_ABOUT.replace("</body>", '<img src="a.png"></body>'), encoding="utf-8")
        res = sm.audit_site(self.site)
        page = [p for p in res["pages"] if p["rel_path"] == "img.html"][0]
        self.assertIn("missing_img_alt", {i["code"] for i in page["issues"]})

    def test_10_broken_relative_link_detected(self) -> None:
        (self.site / "about.html").write_text(GOOD_ABOUT.replace("</body>", '<a href="missing.html">X</a></body>'), encoding="utf-8")
        res = sm.audit_site(self.site)
        self.assertFalse(res["passed"])
        self.assertEqual(res["broken_link_count"], 1)

    def test_11_broken_cross_page_anchor_detected(self) -> None:
        (self.site / "about.html").write_text(GOOD_ABOUT.replace("</body>", '<a href="/index.html#nope">X</a></body>'), encoding="utf-8")
        res = sm.audit_site(self.site)
        self.assertEqual(res["broken_anchor_count"], 1)
        self.assertEqual(res["broken_anchors"][0]["fragment"], "nope")

    def test_12_broken_same_page_anchor_detected(self) -> None:
        (self.site / "about.html").write_text(GOOD_ABOUT.replace("</body>", '<a href="#missing">X</a></body>'), encoding="utf-8")
        res = sm.audit_site(self.site)
        self.assertEqual(res["broken_anchor_count"], 1)

    def test_13_path_traversal_flagged_as_broken(self) -> None:
        (self.site / "about.html").write_text(GOOD_ABOUT.replace("</body>", '<a href="../../../etc/hosts">X</a></body>'), encoding="utf-8")
        res = sm.audit_site(self.site)
        self.assertEqual(res["broken_link_count"], 1)
        self.assertIn("escapes", res["broken_links"][0]["reason"].lower())

    def test_14_named_anchor_tag_supported(self) -> None:
        (self.site / "about.html").write_text(
            GOOD_ABOUT.replace("</body>", '<a name="legacy"></a><a href="#legacy">Jump</a></body>'),
            encoding="utf-8",
        )
        res = sm.audit_site(self.site)
        self.assertEqual(res["broken_anchor_count"], 0)

    def test_15_demo_mode_runs_cleanly_in_tempdir(self) -> None:
        res = sm.run_demo()
        self.assertTrue(res["demo_mode"])
        self.assertEqual(res["pages_scanned"], 2)
        self.assertEqual(res["broken_link_count"], 1)
        self.assertEqual(res["broken_anchor_count"], 1)

    def test_16_demo_mode_persists_to_demo_dir(self) -> None:
        dd = self.root / "persisted_demo"
        res = sm.run_demo(dd)
        self.assertEqual(res["pages_scanned"], 2)
        self.assertTrue((dd / "index.html").is_file())
        self.assertTrue((dd / "guide.html").is_file())

    def test_17_cli_demo_json_output(self) -> None:
        code, out, _ = self._run_cli(["--demo", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["sku"], "Product20")
        self.assertIn("upgrade_links", data)

    def test_18_cli_demo_markdown_output_contains_funnel_links(self) -> None:
        code, out, _ = self._run_cli(["--demo", "--markdown"])
        self.assertEqual(code, 0)
        self.assertIn("https://laabe-studio.pages.dev/", out)
        self.assertIn("https://laabe-studio.pages.dev/tools/", out)

    def test_19_cli_out_writes_report_file(self) -> None:
        out_f = self.root / "mini_report.md"
        code, _, _ = self._run_cli([str(self.site), "--markdown", "--out", str(out_f)])
        self.assertEqual(code, 0)
        self.assertTrue(out_f.is_file())
        self.assertIn("PASS", out_f.read_text(encoding="utf-8"))

    def test_20_cli_strict_passes_on_clean_site(self) -> None:
        code, _, _ = self._run_cli([str(self.site), "--strict", "--json"])
        self.assertEqual(code, 0)

    def test_21_cli_strict_returns_2_on_demo_issues(self) -> None:
        code, _, _ = self._run_cli(["--demo", "--strict", "--json"])
        self.assertEqual(code, 2)

    def test_22_cli_missing_target_returns_1(self) -> None:
        code, _, err = self._run_cli([str(self.root / "does_not_exist")])
        self.assertEqual(code, 1)
        self.assertIn("ERROR", err)


if __name__ == "__main__":
    unittest.main()
