"""Product59 GitHubSLSA Mini 完整单元测试套件（62 条全覆盖）。"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import github_slsa_mini as mini

SHA = "b4ffde65f46336ab88eb53be808477a3936bae11"
CLEAN_WF = f"""name: CI
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          persist-credentials: false
"""

RULE_CASES = {
    "GHAM001": (
        "ci.yml",
        f"on: [pull_request_target]\nsteps:\n  - uses: actions/checkout@{SHA}\n    with:\n      persist-credentials: false\n      ref: ${{{{ github.event.pull_request.head.sha }}}}\n",
        CLEAN_WF,
    ),
    "GHAM002": ("ci.yml", "permissions: write-all\n" + CLEAN_WF, CLEAN_WF),
    "GHAM003": ("ci.yml", CLEAN_WF + "      - uses: actions/setup-python@v5\n", CLEAN_WF + f"      - uses: actions/setup-python@{SHA}\n"),
    "GHAM004": ("ci.yml", CLEAN_WF + "      - run: echo $AWS_SECRET_ACCESS_KEY\n", CLEAN_WF),
    "GHAM005": ("ci.yml", CLEAN_WF + "      - run: echo ${{ github.event.pull_request.title }}\n", CLEAN_WF + "      - env:\n          T: ${{ github.event.pull_request.title }}\n        run: echo \"$T\"\n"),
    "GHAM006": ("ci.yml", f"on: [push]\nsteps:\n  - uses: actions/checkout@{SHA}\n", CLEAN_WF),
    "GHAM007": ("release.yml", "name: Release\n" + CLEAN_WF, f"name: Release\n{CLEAN_WF}      - uses: actions/attest-build-provenance@{SHA}\n"),
    "GHAM008": ("dependabot.yml", "version: 2\nupdates:\n  - package-ecosystem: npm\n", "version: 2\nupdates:\n  - package-ecosystem: github-actions\n"),
}


class TestMini8Rules(unittest.TestCase):
    """24 条核心规则正负向与元数据测试。"""

    pass


def _attach_rule_tests() -> None:
    for idx in range(1, 9):
        rid = f"GHAM{idx:03d}"

        def _vuln(rule_id: str):
            def fn(self: unittest.TestCase) -> None:
                fname, bad, _ = RULE_CASES[rule_id]
                found = [f.rule_id for f in mini.scan_text(fname, bad)]
                self.assertIn(rule_id, found)
            return fn

        def _clean(rule_id: str):
            def fn(self: unittest.TestCase) -> None:
                fname, _, good = RULE_CASES[rule_id]
                found = [f.rule_id for f in mini.scan_text(fname, good)]
                self.assertNotIn(rule_id, found)
            return fn

        def _meta(rule_id: str):
            def fn(self: unittest.TestCase) -> None:
                r = mini.RULE_MAP[rule_id]
                self.assertIn(r.severity, {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertTrue(len(r.remediation) > 15)
            return fn

        setattr(TestMini8Rules, f"test_{rid.lower()}_vulnerable", _vuln(rid))
        setattr(TestMini8Rules, f"test_{rid.lower()}_hardened", _clean(rid))
        setattr(TestMini8Rules, f"test_{rid.lower()}_metadata", _meta(rid))


_attach_rule_tests()


class TestMiniEngineUpsellAndCLI(unittest.TestCase):
    """38 条变体检测、双轨导流（LS-132 / LS-130）、评分、格式与 CLI 测试。"""

    def test_total_8_rules(self) -> None:
        self.assertEqual(len(mini.RULES), 8)

    def test_sample_hardened_files_pass_100(self) -> None:
        rep = mini.scan_paths([
            str(ROOT / "sample_hardened_workflow.yml"),
            str(ROOT / "sample_hardened_dependabot.yml"),
        ])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["grade"], "A+")
        self.assertEqual(rep["release_gate"], "PASS")
        self.assertEqual(len(rep["findings"]), 0)

    def test_sample_vulnerable_files_trigger_all_8_rules(self) -> None:
        rep = mini.scan_paths([
            str(ROOT / "sample_vulnerable_workflow.yml"),
            str(ROOT / "sample_vulnerable_dependabot.yml"),
        ])
        rids = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(rids, {f"GHAM00{i}" for i in range(1, 9)})
        self.assertEqual(rep["release_gate"], "FAIL")

    def test_dual_track_upsell_in_json_report(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_hardened_workflow.yml")])
        up = rep["upgrade_paths"]
        self.assertEqual(up["pro_single_seat_ls132"]["sku"], "LS-132")
        self.assertEqual(up["pro_single_seat_ls132"]["price_usd"], 89)
        self.assertEqual(up["enterprise_500seat_throne_ls130"]["sku"], "LS-130")
        self.assertEqual(up["enterprise_500seat_throne_ls130"]["price_usd"], 999)

    def test_dual_track_upsell_in_text_output(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_workflow.yml")])
        txt = mini.render_text(rep)
        self.assertIn("LS-132", txt)
        self.assertIn("$89", txt)
        self.assertIn("LS-130", txt)
        self.assertIn("$999", txt)
        self.assertIn("https://laabe-studio.pages.dev/", txt)

    def test_dual_track_upsell_in_markdown_output(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_workflow.yml")])
        md = mini.render_markdown(rep)
        self.assertIn("LS-132", md)
        self.assertIn("LS-130", md)

    def test_gham001_head_ref_variant(self) -> None:
        wf = "on: pull_request_target\nsteps:\n  - ref: ${{ github.event.pull_request.head.ref }}\n"
        self.assertIn("GHAM001", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham002_case_insensitive(self) -> None:
        wf = "PERMISSIONS: write-all\n"
        self.assertIn("GHAM002", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham003_local_action_not_flagged(self) -> None:
        wf = "steps:\n  - uses: ./local-action@main\n"
        self.assertNotIn("GHAM003", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham003_short_hex_flagged(self) -> None:
        wf = "steps:\n  - uses: actions/setup-go@abcdef1234\n"
        self.assertIn("GHAM003", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham004_gcp_sa_key_variant(self) -> None:
        wf = "steps:\n  - run: echo $GCP_SA_KEY\n"
        self.assertIn("GHAM004", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham004_azure_credentials_variant(self) -> None:
        wf = "steps:\n  - run: echo $AZURE_CREDENTIALS\n"
        self.assertIn("GHAM004", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham004_aws_action_param_variant(self) -> None:
        wf = "with:\n  aws-secret-access-key: ${{ secrets.K }}\n"
        self.assertIn("GHAM004", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham005_issue_title_variant(self) -> None:
        wf = "steps:\n  - run: echo ${{ github.event.issue.title }}\n"
        self.assertIn("GHAM005", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham005_comment_body_variant(self) -> None:
        wf = "steps:\n  - run: echo ${{ github.event.comment.body }}\n"
        self.assertIn("GHAM005", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham005_head_commit_message_variant(self) -> None:
        wf = "steps:\n  - run: echo ${{ github.event.head_commit.message }}\n"
        self.assertIn("GHAM005", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham005_github_head_ref_variant(self) -> None:
        wf = "steps:\n  - run: git checkout ${{ github.head_ref }}\n"
        self.assertIn("GHAM005", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham005_safe_env_assignment_clean(self) -> None:
        wf = "steps:\n  - env:\n      MSG: ${{ github.event.comment.body }}\n    run: echo \"$MSG\"\n"
        self.assertNotIn("GHAM005", [f.rule_id for f in mini.scan_text("a.yml", wf)])

    def test_gham007_slsa_generator_clean(self) -> None:
        wf = f"name: Publish\nuses: slsa-framework/slsa-github-generator@{SHA}\n"
        self.assertNotIn("GHAM007", [f.rule_id for f in mini.scan_text("p.yml", wf)])

    def test_gham007_non_release_workflow_clean(self) -> None:
        wf = "name: Unit Tests\non: [push]\njobs:\n  t:\n    steps:\n      - run: pytest\n"
        self.assertNotIn("GHAM007", [f.rule_id for f in mini.scan_text("t.yml", wf)])

    def test_gham008_quoted_ecosystem_clean(self) -> None:
        dep = 'version: 2\nupdates:\n  - package-ecosystem: "github-actions"\n'
        self.assertEqual(mini.scan_text("dependabot.yml", dep), [])

    def test_gham008_single_quoted_ecosystem_clean(self) -> None:
        dep = "version: 2\nupdates:\n  - package-ecosystem: 'github-actions'\n"
        self.assertEqual(mini.scan_text("dependabot.yml", dep), [])

    def test_fail_on_none_passes_vulnerable(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_workflow.yml")], fail_on="NONE")
        self.assertEqual(rep["release_gate"], "PASS")

    def test_fail_on_critical_passes_only_medium(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_dependabot.yml")], fail_on="CRITICAL")
        self.assertEqual(rep["release_gate"], "PASS")

    def test_fail_on_medium_fails_on_dependabot(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_dependabot.yml")], fail_on="MEDIUM")
        self.assertEqual(rep["release_gate"], "FAIL")

    def test_missing_target_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            mini.scan_paths(["/nonexistent/workflow.yml"])

    def test_directory_scan_deduplicates(self) -> None:
        rep = mini.scan_paths([str(ROOT), str(ROOT / "sample_hardened_workflow.yml")])
        self.assertEqual(rep["files_scanned"], 4)

    def test_severity_counts_accurate(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_workflow.yml")])
        self.assertEqual(rep["severity_counts"]["CRITICAL"], 5)
        self.assertEqual(rep["severity_counts"]["HIGH"], 2)

    def test_findings_sorted_critical_first(self) -> None:
        rep = mini.scan_paths([
            str(ROOT / "sample_vulnerable_dependabot.yml"),
            str(ROOT / "sample_vulnerable_workflow.yml"),
        ])
        self.assertEqual(rep["findings"][0]["severity"], "CRITICAL")

    def test_cli_list_rules_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "r.txt"
            rc = mini.main(["--list-rules", "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("GHAM008", out.read_text(encoding="utf-8"))

    def test_cli_list_rules_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "r.json"
            rc = mini.main(["--list-rules", "--format", "json", "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(len(json.loads(out.read_text(encoding="utf-8"))), 8)

    def test_cli_output_markdown_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "rep.md"
            rc = mini.main([str(ROOT / "sample_hardened_workflow.yml"), "--format", "markdown", "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("Zero findings detected", out.read_text(encoding="utf-8"))

    def test_cli_output_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "rep.json"
            rc = mini.main([str(ROOT / "sample_hardened_workflow.yml"), "--format", "json", "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["sku"], "Product59")

    def test_cli_subprocess_hardened_pass(self) -> None:
        p = subprocess.run(
            [sys.executable, "-B", str(ROOT / "github_slsa_mini.py"), str(ROOT / "sample_hardened_workflow.yml"), "--format", "json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["score"], 100)

    def test_cli_subprocess_vulnerable_fail(self) -> None:
        p = subprocess.run(
            [sys.executable, "-B", str(ROOT / "github_slsa_mini.py"), str(ROOT / "sample_vulnerable_workflow.yml")],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p.returncode, 1)
        self.assertIn("LS-132", p.stdout)
        self.assertIn("LS-130", p.stdout)

    def test_cli_version_flag(self) -> None:
        p = subprocess.run(
            [sys.executable, "-B", str(ROOT / "github_slsa_mini.py"), "--version"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p.returncode, 0)
        self.assertIn("Product59", p.stdout)

    def test_grade_bands(self) -> None:
        rep_med = mini.scan_paths([str(ROOT / "sample_vulnerable_dependabot.yml")])
        self.assertEqual(rep_med["score"], 95)
        self.assertEqual(rep_med["grade"], "A+")

    def test_line_number_reporting(self) -> None:
        findings = mini.scan_text("ci.yml", "line1: a\nline2: b\npermissions: write-all\n")
        self.assertEqual(findings[0].line, 3)


if __name__ == "__main__":
    unittest.main()
