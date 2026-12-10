"""Product 55 — CloudFinOps Mini 60+ 自动化离线单元测试套件。"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cloud_finops_mini as cfm


def _scan_inline(name: str, text: str):
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / name
        p.write_text(text, encoding="utf-8")
        return cfm.scan_targets([str(p)])


class TestMetadataAndRules(unittest.TestCase):
    def test_metadata(self):
        self.assertEqual(cfm.SKU, "Product55")
        self.assertEqual(cfm.PRODUCT_NAME, "CloudFinOps Mini")
        self.assertEqual(cfm.__version__, "1.0.0")

    def test_exactly_8_rules(self):
        self.assertEqual(len(cfm.RULES), 8)
        self.assertEqual([r.rule_id for r in cfm.RULES], [f"FINM00{i}" for i in range(1, 9)])

    def test_upsell_strings_contain_ls120_and_ls115(self):
        self.assertIn("LS-120", cfm.UPSELL_LS120)
        self.assertIn("$129", cfm.UPSELL_LS120)
        self.assertIn("LS-115", cfm.UPSELL_LS115)
        self.assertIn("$799", cfm.UPSELL_LS115)

    def test_rule_map_all_positive_estimates(self):
        for r in cfm.RULES:
            self.assertGreater(r.est_monthly_usd, 0)
            self.assertIn(r.severity, {"CRITICAL", "HIGH", "MEDIUM", "LOW"})

    def test_extract_tf_blocks(self):
        blocks = cfm.extract_tf_blocks('resource "aws_ebs_volume" "v" { size = 100 }', "aws_ebs_volume")
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0][0], "v")

    def test_split_yaml_docs(self):
        self.assertEqual(len(cfm.split_yaml_docs("kind: A\n---\nkind: B\n")), 2)


class TestSampleFilesEndToEnd(unittest.TestCase):
    def test_sample_vulnerable_tf(self):
        rep = cfm.scan_targets([str(ROOT / "sample_vulnerable_finops.tf")])
        self.assertEqual(rep["status"], "FAIL")
        ids = {f["rule_id"] for f in rep["findings"]}
        for r in ("FINM001", "FINM002", "FINM003", "FINM004", "FINM007", "FINM008"):
            self.assertIn(r, ids)
        self.assertGreater(rep["estimated_annual_usd"], 15000.0)

    def test_sample_hardened_tf(self):
        rep = cfm.scan_targets([str(ROOT / "sample_hardened_finops.tf")])
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["estimated_annual_usd"], 0.0)

    def test_sample_vulnerable_k8s(self):
        rep = cfm.scan_targets([str(ROOT / "sample_vulnerable_k8s_cost.yml")])
        ids = {f["rule_id"] for f in rep["findings"]}
        self.assertEqual(ids, {"FINM005", "FINM006", "FINM007"})

    def test_sample_hardened_k8s(self):
        rep = cfm.scan_targets([str(ROOT / "sample_hardened_k8s_cost.yml")])
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["status"], "PASS")


class TestAll8RulesIndividually(unittest.TestCase):
    # FINM001
    def test_finm001_unattached(self):
        rep = _scan_inline("a.tf", 'resource "aws_ebs_volume" "v" { size = 400 type = "gp3" }')
        self.assertIn("FINM001", {f["rule_id"] for f in rep["findings"]})

    def test_finm001_gp2_attached(self):
        rep = _scan_inline("a.tf", 'resource "aws_ebs_volume" "v" { size = 400 type = "gp2" }\nresource "aws_volume_attachment" "a" { volume_id = aws_ebs_volume.v.id }')
        self.assertIn("FINM001", {f["rule_id"] for f in rep["findings"]})

    def test_finm001_clean_gp3_attached(self):
        rep = _scan_inline("a.tf", 'resource "aws_ebs_volume" "v" { size = 400 type = "gp3" }\nresource "aws_volume_attachment" "a" { volume_id = aws_ebs_volume.v.id }')
        self.assertNotIn("FINM001", {f["rule_id"] for f in rep["findings"]})

    # FINM002
    def test_finm002_s3_missing(self):
        rep = _scan_inline("a.tf", 'resource "aws_s3_bucket" "b" { bucket = "b1" }')
        self.assertIn("FINM002", {f["rule_id"] for f in rep["findings"]})

    def test_finm002_s3_clean(self):
        rep = _scan_inline("a.tf", 'resource "aws_s3_bucket" "b" { bucket = "b1" }\nresource "aws_s3_bucket_lifecycle_configuration" "l" { bucket = aws_s3_bucket.b.id }')
        self.assertNotIn("FINM002", {f["rule_id"] for f in rep["findings"]})

    def test_finm002_gcs_missing(self):
        rep = _scan_inline("a.tf", 'resource "google_storage_bucket" "b" { name = "b1" }')
        self.assertIn("FINM002", {f["rule_id"] for f in rep["findings"]})

    def test_finm002_gcs_clean(self):
        rep = _scan_inline("a.tf", 'resource "google_storage_bucket" "b" { name = "b1" lifecycle_rule { action { type = "Delete" } } }')
        self.assertNotIn("FINM002", {f["rule_id"] for f in rep["findings"]})

    def test_finm002_azure_missing(self):
        rep = _scan_inline("a.tf", 'resource "azurerm_storage_account" "s" { name = "s1" }')
        self.assertIn("FINM002", {f["rule_id"] for f in rep["findings"]})

    def test_finm002_azure_clean(self):
        rep = _scan_inline("a.tf", 'resource "azurerm_storage_account" "s" { name = "s1" }\nresource "azurerm_storage_management_policy" "p" {}')
        self.assertNotIn("FINM002", {f["rule_id"] for f in rep["findings"]})

    # FINM003
    def test_finm003_positive(self):
        rep = _scan_inline("a.tf", 'resource "aws_nat_gateway" "n" { subnet_id = "s1" }')
        self.assertIn("FINM003", {f["rule_id"] for f in rep["findings"]})

    def test_finm003_negative(self):
        rep = _scan_inline("a.tf", 'resource "aws_nat_gateway" "n" { subnet_id = "s1" }\nresource "aws_vpc_endpoint" "e" { service_name = "com.amazonaws.us-east-1.s3" }')
        self.assertNotIn("FINM003", {f["rule_id"] for f in rep["findings"]})

    # FINM004
    def test_finm004_aws_p4d(self):
        rep = _scan_inline("a.tf", 'resource "aws_instance" "i" { instance_type = "p4d.24xlarge" }')
        self.assertIn("FINM004", {f["rule_id"] for f in rep["findings"]})

    def test_finm004_gcp_a2(self):
        rep = _scan_inline("a.tf", 'resource "google_compute_instance" "i" { machine_type = "a2-highgpu-1g" }')
        self.assertIn("FINM004", {f["rule_id"] for f in rep["findings"]})

    def test_finm004_azure_nc(self):
        rep = _scan_inline("a.tf", 'resource "azurerm_linux_virtual_machine" "i" { size = "Standard_NC24ads_A100_v4" }')
        self.assertIn("FINM004", {f["rule_id"] for f in rep["findings"]})

    def test_finm004_spot_clean(self):
        rep = _scan_inline("a.tf", 'resource "aws_instance" "i" { instance_type = "g5.xlarge" instance_market_options { market_type = "spot" } }')
        self.assertNotIn("FINM004", {f["rule_id"] for f in rep["findings"]})

    def test_finm004_preemptible_clean(self):
        rep = _scan_inline("a.tf", 'resource "google_compute_instance" "i" { machine_type = "a2-highgpu-1g" scheduling { preemptible = true } }')
        self.assertNotIn("FINM004", {f["rule_id"] for f in rep["findings"]})

    # FINM005
    def test_finm005_deployment_missing_limits(self):
        rep = _scan_inline("d.yml", "kind: Deployment\nspec:\n  replicas: 1\n  template:\n    spec:\n      containers:\n        - name: app\n")
        self.assertIn("FINM005", {f["rule_id"] for f in rep["findings"]})

    def test_finm005_statefulset_missing_requests(self):
        rep = _scan_inline("d.yml", "kind: StatefulSet\nspec:\n  template:\n    spec:\n      containers:\n        - name: db\n          resources:\n            limits:\n              cpu: 1\n")
        self.assertIn("FINM005", {f["rule_id"] for f in rep["findings"]})

    def test_finm005_clean(self):
        rep = _scan_inline("d.yml", "kind: Deployment\nspec:\n  replicas: 1\n  template:\n    spec:\n      containers:\n        - name: app\n          resources:\n            requests:\n              cpu: 200m\n            limits:\n              cpu: 500m\n")
        self.assertNotIn("FINM005", {f["rule_id"] for f in rep["findings"]})

    # FINM006
    def test_finm006_static_replicas_positive(self):
        rep = _scan_inline("d.yml", "kind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 4\n")
        self.assertIn("FINM006", {f["rule_id"] for f in rep["findings"]})

    def test_finm006_low_replicas_negative(self):
        rep = _scan_inline("d.yml", "kind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 2\n")
        self.assertNotIn("FINM006", {f["rule_id"] for f in rep["findings"]})

    def test_finm006_with_hpa_negative(self):
        rep = _scan_inline("d.yml", "kind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 6\n---\nkind: HorizontalPodAutoscaler\nspec:\n  scaleTargetRef:\n    name: web\n")
        self.assertNotIn("FINM006", {f["rule_id"] for f in rep["findings"]})

    # FINM007
    def test_finm007_pvc_500gi(self):
        rep = _scan_inline("p.yml", "kind: PersistentVolumeClaim\nspec:\n  resources:\n    requests:\n      storage: 500Gi\n")
        self.assertIn("FINM007", {f["rule_id"] for f in rep["findings"]})

    def test_finm007_pvc_2ti(self):
        rep = _scan_inline("p.yml", "kind: PersistentVolumeClaim\nspec:\n  resources:\n    requests:\n      storage: 2Ti\n")
        self.assertIn("FINM007", {f["rule_id"] for f in rep["findings"]})

    def test_finm007_pvc_100gi_clean(self):
        rep = _scan_inline("p.yml", "kind: PersistentVolumeClaim\nspec:\n  resources:\n    requests:\n      storage: 100Gi\n")
        self.assertNotIn("FINM007", {f["rule_id"] for f in rep["findings"]})

    def test_finm007_cloudwatch_missing_retention(self):
        rep = _scan_inline("c.tf", 'resource "aws_cloudwatch_log_group" "lg" { name = "/app" }')
        self.assertIn("FINM007", {f["rule_id"] for f in rep["findings"]})

    def test_finm007_cloudwatch_clean(self):
        rep = _scan_inline("c.tf", 'resource "aws_cloudwatch_log_group" "lg" { name = "/app" retention_in_days = 14 }')
        self.assertNotIn("FINM007", {f["rule_id"] for f in rep["findings"]})

    # FINM008
    def test_finm008_aws_missing_tags(self):
        rep = _scan_inline("a.tf", 'resource "aws_instance" "i" { instance_type = "m7g.large" }')
        self.assertIn("FINM008", {f["rule_id"] for f in rep["findings"]})

    def test_finm008_gcp_missing_tags(self):
        rep = _scan_inline("a.tf", 'resource "google_compute_instance" "i" { machine_type = "e2-medium" }')
        self.assertIn("FINM008", {f["rule_id"] for f in rep["findings"]})

    def test_finm008_azure_missing_tags(self):
        rep = _scan_inline("a.tf", 'resource "azurerm_linux_virtual_machine" "i" { size = "Standard_B2s" }')
        self.assertIn("FINM008", {f["rule_id"] for f in rep["findings"]})

    def test_finm008_clean_tags(self):
        rep = _scan_inline("a.tf", 'resource "aws_instance" "i" { instance_type = "m7g.large" tags = { cost_center = "C1" owner = "ops" environment = "prod" } }')
        self.assertNotIn("FINM008", {f["rule_id"] for f in rep["findings"]})


class TestReportersFailOnAndCLI(unittest.TestCase):
    def test_render_text_includes_dual_upsell(self):
        rep = cfm.scan_targets([str(ROOT / "sample_vulnerable_finops.tf")])
        out = cfm.render_text(rep)
        self.assertIn("LS-120", out)
        self.assertIn("LS-115", out)
        self.assertIn("https://laabe-studio.pages.dev/", out)

    def test_render_text_pass(self):
        rep = cfm.scan_targets([str(ROOT / "sample_hardened_finops.tf")])
        self.assertIn("PASS — Zero core FinOps", cfm.render_text(rep))

    def test_render_markdown_includes_dual_upsell(self):
        rep = cfm.scan_targets([str(ROOT / "sample_vulnerable_finops.tf")])
        md = cfm.render_markdown(rep)
        self.assertIn("LS-120", md)
        self.assertIn("LS-115", md)
        self.assertIn("| # | Rule |", md)

    def test_render_markdown_pass(self):
        rep = cfm.scan_targets([str(ROOT / "sample_hardened_k8s_cost.yml")])
        self.assertIn("PASS", cfm.render_markdown(rep))

    def test_json_includes_upgrade_paths(self):
        rep = cfm.scan_targets([str(ROOT / "sample_vulnerable_finops.tf")])
        self.assertIn("pro_flagship_ls120", rep["upgrade_paths"])
        self.assertIn("enterprise_300seat_ls115", rep["upgrade_paths"])

    def test_should_fail_thresholds(self):
        med = {"findings": [{"severity": "MEDIUM"}]}
        self.assertFalse(cfm.should_fail(med, "CRITICAL"))
        self.assertFalse(cfm.should_fail(med, "HIGH"))
        self.assertTrue(cfm.should_fail(med, "MEDIUM"))
        self.assertTrue(cfm.should_fail(med, "LOW"))
        self.assertFalse(cfm.should_fail(med, "NONE"))

    def test_cli_list_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cfm.main(["--list-rules"])
        self.assertEqual(rc, 0)
        lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 8)
        self.assertTrue(lines[0].startswith("FINM001"))
        self.assertTrue(lines[-1].startswith("FINM008"))

    def test_cli_text_fail_exit_1(self):
        with redirect_stdout(io.StringIO()):
            rc = cfm.main([str(ROOT / "sample_vulnerable_finops.tf"), "--fail-on", "HIGH"])
        self.assertEqual(rc, 1)

    def test_cli_fail_on_none_exit_0(self):
        with redirect_stdout(io.StringIO()):
            rc = cfm.main([str(ROOT / "sample_vulnerable_finops.tf"), "--fail-on", "NONE"])
        self.assertEqual(rc, 0)

    def test_cli_hardened_pass_exit_0(self):
        with redirect_stdout(io.StringIO()):
            rc = cfm.main([str(ROOT / "sample_hardened_finops.tf"), "--fail-on", "LOW"])
        self.assertEqual(rc, 0)

    def test_cli_json_format_stdout(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cfm.main([str(ROOT / "sample_vulnerable_k8s_cost.yml"), "--format", "json", "--fail-on", "NONE"])
        self.assertEqual(rc, 0)
        obj = json.loads(buf.getvalue())
        self.assertEqual(obj["sku"], "Product55")
        self.assertEqual(obj["rules_evaluated"], 8)

    def test_cli_markdown_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.md"
            rc = cfm.main([str(ROOT / "sample_vulnerable_finops.tf"), "--format", "markdown", "--fail-on", "NONE", "--output", str(out)])
            self.assertEqual(rc, 0)
            txt = out.read_text(encoding="utf-8")
            self.assertIn("CloudFinOps Mini", txt)
            self.assertIn("LS-120", txt)

    def test_cli_json_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.json"
            rc = cfm.main([str(ROOT / "sample_hardened_k8s_cost.yml"), "--format", "json", "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["status"], "PASS")

    def test_directory_discovery_scans_samples(self):
        rep = cfm.scan_targets([str(ROOT)])
        self.assertGreaterEqual(rep["files_scanned"], 4)

    def test_nonexistent_path_safe(self):
        rep = cfm.scan_targets(["/nonexistent_product55_path.tf"])
        self.assertEqual(rep["files_scanned"], 0)
        self.assertEqual(rep["status"], "PASS")

    def test_finding_annual_usd_property(self):
        f = cfm.MiniFinding("FINM001", "HIGH", "AWS", "t", "a.tf", 1, "e", "r", 50.0)
        self.assertEqual(f.est_annual_usd, 600.0)
        self.assertEqual(f.to_dict()["est_annual_usd"], 600.0)

    def test_score_floor_at_zero(self):
        huge = "\n".join(f'resource "aws_nat_gateway" "n{i}" {{ subnet_id = "s{i}" }}' for i in range(10))
        rep = _scan_inline("many.tf", huge)
        self.assertEqual(rep["score"], 0)

    def test_combined_tf_and_k8s_scan(self):
        rep = cfm.scan_targets([
            str(ROOT / "sample_vulnerable_finops.tf"),
            str(ROOT / "sample_vulnerable_k8s_cost.yml"),
        ])
        self.assertEqual(rep["files_scanned"], 2)
        self.assertEqual(len({f["rule_id"] for f in rep["findings"]}), 8)

    def test_duplicate_target_deduplicated(self):
        p = str(ROOT / "sample_hardened_finops.tf")
        rep = cfm.scan_targets([p, p])
        self.assertEqual(rep["files_scanned"], 1)

    def test_unsupported_extension_ignored(self):
        rep = _scan_inline("notes.txt", 'resource "aws_nat_gateway" "n" {}')
        self.assertEqual(rep["files_scanned"], 0)

    def test_daemonset_missing_requests_limits(self):
        rep = _scan_inline("ds.yaml", "kind: DaemonSet\nspec:\n  template:\n    spec:\n      containers:\n        - name: agent\n")
        self.assertIn("FINM005", {f["rule_id"] for f in rep["findings"]})

    def test_severity_counts_sum_matches_findings(self):
        rep = cfm.scan_targets([str(ROOT / "sample_vulnerable_finops.tf")])
        self.assertEqual(sum(rep["severity_counts"].values()), len(rep["findings"]))

    def test_annual_equals_12x_monthly(self):
        rep = cfm.scan_targets([str(ROOT / "sample_vulnerable_finops.tf")])
        self.assertAlmostEqual(rep["estimated_annual_usd"], round(rep["estimated_monthly_usd"] * 12.0, 2))


if __name__ == "__main__":
    unittest.main()
