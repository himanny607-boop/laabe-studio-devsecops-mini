"""Product61 (SPIFFEIdentity Mini) 全面单元测试套件：覆盖 8 条核心规则 (SPFM001-SPFM008)、导流与 CLI。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import spiffe_identity_mini as mini

ROOT = Path(__file__).resolve().parent


class BaseMixin(unittest.TestCase):
    def _scan_inline(self, filename: str, content: str, fail_on: str = "HIGH"):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / filename
            p.write_text(content, encoding="utf-8")
            rep = mini.scan_paths([str(p)], fail_on=fail_on)
            return rep, [f.rule_id for f in rep.findings]


class TestCatalogAndDuration(unittest.TestCase):
    def test_metadata_and_upsell_banner(self) -> None:
        self.assertEqual(mini.SKU, "Product61")
        self.assertEqual(mini.__version__, "1.0.0")
        self.assertIn("LS-137", mini.UPSELL_BANNER)
        self.assertIn("LS-130", mini.UPSELL_BANNER)
        self.assertIn("$129", mini.UPSELL_BANNER)
        self.assertIn("$999", mini.UPSELL_BANNER)

    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(mini.RULES), 8)
        self.assertEqual([r.rule_id for r in mini.RULES], [f"SPFM00{i}" for i in range(1, 9)])

    def test_rule_fields_valid(self) -> None:
        for r in mini.RULES:
            self.assertIn(r.severity, {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
            self.assertTrue(r.title)
            self.assertTrue(r.remediation)
            self.assertTrue(r.cwe.startswith("CWE-"))
            self.assertEqual(r.to_dict()["rule_id"], r.rule_id)

    def test_parse_duration_variants(self) -> None:
        self.assertEqual(mini.parse_duration_seconds("1h"), 3600)
        self.assertEqual(mini.parse_duration_seconds("15m"), 900)
        self.assertEqual(mini.parse_duration_seconds("2d"), 172800)
        self.assertEqual(mini.parse_duration_seconds("3600s"), 3600)
        self.assertEqual(mini.parse_duration_seconds("1800"), 1800)
        self.assertEqual(mini.parse_duration_seconds(600), 600)
        self.assertIsNone(mini.parse_duration_seconds(True))
        self.assertIsNone(mini.parse_duration_seconds("invalid"))


class TestCoreRulesSPFM001ToSPFM008(BaseMixin):
    def test_spfm001_conf_long_x509_ttl(self) -> None:
        _, ids = self._scan_inline("server.conf", 'server { default_x509_svid_ttl = "24h" }\n')
        self.assertIn("SPFM001", ids)

    def test_spfm001_conf_long_jwt_ttl(self) -> None:
        _, ids = self._scan_inline("server.conf", 'server { default_jwt_svid_ttl = "3h" }\n')
        self.assertIn("SPFM001", ids)

    def test_spfm001_conf_long_default_svid_ttl(self) -> None:
        _, ids = self._scan_inline("server.conf", 'server { default_svid_ttl = "8h" }\n')
        self.assertIn("SPFM001", ids)

    def test_spfm001_conf_short_ttl_passes(self) -> None:
        _, ids = self._scan_inline("server.conf", 'default_x509_svid_ttl = "1h"\ndefault_jwt_svid_ttl = "15m"\n')
        self.assertNotIn("SPFM001", ids)

    def test_spfm001_entry_long_x509_ttl(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:a", "k8s:sa:b"], "x509_svid_ttl": 86400}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM001", ids)

    def test_spfm001_entry_long_jwt_ttl(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:a", "k8s:sa:b"], "jwt_svid_ttl": 7200}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM001", ids)

    def test_spfm001_entry_legacy_ttl(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:a", "k8s:sa:b"], "ttl": 30000}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM001", ids)

    def test_spfm002_wildcard_ns_selector(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:*"]}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM002", ids)

    def test_spfm002_wildcard_sa_selector(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:prod", "k8s:sa:*"]}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM002", ids)

    def test_spfm002_wildcard_unix_uid(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["unix:uid:*"]}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM002", ids)

    def test_spfm002_single_ns_only_selector(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:payments"]}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM002", ids)

    def test_spfm002_empty_selectors(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": []}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM002", ids)

    def test_spfm002_dict_selector_wildcard(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": [{"type": "k8s", "value": "ns:*"}]}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM002", ids)

    def test_spfm002_strict_selectors_pass(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:payments", "k8s:sa:api"]}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertNotIn("SPFM002", ids)

    def test_spfm003_insecure_bootstrap_true(self) -> None:
        _, ids = self._scan_inline("agent.conf", "agent {\n  insecure_bootstrap = true\n}\n")
        self.assertIn("SPFM003", ids)

    def test_spfm003_insecure_bootstrap_false_passes(self) -> None:
        _, ids = self._scan_inline("agent.conf", "agent {\n  insecure_bootstrap = false\n}\n")
        self.assertNotIn("SPFM003", ids)

    def test_spfm004_rsa_2048(self) -> None:
        _, ids = self._scan_inline("server.conf", 'ca_key_type = "rsa-2048"\n')
        self.assertIn("SPFM004", ids)

    def test_spfm004_rsa_1024(self) -> None:
        _, ids = self._scan_inline("server.conf", 'ca_key_type = "rsa-1024"\n')
        self.assertIn("SPFM004", ids)

    def test_spfm004_sha1_and_dsa(self) -> None:
        _, ids1 = self._scan_inline("server.conf", 'ca_key_type = "sha1"\n')
        _, ids2 = self._scan_inline("server.conf", 'ca_key_type = "dsa"\n')
        self.assertIn("SPFM004", ids1)
        self.assertIn("SPFM004", ids2)

    def test_spfm004_ec_p384_and_rsa_4096_pass(self) -> None:
        _, ids1 = self._scan_inline("server.conf", 'ca_key_type = "ec-p384"\n')
        _, ids2 = self._scan_inline("server.conf", 'ca_key_type = "rsa-4096"\n')
        self.assertNotIn("SPFM004", ids1)
        self.assertNotIn("SPFM004", ids2)

    def test_spfm005_join_token_only_flagged(self) -> None:
        _, ids = self._scan_inline("server.conf", 'server {\n}\nplugins {\n  NodeAttestor "join_token" {}\n}\n')
        self.assertIn("SPFM005", ids)

    def test_spfm005_no_attestor_flagged(self) -> None:
        _, ids = self._scan_inline("server.conf", 'server {\n  trust_domain = "a.com"\n}\n')
        self.assertIn("SPFM005", ids)

    def test_spfm005_k8s_psat_passes(self) -> None:
        _, ids = self._scan_inline("server.conf", 'server {\n}\nplugins {\n  NodeAttestor "k8s_psat" {}\n}\n')
        self.assertNotIn("SPFM005", ids)

    def test_spfm005_tpm_devid_passes(self) -> None:
        _, ids = self._scan_inline("server.conf", 'server {\n}\nplugins {\n  NodeAttestor "tpm_devid" {}\n}\n')
        self.assertNotIn("SPFM005", ids)

    def test_spfm005_aws_iid_and_gcp_iit_pass(self) -> None:
        _, ids1 = self._scan_inline("server.conf", 'server {\n}\nplugins {\n  NodeAttestor "aws_iid" {}\n}\n')
        _, ids2 = self._scan_inline("server.conf", 'server {\n}\nplugins {\n  NodeAttestor "gcp_iit" {}\n}\n')
        self.assertNotIn("SPFM005", ids1)
        self.assertNotIn("SPFM005", ids2)

    def test_spfm006_conf_wildcard_federation(self) -> None:
        _, ids = self._scan_inline("server.conf", 'federates_with "*" {\n}\n')
        self.assertIn("SPFM006", ids)

    def test_spfm006_conf_http_bundle_endpoint(self) -> None:
        _, ids = self._scan_inline("server.conf", 'bundle_endpoint_url = "http://partner.org:8443"\n')
        self.assertIn("SPFM006", ids)

    def test_spfm006_entry_wildcard_federation(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:a", "k8s:sa:b"], "federates_with": ["*"]}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM006", ids)

    def test_spfm006_yaml_http_bundle_endpoint(self) -> None:
        yml = "kind: ClusterFederatedTrustDomain\nspec:\n  bundleEndpointURL: http://partner.org:8443\n"
        _, ids = self._scan_inline("fed.yaml", yml)
        self.assertIn("SPFM006", ids)

    def test_spfm006_yaml_insecure_skip_verify(self) -> None:
        yml = "kind: ClusterFederatedTrustDomain\nspec:\n  insecureSkipVerify: true\n"
        _, ids = self._scan_inline("fed.yaml", yml)
        self.assertIn("SPFM006", ids)

    def test_spfm006_https_federation_passes(self) -> None:
        yml = "kind: ClusterFederatedTrustDomain\nspec:\n  bundleEndpointURL: https://partner.org:8443\n"
        _, ids = self._scan_inline("fed.yaml", yml)
        self.assertNotIn("SPFM006", ids)

    def test_spfm007_yaml_hostpath_spire_sockets(self) -> None:
        yml = "kind: Pod\nspec:\n  volumes:\n    - name: s\n      hostPath:\n        path: /run/spire/sockets\n"
        _, ids = self._scan_inline("pod.yaml", yml)
        self.assertIn("SPFM007", ids)

    def test_spfm007_yaml_csi_spiffe_io_passes(self) -> None:
        yml = "kind: Pod\nspec:\n  volumes:\n    - name: s\n      csi:\n        driver: csi.spiffe.io\n"
        _, ids = self._scan_inline("pod.yaml", yml)
        self.assertNotIn("SPFM007", ids)

    def test_spfm008_admin_true(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:a", "k8s:sa:b"], "admin": True}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM008", ids)

    def test_spfm008_root_uid_0(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["unix:uid:0", "unix:path:/bin/app"]}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM008", ids)

    def test_spfm008_default_sa(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:payments", "k8s:sa:default"]}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM008", ids)

    def test_spfm008_kube_system_ns(self) -> None:
        e = json.dumps({"entries": [{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:kube-system", "k8s:sa:app"]}]})
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM008", ids)

    def test_invalid_json_ignored_gracefully(self) -> None:
        rep, ids = self._scan_inline("bad.json", "{not valid json")
        self.assertEqual(ids, [])
        self.assertEqual(rep.release_gate, "PASS")

    def test_top_level_list_entries_json(self) -> None:
        e = json.dumps([{"spiffe_id": "spiffe://a/b", "selectors": ["k8s:ns:*"]}])
        _, ids = self._scan_inline("entries.json", e)
        self.assertIn("SPFM002", ids)


class TestSamplesReportersAndCLI(unittest.TestCase):
    def test_vulnerable_samples_fail(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_spire.conf"), str(ROOT / "sample_vulnerable_entries.json")])
        self.assertEqual(rep.release_gate, "FAIL")
        self.assertEqual(rep.files_scanned, 2)
        self.assertGreaterEqual(len(rep.findings), 8)
        self.assertEqual(rep.grade, "F")

    def test_hardened_samples_pass_100(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_hardened_spire.conf"), str(ROOT / "sample_hardened_entries.json")])
        self.assertEqual(rep.release_gate, "PASS")
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A")
        self.assertEqual(rep.findings, [])

    def test_render_text_contains_upsell_ls137_and_ls130(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_spire.conf")])
        txt = mini.render_text(rep)
        self.assertIn("LS-137", txt)
        self.assertIn("LS-130", txt)
        self.assertIn("SPFM001", txt)

    def test_render_text_pass_message(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_hardened_spire.conf")])
        txt = mini.render_text(rep)
        self.assertIn("PASS — Zero core SPIFFE/SPIRE", txt)
        self.assertIn("LS-137", txt)

    def test_render_json_contains_upgrade_hint(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_spire.conf")])
        data = json.loads(mini.render_json(rep))
        self.assertEqual(data["sku"], "Product61")
        self.assertIn("LS-137", data["upgrade_hint"])
        self.assertIn("LS-130", data["upgrade_hint"])

    def test_render_markdown_vulnerable_and_pass(self) -> None:
        md_v = mini.render_markdown(mini.scan_paths([str(ROOT / "sample_vulnerable_spire.conf")]))
        md_h = mini.render_markdown(mini.scan_paths([str(ROOT / "sample_hardened_spire.conf")]))
        self.assertIn("| # | Rule |", md_v)
        self.assertIn("LS-137", md_v)
        self.assertIn("> **PASS**", md_h)

    def test_fail_on_none_always_passes(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_spire.conf")], fail_on="NONE")
        self.assertEqual(rep.release_gate, "PASS")

    def test_expand_targets_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "a.conf").write_text('ca_key_type = "rsa-2048"\n', encoding="utf-8")
            (Path(td) / "b.yaml").write_text("kind: Pod\n", encoding="utf-8")
            files = mini.expand_targets([td])
            self.assertEqual(len(files), 2)

    def test_expand_targets_missing_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            mini.expand_targets(["/nonexistent/spire.conf"])

    def test_cli_list_rules_text(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("SPFM001", buf.getvalue())
        self.assertIn("SPFM008", buf.getvalue())
        self.assertIn("LS-137", buf.getvalue())

    def test_cli_list_rules_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules", "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_cli_no_targets_exits_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(mini.main([]), 2)

    def test_cli_missing_file_exits_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(mini.main(["/no/such/file.conf"]), 2)

    def test_cli_pass_exits_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(mini.main([str(ROOT / "sample_hardened_spire.conf")]), 0)

    def test_cli_fail_exits_1(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(mini.main([str(ROOT / "sample_vulnerable_spire.conf")]), 1)

    def test_cli_json_format_stdout(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_entries.json"), "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["grade"], "A")

    def test_cli_markdown_format_file_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "sub" / "report.md"
            rc = mini.main([str(ROOT / "sample_vulnerable_spire.conf"), "--format", "markdown", "-o", str(out), "--fail-on", "NONE"])
            self.assertEqual(rc, 0)
            self.assertIn("LS-137", out.read_text(encoding="utf-8"))

    def test_cli_fail_on_critical_vs_high(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "srv.conf"
            p.write_text('server {\n}\nplugins {\n  NodeAttestor "join_token" {}\n}\n', encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(mini.main([str(p), "--fail-on", "HIGH"]), 1)
                self.assertEqual(mini.main([str(p), "--fail-on", "CRITICAL"]), 0)

    def test_findings_sorted_critical_before_high(self) -> None:
        rep = mini.scan_paths([str(ROOT / "sample_vulnerable_spire.conf")])
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        ranks = [order[f.severity] for f in rep.findings]
        self.assertEqual(ranks, sorted(ranks))

    def test_score_grade_b_with_single_critical(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.conf"
            p.write_text("insecure_bootstrap = true\n", encoding="utf-8")
            rep = mini.scan_paths([str(p)])
            self.assertEqual(rep.score, 80)
            self.assertEqual(rep.grade, "B")

    def test_score_grade_a_with_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.conf"
            p.write_text('ca_key_type = "ec-p384"\n', encoding="utf-8")
            rep = mini.scan_paths([str(p)])
            self.assertEqual(rep.score, 100)
            self.assertEqual(rep.grade, "A")

    def test_score_grade_d_with_three_criticals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.conf"
            p.write_text('default_x509_svid_ttl = "24h"\ninsecure_bootstrap = true\nca_key_type = "rsa-2048"\n', encoding="utf-8")
            rep = mini.scan_paths([str(p)])
            self.assertEqual(rep.score, 40)
            self.assertEqual(rep.grade, "F")

    def test_score_grade_c_with_two_high_or_crit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.conf"
            p.write_text('server {\n  ca_key_type = "rsa-2048"\n}\nplugins {\n  NodeAttestor "join_token" {}\n}\n', encoding="utf-8")
            rep = mini.scan_paths([str(p)])
            self.assertEqual(rep.score, 68)
            self.assertEqual(rep.grade, "C")


if __name__ == "__main__":
    unittest.main()
