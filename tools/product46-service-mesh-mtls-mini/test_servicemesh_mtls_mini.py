"""Unit test suite for ServiceMeshMTLS Mini (Product46, MIT Free Edition) — 52 tests."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import servicemesh_mtls_mini as mini


def _audit_yaml(text: str):
    findings = []
    for ln, doc in mini.parse_yaml_documents(text):
        findings.extend(mini.audit_document(doc, "inline.yaml", ln))
    return findings


def _ids(findings):
    return {f.rule_id for f in findings}


class TestServiceMeshMini(unittest.TestCase):
    def test_01_rule_count_is_8(self):
        self.assertEqual(len(mini.RULES), 8)

    def test_02_rule_ids_smtm001_to_smtm008(self):
        for i in range(1, 9):
            self.assertIn(f"SMTM{i:03d}", mini.RULES)

    def test_03_metadata_version_and_license(self):
        self.assertEqual(mini.__version__, "1.0.0")
        self.assertEqual(mini.__license__, "MIT")
        self.assertEqual(mini.__sku__, "Product46")

    def test_04_yaml_multidoc_parse(self):
        docs = mini.parse_yaml_documents("kind: PeerAuthentication\nmetadata:\n  name: a\n---\nkind: Server\nmetadata:\n  name: b\n")
        self.assertEqual(len(docs), 2)

    def test_05_yaml_inline_array_and_bool(self):
        docs = mini.parse_yaml_documents("kind: Test\nspec:\n  items: [\"x\", \"y\"]\n  flag: true\n")
        self.assertEqual(docs[0][1]["spec"]["items"], ["x", "y"])
        self.assertIs(docs[0][1]["spec"]["flag"], True)

    def test_06_json_file_parse(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pa.json"
            p.write_text(json.dumps({"kind": "PeerAuthentication", "metadata": {"name": "j"}, "spec": {"mtls": {"mode": "DISABLE"}}}), encoding="utf-8")
            res = mini.scan_paths([p])
            self.assertEqual(res["findings"][0]["rule_id"], "SMTM001")

    def test_07_invalid_json_returns_empty(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.json"
            p.write_text("{broken", encoding="utf-8")
            self.assertEqual(mini.parse_file(p), [])

    def test_08_discover_files_extensions(self):
        with tempfile.TemporaryDirectory() as td:
            for fn in ("a.yaml", "b.yml", "c.json", "d.md"):
                (Path(td) / fn).write_text("{}", encoding="utf-8")
            self.assertEqual(len(mini.discover_files([td])), 3)

    def test_09_smtm001_peer_auth_disable(self):
        y = "kind: PeerAuthentication\nmetadata:\n  name: p\nspec:\n  mtls:\n    mode: DISABLE\n"
        self.assertIn("SMTM001", _ids(_audit_yaml(y)))

    def test_10_smtm001_port_level_disable(self):
        y = "kind: PeerAuthentication\nmetadata:\n  name: p\nspec:\n  mtls:\n    mode: STRICT\n  portLevelMtls:\n    8080:\n      mode: DISABLE\n"
        self.assertIn("SMTM001", _ids(_audit_yaml(y)))

    def test_11_smtm001_strict_passes(self):
        y = "kind: PeerAuthentication\nmetadata:\n  name: p\nspec:\n  mtls:\n    mode: STRICT\n"
        self.assertEqual(_audit_yaml(y), [])

    def test_12_smtm002_peer_auth_permissive(self):
        y = "kind: PeerAuthentication\nmetadata:\n  name: p\nspec:\n  mtls:\n    mode: PERMISSIVE\n"
        self.assertIn("SMTM002", _ids(_audit_yaml(y)))

    def test_13_smtm002_port_level_permissive(self):
        y = "kind: PeerAuthentication\nmetadata:\n  name: p\nspec:\n  mtls:\n    mode: STRICT\n  portLevelMtls:\n    9090:\n      mode: PERMISSIVE\n"
        self.assertIn("SMTM002", _ids(_audit_yaml(y)))

    def test_14_smtm003_destination_rule_disable(self):
        y = "kind: DestinationRule\nmetadata:\n  name: dr\nspec:\n  host: db.local\n  trafficPolicy:\n    tls:\n      mode: DISABLE\n"
        self.assertIn("SMTM003", _ids(_audit_yaml(y)))

    def test_15_smtm003_destination_rule_skip_verify(self):
        y = "kind: DestinationRule\nmetadata:\n  name: dr\nspec:\n  host: ext.example.com\n  trafficPolicy:\n    tls:\n      mode: SIMPLE\n      insecureSkipVerify: true\n"
        self.assertIn("SMTM003", _ids(_audit_yaml(y)))

    def test_16_smtm003_destination_rule_istio_mutual_passes(self):
        y = "kind: DestinationRule\nmetadata:\n  name: dr\nspec:\n  host: db.local\n  trafficPolicy:\n    tls:\n      mode: ISTIO_MUTUAL\n"
        self.assertEqual(_audit_yaml(y), [])

    def test_17_smtm004_authz_omits_from(self):
        y = "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: ap\nspec:\n  action: ALLOW\n  rules:\n    - to:\n        - operation:\n            methods: [\"GET\"]\n"
        self.assertIn("SMTM004", _ids(_audit_yaml(y)))

    def test_18_smtm004_authz_wildcard_principal(self):
        y = "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: ap\nspec:\n  action: ALLOW\n  rules:\n    - from:\n        - source:\n            principals: [\"*\"]\n"
        self.assertIn("SMTM004", _ids(_audit_yaml(y)))

    def test_19_smtm004_authz_empty_source(self):
        y = "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: ap\nspec:\n  action: ALLOW\n  rules:\n    - from:\n        - source: {}\n"
        self.assertIn("SMTM004", _ids(_audit_yaml(y)))

    def test_20_smtm004_authz_default_deny_passes(self):
        y = "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: deny-all\nspec: {}\n"
        self.assertEqual(_audit_yaml(y), [])

    def test_21_smtm004_authz_deny_action_ignored(self):
        y = "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: d\nspec:\n  action: DENY\n  rules:\n    - to:\n        - operation:\n            paths: [\"/admin\"]\n"
        self.assertEqual(_audit_yaml(y), [])

    def test_22_smtm005_wildcard_methods(self):
        y = "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: ap\nspec:\n  rules:\n    - from:\n        - source:\n            principals: [\"cluster.local/ns/a/sa/b\"]\n      to:\n        - operation:\n            methods: [\"*\"]\n"
        self.assertIn("SMTM005", _ids(_audit_yaml(y)))

    def test_23_smtm005_wildcard_paths(self):
        y = "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: ap\nspec:\n  rules:\n    - from:\n        - source:\n            principals: [\"cluster.local/ns/a/sa/b\"]\n      to:\n        - operation:\n            methods: [\"GET\"]\n            paths: [\"/*\"]\n"
        self.assertIn("SMTM005", _ids(_audit_yaml(y)))

    def test_24_smtm005_explicit_method_and_path_passes(self):
        y = "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\nmetadata:\n  name: ap\nspec:\n  rules:\n    - from:\n        - source:\n            principals: [\"cluster.local/ns/a/sa/b\"]\n      to:\n        - operation:\n            methods: [\"POST\"]\n            paths: [\"/v1/pay\"]\n"
        self.assertEqual(_audit_yaml(y), [])

    def test_25_smtm006_linkerd_server_all_unauth(self):
        y = "apiVersion: policy.linkerd.io/v1beta3\nkind: Server\nmetadata:\n  name: s\nspec:\n  accessPolicy: all-unauthenticated\n"
        self.assertIn("SMTM006", _ids(_audit_yaml(y)))

    def test_26_smtm006_linkerd_server_authz_unauth(self):
        y = "apiVersion: policy.linkerd.io/v1beta1\nkind: ServerAuthorization\nmetadata:\n  name: sa\nspec:\n  client:\n    unauthenticated: true\n"
        self.assertIn("SMTM006", _ids(_audit_yaml(y)))

    def test_27_smtm006_linkerd_server_authz_wildcard_identities(self):
        y = "apiVersion: policy.linkerd.io/v1beta1\nkind: ServerAuthorization\nmetadata:\n  name: sa\nspec:\n  client:\n    meshTLS:\n      identities: [\"*\"]\n"
        self.assertIn("SMTM006", _ids(_audit_yaml(y)))

    def test_28_smtm006_linkerd_meshtls_auth_wildcard(self):
        y = "apiVersion: policy.linkerd.io/v1alpha1\nkind: MeshTLSAuthentication\nmetadata:\n  name: m\nspec:\n  identities: [\"*\"]\n"
        self.assertIn("SMTM006", _ids(_audit_yaml(y)))

    def test_29_smtm006_linkerd_hardened_passes(self):
        y = "apiVersion: policy.linkerd.io/v1beta3\nkind: Server\nmetadata:\n  name: s\nspec:\n  accessPolicy: deny\n"
        self.assertEqual(_audit_yaml(y), [])

    def test_30_smtm007_cilium_ingress_world(self):
        y = "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: c\nspec:\n  ingress:\n    - fromEntities: [\"world\"]\n"
        self.assertIn("SMTM007", _ids(_audit_yaml(y)))

    def test_31_smtm007_cilium_clusterwide_ingress_all(self):
        y = "apiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata:\n  name: c\nspec:\n  ingress:\n    - fromEntities: [\"all\"]\n"
        self.assertIn("SMTM007", _ids(_audit_yaml(y)))

    def test_32_smtm007_cilium_egress_world_without_fqdn(self):
        y = "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: c\nspec:\n  egress:\n    - toEntities: [\"world\"]\n"
        self.assertIn("SMTM007", _ids(_audit_yaml(y)))

    def test_33_smtm007_cilium_endpoints_passes(self):
        y = "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: c\nspec:\n  ingress:\n    - fromEndpoints:\n        - matchLabels:\n            app: gw\n"
        self.assertEqual(_audit_yaml(y), [])

    def test_34_smtm008_cilium_from_cidr_ipv4(self):
        y = "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: c\nspec:\n  ingress:\n    - fromCIDR: [\"0.0.0.0/0\"]\n"
        self.assertIn("SMTM008", _ids(_audit_yaml(y)))

    def test_35_smtm008_cilium_to_cidr_ipv6(self):
        y = "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: c\nspec:\n  egress:\n    - toCIDR: [\"::/0\"]\n"
        self.assertIn("SMTM008", _ids(_audit_yaml(y)))

    def test_36_smtm008_cilium_narrow_cidr_passes(self):
        y = "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: c\nspec:\n  egress:\n    - toCIDR: [\"10.0.1.0/24\"]\n"
        self.assertEqual(_audit_yaml(y), [])

    def test_37_sample_vulnerable_istio(self):
        res = mini.scan_paths([ROOT / "sample_vulnerable_istio.yaml"])
        rids = {f["rule_id"] for f in res["findings"]}
        self.assertTrue({"SMTM001", "SMTM002", "SMTM003", "SMTM004", "SMTM005"}.issubset(rids))

    def test_38_sample_hardened_istio_passes(self):
        res = mini.scan_paths([ROOT / "sample_hardened_istio.yaml"])
        self.assertEqual(res["total_findings"], 0)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A+")

    def test_39_sample_vulnerable_linkerd(self):
        res = mini.scan_paths([ROOT / "sample_vulnerable_linkerd.yaml"])
        self.assertIn("SMTM006", {f["rule_id"] for f in res["findings"]})

    def test_40_sample_hardened_linkerd_passes(self):
        res = mini.scan_paths([ROOT / "sample_hardened_linkerd.yaml"])
        self.assertEqual(res["total_findings"], 0)

    def test_41_sample_vulnerable_cilium(self):
        res = mini.scan_paths([ROOT / "sample_vulnerable_cilium.yaml"])
        rids = {f["rule_id"] for f in res["findings"]}
        self.assertEqual(rids, {"SMTM007", "SMTM008"})

    def test_42_sample_hardened_cilium_passes(self):
        res = mini.scan_paths([ROOT / "sample_hardened_cilium.yaml"])
        self.assertEqual(res["total_findings"], 0)

    def test_43_render_text_contains_upgrade_links(self):
        res = mini.scan_paths([ROOT / "sample_vulnerable_istio.yaml"])
        txt = mini.render_report(res, "text")
        self.assertIn("LS-91", txt)
        self.assertIn("LS-87", txt)
        self.assertIn("https://laabe-studio.pages.dev/", txt)

    def test_44_render_json_valid(self):
        res = mini.scan_paths([ROOT / "sample_vulnerable_istio.yaml"])
        parsed = json.loads(mini.render_report(res, "json"))
        self.assertEqual(parsed["sku"], "Product46")
        self.assertIn("LS-91", parsed["upgrade"]["pro"])

    def test_45_render_markdown_table(self):
        res = mini.scan_paths([ROOT / "sample_vulnerable_cilium.yaml"])
        md = mini.render_report(res, "markdown")
        self.assertIn("| Severity | Rule |", md)
        self.assertIn("LS-91", md)

    def test_46_render_invalid_format_raises(self):
        res = mini.scan_paths([ROOT / "sample_hardened_istio.yaml"])
        with self.assertRaises(ValueError):
            mini.render_report(res, "sarif")

    def test_47_cli_list_rules_returns_0(self):
        buf = StringIO()
        with patch("sys.stdout", buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("SMTM001", buf.getvalue())
        self.assertIn("SMTM008", buf.getvalue())

    def test_48_cli_fail_on_returns_2(self):
        buf = StringIO()
        with patch("sys.stdout", buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_istio.yaml"), "--fail-on", "HIGH"])
        self.assertEqual(rc, 2)

    def test_49_cli_hardened_returns_0(self):
        buf = StringIO()
        with patch("sys.stdout", buf):
            rc = mini.main([str(ROOT / "sample_hardened_istio.yaml"), "--fail-on", "LOW"])
        self.assertEqual(rc, 0)

    def test_50_cli_out_file_json(self):
        with tempfile.TemporaryDirectory() as td:
            out_f = Path(td) / "mini.json"
            rc = mini.main([str(ROOT / "sample_hardened_cilium.yaml"), "--format", "json", "--out", str(out_f)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out_f.read_text(encoding="utf-8"))["score"], 100)

    def test_51_json_list_file_scan(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "docs.json"
            p.write_text(json.dumps([{"kind": "PeerAuthentication", "metadata": {"name": "x"}, "spec": {"mtls": {"mode": "PERMISSIVE"}}}]), encoding="utf-8")
            res = mini.scan_paths([p])
            self.assertEqual(res["findings"][0]["rule_id"], "SMTM002")

    def test_52_multi_sample_hardened_scan_100_score(self):
        res = mini.scan_paths([
            ROOT / "sample_hardened_istio.yaml",
            ROOT / "sample_hardened_linkerd.yaml",
            ROOT / "sample_hardened_cilium.yaml",
        ])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A+")
        self.assertEqual(res["total_findings"], 0)


if __name__ == "__main__":
    unittest.main()
