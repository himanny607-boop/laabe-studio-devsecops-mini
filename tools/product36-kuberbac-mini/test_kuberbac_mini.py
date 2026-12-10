"""34 Automated Unit Tests for KubeRBAC Mini (Gumroad Product36)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import kuberbac_mini as km


def _rids(yaml_text: str):
    return {f["rule_id"] for f in km.scan_yaml_text(yaml_text)["findings"]}


class TestKubeRBACMini(unittest.TestCase):
    def test_01_rule_catalog_has_8_rules(self):
        self.assertEqual(len(km.RULE_CATALOG), 8)
        self.assertEqual([r["id"] for r in km.RULE_CATALOG], [f"KRBM00{i}" for i in range(1, 9)])

    def test_02_hardened_sample_passes_100_a_plus(self):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_hardened_rbac.yaml")
        with open(p, "r", encoding="utf-8") as fh:
            res = km.scan_yaml_text(fh.read(), p)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A+")
        self.assertEqual(res["findings"], [])

    def test_03_vulnerable_sample_hits_all_8_rules(self):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_vulnerable_rbac.yaml")
        with open(p, "r", encoding="utf-8") as fh:
            res = km.scan_yaml_text(fh.read(), p)
        ids = {f["rule_id"] for f in res["findings"]}
        self.assertEqual(ids, {f"KRBM00{i}" for i in range(1, 9)})
        self.assertLessEqual(res["score"], 45)

    def test_04_krbm001_cluster_admin_user(self):
        y = "kind: ClusterRoleBinding\nmetadata:\n  name: a\nroleRef:\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n  - kind: User\n    name: dev\n"
        self.assertIn("KRBM001", _rids(y))

    def test_05_krbm001_system_masters_allowed(self):
        y = "kind: ClusterRoleBinding\nmetadata:\n  name: a\nroleRef:\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n  - kind: Group\n    name: system:masters\n"
        self.assertNotIn("KRBM001", _rids(y))

    def test_06_krbm002_wildcard_verbs(self):
        y = "kind: Role\nmetadata:\n  name: r\n  namespace: app\nrules:\n  - apiGroups: ['']\n    resources: ['services']\n    verbs: ['*']\n"
        self.assertIn("KRBM002", _rids(y))

    def test_07_krbm002_wildcard_resources(self):
        y = "kind: ClusterRole\nmetadata:\n  name: r\nrules:\n  - apiGroups: ['']\n    resources: ['*']\n    verbs: ['get']\n"
        self.assertIn("KRBM002", _rids(y))

    def test_08_krbm002_wildcard_apigroups(self):
        y = "kind: ClusterRole\nmetadata:\n  name: r\nrules:\n  - apiGroups: ['*']\n    resources: ['services']\n    verbs: ['get']\n"
        self.assertIn("KRBM002", _rids(y))

    def test_09_krbm003_secrets_get(self):
        y = "kind: Role\nmetadata:\n  name: r\n  namespace: app\nrules:\n  - apiGroups: ['']\n    resources: ['secrets']\n    verbs: ['get']\n"
        self.assertIn("KRBM003", _rids(y))

    def test_10_krbm003_secrets_watch(self):
        y = "kind: Role\nmetadata:\n  name: r\n  namespace: app\nrules:\n  - apiGroups: ['']\n    resources: ['secrets']\n    verbs: ['watch']\n"
        self.assertIn("KRBM003", _rids(y))

    def test_11_krbm004_pods_exec(self):
        y = "kind: Role\nmetadata:\n  name: r\n  namespace: app\nrules:\n  - apiGroups: ['']\n    resources: ['pods/exec']\n    verbs: ['create']\n"
        self.assertIn("KRBM004", _rids(y))

    def test_12_krbm004_pods_attach(self):
        y = "kind: Role\nmetadata:\n  name: r\n  namespace: app\nrules:\n  - apiGroups: ['']\n    resources: ['pods/attach']\n    verbs: ['create']\n"
        self.assertIn("KRBM004", _rids(y))

    def test_13_krbm004_pods_portforward(self):
        y = "kind: Role\nmetadata:\n  name: r\n  namespace: app\nrules:\n  - apiGroups: ['']\n    resources: ['pods/portforward']\n    verbs: ['create']\n"
        self.assertIn("KRBM004", _rids(y))

    def test_14_krbm005_bind_verb(self):
        y = "kind: ClusterRole\nmetadata:\n  name: r\nrules:\n  - apiGroups: ['rbac.authorization.k8s.io']\n    resources: ['roles']\n    verbs: ['bind']\n"
        self.assertIn("KRBM005", _rids(y))

    def test_15_krbm005_escalate_verb(self):
        y = "kind: ClusterRole\nmetadata:\n  name: r\nrules:\n  - apiGroups: ['rbac.authorization.k8s.io']\n    resources: ['clusterroles']\n    verbs: ['escalate']\n"
        self.assertIn("KRBM005", _rids(y))

    def test_16_krbm005_impersonate_verb(self):
        y = "kind: ClusterRole\nmetadata:\n  name: r\nrules:\n  - apiGroups: ['']\n    resources: ['users']\n    verbs: ['impersonate']\n"
        self.assertIn("KRBM005", _rids(y))

    def test_17_krbm006_system_anonymous(self):
        y = "kind: ClusterRoleBinding\nmetadata:\n  name: b\nroleRef:\n  kind: ClusterRole\n  name: view\nsubjects:\n  - kind: User\n    name: system:anonymous\n"
        self.assertIn("KRBM006", _rids(y))

    def test_18_krbm006_system_unauthenticated(self):
        y = "kind: ClusterRoleBinding\nmetadata:\n  name: b\nroleRef:\n  kind: ClusterRole\n  name: view\nsubjects:\n  - kind: Group\n    name: system:unauthenticated\n"
        self.assertIn("KRBM006", _rids(y))

    def test_19_krbm006_system_authenticated(self):
        y = "kind: ClusterRoleBinding\nmetadata:\n  name: b\nroleRef:\n  kind: ClusterRole\n  name: view\nsubjects:\n  - kind: Group\n    name: system:authenticated\n"
        self.assertIn("KRBM006", _rids(y))

    def test_20_krbm007_pods_create(self):
        y = "kind: Role\nmetadata:\n  name: r\n  namespace: app\nrules:\n  - apiGroups: ['']\n    resources: ['pods']\n    verbs: ['create']\n"
        self.assertIn("KRBM007", _rids(y))

    def test_21_krbm007_deployments_patch(self):
        y = "kind: Role\nmetadata:\n  name: r\n  namespace: app\nrules:\n  - apiGroups: ['apps']\n    resources: ['deployments']\n    verbs: ['patch']\n"
        self.assertIn("KRBM007", _rids(y))

    def test_22_krbm007_serviceaccounts_token_create(self):
        y = "kind: Role\nmetadata:\n  name: r\n  namespace: app\nrules:\n  - apiGroups: ['']\n    resources: ['serviceaccounts/token']\n    verbs: ['create']\n"
        self.assertIn("KRBM007", _rids(y))

    def test_23_krbm008_default_sa_binding(self):
        y = "kind: RoleBinding\nmetadata:\n  name: b\n  namespace: app\nroleRef:\n  kind: Role\n  name: r\nsubjects:\n  - kind: ServiceAccount\n    name: default\n    namespace: app\n"
        self.assertIn("KRBM008", _rids(y))

    def test_24_krbm008_sa_missing_automount_false(self):
        y = "kind: ServiceAccount\nmetadata:\n  name: app-sa\n  namespace: app\n"
        self.assertIn("KRBM008", _rids(y))

    def test_25_krbm008_sa_automount_false_passes(self):
        y = "kind: ServiceAccount\nmetadata:\n  name: app-sa\n  namespace: app\nautomountServiceAccountToken: false\n"
        self.assertEqual(_rids(y), set())

    def test_26_json_list_input_supported(self):
        js = json.dumps({
            "kind": "List",
            "items": [{
                "kind": "ClusterRole",
                "metadata": {"name": "j1"},
                "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}],
            }],
        })
        self.assertIn("KRBM003", _rids(js))

    def test_27_block_style_yaml_lists_supported(self):
        y = "kind: Role\nmetadata:\n  name: blk\n  namespace: a\nrules:\n  - apiGroups:\n      - ''\n    resources:\n      - pods/exec\n    verbs:\n      - create\n"
        self.assertIn("KRBM004", _rids(y))

    def test_28_cli_list_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = km.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("KRBM001", buf.getvalue())
        self.assertIn("KRBM008", buf.getvalue())

    def test_29_cli_demo_text_and_strict_exit_2(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = km.main(["--demo", "--strict"])
        self.assertEqual(rc, 2)
        self.assertIn("LS-63", buf.getvalue())

    def test_30_cli_demo_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = km.main(["--demo", "--format", "json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["product"], "Product36")
        self.assertGreaterEqual(len(data["findings"]), 6)

    def test_31_cli_demo_markdown(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = km.main(["--demo", "--format", "markdown"])
        self.assertEqual(rc, 0)
        self.assertIn("# KubeRBAC Mini Audit Report", buf.getvalue())

    def test_32_cli_clean_file_strict_returns_0(self):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_hardened_rbac.yaml")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = km.main([p, "--strict"])
        self.assertEqual(rc, 0)
        self.assertIn("PASS:", buf.getvalue())

    def test_33_cli_non_rbac_doc_clean(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "cm.yaml")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = km.main([p, "--strict"])
            self.assertEqual(rc, 0)

    def test_34_markdown_clean_pass_banner(self):
        res = km.scan_yaml_text("kind: ServiceAccount\nmetadata:\n  name: s\nautomountServiceAccountToken: false\n")
        self.assertIn("> **PASS**", km.render_markdown(res))


if __name__ == "__main__":
    unittest.main()
