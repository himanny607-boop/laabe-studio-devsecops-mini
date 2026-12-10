"""Offline unit test suite for K8sAdmission Mini (Product43) — 44 unit tests."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import k8s_admission_mini as kam

ROOT = Path(__file__).resolve().parent


def _safe_wh() -> dict:
    return {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingWebhookConfiguration",
        "metadata": {
            "name": "safe-wh",
            "annotations": {"cert-manager.io/inject-ca-from": "sec/cert"},
        },
        "webhooks": [
            {
                "name": "safe.example.com",
                "failurePolicy": "Fail",
                "namespaceSelector": {
                    "matchExpressions": [
                        {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["kube-system"]}
                    ]
                },
                "clientConfig": {"service": {"name": "s", "namespace": "sec", "port": 443}},
                "rules": [{"apiGroups": [""], "operations": ["CREATE"], "resources": ["pods"]}],
            }
        ],
    }


def _safe_kyverno() -> dict:
    return {
        "apiVersion": "kyverno.io/v1",
        "kind": "ClusterPolicy",
        "metadata": {"name": "safe-pol"},
        "spec": {
            "validationFailureAction": "Enforce",
            "failurePolicy": "Fail",
            "rules": [
                {
                    "name": "r1",
                    "exclude": {"any": [{"resources": {"namespaces": ["kube-system"]}}]},
                    "verifyImages": [{"imageReferences": ["ghcr.io/acme/*"], "verifyDigest": True, "mutateDigest": True}],
                    "validate": {"message": "ok", "pattern": {"spec": {"hostNetwork": False}}},
                }
            ],
        },
    }


def _rids(findings) -> set[str]:
    return {f.rule_id for f in findings}


class TestK8sAdmissionMini(unittest.TestCase):
    def test_01_rule_count_is_8(self):
        self.assertEqual(len(kam.RULES), 8)

    def test_02_rule_ids_sequential(self):
        self.assertEqual(sorted(kam.RULES.keys()), [f"KADM00{i}" for i in range(1, 9)])

    def test_03_version_and_sku(self):
        self.assertEqual(kam.__sku__, "Product43")
        self.assertEqual(kam.__version__, "1.0.0")

    def test_04_yaml_parser_simple_dict(self):
        self.assertEqual(kam.parse_yaml_document("a: 1\nb: true\nc: ok\n"), {"a": 1, "b": True, "c": "ok"})

    def test_05_yaml_parser_inline_list_and_dict(self):
        obj = kam.parse_yaml_document('x: ["a", "b"]\ny: {k: v}\n')
        self.assertEqual(obj["x"], ["a", "b"])
        self.assertEqual(obj["y"], {"k": "v"})

    def test_06_yaml_parser_list_of_dicts(self):
        obj = kam.parse_yaml_document("items:\n  - name: a\n    flag: false\n  - name: b\n    flag: true\n")
        self.assertEqual(len(obj["items"]), 2)
        self.assertTrue(obj["items"][1]["flag"])

    def test_07_yaml_parser_comments_stripped(self):
        obj = kam.parse_yaml_document("# c\nkind: ClusterPolicy # inline\n")
        self.assertEqual(obj["kind"], "ClusterPolicy")

    def test_08_split_multi_yaml_docs(self):
        docs = kam.split_yaml_docs("kind: A\n---\nkind: B\n")
        self.assertEqual(len(docs), 2)

    def test_09_safe_webhook_zero_findings(self):
        self.assertEqual(kam.scan_documents([("m.yaml", 1, _safe_wh())]), [])

    def test_10_kadm001_failure_policy_ignore(self):
        wh = _safe_wh()
        wh["webhooks"][0]["failurePolicy"] = "Ignore"
        self.assertIn("KADM001", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_11_kadm001_failure_policy_fail_ok(self):
        wh = _safe_wh()
        self.assertNotIn("KADM001", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_12_kadm002_missing_kube_system_exclusion(self):
        wh = _safe_wh()
        del wh["webhooks"][0]["namespaceSelector"]
        self.assertIn("KADM002", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_13_kadm002_match_labels_passes(self):
        wh = _safe_wh()
        wh["webhooks"][0]["namespaceSelector"] = {"matchLabels": {"guarded": "true"}}
        self.assertNotIn("KADM002", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_14_kadm003_http_url_triggers(self):
        wh = _safe_wh()
        wh["webhooks"][0]["clientConfig"] = {"url": "http://wh.sec.svc/v", "caBundle": "QUJD"}
        self.assertIn("KADM003", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_15_kadm003_https_url_passes(self):
        wh = _safe_wh()
        wh["webhooks"][0]["clientConfig"] = {"url": "https://wh.sec.svc/v", "caBundle": "QUJD"}
        self.assertNotIn("KADM003", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_16_kadm004_missing_cabundle_and_annotation(self):
        wh = _safe_wh()
        wh["metadata"]["annotations"] = {}
        self.assertIn("KADM004", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_17_kadm004_inline_cabundle_passes(self):
        wh = _safe_wh()
        wh["metadata"]["annotations"] = {}
        wh["webhooks"][0]["clientConfig"]["caBundle"] = "QUJD"
        self.assertNotIn("KADM004", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_18_kadm005_wildcard_resources(self):
        wh = _safe_wh()
        wh["webhooks"][0]["rules"][0]["resources"] = ["*"]
        self.assertIn("KADM005", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_19_kadm005_wildcard_operations(self):
        wh = _safe_wh()
        wh["webhooks"][0]["rules"][0]["operations"] = ["*"]
        self.assertIn("KADM005", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_20_kadm005_wildcard_apigroups(self):
        wh = _safe_wh()
        wh["webhooks"][0]["rules"][0]["apiGroups"] = ["*"]
        self.assertIn("KADM005", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_21_mutating_webhook_also_audited(self):
        wh = _safe_wh()
        wh["kind"] = "MutatingWebhookConfiguration"
        wh["webhooks"][0]["failurePolicy"] = "Ignore"
        self.assertIn("KADM001", _rids(kam.scan_documents([("m.yaml", 1, wh)])))

    def test_22_safe_kyverno_zero_findings(self):
        self.assertEqual(kam.scan_documents([("k.yaml", 1, _safe_kyverno())]), [])

    def test_23_kadm006_audit_mode_triggers(self):
        pol = _safe_kyverno()
        pol["spec"]["validationFailureAction"] = "Audit"
        self.assertIn("KADM006", _rids(kam.scan_documents([("k.yaml", 1, pol)])))

    def test_24_kadm006_missing_action_triggers(self):
        pol = _safe_kyverno()
        del pol["spec"]["validationFailureAction"]
        self.assertIn("KADM006", _rids(kam.scan_documents([("k.yaml", 1, pol)])))

    def test_25_kadm007_failure_policy_ignore_triggers(self):
        pol = _safe_kyverno()
        pol["spec"]["failurePolicy"] = "Ignore"
        self.assertIn("KADM007", _rids(kam.scan_documents([("k.yaml", 1, pol)])))

    def test_26_kadm008_exclude_system_authenticated(self):
        pol = _safe_kyverno()
        pol["spec"]["rules"][0]["exclude"] = {"any": [{"subjects": [{"name": "system:authenticated"}]}]}
        self.assertIn("KADM008", _rids(kam.scan_documents([("k.yaml", 1, pol)])))

    def test_27_kadm008_exclude_prod_namespace(self):
        pol = _safe_kyverno()
        pol["spec"]["rules"][0]["exclude"] = {"any": [{"resources": {"namespaces": ["prod"]}}]}
        self.assertIn("KADM008", _rids(kam.scan_documents([("k.yaml", 1, pol)])))

    def test_28_kadm008_exclude_wildcard_namespace(self):
        pol = _safe_kyverno()
        pol["spec"]["rules"][0]["exclude"] = {"resources": {"namespaces": ["*"]}}
        self.assertIn("KADM008", _rids(kam.scan_documents([("k.yaml", 1, pol)])))

    def test_29_kadm008_verify_digest_false(self):
        pol = _safe_kyverno()
        pol["spec"]["rules"][0]["verifyImages"][0]["verifyDigest"] = False
        self.assertIn("KADM008", _rids(kam.scan_documents([("k.yaml", 1, pol)])))

    def test_30_kadm008_mutate_digest_false(self):
        pol = _safe_kyverno()
        pol["spec"]["rules"][0]["verifyImages"][0]["mutateDigest"] = False
        self.assertIn("KADM008", _rids(kam.scan_documents([("k.yaml", 1, pol)])))

    def test_31_namespaced_kyverno_policy_audited(self):
        pol = _safe_kyverno()
        pol["kind"] = "Policy"
        pol["spec"]["validationFailureAction"] = "Audit"
        self.assertIn("KADM006", _rids(kam.scan_documents([("k.yaml", 1, pol)])))

    def test_32_sample_vulnerable_webhooks_triggers_kadm001_to_kadm005(self):
        _, docs = kam.load_manifests([str(ROOT / "sample_vulnerable_webhooks.yaml")])
        ids = _rids(kam.scan_documents(docs))
        self.assertEqual(ids, {"KADM001", "KADM002", "KADM003", "KADM004", "KADM005"})

    def test_33_sample_hardened_webhooks_zero_findings(self):
        _, docs = kam.load_manifests([str(ROOT / "sample_hardened_webhooks.yaml")])
        self.assertEqual(kam.scan_documents(docs), [])

    def test_34_sample_vulnerable_kyverno_triggers_kadm006_to_kadm008(self):
        _, docs = kam.load_manifests([str(ROOT / "sample_vulnerable_kyverno.yaml")])
        ids = _rids(kam.scan_documents(docs))
        self.assertEqual(ids, {"KADM006", "KADM007", "KADM008"})

    def test_35_sample_hardened_kyverno_zero_findings(self):
        _, docs = kam.load_manifests([str(ROOT / "sample_hardened_kyverno.yaml")])
        self.assertEqual(kam.scan_documents(docs), [])

    def test_36_all_8_rules_covered_across_vulnerable_samples(self):
        _, docs = kam.load_manifests([
            str(ROOT / "sample_vulnerable_webhooks.yaml"),
            str(ROOT / "sample_vulnerable_kyverno.yaml"),
        ])
        self.assertEqual(_rids(kam.scan_documents(docs)), set(kam.RULES.keys()))

    def test_37_json_manifest_loading(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "wh.json"
            wh = _safe_wh()
            wh["webhooks"][0]["failurePolicy"] = "Ignore"
            fp.write_text(json.dumps(wh), encoding="utf-8")
            _, docs = kam.load_manifests([str(fp)])
            self.assertIn("KADM001", _rids(kam.scan_documents(docs)))

    def test_38_render_json_contains_upgrade_info(self):
        out = kam.render_output(1, 1, [], "json")
        parsed = json.loads(out)
        self.assertEqual(parsed["sku"], "Product43")
        self.assertEqual(parsed["score"], 100)
        self.assertIn("LS-82", parsed["upgrade_pro"])

    def test_39_render_markdown_contains_ls82_and_ls72(self):
        _, docs = kam.load_manifests([str(ROOT / "sample_vulnerable_webhooks.yaml")])
        md = kam.render_output(1, len(docs), kam.scan_documents(docs), "markdown")
        self.assertIn("LS-82", md)
        self.assertIn("LS-72", md)
        self.assertIn("| Severity | Rule |", md)

    def test_40_render_text_contains_upgrade_lines(self):
        txt = kam.render_output(1, 1, [], "text")
        self.assertIn("K8sAdmission Mini (Product43)", txt)
        self.assertIn("LS-82", txt)
        self.assertIn("LS-72", txt)

    def test_41_cli_list_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = kam.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("KADM001", buf.getvalue())
        self.assertIn("KADM008", buf.getvalue())

    def test_42_cli_fail_on_vulnerable_returns_1(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = kam.main([str(ROOT / "sample_vulnerable_webhooks.yaml"), "--fail-on", "CRITICAL", "-f", "json"])
        self.assertEqual(rc, 1)

    def test_43_cli_fail_on_hardened_returns_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = kam.main([str(ROOT / "sample_hardened_webhooks.yaml"), "--fail-on", "HIGH"])
        self.assertEqual(rc, 0)

    def test_44_compute_score_perfect_and_penalized(self):
        self.assertEqual(kam.compute_score([]), (100, "A"))
        _, docs = kam.load_manifests([str(ROOT / "sample_vulnerable_webhooks.yaml")])
        sc, gr = kam.compute_score(kam.scan_documents(docs))
        self.assertLess(sc, 50)
        self.assertIn(gr, ("D", "F"))


if __name__ == "__main__":
    unittest.main()
