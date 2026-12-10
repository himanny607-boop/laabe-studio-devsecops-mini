"""Product 51 KafkaSecurity Mini 自动化单元测试套件（54 条全覆盖）。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import kafka_security_mini as mini


HARDENED_PROPS = """
listeners=SASL_SSL://10.0.0.10:9093
security.inter.broker.protocol=SASL_SSL
ssl.client.auth=required
sasl.enabled.mechanisms=SCRAM-SHA-512
authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer
allow.everyone.if.no.acl.found=false
auto.create.topics.enable=false
unclean.leader.election.enable=false
min.insync.replicas=2
default.replication.factor=3
"""


def _scan_props(overrides: dict[str, str], drop: set[str] | None = None):
    drop = drop or set()
    lines = []
    seen = set()
    for raw in HARDENED_PROPS.strip().splitlines():
        k, v = raw.split("=", 1)
        if k in drop:
            continue
        if k in overrides:
            lines.append(f"{k}={overrides[k]}")
            seen.add(k)
        else:
            lines.append(raw)
    for k, v in overrides.items():
        if k not in seen:
            lines.append(f"{k}={v}")
    return mini.scan_properties_text("\n".join(lines), "server.properties")


class TestMiniRulesAndCatalog(unittest.TestCase):
    def test_01_rule_count_is_8(self):
        self.assertEqual(len(mini.RULES), 8)

    def test_02_rule_ids_contiguous(self):
        self.assertEqual([r.rule_id for r in mini.RULES], [f"KFKM{i:03d}" for i in range(1, 9)])

    def test_03_rule_to_dict(self):
        d = mini.RULES[0].to_dict()
        self.assertEqual(d["rule_id"], "KFKM001")
        self.assertIn("remediation", d)

    def test_04_hardened_props_zero_findings(self):
        self.assertEqual(_scan_props({}), [])

    def test_05_kfkm001_plaintext_listener(self):
        ids = {f.rule_id for f in _scan_props({"listeners": "PLAINTEXT://0.0.0.0:9092"})}
        self.assertIn("KFKM001", ids)

    def test_06_kfkm001_sasl_plaintext_listener(self):
        ids = {f.rule_id for f in _scan_props({"listeners": "SASL_PLAINTEXT://0.0.0.0:9092"})}
        self.assertIn("KFKM001", ids)

    def test_07_kfkm001_advertised_plaintext(self):
        ids = {f.rule_id for f in _scan_props({"advertised.listeners": "PLAINTEXT://kafka:9092"})}
        self.assertIn("KFKM001", ids)

    def test_08_kfkm001_protocol_map_plaintext(self):
        ids = {f.rule_id for f in _scan_props({"listener.security.protocol.map": "INTERNAL:PLAINTEXT"})}
        self.assertIn("KFKM001", ids)

    def test_09_kfkm002_allow_everyone_true(self):
        ids = {f.rule_id for f in _scan_props({"allow.everyone.if.no.acl.found": "true"})}
        self.assertEqual(ids, {"KFKM002"})

    def test_10_kfkm002_allow_everyone_false_passes(self):
        self.assertEqual(_scan_props({"allow.everyone.if.no.acl.found": "false"}), [])

    def test_11_kfkm003_missing_authorizer(self):
        ids = {f.rule_id for f in _scan_props({}, drop={"authorizer.class.name"})}
        self.assertEqual(ids, {"KFKM003"})

    def test_12_kfkm003_empty_authorizer(self):
        ids = {f.rule_id for f in _scan_props({"authorizer.class.name": ""})}
        self.assertEqual(ids, {"KFKM003"})

    def test_13_kfkm004_inter_broker_plaintext(self):
        ids = {f.rule_id for f in _scan_props({"security.inter.broker.protocol": "PLAINTEXT"})}
        self.assertEqual(ids, {"KFKM004"})

    def test_14_kfkm004_inter_broker_sasl_plaintext(self):
        ids = {f.rule_id for f in _scan_props({"security.inter.broker.protocol": "SASL_PLAINTEXT"})}
        self.assertEqual(ids, {"KFKM004"})

    def test_15_kfkm004_inter_broker_ssl_passes(self):
        self.assertEqual(_scan_props({"security.inter.broker.protocol": "SSL"}), [])

    def test_16_kfkm005_missing_mtls_and_sasl(self):
        ids = {f.rule_id for f in _scan_props({"listeners": "SSL://10.0.0.1:9093", "ssl.client.auth": "none"}, drop={"sasl.enabled.mechanisms"})}
        self.assertEqual(ids, {"KFKM005"})

    def test_17_kfkm005_mtls_required_passes(self):
        ids = {f.rule_id for f in _scan_props({"listeners": "SSL://10.0.0.1:9093", "ssl.client.auth": "required"}, drop={"sasl.enabled.mechanisms"})}
        self.assertEqual(ids, set())

    def test_18_kfkm005_sasl_ssl_passes(self):
        ids = {f.rule_id for f in _scan_props({"ssl.client.auth": "none"})}
        self.assertEqual(ids, set())

    def test_19_kfkm006_auto_create_topics_true(self):
        ids = {f.rule_id for f in _scan_props({"auto.create.topics.enable": "true"})}
        self.assertEqual(ids, {"KFKM006"})

    def test_20_kfkm006_auto_create_topics_false(self):
        self.assertEqual(_scan_props({"auto.create.topics.enable": "false"}), [])

    def test_21_kfkm007_unclean_leader_election_true(self):
        ids = {f.rule_id for f in _scan_props({"unclean.leader.election.enable": "true"})}
        self.assertEqual(ids, {"KFKM007"})

    def test_22_kfkm007_unclean_leader_election_false(self):
        self.assertEqual(_scan_props({"unclean.leader.election.enable": "false"}), [])

    def test_23_kfkm008_min_insync_replicas_1(self):
        ids = {f.rule_id for f in _scan_props({"min.insync.replicas": "1"})}
        self.assertEqual(ids, {"KFKM008"})

    def test_24_kfkm008_default_replication_factor_2(self):
        ids = {f.rule_id for f in _scan_props({"default.replication.factor": "2"})}
        self.assertEqual(ids, {"KFKM008"})

    def test_25_kfkm008_invalid_int_ignored_safely(self):
        self.assertEqual(_scan_props({"min.insync.replicas": "abc"}), [])

    def test_26_comments_and_blank_lines_ignored(self):
        txt = "# listeners=PLAINTEXT://0.0.0.0:9092\n! allow.everyone.if.no.acl.found=true\n" + HARDENED_PROPS
        self.assertEqual(mini.scan_properties_text(txt, "c.properties"), [])


class TestStrimziYamlScanning(unittest.TestCase):
    def test_27_strimzi_plaintext_listener_detected(self):
        yml = """
apiVersion: kafka.strimzi.io/v1beta2
kind: Kafka
spec:
  kafka:
    listeners:
      - name: plain
        port: 9092
        tls: false
    authorization:
      type: simple
"""
        ids = {f.rule_id for f in mini.scan_strimzi_yaml_text(yml, "k.yaml")}
        self.assertEqual(ids, {"KFKM001", "KFKM005"})

    def test_28_strimzi_missing_authorization_detected(self):
        yml = """
apiVersion: kafka.strimzi.io/v1beta2
kind: Kafka
spec:
  kafka:
    listeners:
      - name: tls
        port: 9093
        tls: true
        authentication:
          type: tls
"""
        ids = {f.rule_id for f in mini.scan_strimzi_yaml_text(yml, "k.yaml")}
        self.assertEqual(ids, {"KFKM003"})

    def test_29_strimzi_hardened_passes(self):
        yml = """
apiVersion: kafka.strimzi.io/v1beta2
kind: Kafka
spec:
  kafka:
    listeners:
      - name: tls
        port: 9093
        tls: true
        authentication:
          type: scram-sha-512
    authorization:
      type: simple
    config:
      allow.everyone.if.no.acl.found: false
      auto.create.topics.enable: false
      unclean.leader.election.enable: false
      min.insync.replicas: 2
      default.replication.factor: 3
"""
        self.assertEqual(mini.scan_strimzi_yaml_text(yml, "k.yaml"), [])

    def test_30_strimzi_config_allow_everyone_true(self):
        yml = """
apiVersion: kafka.strimzi.io/v1beta2
kind: Kafka
spec:
  kafka:
    listeners:
      - name: tls
        tls: true
        authentication:
          type: tls
    authorization:
      type: simple
    config:
      allow.everyone.if.no.acl.found: true
"""
        ids = {f.rule_id for f in mini.scan_strimzi_yaml_text(yml, "k.yaml")}
        self.assertEqual(ids, {"KFKM002"})

    def test_31_strimzi_config_auto_create_and_unclean(self):
        yml = """
apiVersion: kafka.strimzi.io/v1beta2
kind: Kafka
spec:
  kafka:
    listeners:
      - name: tls
        tls: true
        authentication:
          type: tls
    authorization:
      type: simple
    config:
      auto.create.topics.enable: true
      unclean.leader.election.enable: true
"""
        ids = {f.rule_id for f in mini.scan_strimzi_yaml_text(yml, "k.yaml")}
        self.assertEqual(ids, {"KFKM006", "KFKM007"})

    def test_32_strimzi_config_low_rf(self):
        yml = """
apiVersion: kafka.strimzi.io/v1beta2
kind: Kafka
spec:
  kafka:
    listeners:
      - name: tls
        tls: true
        authentication:
          type: tls
    authorization:
      type: simple
    config:
      default.replication.factor: 1
"""
        ids = {f.rule_id for f in mini.scan_strimzi_yaml_text(yml, "k.yaml")}
        self.assertEqual(ids, {"KFKM008"})

    def test_33_non_kafka_yaml_ignored(self):
        yml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n"
        self.assertEqual(mini.scan_strimzi_yaml_text(yml, "cm.yaml"), [])

    def test_34_strimzi_nested_network_policy_does_not_create_fake_listener(self):
        yml = """
apiVersion: kafka.strimzi.io/v1beta2
kind: Kafka
spec:
  kafka:
    listeners:
      - name: tls
        port: 9093
        tls: true
        authentication:
          type: tls
        networkPolicyPeers:
          - namespaceSelector:
              matchLabels:
                tier: prod
    authorization:
      type: simple
"""
        self.assertEqual(mini.scan_strimzi_yaml_text(yml, "np.yaml"), [])


class TestSamplesReportersAndCLI(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parent

    def test_35_sample_vulnerable_server_triggers_all_8_rules(self):
        rep = mini.scan_paths([self.root / "sample_vulnerable_server.properties"])
        self.assertEqual(rep["status"], "FAIL")
        self.assertEqual({f["rule_id"] for f in rep["findings"]}, {f"KFKM{i:03d}" for i in range(1, 9)})

    def test_36_sample_hardened_server_passes(self):
        rep = mini.scan_paths([self.root / "sample_hardened_server.properties"])
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["grade"], "A+")

    def test_37_sample_vulnerable_strimzi_fails(self):
        rep = mini.scan_paths([self.root / "sample_vulnerable_strimzi.yaml"])
        self.assertEqual(rep["status"], "FAIL")
        self.assertEqual(len(rep["findings"]), 7)

    def test_38_sample_hardened_strimzi_passes(self):
        rep = mini.scan_paths([self.root / "sample_hardened_strimzi.yaml"])
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["findings"], [])

    def test_39_directory_scan_finds_all_4_samples(self):
        rep = mini.scan_paths([self.root])
        self.assertEqual(rep["files_scanned"], 4)

    def test_40_upgrade_paths_include_ls106_and_ls100(self):
        rep = mini.scan_paths([self.root / "sample_hardened_server.properties"])
        self.assertIn("LS-106", rep["upgrade_paths"]["pro_single_tool"])
        self.assertIn("LS-100", rep["upgrade_paths"]["enterprise_200_seat"])
        self.assertIn("$699", rep["upgrade_paths"]["enterprise_200_seat"])

    def test_41_render_text_vulnerable(self):
        rep = mini.scan_paths([self.root / "sample_vulnerable_server.properties"])
        txt = mini.render_text(rep)
        self.assertIn("KafkaSecurity Mini (Product51)", txt)
        self.assertIn("KFKM001", txt)
        self.assertIn("LS-106", txt)
        self.assertIn("LS-100", txt)

    def test_42_render_text_pass(self):
        rep = mini.scan_paths([self.root / "sample_hardened_server.properties"])
        self.assertIn("PASS — Zero core Kafka/Strimzi", mini.render_text(rep))

    def test_43_render_markdown_vulnerable(self):
        rep = mini.scan_paths([self.root / "sample_vulnerable_server.properties"])
        md = mini.render_markdown(rep)
        self.assertIn("| # | Severity | Rule |", md)
        self.assertIn("`KFKM002`", md)
        self.assertIn("LS-106", md)
        self.assertIn("LS-100", md)

    def test_44_render_markdown_pass(self):
        rep = mini.scan_paths([self.root / "sample_hardened_server.properties"])
        self.assertIn("All 8 core KafkaSecurity Mini checks passed", mini.render_markdown(rep))

    def test_45_cli_version(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--version"])
        self.assertEqual(rc, 0)
        self.assertIn("Product51", buf.getvalue())

    def test_46_cli_list_rules_text(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("KFKM001", buf.getvalue())
        self.assertIn("KFKM008", buf.getvalue())

    def test_47_cli_list_rules_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules", "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_48_cli_hardened_exit_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(self.root / "sample_hardened_server.properties")])
        self.assertEqual(rc, 0)

    def test_49_cli_vulnerable_exit_1(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(self.root / "sample_vulnerable_server.properties")])
        self.assertEqual(rc, 1)

    def test_50_cli_json_format_stdout(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(self.root / "sample_hardened_strimzi.yaml"), "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "PASS")

    def test_51_cli_markdown_format_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.md"
            rc = mini.main([str(self.root / "sample_vulnerable_strimzi.yaml"), "--format", "markdown", "--output", str(out)])
            self.assertEqual(rc, 1)
            self.assertIn("KFKM001", out.read_text(encoding="utf-8"))

    def test_52_cli_fail_on_critical_allows_high_only(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "high_only.properties"
            p.write_text(HARDENED_PROPS + "\nauto.create.topics.enable=true\n", encoding="utf-8")
            buf1 = io.StringIO()
            with redirect_stdout(buf1):
                rc1 = mini.main([str(p), "--fail-on", "CRITICAL"])
            self.assertEqual(rc1, 0)
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = mini.main([str(p), "--fail-on", "HIGH"])
            self.assertEqual(rc2, 1)

    def test_53_score_floor_zero_grade_f(self):
        rep = mini.scan_paths([self.root / "sample_vulnerable_server.properties"])
        self.assertEqual(rep["score"], 0.0)
        self.assertEqual(rep["grade"], "F")

    def test_54_deterministic_finding_order(self):
        r1 = mini.scan_paths([self.root / "sample_vulnerable_server.properties"])
        r2 = mini.scan_paths([self.root / "sample_vulnerable_server.properties"])
        self.assertEqual(r1["findings"], r2["findings"])


if __name__ == "__main__":
    unittest.main()
