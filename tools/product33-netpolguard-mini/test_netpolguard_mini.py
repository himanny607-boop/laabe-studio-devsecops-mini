"""NetPolGuard Mini (Gumroad Product #33) 自动化单元测试套件（30 项核心测试）。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import netpolguard_mini as mini

ROOT = Path(__file__).resolve().parent


def _scan(yml: str) -> dict:
    return mini.scan_yaml_texts([("inline.yaml", yml)])


def _rids(rep: dict) -> set[str]:
    return {f["rule_id"] for f in rep["findings"]}


class TestNetPolGuardMini(unittest.TestCase):
    """覆盖 YAML 解析器、全部 8 条核心规则（NPM001–NPM008）、多格式输出与 CLI 集成。"""

    def test_01_parse_multi_doc_yaml(self) -> None:
        docs = mini.parse_yaml_docs("---\nkind: NetworkPolicy\nmetadata:\n  name: a\n---\nkind: NetworkPolicy\nmetadata:\n  name: b\n")
        self.assertEqual(len(docs), 2)

    def test_02_parse_flow_empty_dict_and_list(self) -> None:
        docs = mini.parse_yaml_docs("spec:\n  podSelector: {}\n  policyTypes: [Ingress, Egress]\n")
        self.assertEqual(docs[0][1]["spec"]["podSelector"], {})
        self.assertEqual(docs[0][1]["spec"]["policyTypes"], ["Ingress", "Egress"])

    def test_03_parse_and_vs_or_sequence_items(self) -> None:
        docs = mini.parse_yaml_docs("from:\n  - namespaceSelector: {}\n    podSelector: {}\n")
        self.assertEqual(len(docs[0][1]["from"]), 1)
        docs_or = mini.parse_yaml_docs("from:\n  - namespaceSelector: {}\n  - podSelector: {}\n")
        self.assertEqual(len(docs_or[0][1]["from"]), 2)

    def test_04_strip_comments_preserves_quoted_hash(self) -> None:
        docs = mini.parse_yaml_docs('name: "val#1" # trailing\n')
        self.assertEqual(docs[0][1]["name"], "val#1")

    def test_05_npm001_missing_default_deny(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-api
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web
      ports:
        - protocol: TCP
          port: 8080
"""
        self.assertIn("NPM001", _rids(_scan(yml)))

    def test_06_npm001_satisfied_by_default_deny_all(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-all
  namespace: prod
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
"""
        self.assertNotIn("NPM001", _rids(_scan(yml)))

    def test_07_npm002_wildcard_ingress_empty_rule(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Ingress]
  ingress:
    - {}
"""
        self.assertIn("NPM002", _rids(_scan(yml)))

    def test_08_npm002_wildcard_from_empty_peer(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-peer
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Ingress]
  ingress:
    - from:
        - {}
      ports:
        - protocol: TCP
          port: 8080
"""
        self.assertIn("NPM002", _rids(_scan(yml)))

    def test_09_npm002_omitted_to_egress_wildcard(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-egress
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Egress]
  egress:
    - ports:
        - protocol: TCP
          port: 443
"""
        self.assertIn("NPM002", _rids(_scan(yml)))

    def test_10_npm003_and_vs_or_trap_detected(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: or-trap
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: db
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              env: prod
        - podSelector:
            matchLabels:
              app: api
      ports:
        - protocol: TCP
          port: 5432
"""
        self.assertIn("NPM003", _rids(_scan(yml)))

    def test_11_npm003_proper_and_selector_no_false_positive(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: and-safe
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: db
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              env: prod
          podSelector:
            matchLabels:
              app: api
      ports:
        - protocol: TCP
          port: 5432
"""
        self.assertNotIn("NPM003", _rids(_scan(yml)))

    def test_12_npm004_coredns_deadlock_detected(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-egress
  namespace: prod
spec:
  podSelector: {}
  policyTypes: [Egress]
"""
        self.assertIn("NPM004", _rids(_scan(yml)))

    def test_13_npm004_coredns_allowed_clears_finding(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-egress
  namespace: prod
spec:
  podSelector: {}
  policyTypes: [Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: prod
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
"""
        self.assertNotIn("NPM004", _rids(_scan(yml)))

    def test_14_npm005_public_zero_cidr_missing_rfc1918_except(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: pub
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32
      ports:
        - protocol: TCP
          port: 443
"""
        rids = _rids(_scan(yml))
        self.assertIn("NPM005", rids)
        self.assertNotIn("NPM006", rids)

    def test_15_npm006_imds_not_blocked_in_egress(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: imds
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 10.0.0.0/8
              - 172.16.0.0/12
              - 192.168.0.0/16
      ports:
        - protocol: TCP
          port: 443
"""
        rids = _rids(_scan(yml))
        self.assertNotIn("NPM005", rids)
        self.assertIn("NPM006", rids)

    def test_16_npm006_imds_blocked_via_link_local_subnet(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: safe-egress
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 10.0.0.0/8
              - 172.16.0.0/12
              - 192.168.0.0/16
              - 169.254.0.0/16
      ports:
        - protocol: TCP
          port: 443
"""
        rids = _rids(_scan(yml))
        self.assertNotIn("NPM005", rids)
        self.assertNotIn("NPM006", rids)

    def test_17_npm007_high_risk_ports_exposed_broadly(self) -> None:
        for port in (22, 2375, 5432, 6379):
            yml = f"""
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: hr-{port}
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: svc
  policyTypes: [Ingress]
  ingress:
    - from:
        - ipBlock:
            cidr: 0.0.0.0/0
      ports:
        - protocol: TCP
          port: {port}
"""
            self.assertIn("NPM007", _rids(_scan(yml)))

    def test_18_npm007_scoped_pod_selector_database_passes(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: db-ok
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: pg
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: api
      ports:
        - protocol: TCP
          port: 5432
"""
        self.assertNotIn("NPM007", _rids(_scan(yml)))

    def test_19_npm008_missing_policy_types(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: no-pt
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web
      ports:
        - protocol: TCP
          port: 8080
"""
        self.assertIn("NPM008", _rids(_scan(yml)))

    def test_20_npm008_omitted_ports_on_allow_rule(self) -> None:
        yml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: no-ports
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web
"""
        self.assertIn("NPM008", _rids(_scan(yml)))

    def test_21_sample_insecure_fixture_triggers_all_8_rules(self) -> None:
        content = (ROOT / "sample_insecure_netpol.yaml").read_text(encoding="utf-8")
        rep = mini.scan_yaml_texts([("sample_insecure_netpol.yaml", content)])
        rids = _rids(rep)
        for i in range(1, 9):
            self.assertIn(f"NPM00{i}", rids, f"Missing NPM00{i} in insecure sample")

    def test_22_sample_hardened_fixture_scores_100_grade_a(self) -> None:
        content = (ROOT / "sample_hardened_netpol.yaml").read_text(encoding="utf-8")
        rep = mini.scan_yaml_texts([("sample_hardened_netpol.yaml", content)])
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["grade"], "A")
        self.assertEqual(rep["findings"], [])

    def test_23_non_netpol_resources_ignored_cleanly(self) -> None:
        yml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n"
        rep = _scan(yml)
        self.assertEqual(rep["network_policies"], 0)
        self.assertEqual(rep["score"], 100.0)

    def test_24_render_text_includes_upgrade_cta(self) -> None:
        rep = _scan("")
        txt = mini.render_report(rep, "text")
        self.assertIn("NetPolGuard Pro (LS-53, $89)", txt)
        self.assertIn("LS-54", txt)
        self.assertIn("LS-34", txt)

    def test_25_render_json_valid(self) -> None:
        content = (ROOT / "sample_insecure_netpol.yaml").read_text(encoding="utf-8")
        rep = mini.scan_yaml_texts([("sample_insecure_netpol.yaml", content)])
        parsed = json.loads(mini.render_report(rep, "json"))
        self.assertEqual(parsed["tool"], "NetPolGuard Mini")
        self.assertGreaterEqual(len(parsed["findings"]), 8)

    def test_26_render_markdown_table(self) -> None:
        content = (ROOT / "sample_insecure_netpol.yaml").read_text(encoding="utf-8")
        rep = mini.scan_yaml_texts([("sample_insecure_netpol.yaml", content)])
        md = mini.render_report(rep, "markdown")
        self.assertIn("# NetPolGuard Mini Report", md)
        self.assertIn("| # | Severity | Rule |", md)

    def test_27_cli_hardened_strict_exits_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_netpol.yaml"), "--strict"])
        self.assertEqual(rc, 0)

    def test_28_cli_insecure_exits_1(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_insecure_netpol.yaml")])
        self.assertEqual(rc, 1)

    def test_29_cli_output_file_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.json"
            rc = mini.main([str(ROOT / "sample_hardened_netpol.yaml"), "-f", "json", "-o", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["score"], 100.0)

    def test_30_cli_missing_path_exits_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = mini.main(["/nonexistent/netpol.yaml"])
        self.assertEqual(rc, 2)
        self.assertIn("ERROR:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
