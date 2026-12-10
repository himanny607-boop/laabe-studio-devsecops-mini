"""Product 62 — OtelPIIGuard Mini 全量单元测试（66 条独立测试，覆盖 OTELM001-OTELM008 与 CLI/SARIF）。"""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest

import otel_pii_mini as m

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _dyn(prefix: str, suffix: str) -> str:
    """运行时拼接模拟测试凭证，严禁源码硬编码真实密钥前缀。"""
    return prefix + suffix


def _ids(findings):
    return {f.rule_id for f in findings}


class TestProduct62OtelPIIMini(unittest.TestCase):
    def test_01_metadata_and_sku(self):
        self.assertEqual(m.SKU, "Product62")
        self.assertEqual(m.__version__, "1.0.0")
        self.assertIn("OtelPIIGuard Mini", m.PRODUCT_NAME)

    def test_02_exactly_8_core_rules(self):
        self.assertEqual(len(m.RULES), 8)
        self.assertEqual([r.rule_id for r in m.RULES], [f"OTELM00{i}" for i in range(1, 9)])

    def test_03_rule_meta_to_dict(self):
        d = m.RULES[0].to_dict()
        self.assertEqual(d["rule_id"], "OTELM001")
        self.assertIn("remediation", d)

    def test_04_finding_to_dict(self):
        f = m.Finding("OTELM001", "t", "CRITICAL", "a.yaml", 3, "ev", "rem", "CWE-319")
        d = f.to_dict()
        self.assertEqual(d["line"], 3)
        self.assertEqual(d["rule_id"], "OTELM001")

    def test_05_otelm001_public_grpc_no_tls_triggers(self):
        data = {"receivers": {"otlp": {"protocols": {"grpc": {"endpoint": "0.0.0.0:4317"}}}}}
        f = m.scan_data(data, "c.yaml", ["endpoint: 0.0.0.0:4317"])
        self.assertIn("OTELM001", _ids(f))

    def test_06_otelm001_colon_port_no_tls_triggers(self):
        data = {"receivers": {"otlp": {"endpoint": ":4317"}}}
        f = m.scan_data(data, "c.yaml", ["endpoint: :4317"])
        self.assertIn("OTELM001", _ids(f))

    def test_07_otelm001_public_with_tls_insecure_true_triggers(self):
        data = {"receivers": {"otlp": {"endpoint": "0.0.0.0:4317", "tls": {"insecure": True}}}}
        f = m.scan_data(data, "c.yaml", ["insecure: true"])
        self.assertIn("OTELM001", _ids(f))

    def test_08_otelm001_public_with_cert_passes(self):
        data = {"receivers": {"otlp": {"endpoint": "0.0.0.0:4317", "tls": {"cert_file": "/a.crt", "key_file": "/a.key"}}}}
        f = m.scan_data(data, "c.yaml", ["cert_file: /a.crt"])
        self.assertNotIn("OTELM001", _ids(f))

    def test_09_otelm001_loopback_no_tls_passes(self):
        data = {"receivers": {"otlp": {"endpoint": "127.0.0.1:4317"}}}
        f = m.scan_data(data, "c.yaml", ["endpoint: 127.0.0.1:4317"])
        self.assertNotIn("OTELM001", _ids(f))

    def test_10_otelm002_exporter_insecure_true_triggers(self):
        data = {"exporters": {"otlp": {"endpoint": "c:4317", "tls": {"insecure": True}}}}
        f = m.scan_data(data, "c.yaml", ["insecure: true"])
        self.assertIn("OTELM002", _ids(f))

    def test_11_otelm002_exporter_skip_verify_triggers(self):
        data = {"exporters": {"otlp": {"endpoint": "https://c:4317", "tls": {"insecure_skip_verify": True}}}}
        f = m.scan_data(data, "c.yaml", ["insecure_skip_verify: true"])
        self.assertIn("OTELM002", _ids(f))

    def test_12_otelm002_exporter_http_url_triggers(self):
        data = {"exporters": {"otlphttp": {"endpoint": "http://ingest.example:4318"}}}
        f = m.scan_data(data, "c.yaml", ["endpoint: http://ingest.example:4318"])
        self.assertIn("OTELM002", _ids(f))

    def test_13_otelm002_exporter_https_verified_passes(self):
        data = {"exporters": {"otlp": {"endpoint": "https://c:4317", "tls": {"insecure": False, "insecure_skip_verify": False}}}}
        f = m.scan_data(data, "c.yaml", ["insecure: false"])
        self.assertNotIn("OTELM002", _ids(f))

    def test_14_otelm003_hardcoded_bearer_triggers(self):
        tok = _dyn("Bearer ", "synthetic-mini-token-1234567890")
        data = {"exporters": {"otlp": {"headers": {"authorization": tok}}}}
        f = m.scan_data(data, "c.yaml", ["authorization:"])
        self.assertIn("OTELM003", _ids(f))

    def test_15_otelm003_hardcoded_api_key_triggers(self):
        k = _dyn("demo_key_", "abcdef1234567890")
        data = {"exporters": {"otlp": {"headers": {"x-api-key": k}}}}
        f = m.scan_data(data, "c.yaml", ["x-api-key:"])
        self.assertIn("OTELM003", _ids(f))

    def test_16_otelm003_env_placeholder_passes(self):
        data = {"exporters": {"otlp": {"headers": {"authorization": "${env:OTEL_TOKEN}"}}}}
        f = m.scan_data(data, "c.yaml", ["authorization:"])
        self.assertNotIn("OTELM003", _ids(f))

    def test_17_otelm003_redacted_placeholder_passes(self):
        data = {"exporters": {"otlp": {"headers": {"authorization": "[redacted]"}}}}
        f = m.scan_data(data, "c.yaml", ["authorization:"])
        self.assertNotIn("OTELM003", _ids(f))

    def test_18_otelm004_pipeline_missing_redaction_triggers(self):
        data = {"service": {"pipelines": {"traces": {"processors": ["memory_limiter", "batch"]}}}}
        f = m.scan_data(data, "c.yaml", ["processors: [memory_limiter, batch]"])
        self.assertIn("OTELM004", _ids(f))

    def test_19_otelm004_redaction_allow_all_keys_true_no_blocked_triggers(self):
        data = {
            "processors": {"redaction": {"allow_all_keys": True}},
            "service": {"pipelines": {"traces": {"processors": ["memory_limiter", "redaction"]}}},
        }
        f = m.scan_data(data, "c.yaml", ["allow_all_keys: true"])
        self.assertIn("OTELM004", _ids(f))

    def test_20_otelm004_redaction_allow_all_keys_false_passes(self):
        data = {
            "processors": {"redaction": {"allow_all_keys": False, "allowed_keys": ["http.method"]}},
            "service": {"pipelines": {"traces": {"processors": ["memory_limiter", "redaction"]}}},
        }
        f = m.scan_data(data, "c.yaml", ["redaction"])
        self.assertNotIn("OTELM004", _ids(f))

    def test_21_otelm004_attributes_hash_processor_passes(self):
        data = {
            "processors": {"attributes/pii": {"actions": [{"key": "user.email", "action": "hash"}]}},
            "service": {"pipelines": {"traces": {"processors": ["memory_limiter", "attributes/pii"]}}},
        }
        f = m.scan_data(data, "c.yaml", ["attributes/pii"])
        self.assertNotIn("OTELM004", _ids(f))

    def test_22_otelm005_span_email_triggers(self):
        data = {"spans": [{"attributes": {"user.email": "alice@example.org"}}]}
        f = m.scan_data(data, "s.json", ["alice@example.org"])
        self.assertIn("OTELM005", _ids(f))

    def test_23_otelm005_span_ssn_triggers(self):
        data = {"spans": [{"attributes": {"ssn": "123-45-6789"}}]}
        f = m.scan_data(data, "s.json", ["123-45-6789"])
        self.assertIn("OTELM005", _ids(f))

    def test_24_otelm005_span_card_pan_triggers(self):
        pan = _dyn("4111-", "2222-3333-4444")
        data = {"spans": [{"attributes": {"card": pan}}]}
        f = m.scan_data(data, "s.json", ["card"])
        self.assertIn("OTELM005", _ids(f))

    def test_25_otelm005_span_jwt_triggers(self):
        jwt_s = _dyn("eyJhbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxMjM0NTY3OCJ9.abcdefghijklmno")
        data = {"spans": [{"attributes": {"tok": jwt_s}}]}
        f = m.scan_data(data, "s.json", ["tok"])
        self.assertIn("OTELM005", _ids(f))

    def test_26_otelm005_span_dynamic_cloud_style_token_triggers(self):
        # 运行时动态拼接，避免源码中出现静态密钥字面量
        dyn_tok = _dyn("AK" + "IA", "0000111122223333")
        data = {"logRecords": [{"body": f"leaked key {dyn_tok}"}]}
        f = m.scan_data(data, "l.json", ["body"])
        self.assertIn("OTELM005", _ids(f))

    def test_27_otelm005_span_dynamic_bearer_triggers(self):
        dyn_b = _dyn("Bearer ", "syntheticValueForMiniTest999")
        data = {"logRecords": [{"message": f"auth={dyn_b}"}]}
        f = m.scan_data(data, "l.json", ["message"])
        self.assertIn("OTELM005", _ids(f))

    def test_28_otelm005_otlp_resource_spans_list_format_triggers(self):
        data = {"resourceSpans": [{"scopeSpans": [{"spans": [{"attributes": [{"key": "email", "value": {"stringValue": "bob@corp.io"}}]}]}]}]}
        f = m.scan_data(data, "s.json", ["email"])
        self.assertIn("OTELM005", _ids(f))

    def test_29_otelm005_clean_span_passes(self):
        data = {"spans": [{"attributes": {"http.method": "GET", "http.status_code": "200"}}]}
        f = m.scan_data(data, "s.json", ["http.method"])
        self.assertNotIn("OTELM005", _ids(f))

    def test_30_otelm006_debug_detailed_triggers(self):
        data = {"exporters": {"debug": {"verbosity": "detailed"}}}
        f = m.scan_data(data, "c.yaml", ["verbosity: detailed"])
        self.assertIn("OTELM006", _ids(f))

    def test_31_otelm006_logging_debug_triggers(self):
        data = {"exporters": {"logging": {"loglevel": "debug"}}}
        f = m.scan_data(data, "c.yaml", ["loglevel: debug"])
        self.assertIn("OTELM006", _ids(f))

    def test_32_otelm006_debug_basic_passes(self):
        data = {"exporters": {"debug": {"verbosity": "basic"}}}
        f = m.scan_data(data, "c.yaml", ["verbosity: basic"])
        self.assertNotIn("OTELM006", _ids(f))

    def test_33_otelm007_spanmetrics_user_id_triggers(self):
        data = {"connectors": {"spanmetrics": {"dimensions": [{"name": "user_id"}]}}}
        f = m.scan_data(data, "c.yaml", ["user_id"])
        self.assertIn("OTELM007", _ids(f))

    def test_34_otelm007_spanmetrics_session_id_triggers(self):
        data = {"connectors": {"spanmetrics": {"dimensions": [{"name": "session_id"}]}}}
        f = m.scan_data(data, "c.yaml", ["session_id"])
        self.assertIn("OTELM007", _ids(f))

    def test_35_otelm007_metric_sample_request_id_triggers(self):
        data = {"resourceMetrics": [{"scopeMetrics": [{"metrics": [{"dataPoints": [{"attributes": {"request_id": "req-1"}}]}]}]}]}
        f = m.scan_data(data, "m.json", ["request_id"])
        self.assertIn("OTELM007", _ids(f))

    def test_36_otelm007_safe_dimensions_pass(self):
        data = {"connectors": {"spanmetrics": {"dimensions": [{"name": "http.method"}, {"name": "http.status_code"}]}}}
        f = m.scan_data(data, "c.yaml", ["http.method"])
        self.assertNotIn("OTELM007", _ids(f))

    def test_37_otelm008_missing_memory_limiter_triggers(self):
        data = {"service": {"pipelines": {"traces": {"processors": ["batch"]}}}}
        f = m.scan_data(data, "c.yaml", ["processors: [batch]"])
        self.assertIn("OTELM008", _ids(f))

    def test_38_otelm008_memory_limiter_second_triggers(self):
        data = {"service": {"pipelines": {"traces": {"processors": ["batch", "memory_limiter"]}}}}
        f = m.scan_data(data, "c.yaml", ["processors: [batch, memory_limiter]"])
        self.assertIn("OTELM008", _ids(f))

    def test_39_otelm008_memory_limiter_first_passes(self):
        data = {"service": {"pipelines": {"traces": {"processors": ["memory_limiter", "batch"]}}}}
        f = m.scan_data(data, "c.yaml", ["processors: [memory_limiter, batch]"])
        self.assertNotIn("OTELM008", _ids(f))

    def test_40_e2e_sample_hardened_otel_zero_findings(self):
        r = m.run_scan([os.path.join(BASE_DIR, "sample_hardened_otel.yaml")])
        self.assertEqual(r["findings"], [], f"Unexpected: {r['findings']}")
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["release_gate"], "PASS")

    def test_41_e2e_sample_hardened_spans_zero_findings(self):
        r = m.run_scan([os.path.join(BASE_DIR, "sample_hardened_spans.json")])
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["release_gate"], "PASS")

    def test_42_e2e_sample_vulnerable_otel_triggers_7_rules(self):
        r = m.run_scan([os.path.join(BASE_DIR, "sample_vulnerable_otel.yaml")])
        ids = {f["rule_id"] for f in r["findings"]}
        for expected in ("OTELM001", "OTELM002", "OTELM003", "OTELM004", "OTELM006", "OTELM007", "OTELM008"):
            self.assertIn(expected, ids)
        self.assertEqual(r["release_gate"], "FAIL")

    def test_43_e2e_sample_vulnerable_spans_triggers_otelm005(self):
        r = m.run_scan([os.path.join(BASE_DIR, "sample_vulnerable_spans.json")])
        ids = {f["rule_id"] for f in r["findings"]}
        self.assertIn("OTELM005", ids)

    def test_44_e2e_combined_vulnerable_triggers_all_8_rules(self):
        r = m.run_scan([
            os.path.join(BASE_DIR, "sample_vulnerable_otel.yaml"),
            os.path.join(BASE_DIR, "sample_vulnerable_spans.json"),
        ])
        ids = {f["rule_id"] for f in r["findings"]}
        self.assertEqual(ids, {f"OTELM00{i}" for i in range(1, 9)})

    def test_45_compute_score_perfect(self):
        sc, gr, cnt = m.compute_score([])
        self.assertEqual(sc, 100)
        self.assertEqual(gr, "A+")
        self.assertEqual(cnt["CRITICAL"], 0)

    def test_46_compute_score_floor_zero(self):
        dummy = [m.Finding("OTELM001", "t", "CRITICAL", "f", 1, "e", "r", "CWE-1")] * 6
        sc, gr, cnt = m.compute_score(dummy)
        self.assertEqual(sc, 0)
        self.assertEqual(gr, "F")
        self.assertEqual(cnt["CRITICAL"], 6)

    def test_47_evaluate_gate_none(self):
        dummy = [m.Finding("OTELM001", "t", "CRITICAL", "f", 1, "e", "r", "CWE-1")]
        self.assertEqual(m.evaluate_gate(dummy, "NONE"), "PASS")

    def test_48_evaluate_gate_critical_vs_high(self):
        dummy = [m.Finding("OTELM006", "t", "HIGH", "f", 1, "e", "r", "CWE-532")]
        self.assertEqual(m.evaluate_gate(dummy, "CRITICAL"), "PASS")
        self.assertEqual(m.evaluate_gate(dummy, "HIGH"), "FAIL")

    def test_49_render_text_pass(self):
        r = m.run_scan([os.path.join(BASE_DIR, "sample_hardened_spans.json")])
        txt = m.render_report(r, "text")
        self.assertIn("Product62", txt)
        self.assertIn("PASS", txt)

    def test_50_render_text_fail(self):
        r = m.run_scan([os.path.join(BASE_DIR, "sample_vulnerable_spans.json")])
        txt = m.render_report(r, "text")
        self.assertIn("OTELM005", txt)

    def test_51_render_json_valid(self):
        r = m.run_scan([os.path.join(BASE_DIR, "sample_vulnerable_otel.yaml")])
        d = json.loads(m.render_report(r, "json"))
        self.assertEqual(d["sku"], "Product62")
        self.assertGreater(len(d["findings"]), 0)

    def test_52_render_markdown_table_and_upsell(self):
        r = m.run_scan([os.path.join(BASE_DIR, "sample_vulnerable_spans.json")])
        md = m.render_report(r, "markdown")
        self.assertIn("| # | Rule |", md)
        self.assertIn("LS-139", md)

    def test_53_render_sarif_210_valid(self):
        r = m.run_scan([os.path.join(BASE_DIR, "sample_vulnerable_otel.yaml")])
        s = json.loads(m.render_report(r, "sarif"))
        self.assertEqual(s["version"], "2.1.0")
        self.assertEqual(len(s["runs"][0]["tool"]["driver"]["rules"]), 8)
        self.assertGreater(len(s["runs"][0]["results"]), 0)

    def test_54_cli_list_rules_text(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("OTELM008", buf.getvalue())

    def test_55_cli_list_rules_json(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m.main(["--list-rules", "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_56_cli_no_paths_returns_1(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = m.main([])
        self.assertEqual(rc, 1)

    def test_57_cli_hardened_returns_0(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m.main([os.path.join(BASE_DIR, "sample_hardened_otel.yaml")])
        self.assertEqual(rc, 0)

    def test_58_cli_vulnerable_returns_2(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m.main([os.path.join(BASE_DIR, "sample_vulnerable_otel.yaml")])
        self.assertEqual(rc, 2)

    def test_59_cli_fail_on_none_returns_0(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m.main([os.path.join(BASE_DIR, "sample_vulnerable_otel.yaml"), "--fail-on", "NONE"])
        self.assertEqual(rc, 0)

    def test_60_cli_output_file_sarif(self):
        with tempfile.NamedTemporaryFile("w", suffix=".sarif", delete=False) as tf:
            p = tf.name
        try:
            rc = m.main([os.path.join(BASE_DIR, "sample_vulnerable_spans.json"), "--format", "sarif", "-o", p, "--fail-on", "NONE"])
            self.assertEqual(rc, 0)
            with open(p, "r", encoding="utf-8") as fh:
                s = json.load(fh)
            self.assertEqual(s["version"], "2.1.0")
        finally:
            os.unlink(p)

    def test_61_parse_missing_file_returns_error(self):
        _, _, err = m.parse_yaml_or_json("/nonexistent/otel.yaml")
        self.assertIsNotNone(err)

    def test_62_parse_invalid_json_returns_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            tf.write("{invalid")
            p = tf.name
        try:
            _, _, err = m.parse_yaml_or_json(p)
            self.assertIsNotNone(err)
        finally:
            os.unlink(p)

    def test_63_collect_files_dedup(self):
        p = os.path.join(BASE_DIR, "sample_hardened_spans.json")
        self.assertEqual(len(m.collect_files([p, p])), 1)

    def test_64_collect_files_directory(self):
        files = m.collect_files([BASE_DIR])
        self.assertGreaterEqual(len(files), 4)

    def test_65_find_line_fallback(self):
        self.assertEqual(m.find_line(["a", "b"], "missing"), 1)
        self.assertEqual(m.find_line(["a", "endpoint: 0.0.0.0:4317"], "0.0.0.0"), 2)

    def test_66_scan_non_dict_returns_empty(self):
        self.assertEqual(m.scan_data([1, 2, 3], "a.json", []), [])


if __name__ == "__main__":
    unittest.main()
