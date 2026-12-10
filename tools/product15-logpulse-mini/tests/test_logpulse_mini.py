#!/usr/bin/env python3
"""Unit tests for LogPulse Mini (14 test cases, zero external deps)."""

import gzip
import json
import os
import pathlib
import sys
import tempfile
import unittest

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import logpulse_mini as lm


class TestLogPulseMini(unittest.TestCase):
    def test_01_parse_nginx_with_seconds_rt(self):
        line = '203.0.113.10 - - [08/Dec/2026:10:00:01 +0000] "GET /api/orders/99?full=1 HTTP/1.1" 200 1024 "-" "UA" rt=0.150'
        rec = lm.parse_nginx_line(line)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["status"], 200)
        self.assertEqual(rec["endpoint"], "/api/orders/:id")
        self.assertAlmostEqual(rec["latency_ms"], 150.0, places=2)

    def test_02_parse_nginx_with_ms_latency(self):
        line = '203.0.113.10 - - [08/Dec/2026:10:00:01 +0000] "POST /api/pay HTTP/1.1" 502 120 "-" "UA" latency_ms=825.5'
        rec = lm.parse_nginx_line(line)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["status"], 502)
        self.assertAlmostEqual(rec["latency_ms"], 825.5, places=2)

    def test_03_parse_jsonl_standard(self):
        line = json.dumps({"path": "/v2/users/550e8400-e29b-41d4-a716-446655440000", "status": 503, "latency_ms": 940.0})
        rec = lm.parse_jsonl_line(line)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["endpoint"], "/v2/users/:uuid")
        self.assertEqual(rec["status"], 503)
        self.assertAlmostEqual(rec["latency_ms"], 940.0, places=2)

    def test_04_parse_jsonl_request_time_seconds(self):
        line = json.dumps({"uri": "/v2/sync", "status_code": "201", "request_time": 0.4})
        rec = lm.parse_jsonl_line(line)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["status"], 201)
        self.assertAlmostEqual(rec["latency_ms"], 400.0, places=2)

    def test_05_auto_detect_mixed_stream(self):
        rep = lm.analyze_lines(lm.build_demo_lines(), fmt="auto", source_label="demo")
        self.assertEqual(rep["summary"]["formats"]["nginx"], 5)
        self.assertEqual(rep["summary"]["formats"]["jsonl"], 2)
        self.assertEqual(rep["summary"]["unparsed_lines"], 0)

    def test_06_status_class_distribution(self):
        rep = lm.analyze_lines(lm.build_demo_lines(), fmt="auto")
        sc = rep["summary"]["status_classes"]
        self.assertEqual(sc["2xx"], 3)
        self.assertEqual(sc["4xx"], 1)
        self.assertEqual(sc["5xx"], 3)

    def test_07_top_10_slow_endpoints_capped_and_sorted(self):
        lines = [
            json.dumps({"path": f"/ep/{chr(97 + i)}", "status": 200, "latency_ms": float((i + 1) * 50)})
            for i in range(15)
        ]
        rep = lm.analyze_lines(lines, fmt="jsonl")
        top = rep["top_10_slow_endpoints"]
        self.assertEqual(len(top), 10)
        self.assertEqual(top[0]["endpoint"], "/ep/o")
        self.assertGreater(top[0]["avg_ms"], top[-1]["avg_ms"])

    def test_08_5xx_summary_endpoints_and_samples(self):
        rep = lm.analyze_lines(lm.build_demo_lines(), fmt="auto")
        e5 = rep["errors_5xx_summary"]
        self.assertEqual(e5["total_5xx"], 3)
        self.assertEqual(e5["top_endpoints"][0]["endpoint"], "/api/v1/checkout")
        self.assertEqual(e5["top_endpoints"][0]["err_5xx"], 2)
        self.assertEqual(len(e5["samples"]), 3)

    def test_09_malformed_lines_counted_as_unparsed(self):
        lines = ["not a log line", "{broken json", '203.0.113.1 - - [08/Dec/2026:10:00:01 +0000] "GET /ok HTTP/1.1" 200 10 "-" "UA" rt=0.01']
        rep = lm.analyze_lines(lines, fmt="auto")
        self.assertEqual(rep["summary"]["total_lines"], 3)
        self.assertEqual(rep["summary"]["parsed_lines"], 1)
        self.assertEqual(rep["summary"]["unparsed_lines"], 2)

    def test_10_empty_input_safe_handling(self):
        rep = lm.analyze_lines([], fmt="auto")
        self.assertEqual(rep["summary"]["parsed_lines"], 0)
        self.assertEqual(rep["errors_5xx_summary"]["total_5xx"], 0)
        md = lm.render_markdown(rep)
        self.assertIn("Zero 5xx server errors detected", md)

    def test_11_gzip_log_reading(self):
        with tempfile.TemporaryDirectory() as td:
            gz = os.path.join(td, "sample.log.gz")
            with gzip.open(gz, "wt", encoding="utf-8") as fh:
                fh.write("\n".join(lm.build_demo_lines()) + "\n")
            rep = lm.analyze_lines(lm.iter_lines([gz]), fmt="auto")
            self.assertEqual(rep["summary"]["parsed_lines"], 7)

    def test_12_markdown_report_structure_and_upgrade_link(self):
        rep = lm.analyze_lines(lm.build_demo_lines(), fmt="auto", source_label="demo.log")
        md = lm.render_markdown(rep)
        self.assertIn("# LogPulse Mini", md)
        self.assertIn("## Top-10 Slow Endpoints", md)
        self.assertIn("## 5xx Error Summary", md)
        self.assertIn("https://laabe-studio.pages.dev/", md)

    def test_13_cli_demo_exports_json_and_md(self):
        with tempfile.TemporaryDirectory() as td:
            out_json = os.path.join(td, "out.json")
            out_md = os.path.join(td, "out.md")
            rc = lm.main(["--demo", "--out-json", out_json, "--out-md", out_md])
            self.assertEqual(rc, 0)
            data = json.loads(pathlib.Path(out_json).read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["parsed_lines"], 7)
            self.assertTrue(os.path.isfile(out_md))

    def test_14_cli_file_input_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            logf = os.path.join(td, "access.log")
            pathlib.Path(logf).write_text("\n".join(lm.build_demo_lines()) + "\n", encoding="utf-8")
            out_json = os.path.join(td, "res.json")
            rc = lm.main([logf, "--out-json", out_json])
            self.assertEqual(rc, 0)
            data = json.loads(pathlib.Path(out_json).read_text(encoding="utf-8"))
            self.assertEqual(data["errors_5xx_summary"]["total_5xx"], 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
