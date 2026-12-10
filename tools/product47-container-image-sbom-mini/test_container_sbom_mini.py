"""Comprehensive offline unit test suite (52 tests) for ContainerImageSBOM Mini (Product47)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import container_sbom_mini as mini

ROOT = Path(__file__).resolve().parent


def _rids(findings) -> set[str]:
    return {f.rule_id for f in findings}


class TestContainerSBOMMini(unittest.TestCase):
    def test_01_metadata(self):
        self.assertEqual(mini.__sku__, "Product47")
        self.assertEqual(mini.__version__, "1.0.0")
        self.assertEqual(len(mini.RULES), 8)

    def test_02_all_8_rules_present(self):
        for i in range(1, 9):
            self.assertIn(f"CIGM00{i}", mini.RULES)

    def test_03_is_dockerfile_path(self):
        self.assertTrue(mini.is_dockerfile_path(Path("Dockerfile")))
        self.assertTrue(mini.is_dockerfile_path(Path("Containerfile.prod")))
        self.assertTrue(mini.is_dockerfile_path(Path("sample_hardened_Dockerfile")))
        self.assertFalse(mini.is_dockerfile_path(Path("README.md")))

    def test_04_parse_multistage_and_continuations(self):
        df = "FROM golang:1.22@sha256:" + "a" * 64 + " AS build\nRUN echo a \\\n && echo b\nFROM scratch AS run\nUSER 1000\n"
        stages = mini.parse_dockerfile(df)
        self.assertEqual(len(stages), 2)
        self.assertEqual(stages[0].alias, "build")
        self.assertEqual(stages[1].alias, "run")

    def test_05_parse_platform_flag(self):
        stages = mini.parse_dockerfile("FROM --platform=linux/arm64 scratch AS run\nUSER 1000\n")
        self.assertEqual(stages[0].base_image, "scratch")

    def test_06_empty_dockerfile_zero_findings(self):
        self.assertEqual(mini.audit_dockerfile_text("# comment only\n"), [])

    def test_07_cigm001_missing_user_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nENTRYPOINT [\"/app\"]\n")
        self.assertIn("CIGM001", _rids(f))

    def test_08_cigm001_user_root_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nUSER root\n")
        self.assertIn("CIGM001", _rids(f))

    def test_09_cigm001_user_zero_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nUSER 0:0\n")
        self.assertIn("CIGM001", _rids(f))

    def test_10_cigm001_nonroot_uid_passes(self):
        f = mini.audit_dockerfile_text("FROM scratch\nUSER 65532:65532\n")
        self.assertNotIn("CIGM001", _rids(f))

    def test_11_cigm001_distroless_nonroot_tag_passes(self):
        f = mini.audit_dockerfile_text("FROM gcr.io/distroless/static:nonroot@sha256:" + "1" * 64 + "\n")
        self.assertNotIn("CIGM001", _rids(f))

    def test_12_cigm002_latest_triggers(self):
        f = mini.audit_dockerfile_text("FROM alpine:latest\nUSER 1000\n")
        self.assertIn("CIGM002", _rids(f))

    def test_13_cigm002_floating_tag_triggers(self):
        f = mini.audit_dockerfile_text("FROM python:3.12-slim\nUSER 1000\n")
        self.assertIn("CIGM002", _rids(f))

    def test_14_cigm002_pinned_digest_passes(self):
        f = mini.audit_dockerfile_text("FROM gcr.io/distroless/static:nonroot@sha256:" + "a" * 64 + "\n")
        self.assertNotIn("CIGM002", _rids(f))

    def test_15_cigm002_scratch_exempt(self):
        f = mini.audit_dockerfile_text("FROM scratch\nUSER 1000\n")
        self.assertNotIn("CIGM002", _rids(f))

    def test_16_cigm002_stage_alias_exempt(self):
        df = "FROM gcr.io/distroless/static@sha256:" + "b" * 64 + " AS base\nFROM base AS run\nUSER 1000\n"
        self.assertNotIn("CIGM002", _rids(mini.audit_dockerfile_text(df)))

    def test_17_cigm003_env_password_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nENV DB_PASSWORD=hardcoded_val\nUSER 1000\n")
        self.assertIn("CIGM003", _rids(f))

    def test_18_cigm003_arg_api_secret_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nARG API_SECRET=demo_secret\nUSER 1000\n")
        self.assertIn("CIGM003", _rids(f))

    def test_19_cigm003_benign_env_passes(self):
        f = mini.audit_dockerfile_text("FROM scratch\nENV APP_ENV=production\nUSER 1000\n")
        self.assertNotIn("CIGM003", _rids(f))

    def test_20_cigm004_curl_pipe_bash_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nRUN curl -fsSL https://example.invalid/x.sh | bash\nUSER 1000\n")
        self.assertIn("CIGM004", _rids(f))

    def test_21_cigm004_wget_pipe_sh_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nRUN wget -qO- https://example.invalid/x.sh | sh\nUSER 1000\n")
        self.assertIn("CIGM004", _rids(f))

    def test_22_cigm004_normal_run_passes(self):
        f = mini.audit_dockerfile_text("FROM scratch\nRUN echo ok\nUSER 1000\n")
        self.assertNotIn("CIGM004", _rids(f))

    def test_23_cigm005_add_url_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nADD https://example.invalid/a.bin /app\nUSER 1000\n")
        self.assertIn("CIGM005", _rids(f))

    def test_24_cigm005_add_tar_gz_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nADD app.tar.gz /app\nUSER 1000\n")
        self.assertIn("CIGM005", _rids(f))

    def test_25_cigm005_copy_passes(self):
        f = mini.audit_dockerfile_text("FROM scratch\nCOPY app /app\nUSER 1000\n")
        self.assertNotIn("CIGM005", _rids(f))

    def test_26_cigm006_chmod_777_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nRUN chmod -R 777 /app\nUSER 1000\n")
        self.assertIn("CIGM006", _rids(f))

    def test_27_cigm006_chmod_suid_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nRUN chmod u+s /bin/helper\nUSER 1000\n")
        self.assertIn("CIGM006", _rids(f))

    def test_28_cigm006_chmod_555_passes(self):
        f = mini.audit_dockerfile_text("FROM scratch\nRUN chmod 555 /app/server\nUSER 1000\n")
        self.assertNotIn("CIGM006", _rids(f))

    def test_29_cigm007_copy_env_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nCOPY .env /app/.env\nUSER 1000\n")
        self.assertIn("CIGM007", _rids(f))

    def test_30_cigm007_copy_pem_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nCOPY tls/key.pem /etc/tls/\nUSER 1000\n")
        self.assertIn("CIGM007", _rids(f))

    def test_31_cigm007_copy_binary_passes(self):
        f = mini.audit_dockerfile_text("FROM scratch\nCOPY bin/app /app/app\nUSER 1000\n")
        self.assertNotIn("CIGM007", _rids(f))

    def test_32_cigm008_missing_healthcheck_triggers(self):
        f = mini.audit_dockerfile_text("FROM scratch\nUSER 1000\n")
        self.assertIn("CIGM008", _rids(f))

    def test_33_cigm008_bloated_ubuntu_with_healthcheck_triggers(self):
        f = mini.audit_dockerfile_text("FROM ubuntu:24.04@sha256:" + "1" * 64 + "\nUSER 1000\nHEALTHCHECK CMD [\"/ok\"]\n")
        self.assertIn("CIGM008", _rids(f))

    def test_34_cigm008_scratch_with_healthcheck_passes(self):
        f = mini.audit_dockerfile_text("FROM scratch\nUSER 1000\nHEALTHCHECK CMD [\"/ok\"]\n")
        self.assertNotIn("CIGM008", _rids(f))

    def test_35_sample_vulnerable_triggers_all_8_rules(self):
        rep = mini.audit_paths([str(ROOT / "sample_vulnerable_Dockerfile")])
        rids = {x["rule_id"] for x in rep["findings"]}
        for i in range(1, 9):
            self.assertIn(f"CIGM00{i}", rids)

    def test_36_sample_hardened_zero_findings(self):
        rep = mini.audit_paths([str(ROOT / "sample_hardened_Dockerfile")])
        self.assertEqual(rep["total_findings"], 0)
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["grade"], "A+")

    def test_37_sample_vulnerable_multistage_triggers(self):
        rep = mini.audit_paths([str(ROOT / "sample_vulnerable_multistage.Dockerfile")])
        rids = {x["rule_id"] for x in rep["findings"]}
        for expected in ("CIGM001", "CIGM002", "CIGM003", "CIGM006", "CIGM007", "CIGM008"):
            self.assertIn(expected, rids)

    def test_38_sample_hardened_multistage_zero_findings(self):
        rep = mini.audit_paths([str(ROOT / "sample_hardened_multistage.Dockerfile")])
        self.assertEqual(rep["total_findings"], 0)

    def test_39_report_contains_dual_upgrade_paths(self):
        rep = mini.audit_paths([str(ROOT / "sample_hardened_Dockerfile")])
        self.assertIn("LS-94", rep["upgrade"]["pro_sku"])
        self.assertIn("LS-87", rep["upgrade"]["enterprise_sku"])

    def test_40_render_text_contains_upgrade_banner(self):
        rep = mini.audit_paths([str(ROOT / "sample_vulnerable_Dockerfile")])
        txt = mini.render_report(rep, "text")
        self.assertIn("LS-94", txt)
        self.assertIn("LS-87", txt)

    def test_41_render_json_valid(self):
        rep = mini.audit_paths([str(ROOT / "sample_vulnerable_Dockerfile")])
        parsed = json.loads(mini.render_report(rep, "json"))
        self.assertEqual(parsed["sku"], "Product47")

    def test_42_render_markdown_valid(self):
        rep = mini.audit_paths([str(ROOT / "sample_vulnerable_Dockerfile")])
        md = mini.render_report(rep, "markdown")
        self.assertIn("| Severity | Rule |", md)
        self.assertIn("LS-94", md)

    def test_43_render_invalid_format_raises(self):
        rep = mini.audit_paths([str(ROOT / "sample_hardened_Dockerfile")])
        with self.assertRaises(ValueError):
            mini.render_report(rep, "xml")

    def test_44_compute_score_clean(self):
        self.assertEqual(mini.compute_score([]), (100, "A+"))

    def test_45_discover_nonexistent_safe(self):
        self.assertEqual(mini.discover_files(["/nonexistent/path/mini"]), [])

    def test_46_discover_directory_dedup(self):
        found = mini.discover_files([str(ROOT), str(ROOT / "sample_hardened_Dockerfile")])
        self.assertEqual(len(found), 4)

    def test_47_cli_list_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("CIGM001", buf.getvalue())
        self.assertIn("CIGM008", buf.getvalue())

    def test_48_cli_fail_on_exit_2(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_vulnerable_Dockerfile"), "--fail-on", "CRITICAL"])
        self.assertEqual(rc, 2)

    def test_49_cli_hardened_exit_0(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(ROOT / "sample_hardened_Dockerfile"), "--fail-on", "LOW"])
        self.assertEqual(rc, 0)

    def test_50_cli_out_json_file(self):
        with tempfile.TemporaryDirectory() as td:
            outp = Path(td) / "report.json"
            rc = mini.main([str(ROOT / "sample_vulnerable_Dockerfile"), "--format", "json", "--out", str(outp)])
            self.assertEqual(rc, 0)
            data = json.loads(outp.read_text(encoding="utf-8"))
            self.assertEqual(data["total_findings"], 8)

    def test_51_render_text_pass_message(self):
        rep = mini.audit_paths([str(ROOT / "sample_hardened_Dockerfile")])
        self.assertIn("PASS", mini.render_report(rep, "text"))

    def test_52_render_markdown_pass_message(self):
        rep = mini.audit_paths([str(ROOT / "sample_hardened_Dockerfile")])
        self.assertIn("PASS", mini.render_report(rep, "markdown"))


if __name__ == "__main__":
    unittest.main()
