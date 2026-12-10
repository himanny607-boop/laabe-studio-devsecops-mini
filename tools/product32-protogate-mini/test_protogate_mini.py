"""ProtoGate Mini (Gumroad Product #32) 自动化单元测试套件（30 项离线用例）。"""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from protogate_mini import audit_schema_mini, main, parse_proto_mini, render_mini_report

ROOT = Path(__file__).resolve().parent


def _lint(src: str) -> list[str]:
    rep = audit_schema_mini(parse_proto_mini(src, "inline.proto"))
    return [f["rule_id"] for f in rep["findings"]]


def _diff(base: str, cand: str) -> list[str]:
    rep = audit_schema_mini(parse_proto_mini(cand, "cand.proto"), parse_proto_mini(base, "base.proto"))
    return [f["rule_id"] for f in rep["findings"]]


class TestProtoGateMini(unittest.TestCase):
    """ProtoGate Mini 核心功能与 8 条规则单元测试。"""

    def test_01_parse_clean_sample_v1(self) -> None:
        s = parse_proto_mini((ROOT / "sample_v1.proto").read_text(encoding="utf-8"), "sample_v1.proto")
        self.assertEqual(s.syntax, "proto3")
        self.assertEqual(s.package, "acme.orders.v1")
        self.assertEqual(len(s.messages), 2)
        self.assertEqual(len(s.enums), 1)
        self.assertEqual(len(s.rpcs), 1)

    def test_02_sample_v1_scores_100(self) -> None:
        s = parse_proto_mini((ROOT / "sample_v1.proto").read_text(encoding="utf-8"), "sample_v1.proto")
        rep = audit_schema_mini(s)
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["grade"], "A")
        self.assertTrue(rep["passed"])

    def test_03_sample_v2_diff_triggers_all_8_rules(self) -> None:
        b = parse_proto_mini((ROOT / "sample_v1.proto").read_text(encoding="utf-8"), "sample_v1.proto")
        c = parse_proto_mini((ROOT / "sample_v2_breaking.proto").read_text(encoding="utf-8"), "sample_v2_breaking.proto")
        rep = audit_schema_mini(c, b)
        ids = {f["rule_id"] for f in rep["findings"]}
        for rid in ("PGM001", "PGM002", "PGM003", "PGM004", "PGM005", "PGM006", "PGM007", "PGM008"):
            self.assertIn(rid, ids)
        self.assertFalse(rep["passed"])

    def test_04_pgm001_missing_syntax(self) -> None:
        self.assertIn("PGM001", _lint("package a.v1; message M { string id = 1; }"))

    def test_05_pgm001_edition_2023_accepted(self) -> None:
        self.assertNotIn("PGM001", _lint('edition = "2023";\npackage a.v1;\nmessage M {\n  string id = 1;\n}'))

    def test_06_pgm002_duplicate_field_tag(self) -> None:
        src = 'syntax = "proto3";\nmessage M {\n  string a = 1;\n  int32 b = 1;\n}'
        self.assertIn("PGM002", _lint(src))

    def test_07_pgm002_unique_tags_pass(self) -> None:
        src = 'syntax = "proto3";\nmessage M {\n  string a = 1;\n  int32 b = 2;\n}'
        self.assertNotIn("PGM002", _lint(src))

    def test_08_pgm003_reserved_range_19000(self) -> None:
        src = 'syntax = "proto3";\nmessage M {\n  string a = 19000;\n}'
        self.assertIn("PGM003", _lint(src))

    def test_09_pgm003_reserved_range_19999(self) -> None:
        src = 'syntax = "proto3";\nmessage M {\n  string a = 19999;\n}'
        self.assertIn("PGM003", _lint(src))

    def test_10_pgm003_zero_or_overflow_tag(self) -> None:
        src = 'syntax = "proto3";\nmessage M {\n  string a = 0;\n  string b = 536870912;\n}'
        self.assertEqual(_lint(src).count("PGM003"), 2)

    def test_11_pgm004_reserved_number_collision(self) -> None:
        src = 'syntax = "proto3";\nmessage M {\n  reserved 5 to 8;\n  string x = 6;\n}'
        self.assertIn("PGM004", _lint(src))

    def test_12_pgm004_reserved_name_collision(self) -> None:
        src = 'syntax = "proto3";\nmessage M {\n  reserved "old_key";\n  string old_key = 1;\n}'
        self.assertIn("PGM004", _lint(src))

    def test_13_pgm005_enum_missing_zero(self) -> None:
        src = 'syntax = "proto3";\nenum E {\n  E_ACTIVE = 1;\n}'
        self.assertIn("PGM005", _lint(src))

    def test_14_pgm005_enum_zero_without_unspecified(self) -> None:
        src = 'syntax = "proto3";\nenum E {\n  E_UNKNOWN = 0;\n}'
        self.assertIn("PGM005", _lint(src))

    def test_15_pgm005_enum_valid_unspecified_passes(self) -> None:
        src = 'syntax = "proto3";\nenum E {\n  E_UNSPECIFIED = 0;\n  E_OK = 1;\n}'
        self.assertNotIn("PGM005", _lint(src))

    def test_16_pgm006_sensitive_password_missing_annotation(self) -> None:
        src = 'syntax = "proto3";\nmessage Auth {\n  string user_password = 1;\n}'
        self.assertIn("PGM006", _lint(src))

    def test_17_pgm006_sensitive_with_debug_redact_passes(self) -> None:
        src = 'syntax = "proto3";\nmessage Auth {\n  string user_password = 1 [debug_redact = true];\n}'
        self.assertNotIn("PGM006", _lint(src))

    def test_18_pgm006_sensitive_with_comment_marker_passes(self) -> None:
        src = 'syntax = "proto3";\nmessage Auth {\n  // @pii REDACTED\n  string ssn = 1;\n}'
        self.assertNotIn("PGM006", _lint(src))

    def test_19_pgm007_field_deleted_without_reserved(self) -> None:
        b = 'syntax = "proto3";\nmessage M {\n  string a = 1;\n  string b = 2;\n}'
        c = 'syntax = "proto3";\nmessage M {\n  string a = 1;\n}'
        self.assertIn("PGM007", _diff(b, c))

    def test_20_pgm007_field_deleted_with_reserved_passes(self) -> None:
        b = 'syntax = "proto3";\nmessage M {\n  string a = 1;\n  string b = 2;\n}'
        c = 'syntax = "proto3";\nmessage M {\n  reserved 2;\n  reserved "b";\n  string a = 1;\n}'
        self.assertNotIn("PGM007", _diff(b, c))

    def test_21_pgm007_message_deleted(self) -> None:
        b = 'syntax = "proto3";\nmessage Old {\n  string a = 1;\n}\nmessage Keep {\n  string a = 1;\n}'
        c = 'syntax = "proto3";\nmessage Keep {\n  string a = 1;\n}'
        self.assertIn("PGM007", _diff(b, c))

    def test_22_pgm008_wire_type_break_int32_to_string(self) -> None:
        b = 'syntax = "proto3";\nmessage M {\n  int32 count = 1;\n}'
        c = 'syntax = "proto3";\nmessage M {\n  string count = 1;\n}'
        self.assertIn("PGM008", _diff(b, c))

    def test_23_pgm008_same_wire_int32_to_int64_passes(self) -> None:
        b = 'syntax = "proto3";\nmessage M {\n  int32 count = 1;\n}'
        c = 'syntax = "proto3";\nmessage M {\n  int64 count = 1;\n}'
        self.assertNotIn("PGM008", _diff(b, c))

    def test_24_pgm008_rpc_streaming_changed(self) -> None:
        b = 'syntax = "proto3";\nmessage R { string a = 1; }\nservice S {\n  rpc Get(R) returns (R);\n}'
        c = 'syntax = "proto3";\nmessage R { string a = 1; }\nservice S {\n  rpc Get(stream R) returns (R);\n}'
        self.assertIn("PGM008", _diff(b, c))

    def test_25_pgm008_rpc_deleted(self) -> None:
        b = 'syntax = "proto3";\nmessage R { string a = 1; }\nservice S {\n  rpc Get(R) returns (R);\n}'
        c = 'syntax = "proto3";\nmessage R { string a = 1; }\nservice S {\n}'
        self.assertIn("PGM008", _diff(b, c))

    def test_26_map_field_parsed_as_len_wire(self) -> None:
        b = 'syntax = "proto3";\nmessage M {\n  map<string, string> tags = 1;\n}'
        c = 'syntax = "proto3";\nmessage M {\n  int64 tags = 1;\n}'
        self.assertIn("PGM008", _diff(b, c))

    def test_27_render_json_markdown_text(self) -> None:
        s = parse_proto_mini((ROOT / "sample_v1.proto").read_text(encoding="utf-8"), "sample_v1.proto")
        rep = audit_schema_mini(s)
        self.assertEqual(json.loads(render_mini_report(rep, "json"))["product"], "Product #32")
        self.assertIn("# ProtoGate Mini Report", render_mini_report(rep, "markdown"))
        self.assertIn("ProtoGate Pro (LS-51", render_mini_report(rep, "text"))

    def test_28_cli_pass_exit_code_zero(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([str(ROOT / "sample_v1.proto"), "--strict"])
        self.assertEqual(rc, 0)

    def test_29_cli_fail_exit_code_one_on_breaking_diff(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([str(ROOT / "sample_v2_breaking.proto"), "--baseline", str(ROOT / "sample_v1.proto"), "--format", "json"])
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(buf.getvalue())["passed"])

    def test_30_cli_markdown_output_mode(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([str(ROOT / "sample_v1.proto"), "--format", "markdown"])
        self.assertEqual(rc, 0)
        self.assertIn("Grade **A**", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
