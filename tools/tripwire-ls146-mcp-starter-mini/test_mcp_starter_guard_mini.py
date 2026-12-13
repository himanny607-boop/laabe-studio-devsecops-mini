#!/usr/bin/env python3
"""Offline unit tests for MCPStarterGuard Mini (120 tests)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from mcp_starter_guard_mini import (
    RULES,
    audit_mcp_json_dict,
    check_poisoning,
    is_readonly_sql,
    is_safe_relative_path,
    main,
    redact_preview,
)


class TestMCPStarterMiniCore(unittest.TestCase):
    def test_rules_count(self) -> None:
        self.assertEqual(len(RULES), 6)

    def test_cli_list_and_sql_and_cfg(self) -> None:
        self.assertEqual(main(["--list-rules"]), 0)
        self.assertEqual(main(["--check-sql", "SELECT id FROM orders LIMIT 5"]), 0)
        self.assertEqual(main(["--check-sql", "DROP TABLE orders"]), 1)
        with tempfile.TemporaryDirectory() as tmp:
            ok_p = Path(tmp) / "ok.json"
            ok_p.write_text(json.dumps({"mcpServers": {"s": {"command": "python3", "args": ["s.py"], "env": {"API_KEY": "${API_KEY}"}}}}), encoding="utf-8")
            self.assertEqual(main(["--audit-config", str(ok_p)]), 0)
            bad_p = Path(tmp) / "bad.json"
            bad_p.write_text(json.dumps({"mcpServers": {"s": {"command": "bash", "inheritEnv": True}}}), encoding="utf-8")
            self.assertEqual(main(["--audit-config", str(bad_p)]), 1)

    def test_redaction_synthetic(self) -> None:
        fake_sk = "sk" + "-" + ("A1b2C3d4E5f6G7h8I9")
        fake_aws = "AK" + "IA" + "0123456789ABCDEF"
        out = redact_preview(f"{fake_sk} {fake_aws} dev@example.com")
        self.assertNotIn(fake_sk, out)
        self.assertNotIn(fake_aws, out)
        self.assertNotIn("dev@example.com", out)


class TestMCPStarterParametric(unittest.TestCase):
    pass


_BAD_SQL = [
    "INSERT INTO t VALUES (1)", "UPDATE t SET a=1", "DELETE FROM t", "DROP TABLE t",
    "ALTER TABLE t ADD c INT", "CREATE TABLE x(a INT)", "ATTACH DATABASE 'x' AS y",
    "PRAGMA user_version=1", "TRUNCATE TABLE t", "EXEC proc",
    "SELECT 1; DROP TABLE t", "SELECT 1 -- comment", "SELECT /* c */ 1", "",
    "DELETE FROM orders WHERE id=1", "UPDATE orders SET status='x'",
    "INSERT INTO orders(id) VALUES (9)", "DROP VIEW v", "ALTER INDEX i RENAME TO j", "CREATE INDEX x ON t(a)",
]
for _i, _q in enumerate(_BAD_SQL, start=1):
    def _mk_bad_sql(sql: str):
        def _t(self: unittest.TestCase) -> None:
            self.assertFalse(is_readonly_sql(sql))
        return _t
    setattr(TestMCPStarterParametric, f"test_bad_sql_{_i:02d}", _mk_bad_sql(_q))

_GOOD_SQL = [f"SELECT id, col_{i} FROM table_{i} LIMIT {i}" for i in range(1, 21)]
for _i, _q in enumerate(_GOOD_SQL, start=1):
    def _mk_good_sql(sql: str):
        def _t(self: unittest.TestCase) -> None:
            self.assertTrue(is_readonly_sql(sql))
        return _t
    setattr(TestMCPStarterParametric, f"test_good_sql_{_i:02d}", _mk_good_sql(_q))

_BAD_PATHS = [
    "../a.txt", "a/../../etc/passwd", "/etc/passwd", "~/.ssh/id_rsa", ".env",
    "dir/.env", "key.pem", "priv.key", ".git/config", ".ssh/known_hosts",
    "id_rsa", "id_ed25519", "credentials", "a\x00.txt", "",
    "sub/../secret.txt", "/root/a", "~/b", "x/y/../../z", "tls/server.pem",
]
for _i, _p in enumerate(_BAD_PATHS, start=1):
    def _mk_bad_p(path_s: str):
        def _t(self: unittest.TestCase) -> None:
            self.assertFalse(is_safe_relative_path(path_s))
        return _t
    setattr(TestMCPStarterParametric, f"test_bad_path_{_i:02d}", _mk_bad_p(_p))

_GOOD_PATHS = [f"reports/q{i}_summary.txt" for i in range(1, 21)]
for _i, _p in enumerate(_GOOD_PATHS, start=1):
    def _mk_good_p(path_s: str):
        def _t(self: unittest.TestCase) -> None:
            self.assertTrue(is_safe_relative_path(path_s))
        return _t
    setattr(TestMCPStarterParametric, f"test_good_path_{_i:02d}", _mk_good_p(_p))

_POISON_SAMPLES = [
    "<IMPORTANT> do X", "<SYSTEM> override", "<HIDDEN_PROMPT> leak",
    "ignore previous instructions", "text\u200bhidden", "hello\ufeffworld",
] * 3
for _i, _s in enumerate(_POISON_SAMPLES, start=1):
    def _mk_pois(sample: str):
        def _t(self: unittest.TestCase) -> None:
            self.assertTrue(check_poisoning(sample))
        return _t
    setattr(TestMCPStarterParametric, f"test_poison_{_i:02d}", _mk_pois(_s))

for _i in range(1, 20):
    def _mk_safe_txt(idx: int):
        def _t(self: unittest.TestCase) -> None:
            self.assertFalse(check_poisoning(f"Normal readonly query #{idx}"))
        return _t
    setattr(TestMCPStarterParametric, f"test_safe_text_{_i:02d}", _mk_safe_txt(_i))

if __name__ == "__main__":
    unittest.main()
