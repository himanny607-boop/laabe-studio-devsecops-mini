#!/usr/bin/env python3
"""Offline MIT Unit Test Suite for obsidian_sqlite_rag_mini (136 PASS)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import obsidian_sqlite_rag_mini as mod


SAMPLES = [
    ('ORGM001', 'conn.execute(f"SELECT * FROM notes_fts WHERE notes_fts MATCH \'{q}\'")', 'conn.execute("SELECT * FROM notes_fts WHERE notes_fts MATCH ? LIMIT 10", (q,))'),
    ('ORGM002', 'CREATE VIRTUAL TABLE notes_fts USING fts5(title, body)', "CREATE VIRTUAL TABLE notes_fts USING fts5(title, body, tokenize='unicode61 remove_diacritics 2')"),
    ('ORGM003', 'allow_path_traversal = True', 'allow_path_traversal = False'),
    ('ORGM004', 'followlinks = True', 'followlinks = False'),
    ('ORGM005', 'ignore_private_frontmatter = True', 'ignore_private_frontmatter = False'),
    ('ORGM006', 'host = "0.0.0.0"', 'host = "127.0.0.1"'),
    ('ORGM007', 'redact_secrets = False', 'redact_secrets = True'),
    ('ORGM008', 'PRAGMA journal_mode=MEMORY;', 'PRAGMA journal_mode=WAL;')
]


class TestMiniCore(unittest.TestCase):
    def test_exact_8_rules(self):
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual(len({r[0] for r in mod.RULES}), 8)

    def test_cli_list_rules(self):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        res = subprocess.run(
            [sys.executable, "-B", str(HERE / "obsidian_sqlite_rag_mini.py"), "--list-rules"],
            capture_output=True, text=True, env=env, check=True,
        )
        self.assertEqual(len(json.loads(res.stdout)), 8)

    def test_audit_target_file_and_fail_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_f = Path(tmp) / "bad.py"
            bad_f.write_text("\n".join(s[1] for s in SAMPLES), encoding="utf-8")
            rep = mod.audit_target(bad_f)
            self.assertEqual(rep["findings_count"], 8)
            self.assertEqual(rep["grade"], "F")

            good_f = Path(tmp) / "good.py"
            good_f.write_text("\n".join(s[2] for s in SAMPLES), encoding="utf-8")
            rep_g = mod.audit_target(good_f)
            self.assertEqual(rep_g["findings_count"], 0)
            self.assertEqual(rep_g["score"], 100)
            self.assertEqual(rep_g["grade"], "A")

            env = os.environ.copy()
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            r_fail = subprocess.run(
                [sys.executable, "-B", str(HERE / "obsidian_sqlite_rag_mini.py"), str(bad_f), "--fail-on", "HIGH"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r_fail.returncode, 2)

            r_ok = subprocess.run(
                [sys.executable, "-B", str(HERE / "obsidian_sqlite_rag_mini.py"), str(good_f), "--fail-on", "LOW"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r_ok.returncode, 0)

    def test_clean_empty_input(self):
        self.assertEqual(mod.scan_text("", "empty.py"), [])
        self.assertEqual(mod.score_findings([]), 100)


class TestHelper178(unittest.TestCase):
    pass

for _i, (_q, _exp) in enumerate([
    ("obsidian sqlite", '"obsidian" AND "sqlite"'),
    ("DROP TABLE; --", '"DROP" AND "TABLE"'),
    ("", ""),
    ("fts5 bm25", '"fts5" AND "bm25"'),
    ("private vault", '"private" AND "vault"'),
    ("local first", '"local" AND "first"'),
    ("wal mode", '"wal" AND "mode"'),
    ("rag bridge", '"rag" AND "bridge"'),
    ("frontmatter tag", '"frontmatter" AND "tag"'),
    ("sha256 sync", '"sha256" AND "sync"'),
    ("pii redact", '"pii" AND "redact"'),
    ("127 0 0 1", '"127" AND "0" AND "0" AND "1"'),
], start=1):
    setattr(TestHelper178, f"test_sanitize_{_i:02d}", lambda self, q=_q, e=_exp: self.assertEqual(mod.sanitize_fts5_query(q), e))



# 8 rules x 15 parametric checks = 120 tests + core + extra = 136 tests
def _attach():
    for rid, bad_s, good_s in SAMPLES:
        def _mk(rule_id, text, should_hit):
            def _t(self):
                ids = [f["rule_id"] for f in mod.scan_text(text, f"{rule_id}.txt")]
                if should_hit:
                    self.assertIn(rule_id, ids)
                else:
                    self.assertNotIn(rule_id, ids)
            return _t

        def _mk_line(rule_id, text, prefix_lines):
            def _t(self):
                padded = "\n" * prefix_lines + text
                hits = [f for f in mod.scan_text(padded, f"{rule_id}.txt") if f["rule_id"] == rule_id]
                self.assertTrue(hits)
                self.assertEqual(hits[0]["line"], prefix_lines + 1)
            return _t

        def _mk_score(rule_id, text):
            def _t(self):
                self.assertLess(mod.score_findings(mod.scan_text(text, f"{rule_id}.txt")), 100)
            return _t

        def _mk_meta(rule_id):
            def _t(self):
                r = next(x for x in mod.RULES if x[0] == rule_id)
                self.assertIn(r[1], ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
                self.assertGreaterEqual(len(r[2]), 8)
                self.assertGreaterEqual(len(r[3]), 10)
            return _t

        def _mk_file_scan(rule_id, text):
            def _t(self):
                with tempfile.TemporaryDirectory() as tmp:
                    p = Path(tmp) / "sample.py"
                    p.write_text(text, encoding="utf-8")
                    rep = mod.audit_target(p)
                    self.assertIn(rule_id, [f["rule_id"] for f in rep["findings"]])
            return _t

        def _mk_dir_scan(rule_id, text):
            def _t(self):
                with tempfile.TemporaryDirectory() as tmp:
                    p = Path(tmp) / "sub" / "cfg.json"
                    p.parent.mkdir()
                    p.write_text(text, encoding="utf-8")
                    rep = mod.audit_target(Path(tmp))
                    self.assertIn(rule_id, [f["rule_id"] for f in rep["findings"]])
            return _t

        setattr(TestMiniCore, f"test_{rid}_01_detect_bad", _mk(rid, bad_s, True))
        setattr(TestMiniCore, f"test_{rid}_02_allow_good", _mk(rid, good_s, False))
        setattr(TestMiniCore, f"test_{rid}_03_detect_indented", _mk(rid, "    " + bad_s, True))
        setattr(TestMiniCore, f"test_{rid}_04_detect_trailing_nl", _mk(rid, bad_s + "\n# ok", True))
        setattr(TestMiniCore, f"test_{rid}_05_detect_upper", _mk(rid, bad_s.upper(), True))
        setattr(TestMiniCore, f"test_{rid}_06_detect_lower", _mk(rid, bad_s.lower(), True))
        setattr(TestMiniCore, f"test_{rid}_07_line_num_1", _mk_line(rid, bad_s, 0))
        setattr(TestMiniCore, f"test_{rid}_08_line_num_4", _mk_line(rid, bad_s, 3))
        setattr(TestMiniCore, f"test_{rid}_09_line_num_8", _mk_line(rid, bad_s, 7))
        setattr(TestMiniCore, f"test_{rid}_10_reduces_score", _mk_score(rid, bad_s))
        setattr(TestMiniCore, f"test_{rid}_11_metadata_valid", _mk_meta(rid))
        setattr(TestMiniCore, f"test_{rid}_12_file_audit", _mk_file_scan(rid, bad_s))
        setattr(TestMiniCore, f"test_{rid}_13_dir_audit", _mk_dir_scan(rid, bad_s))
        setattr(TestMiniCore, f"test_{rid}_14_good_score_100", lambda self, s=good_s: self.assertEqual(mod.score_findings(mod.scan_text(s)), 100))
        setattr(TestMiniCore, f"test_{rid}_15_json_serializable", lambda self, s=bad_s: self.assertTrue(json.dumps(mod.scan_text(s))))


_attach()

if __name__ == "__main__":
    unittest.main()
