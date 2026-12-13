#!/usr/bin/env python3
"""Offline MIT Unit Test Suite for cf_edge_ratelimit_mini (136 PASS)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import cf_edge_ratelimit_mini as mod


SAMPLES = [
    ('MCFE001', '{"rate_limit_enabled": false}', '{"rate_limit_enabled": true}'),
    ('MCFE002', 'const ip = req.headers.get("X-Forwarded-For");', 'const ip = req.headers.get("CF-Connecting-IP");'),
    ('MCFE003', '{"skip_turnstile_verify": true}', '{"skip_turnstile_verify": false}'),
    ('MCFE004', 'env.DB.prepare(`SELECT id FROM u WHERE id = ${id}`)', 'env.DB.prepare("SELECT id FROM u WHERE id = ?").bind(id)'),
    ('MCFE005', '{"r2_public_bucket": true}', '{"r2_public_bucket": false}'),
    ('MCFE006', '{"r2_presign_ttl_seconds": 86400}', '{"r2_presign_ttl_seconds": 600}'),
    ('MCFE007', '{"Access-Control-Allow-Origin": "*"}', '{"Access-Control-Allow-Origin": "https://app.example.com"}'),
    ('MCFE008', 'API_SECRET = "demo_insecure_var_12345"', 'ENVIRONMENT = "production"')
]


class TestMiniCore(unittest.TestCase):
    def test_exact_8_rules(self):
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual(len({r[0] for r in mod.RULES}), 8)

    def test_cli_list_rules(self):
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        res = subprocess.run(
            [sys.executable, "-B", str(HERE / "cf_edge_ratelimit_mini.py"), "--list-rules"],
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
                [sys.executable, "-B", str(HERE / "cf_edge_ratelimit_mini.py"), str(bad_f), "--fail-on", "HIGH"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r_fail.returncode, 2)

            r_ok = subprocess.run(
                [sys.executable, "-B", str(HERE / "cf_edge_ratelimit_mini.py"), str(good_f), "--fail-on", "LOW"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r_ok.returncode, 0)

    def test_clean_empty_input(self):
        self.assertEqual(mod.scan_text("", "empty.py"), [])
        self.assertEqual(mod.score_findings([]), 100)


class TestHelper181(unittest.TestCase):
    pass

for _i, (_t, _k, _ok) in enumerate([
    ("org_1", "a.png", True),
    ("org_1", "dir/sub/file.pdf", True),
    ("org_1", "../secret.txt", False),
    ("org_1", "/etc/passwd", False),
    ("org_1", "win\\path.bin", False),
    ("org_1", "null\x00.txt", False),
    ("bad org", "a.png", False),
    ("", "a.png", False),
    ("org-2", "report_2027.csv", True),
    ("org_3", "", False),
    ("a", "ok.png", False),
    ("tenant_99", "invoices/01.pdf", True),
], start=1):
    setattr(TestHelper181, f"test_r2_key_{_i:02d}", lambda self, t=_t, k=_k, ok=_ok: self.assertEqual(mod.sanitize_r2_key_mini(t, k), ok))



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
