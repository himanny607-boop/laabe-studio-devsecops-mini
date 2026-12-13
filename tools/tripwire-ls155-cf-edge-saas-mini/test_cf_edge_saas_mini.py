"""Unit tests for CFEdgeSaaS Mini (MIT companion for LS-155)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cf_edge_saas_mini as mini


class TestCFEdgeSaaSMini(unittest.TestCase):
    def test_list_rules_cli(self):
        p = subprocess.run([sys.executable, "-B", str(Path(__file__).parent / "cf_edge_saas_mini.py"), "--list-rules"], capture_output=True, text=True, check=True)
        self.assertEqual(len(json.loads(p.stdout)), 8)

    def test_clean_toml_and_worker(self):
        self.assertEqual(mini.audit_edge_text('name = "api"\nworkers_dev = false\nAPP_ENV = "prod"\n', is_toml=True)["status"], "PASS")
        self.assertEqual(mini.audit_edge_text('db.prepare("SELECT id FROM t WHERE tenant_id=?1 LIMIT 20");', is_toml=False)["status"], "PASS")

    def test_cli_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok_f = Path(tmp) / "wrangler.toml"
            bad_f = Path(tmp) / "bad.toml"
            ok_f.write_text('name = "ok"\nworkers_dev = false\n', encoding="utf-8")
            bad_f.write_text('workers_dev = true\nAPI_KEY = "demo_bad_val"\n', encoding="utf-8")
            cli = str(Path(__file__).parent / "cf_edge_saas_mini.py")
            self.assertEqual(subprocess.run([sys.executable, "-B", cli, str(ok_f)], capture_output=True).returncode, 0)
            self.assertEqual(subprocess.run([sys.executable, "-B", cli, str(bad_f)], capture_output=True).returncode, 2)


class TestCFEdgeMatrix(unittest.TestCase):
    pass


def _mk_toml(txt, rid, hit):
    def _t(self):
        ids = {f["rule_id"] for f in mini.audit_edge_text(txt, is_toml=True)["findings"]}
        self.assertEqual(rid in ids, hit)
    return _t


def _mk_ts(txt, rid, hit):
    def _t(self):
        ids = {f["rule_id"] for f in mini.audit_edge_text(txt, is_toml=False)["findings"]}
        self.assertEqual(rid in ids, hit)
    return _t


def _mk_quota(reqs, reads, r2, fits):
    def _t(self):
        self.assertEqual(mini.check_free_tier(reqs, reads, r2)["fits_free_tier"], fits)
    return _t


for _i, _a in enumerate([
    ('WEBHOOK_SECRET = "abc1234"', "CFEM001", True), ('API_TOKEN = "xyz9876"', "CFEM001", True),
    ('DB_PASSWORD = "pw12345"', "CFEM001", True), ('API_KEY = "key1234"', "CFEM001", True),
    ('SIGNING_KEY = "sig1234"', "CFEM001", True), ('APP_ENV = "production"', "CFEM001", False),
    ('RATE_LIMIT_RPM = "120"', "CFEM001", False), ('LOG_LEVEL = "info"', "CFEM001", False),
    ('workers_dev = true', "CFEM002", True), ('workers_dev = false', "CFEM002", False),
    ('  workers_dev = true', "CFEM002", True), ('name = "prod"', "CFEM002", False),
    ('JWT_SECRET = "demo9999"', "CFEM001", True), ('SERVICE_TOKEN = "tok9999"', "CFEM001", True),
    ('ALLOWED_ORIGIN = "https://a.test"', "CFEM001", False), ('MAX_BYTES = "1024"', "CFEM001", False),
    ('ADMIN_PASSWORD = "badvalue"', "CFEM001", True), ('CUSTOM_API_KEY = "badvalue"', "CFEM001", True),
    ('workers_dev=true', "CFEM002", True), ('workers_dev=false', "CFEM002", False),
], 1):
    setattr(TestCFEdgeMatrix, f"test_toml_{_i:02d}", _mk_toml(*_a))

for _i, _a in enumerate([
    ("db.prepare(`SELECT id FROM t WHERE id=${id}`)", "CFEM003", True),
    ("db.prepare('SELECT id FROM t WHERE id=?1')", "CFEM003", False),
    ("env.DB.prepare(`DELETE FROM t WHERE k=${k}`)", "CFEM003", True),
    ("SELECT * FROM tenant_items", "CFEM004", True),
    ("SELECT * FROM tenant_items LIMIT 20", "CFEM004", False),
    ("SELECT id, title FROM tenant_items", "CFEM004", False),
    ('{"Access-Control-Allow-Origin": "*"}', "CFEM005", True),
    ('{"Access-Control-Allow-Origin": "https://app.test"}', "CFEM005", False),
    ('if (url.pathname === "/webhook") return ok;', "CFEM006", True),
    ('if (url.pathname === "/webhook") { crypto.subtle.verify(); }', "CFEM006", False),
    ('if (url.pathname === "/v1/webhooks/billing") return ok;', "CFEM006", True),
    ('if (url.pathname === "/health") return ok;', "CFEM006", False),
    ("eval(userInput)", "CFEM007", True),
    ("new Function('a', 'return a')", "CFEM007", True),
    ("JSON.parse(raw)", "CFEM007", False),
    ("console.log(request.headers.get('Authorization'))", "CFEM008", True),
    ("console.log('secret=', s)", "CFEM008", True),
    ("console.log('token', tok)", "CFEM008", True),
    ("console.log('password', pw)", "CFEM008", True),
    ("console.log('health ok')", "CFEM008", False),
    ("db.prepare(`UPDATE t SET a=${v}`)", "CFEM003", True),
    ("db.prepare('UPDATE t SET a=?1').bind(v)", "CFEM003", False),
    ("SELECT * FROM users WHERE active=1", "CFEM004", True),
    ("SELECT * FROM users WHERE active=1 LIMIT 10", "CFEM004", False),
    ("'Access-Control-Allow-Origin': '*'", "CFEM005", True),
    ("'Access-Control-Allow-Origin': env.ORIGIN", "CFEM005", False),
    ("const f = new Function('return 42');", "CFEM007", True),
    ("const x = eval('1+2');", "CFEM007", True),
    ("console.log(env.WEBHOOK_SECRET)", "CFEM008", True),
    ("console.log(reqId)", "CFEM008", False),
    ("SELECT * FROM orders", "CFEM004", True),
    ("SELECT id FROM orders LIMIT 5", "CFEM004", False),
    ("env.DB.prepare(`INSERT INTO x VALUES (${a})`)", "CFEM003", True),
    ("env.DB.prepare('INSERT INTO x VALUES (?1)')", "CFEM003", False),
    ("console.log(apiToken)", "CFEM008", True),
    ("console.log(status)", "CFEM008", False),
    ('route="/webhooks/stripe" // no verify', "CFEM006", True),
    ('route="/webhooks/stripe" // crypto.subtle.verify', "CFEM006", False),
    ("SELECT * FROM logs", "CFEM004", True),
    ("SELECT ts FROM logs LIMIT 100", "CFEM004", False),
    ("eval('0')", "CFEM007", True),
    ("Math.max(1, 2)", "CFEM007", False),
    ('{"Access-Control-Allow-Origin":"*"}', "CFEM005", True),
    ('{"Access-Control-Allow-Origin":"https://x.test"}', "CFEM005", False),
    ("console.log('auth:', authorizationHeader)", "CFEM008", True),
    ("console.log('latency_ms', 12)", "CFEM008", False),
    ("db.prepare(`SELECT 1 FROM x WHERE y=${y}`)", "CFEM003", True),
    ("db.prepare('SELECT 1 FROM x WHERE y=?1')", "CFEM003", False),
    ("SELECT * FROM audit_events", "CFEM004", True),
    ("SELECT event_id FROM audit_events LIMIT 50", "CFEM004", False),
    ("new Function('x', 'return x')", "CFEM007", True),
    ("console.log(dbPassword)", "CFEM008", True),
    ('if (p === "/webhook/pay") return new Response();', "CFEM006", True),
    ('if (p === "/webhook/pay") { await crypto.subtle.verify(); }', "CFEM006", False),
    ('{"Access-Control-Allow-Origin": "*"}', "CFEM005", True),
    ("db.prepare(`SELECT * FROM a WHERE b=${b}`)", "CFEM003", True),
    ("console.log('user_token=', t)", "CFEM008", True),
    ("SELECT id FROM items LIMIT 25", "CFEM004", False),
    ("console.log('done')", "CFEM008", False),
    ("crypto.subtle.verify('HMAC', k, s, d)", "CFEM006", False),
], 1):
    setattr(TestCFEdgeMatrix, f"test_ts_{_i:02d}", _mk_ts(*_a))

for _i, _a in enumerate([
    (10_000, 20, 1.0, True), (100_000, 50, 10.0, True), (100_001, 10, 1.0, False),
    (50_000, 101, 1.0, False), (50_000, 100, 10.0, True), (10_000, 10, 10.1, False),
    (0, 0, 0.0, True), (80_000, 62, 8.0, True), (80_000, 63, 8.0, False),
    (25_000, 200, 5.0, True), (25_000, 201, 5.0, False), (99_999, 50, 9.9, True),
    (120_000, 10, 1.0, False), (5_000, 1000, 2.0, True), (5_000, 1001, 2.0, False),
    (1_000, 10, 15.0, False), (40_000, 125, 4.0, True), (40_000, 126, 4.0, False),
    (60_000, 80, 6.0, True), (60_000, 85, 6.0, False), (30_000, 150, 9.5, True),
    (30_000, 170, 9.5, False), (70_000, 70, 3.0, True), (70_000, 72, 3.0, False),
    (90_000, 55, 1.0, True), (90_000, 56, 1.0, False), (15_000, 300, 7.0, True),
    (15_000, 340, 7.0, False), (20_000, 250, 10.0, True),
], 1):
    setattr(TestCFEdgeMatrix, f"test_quota_{_i:02d}", _mk_quota(*_a))


if __name__ == "__main__":
    unittest.main()
