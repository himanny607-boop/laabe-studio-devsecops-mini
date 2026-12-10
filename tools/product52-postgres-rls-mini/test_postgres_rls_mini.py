"""Product 52 PostgresRLS Mini 单元测试套件 (>= 58 用例)。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import postgres_rls_mini as mini

BASE_DIR = Path(__file__).resolve().parent


def _sql_ids(sql: str) -> set[str]:
    return {f.rule_id for f in mini.scan_sql("t.sql", sql)}


def _hba_ids(conf: str) -> set[str]:
    return {f.rule_id for f in mini.scan_pg_hba("pg_hba.conf", conf)}


def _pgconf_ids(conf: str) -> set[str]:
    return {f.rule_id for f in mini.scan_postgresql_conf("postgresql.conf", conf)}


class TestMiniRuleCatalog(unittest.TestCase):
    def test_rule_count_is_8(self) -> None:
        self.assertEqual(len(mini.RULES), 8)

    def test_rule_ids_contiguous(self) -> None:
        self.assertEqual([r.rule_id for r in mini.RULES], [f"PGRM{i:03d}" for i in range(1, 9)])

    def test_rule_to_dict(self) -> None:
        d = mini.RULES[0].to_dict()
        self.assertEqual(d["rule_id"], "PGRM001")
        self.assertIn("remediation", d)

    def test_sku_and_version(self) -> None:
        self.assertEqual(mini.__sku__, "Product52")
        self.assertEqual(mini.__version__, "1.0.0")


class TestMiniRulesPGRM001ToPGRM008(unittest.TestCase):
    def test_pgrm001_triggers_tenant_id_no_rls(self) -> None:
        self.assertIn("PGRM001", _sql_ids("CREATE TABLE t (id int, tenant_id uuid);"))

    def test_pgrm001_triggers_org_id_no_rls(self) -> None:
        self.assertIn("PGRM001", _sql_ids("CREATE TABLE t (id int, org_id uuid);"))

    def test_pgrm001_triggers_workspace_id_no_rls(self) -> None:
        self.assertIn("PGRM001", _sql_ids("CREATE TABLE t (id int, workspace_id uuid);"))

    def test_pgrm001_triggers_account_id_no_rls(self) -> None:
        self.assertIn("PGRM001", _sql_ids("CREATE TABLE t (id int, account_id uuid);"))

    def test_pgrm001_triggers_after_disable_rls(self) -> None:
        sql = "CREATE TABLE t (id int, tenant_id uuid); ALTER TABLE t ENABLE ROW LEVEL SECURITY; ALTER TABLE t DISABLE ROW LEVEL SECURITY;"
        self.assertIn("PGRM001", _sql_ids(sql))

    def test_pgrm001_clean_when_enabled(self) -> None:
        sql = "CREATE TABLE t (id int, tenant_id uuid); ALTER TABLE t ENABLE ROW LEVEL SECURITY; ALTER TABLE t FORCE ROW LEVEL SECURITY;"
        self.assertNotIn("PGRM001", _sql_ids(sql))

    def test_pgrm001_exempt_schema_migrations(self) -> None:
        self.assertNotIn("PGRM001", _sql_ids("CREATE TABLE schema_migrations (tenant_id uuid);"))

    def test_pgrm001_non_tenant_table_clean(self) -> None:
        self.assertNotIn("PGRM001", _sql_ids("CREATE TABLE countries (code text);"))

    def test_pgrm002_triggers_missing_force(self) -> None:
        sql = "CREATE TABLE t (id int, tenant_id uuid); ALTER TABLE t ENABLE ROW LEVEL SECURITY;"
        self.assertIn("PGRM002", _sql_ids(sql))

    def test_pgrm002_clean_with_force(self) -> None:
        sql = "CREATE TABLE t (id int, tenant_id uuid); ALTER TABLE t ENABLE ROW LEVEL SECURITY; ALTER TABLE t FORCE ROW LEVEL SECURITY;"
        self.assertNotIn("PGRM002", _sql_ids(sql))

    def test_pgrm003_triggers_using_true(self) -> None:
        sql = "CREATE POLICY p ON t FOR ALL USING (true);"
        self.assertIn("PGRM003", _sql_ids(sql))

    def test_pgrm003_triggers_using_1_eq_1(self) -> None:
        sql = "CREATE POLICY p ON t FOR SELECT USING (1 = 1);"
        self.assertIn("PGRM003", _sql_ids(sql))

    def test_pgrm003_triggers_with_check_true(self) -> None:
        sql = "CREATE POLICY p ON t FOR INSERT WITH CHECK (true);"
        self.assertIn("PGRM003", _sql_ids(sql))

    def test_pgrm003_clean_tenant_setting(self) -> None:
        sql = "CREATE POLICY p ON t FOR ALL USING (tenant_id = current_setting('app.t', true)::uuid) WITH CHECK (tenant_id = current_setting('app.t', true)::uuid);"
        self.assertNotIn("PGRM003", _sql_ids(sql))

    def test_pgrm004_triggers_ssn(self) -> None:
        self.assertIn("PGRM004", _sql_ids("CREATE TABLE u (id int, ssn text);"))

    def test_pgrm004_triggers_credit_card(self) -> None:
        self.assertIn("PGRM004", _sql_ids("CREATE TABLE u (id int, credit_card varchar(20));"))

    def test_pgrm004_triggers_passport(self) -> None:
        self.assertIn("PGRM004", _sql_ids("CREATE TABLE u (id int, passport text);"))

    def test_pgrm004_triggers_email(self) -> None:
        self.assertIn("PGRM004", _sql_ids("CREATE TABLE u (id int, email text);"))

    def test_pgrm004_triggers_phone(self) -> None:
        self.assertIn("PGRM004", _sql_ids("CREATE TABLE u (id int, phone text);"))

    def test_pgrm004_clean_bytea(self) -> None:
        self.assertNotIn("PGRM004", _sql_ids("CREATE TABLE u (id int, ssn bytea);"))

    def test_pgrm004_clean_enc_suffix(self) -> None:
        self.assertNotIn("PGRM004", _sql_ids("CREATE TABLE u (id int, ssn_enc text, email_masked text);"))

    def test_pgrm004_clean_vault_comment(self) -> None:
        self.assertNotIn("PGRM004", _sql_ids("CREATE TABLE u (id int, ssn text -- encrypted via vault\n);"))

    def test_pgrm004_clean_anon_security_label(self) -> None:
        sql = "CREATE TABLE u (id int, email text); SECURITY LABEL FOR anon ON COLUMN u.email IS 'MASKED';"
        self.assertNotIn("PGRM004", _sql_ids(sql))

    def test_pgrm005_triggers_superuser(self) -> None:
        self.assertIn("PGRM005", _sql_ids("CREATE ROLE r LOGIN SUPERUSER;"))

    def test_pgrm005_triggers_bypassrls(self) -> None:
        self.assertIn("PGRM005", _sql_ids("ALTER ROLE r BYPASSRLS;"))

    def test_pgrm005_triggers_create_user_superuser(self) -> None:
        self.assertIn("PGRM005", _sql_ids("CREATE USER svc SUPERUSER;"))

    def test_pgrm005_clean_nosuperuser_nobypassrls(self) -> None:
        self.assertNotIn("PGRM005", _sql_ids("CREATE ROLE r LOGIN NOSUPERUSER NOBYPASSRLS;"))

    def test_pgrm006_triggers_trust_local(self) -> None:
        self.assertIn("PGRM006", _hba_ids("local all postgres trust\n"))

    def test_pgrm006_triggers_md5_hostssl(self) -> None:
        self.assertIn("PGRM006", _hba_ids("hostssl app u 10.0.0.0/8 md5\n"))

    def test_pgrm006_triggers_password_hostssl(self) -> None:
        self.assertIn("PGRM006", _hba_ids("hostssl app u 10.0.0.0/8 password\n"))

    def test_pgrm006_clean_scram_and_peer(self) -> None:
        self.assertNotIn("PGRM006", _hba_ids("local all postgres peer\nhostssl app u 10.0.0.0/8 scram-sha-256\n"))

    def test_pgrm007_triggers_host_ipv4_wildcard(self) -> None:
        self.assertIn("PGRM007", _hba_ids("host all all 0.0.0.0/0 scram-sha-256\n"))

    def test_pgrm007_triggers_hostnossl_ipv6_wildcard(self) -> None:
        self.assertIn("PGRM007", _hba_ids("hostnossl app u ::/0 scram-sha-256\n"))

    def test_pgrm007_clean_hostnossl_reject(self) -> None:
        self.assertNotIn("PGRM007", _hba_ids("hostnossl all all 0.0.0.0/0 reject\n"))

    def test_pgrm007_clean_hostssl_private(self) -> None:
        self.assertNotIn("PGRM007", _hba_ids("hostssl app u 10.20.0.0/16 scram-sha-256\n"))

    def test_pgrm008_triggers_ssl_off(self) -> None:
        self.assertIn("PGRM008", _pgconf_ids("ssl = off\n"))

    def test_pgrm008_triggers_ssl_false(self) -> None:
        self.assertIn("PGRM008", _pgconf_ids("ssl = false\n"))

    def test_pgrm008_triggers_log_statement_all(self) -> None:
        self.assertIn("PGRM008", _pgconf_ids("log_statement = 'all'\n"))

    def test_pgrm008_clean_ssl_on_log_ddl(self) -> None:
        self.assertNotIn("PGRM008", _pgconf_ids("ssl = on\nlog_statement = 'ddl'\n"))


class TestSamplesReportersAndCLI(unittest.TestCase):
    def test_sample_vulnerable_schema_triggers_core_rules(self) -> None:
        rep = mini.scan_paths([BASE_DIR / "sample_vulnerable_schema.sql"])
        self.assertEqual(rep["status"], "FAIL")
        ids = {f["rule_id"] for f in rep["findings"]}
        self.assertTrue({"PGRM001", "PGRM002", "PGRM003", "PGRM004", "PGRM005"}.issubset(ids))

    def test_sample_hardened_schema_passes(self) -> None:
        rep = mini.scan_paths([BASE_DIR / "sample_hardened_schema.sql"])
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["findings"], [])

    def test_sample_vulnerable_pg_hba_triggers_pgrm006_pgrm007(self) -> None:
        rep = mini.scan_paths([BASE_DIR / "sample_vulnerable_pg_hba.conf"])
        self.assertEqual(rep["status"], "FAIL")
        ids = {f["rule_id"] for f in rep["findings"]}
        self.assertTrue({"PGRM006", "PGRM007"}.issubset(ids))

    def test_sample_hardened_pg_hba_passes(self) -> None:
        rep = mini.scan_paths([BASE_DIR / "sample_hardened_pg_hba.conf"])
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["findings"], [])

    def test_dual_upgrade_paths_present_in_json_report(self) -> None:
        rep = mini.scan_paths([BASE_DIR / "sample_hardened_schema.sql"])
        self.assertIn("LS-109", rep["upgrade_paths"]["solo_pro"])
        self.assertIn("LS-100", rep["upgrade_paths"]["enterprise_200_seat"])

    def test_render_text_contains_dual_upsell(self) -> None:
        rep = mini.scan_paths([BASE_DIR / "sample_vulnerable_schema.sql"])
        txt = mini.render_text(rep)
        self.assertIn("LS-109", txt)
        self.assertIn("LS-100", txt)
        self.assertIn("PGRM001", txt)

    def test_render_text_pass(self) -> None:
        rep = mini.scan_paths([BASE_DIR / "sample_hardened_schema.sql"])
        self.assertIn("PASS — Zero", mini.render_text(rep))

    def test_render_markdown_fail_and_pass(self) -> None:
        rep_fail = mini.scan_paths([BASE_DIR / "sample_vulnerable_schema.sql"])
        md_f = mini.render_markdown(rep_fail)
        self.assertIn("| # | Severity | Rule |", md_f)
        self.assertIn("LS-109", md_f)
        self.assertIn("LS-100", md_f)

        rep_pass = mini.scan_paths([BASE_DIR / "sample_hardened_schema.sql"])
        self.assertIn("PASS — Zero", mini.render_markdown(rep_pass))

    def test_cli_version(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--version"])
        self.assertEqual(rc, 0)
        self.assertIn("Product52", buf.getvalue())

    def test_cli_list_rules_text(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("PGRM008", buf.getvalue())

    def test_cli_list_rules_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules", "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_cli_hardened_exit_zero_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(BASE_DIR / "sample_hardened_schema.sql"), "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["status"], "PASS")

    def test_cli_vulnerable_exit_one(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(BASE_DIR / "sample_vulnerable_schema.sql")])
        self.assertEqual(rc, 1)

    def test_cli_output_file_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.md"
            rc = mini.main([str(BASE_DIR / "sample_vulnerable_pg_hba.conf"), "--format", "markdown", "--output", str(out)])
            self.assertEqual(rc, 1)
            self.assertIn("PGRM006", out.read_text(encoding="utf-8"))

    def test_cli_fail_on_critical_allows_high_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "postgresql.conf"
            p.write_text("ssl = off\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_crit = mini.main([str(p), "--fail-on", "CRITICAL"])
            self.assertEqual(rc_crit, 0)
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_high = mini.main([str(p), "--fail-on", "HIGH"])
            self.assertEqual(rc_high, 1)

    def test_directory_discovery_scans_samples(self) -> None:
        rep = mini.scan_paths([BASE_DIR])
        self.assertGreaterEqual(rep["files_scanned"], 4)

    def test_finding_to_dict_structure(self) -> None:
        f = mini.scan_pg_hba("pg_hba.conf", "local all postgres trust\n")[0]
        d = f.to_dict()
        self.assertEqual(d["rule_id"], "PGRM006")
        self.assertEqual(d["line"], 1)

    def test_unreadable_missing_path_handled(self) -> None:
        rep = mini.scan_paths([Path("/nonexistent/file.sql")])
        self.assertEqual(rep["files_scanned"], 0)
        self.assertEqual(rep["status"], "PASS")

    def test_comments_ignored_in_pg_hba_and_postgresql_conf(self) -> None:
        self.assertEqual(_hba_ids("# local all postgres trust\n\n"), set())
        self.assertEqual(_pgconf_ids("# ssl = off\n# log_statement = 'all'\n"), set())


if __name__ == "__main__":
    unittest.main()
