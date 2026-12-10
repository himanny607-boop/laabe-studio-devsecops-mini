"""PostgresRLS Mini (Product38) 自动化单元测试套件（36 条）。"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import pg_rls_mini as mini


def _rids(sql: str):
    return {f.rule_id for f in mini.scan_sql_text("t.sql", sql)}


class TestPgRLSMini(unittest.TestCase):
    def test_01_version_and_sku(self):
        self.assertEqual(mini.__version__, "1.0.0")
        self.assertEqual(mini.__sku__, "Product38")

    def test_02_has_8_core_rules(self):
        self.assertEqual(len(mini.RULES), 8)
        for i in range(1, 9):
            self.assertIn(f"RLSM00{i}", mini.RULES)

    def test_03_splitter_handles_dollar_quotes(self):
        sql = "CREATE FUNCTION f() RETURNS void AS $$ BEGIN PERFORM 1; END; $$ LANGUAGE plpgsql; SELECT 1;"
        self.assertEqual(len(mini.split_statements(sql)), 2)

    def test_04_splitter_handles_comments(self):
        sql = "-- ignore;\n/* block ; */\nSELECT 1;"
        self.assertEqual(len(mini.split_statements(sql)), 1)

    def test_05_rlsm001_sensitive_table_without_rls(self):
        sql = "CREATE TABLE public.users (id uuid PRIMARY KEY, email text);"
        self.assertIn("RLSM001", _rids(sql))

    def test_06_rlsm001_tenant_column_without_rls(self):
        sql = "CREATE TABLE public.widgets (id uuid PRIMARY KEY, tenant_id uuid);"
        self.assertIn("RLSM001", _rids(sql))

    def test_07_rlsm001_non_sensitive_lookup_table_passes(self):
        sql = "CREATE TABLE public.countries (code text PRIMARY KEY, label text);"
        self.assertEqual(_rids(sql), set())

    def test_08_rlsm002_enable_without_force(self):
        sql = "ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;"
        self.assertIn("RLSM002", _rids(sql))

    def test_09_rlsm002_enable_and_force_passes(self):
        sql = "ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY; ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;"
        self.assertNotIn("RLSM002", _rids(sql))

    def test_10_rlsm003_zero_policies(self):
        sql = "ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY; ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;"
        self.assertIn("RLSM003", _rids(sql))

    def test_11_rlsm003_with_policy_passes(self):
        sql = """
        ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;
        CREATE POLICY p ON public.invoices FOR ALL TO authenticated USING ((SELECT auth.uid()) = user_id);
        """
        self.assertNotIn("RLSM003", _rids(sql))

    def test_12_rlsm004_using_true(self):
        sql = "CREATE POLICY p ON public.invoices FOR SELECT USING (true);"
        self.assertIn("RLSM004", _rids(sql))

    def test_13_rlsm004_using_1_eq_1(self):
        sql = "CREATE POLICY p ON public.invoices FOR SELECT USING (1 = 1);"
        self.assertIn("RLSM004", _rids(sql))

    def test_14_rlsm004_scoped_using_passes(self):
        sql = "CREATE POLICY p ON public.invoices FOR SELECT USING ((SELECT auth.uid()) = user_id);"
        self.assertNotIn("RLSM004", _rids(sql))

    def test_15_rlsm005_with_check_true(self):
        sql = "CREATE POLICY p ON public.invoices FOR INSERT WITH CHECK (true);"
        self.assertIn("RLSM005", _rids(sql))

    def test_16_rlsm005_using_and_with_check_true(self):
        sql = "CREATE POLICY p ON public.invoices FOR ALL USING (true) WITH CHECK (true);"
        rids = _rids(sql)
        self.assertIn("RLSM004", rids)
        self.assertIn("RLSM005", rids)

    def test_17_rlsm005_scoped_with_check_passes(self):
        sql = "CREATE POLICY p ON public.invoices FOR INSERT WITH CHECK ((SELECT auth.uid()) = user_id);"
        self.assertNotIn("RLSM005", _rids(sql))

    def test_18_rlsm006_security_definer_missing_search_path(self):
        sql = "CREATE FUNCTION public.fn() RETURNS void LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;"
        self.assertIn("RLSM006", _rids(sql))

    def test_19_rlsm006_security_definer_public_search_path(self):
        sql = "CREATE FUNCTION public.fn() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$ SELECT 1; $$;"
        self.assertIn("RLSM006", _rids(sql))

    def test_20_rlsm006_security_definer_safe_search_path_passes(self):
        sql = "CREATE FUNCTION public.fn() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1; $$;"
        self.assertNotIn("RLSM006", _rids(sql))

    def test_21_rlsm006_security_invoker_passes(self):
        sql = "CREATE FUNCTION public.fn() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;"
        self.assertNotIn("RLSM006", _rids(sql))

    def test_22_rlsm007_grant_all_public(self):
        sql = "GRANT ALL ON TABLE public.invoices TO PUBLIC;"
        self.assertIn("RLSM007", _rids(sql))

    def test_23_rlsm007_grant_delete_anon(self):
        sql = "GRANT DELETE ON TABLE public.invoices TO anon;"
        self.assertIn("RLSM007", _rids(sql))

    def test_24_rlsm007_grant_select_authenticated_passes(self):
        sql = "GRANT SELECT ON TABLE public.invoices TO authenticated;"
        self.assertNotIn("RLSM007", _rids(sql))

    def test_25_rlsm008_user_metadata_escalation(self):
        sql = "CREATE POLICY p ON public.invoices FOR ALL USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');"
        self.assertIn("RLSM008", _rids(sql))

    def test_26_rlsm008_raw_user_meta_data(self):
        sql = "CREATE POLICY p ON public.invoices FOR ALL USING ((raw_user_meta_data ->> 'admin') = 'true');"
        self.assertIn("RLSM008", _rids(sql))

    def test_27_rlsm008_disable_rls(self):
        sql = "ALTER TABLE public.invoices DISABLE ROW LEVEL SECURITY;"
        self.assertIn("RLSM008", _rids(sql))

    def test_28_rlsm008_app_metadata_passes(self):
        sql = "CREATE POLICY p ON public.invoices FOR ALL USING ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');"
        self.assertNotIn("RLSM008", _rids(sql))

    def test_29_sample_hardened_zero_findings(self):
        base = Path(__file__).resolve().parent
        rep = mini.scan_paths([str(base / "sample_hardened_schema.sql")])
        self.assertEqual(rep["total_findings"], 0)
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["grade"], "A+")

    def test_30_sample_vulnerable_triggers_all_critical_checks(self):
        base = Path(__file__).resolve().parent
        rep = mini.scan_paths([str(base / "sample_vulnerable_schema.sql")])
        rids = {f["rule_id"] for f in rep["findings"]}
        for expected in ("RLSM001", "RLSM002", "RLSM004", "RLSM005", "RLSM006", "RLSM007", "RLSM008"):
            self.assertIn(expected, rids)

    def test_31_render_text_contains_upgrade_link(self):
        base = Path(__file__).resolve().parent
        txt = mini.render_text(mini.scan_paths([str(base / "sample_hardened_schema.sql")]))
        self.assertIn("LS-68", txt)
        self.assertIn("laabe-studio.pages.dev", txt)

    def test_32_cli_list_rules(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("RLSM008", buf.getvalue())

    def test_33_cli_json_output_file(self):
        base = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out.json")
            rc = mini.main([str(base / "sample_hardened_schema.sql"), "-f", "json", "-o", out])
            self.assertEqual(rc, 0)
            data = json.loads(Path(out).read_text(encoding="utf-8"))
            self.assertEqual(data["score"], 100)

    def test_34_cli_fail_on_vulnerable_returns_1(self):
        base = Path(__file__).resolve().parent
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([str(base / "sample_vulnerable_schema.sql"), "--fail-on", "CRITICAL"])
        self.assertEqual(rc, 1)

    def test_35_cli_directory_scan(self):
        base = Path(__file__).resolve().parent
        rep = mini.scan_paths([str(base)])
        self.assertGreaterEqual(rep["files_scanned"], 2)

    def test_36_cli_missing_file_returns_2(self):
        self.assertEqual(mini.main(["/nonexistent_pg_mini_123.sql"]), 2)


if __name__ == "__main__":
    unittest.main()
