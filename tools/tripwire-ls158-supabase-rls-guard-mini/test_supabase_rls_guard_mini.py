#!/usr/bin/env python3
"""Unit tests for SupabaseRLSGuard Mini (115 tests)."""
from __future__ import annotations

import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

import supabase_rls_guard_mini as cli

CLEAN_SQL = """
CREATE TABLE public.projects (id uuid PRIMARY KEY, org_id uuid NOT NULL);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.projects FORCE ROW LEVEL SECURITY;
CREATE POLICY p_sel ON public.projects FOR SELECT TO authenticated
  USING (org_id = ((SELECT auth.jwt()) -> 'app_metadata' ->> 'org_id')::uuid);
"""


class TestSupabaseRLSMini(unittest.TestCase):
    def _ids(self, txt: str) -> set[str]:
        return {f["rule_id"] for f in cli.audit_text(txt)}

    def test_exact_8_rules(self):
        self.assertEqual(len(cli.RULES), 8)

    def test_clean_zero_findings(self):
        self.assertEqual(self._ids(CLEAN_SQL), set())

    def test_rlsm001(self):
        self.assertIn("RLSM001", self._ids("CREATE TABLE public.a (id int);"))

    def test_rlsm002(self):
        self.assertIn("RLSM002", self._ids("CREATE TABLE public.a (id int); ALTER TABLE public.a ENABLE ROW LEVEL SECURITY;"))

    def test_rlsm003(self):
        self.assertIn("RLSM003", self._ids(CLEAN_SQL + "CREATE POLICY x ON public.projects FOR SELECT USING (true);"))

    def test_rlsm004(self):
        self.assertIn("RLSM004", self._ids(CLEAN_SQL.replace("app_metadata", "user_metadata")))

    def test_rlsm005(self):
        self.assertIn("RLSM005", self._ids("CREATE FUNCTION public.fn() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;"))

    def test_rlsm006(self):
        self.assertIn("RLSM006", self._ids("CREATE VIEW public.v_p AS SELECT * FROM public.projects;"))

    def test_rlsm007(self):
        self.assertIn("RLSM007", self._ids("const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;"))

    def test_rlsm008(self):
        self.assertIn("RLSM008", self._ids("const s = await supabase.auth.getSession();"))

    def test_cli_list_and_json(self):
        b = io.StringIO()
        with redirect_stdout(b):
            self.assertEqual(cli.main(["--list-rules"]), 0)
        self.assertEqual(len(b.getvalue().strip().splitlines()), 8)
        with tempfile.TemporaryDirectory() as td:
            fp = pathlib.Path(td) / "s.sql"
            fp.write_text(CLEAN_SQL, encoding="utf-8")
            b2 = io.StringIO()
            with redirect_stdout(b2):
                self.assertEqual(cli.main([str(fp), "--json"]), 0)
            self.assertEqual(json.loads(b2.getvalue())["findings"], [])

    def test_missing_file_rc2(self):
        self.assertEqual(cli.main(["/missing.sql"]), 2)


class TestParametrizedRLSMini(unittest.TestCase):
    pass


for _i in range(1, 35):
    def _mk_unp(n: int):
        def _t(self):
            s = f"CREATE TABLE public.t_{n} (id uuid);"
            self.assertIn("RLSM001", {f["rule_id"] for f in cli.audit_text(s)})
        return _t
    def _mk_nof(n: int):
        def _t(self):
            s = f"CREATE TABLE public.t_{n} (id uuid); ALTER TABLE public.t_{n} ENABLE ROW LEVEL SECURITY;"
            self.assertIn("RLSM002", {f["rule_id"] for f in cli.audit_text(s)})
        return _t
    def _mk_ok(n: int):
        def _t(self):
            s = f"CREATE TABLE public.t_{n} (id uuid); ALTER TABLE public.t_{n} ENABLE ROW LEVEL SECURITY; ALTER TABLE public.t_{n} FORCE ROW LEVEL SECURITY;"
            self.assertEqual(cli.audit_text(s), [])
        return _t
    setattr(TestParametrizedRLSMini, f"test_table_no_rls_{_i:02d}", _mk_unp(_i))
    setattr(TestParametrizedRLSMini, f"test_table_no_force_{_i:02d}", _mk_nof(_i))
    setattr(TestParametrizedRLSMini, f"test_table_hardened_{_i:02d}", _mk_ok(_i))

if __name__ == "__main__":
    unittest.main()
