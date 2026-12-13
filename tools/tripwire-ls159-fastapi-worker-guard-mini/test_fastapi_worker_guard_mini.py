#!/usr/bin/env python3
"""Unit tests for FastAPIWorkerGuard Mini (115 tests)."""
from __future__ import annotations

import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

import fastapi_worker_guard_mini as cli


class TestFastAPIWorkerMini(unittest.TestCase):
    def _ids(self, code: str) -> set[str]:
        return {f["rule_id"] for f in cli.audit_python(code)}

    def test_exact_8_rules(self):
        self.assertEqual(len(cli.RULES), 8)

    def test_clean_code(self):
        self.assertEqual(self._ids("import asyncio\nq = asyncio.Queue(maxsize=64)\nasync def f():\n  await asyncio.sleep(0.1)\n"), set())

    def test_fawm001(self):
        self.assertIn("FAWM001", self._ids("import time\nasync def f():\n  time.sleep(1)\n"))

    def test_fawm002(self):
        self.assertIn("FAWM002", self._ids("import requests\nasync def f():\n  requests.post('https://x')\n"))

    def test_fawm003(self):
        self.assertIn("FAWM003", self._ids("import asyncio\nq = asyncio.Queue()\n"))

    def test_fawm004(self):
        self.assertIn("FAWM004", self._ids("import asyncio\nasync def f():\n  asyncio.create_task(g())\n"))

    def test_fawm005(self):
        self.assertIn("FAWM005", self._ids("import functools\n@functools.lru_cache(maxsize=None)\ndef f(x): return x\n"))

    def test_fawm006(self):
        self.assertIn("FAWM006", self._ids("c = {'allow_origins': ['*'], 'allow_credentials': True}\n"))

    def test_fawm007(self):
        self.assertIn("FAWM007", self._ids("import subprocess\nsubprocess.Popen('id', shell=True)\n"))

    def test_fawm008(self):
        self.assertIn("FAWM008", self._ids("import pickle\npickle.loads(b'')\n"))

    def test_capacity_invalid(self):
        with self.assertRaises(ValueError):
            cli.estimate_capacity(0, 10, 50)

    def test_cli_list_and_json(self):
        b = io.StringIO()
        with redirect_stdout(b):
            self.assertEqual(cli.main(["--list-rules"]), 0)
        self.assertEqual(len(b.getvalue().strip().splitlines()), 8)
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "ok.py"
            p.write_text("import asyncio\nq = asyncio.Queue(maxsize=32)\n", encoding="utf-8")
            b2 = io.StringIO()
            with redirect_stdout(b2):
                self.assertEqual(cli.main([str(p), "--json"]), 0)
            self.assertEqual(json.loads(b2.getvalue())["findings"], [])

    def test_missing_file_rc2(self):
        self.assertEqual(cli.main(["/no/such/worker.py"]), 2)


class TestParametrizedFastAPIMini(unittest.TestCase):
    pass


for _w in (1, 2, 4, 8):
    for _c in (16, 32, 64, 128):
        for _ms in (25.0, 50.0, 100.0, 200.0):
            def _mk_cap(w: int, c: int, ms: float):
                def _t(self):
                    r = cli.estimate_capacity(w, c, ms)
                    self.assertEqual(r["inflight"], float(w * c))
                    self.assertGreater(r["safe_rps"], 0.0)
                    self.assertGreater(r["ram_budget_mb"], 100.0)
                return _t
            setattr(TestParametrizedFastAPIMini, f"test_cap_w{_w}_c{_c}_ms{int(_ms)}", _mk_cap(_w, _c, _ms))

for _i in range(1, 39):
    def _mk_blk(n: int):
        def _t(self):
            fn = "get" if n % 2 else "post"
            code = f"import requests\nasync def h_{n}():\n  requests.{fn}('https://api.example.invalid/{n}')\n"
            self.assertIn("FAWM002", {f["rule_id"] for f in cli.audit_python(code)})
        return _t
    setattr(TestParametrizedFastAPIMini, f"test_requests_async_{_i:02d}", _mk_blk(_i))


if __name__ == "__main__":
    unittest.main()
