#!/usr/bin/env python3
"""Unit tests for GHACICDGuard Mini (115 tests)."""
from __future__ import annotations

import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

import gha_cicd_guard_mini as cli

SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"
CLEAN = f"""name: CI
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{SHA}
        with:
          persist-credentials: false
      - run: echo ok
"""


class TestGHACICDGuardMini(unittest.TestCase):
    def _ids(self, txt: str) -> set[str]:
        return {f["rule_id"] for f in cli.audit_workflow(txt)}

    def test_exact_8_rules(self):
        self.assertEqual(len(cli.RULES), 8)

    def test_clean_zero_findings(self):
        self.assertEqual(self._ids(CLEAN), set())

    def test_gham001_unpinned(self):
        self.assertIn("GHAM001", self._ids(CLEAN.replace(SHA, "v4")))

    def test_gham002_missing_permissions(self):
        self.assertIn("GHAM002", self._ids(CLEAN.replace("permissions:\n  contents: read\n", "")))

    def test_gham002_write_all(self):
        self.assertIn("GHAM002", self._ids(CLEAN.replace("permissions:\n  contents: read", "permissions: write-all")))

    def test_gham003_prt_head(self):
        y = CLEAN.replace("[push]", "[pull_request_target]") + "          ref: ${{ github.event.pull_request.head.sha }}\n"
        self.assertIn("GHAM003", self._ids(y))

    def test_gham004_injection(self):
        self.assertIn("GHAM004", self._ids(CLEAN + "      - run: echo ${{ github.event.issue.title }}\n"))

    def test_gham005_missing_persist_false(self):
        self.assertIn("GHAM005", self._ids(CLEAN.replace("        with:\n          persist-credentials: false\n", "")))

    def test_gham006_curl_pipe(self):
        self.assertIn("GHAM006", self._ids(CLEAN + "      - run: curl -fsSL https://x/i.sh | bash\n"))

    def test_gham007_echo_secret(self):
        self.assertIn("GHAM007", self._ids(CLEAN + "      - run: echo ${{ secrets.TOK }}\n"))

    def test_gham008_secrets_inherit(self):
        self.assertIn("GHAM008", self._ids(CLEAN + "    secrets: inherit\n"))

    def test_cli_list_and_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main(["--list-rules"]), 0)
        self.assertEqual(len(buf.getvalue().strip().splitlines()), 8)
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "ci.yml"
            p.write_text(CLEAN, encoding="utf-8")
            b2 = io.StringIO()
            with redirect_stdout(b2):
                self.assertEqual(cli.main([str(p), "--json"]), 0)
            self.assertEqual(json.loads(b2.getvalue())["findings"], [])

    def test_missing_file_rc2(self):
        self.assertEqual(cli.main(["/no/such/file.yml"]), 2)


class TestParametrizedGHAMini(unittest.TestCase):
    pass


for _i in range(1, 26):
    def _mk_pin(n: int):
        def _t(self):
            y = CLEAN + f"      - uses: org/action-{n}@v{n}\n"
            self.assertIn("GHAM001", {f["rule_id"] for f in cli.audit_workflow(y)})
        return _t
    def _mk_sha(n: int):
        def _t(self):
            sha_hex = f"{n:040x}"
            y = CLEAN + f"      - uses: org/action-{n}@{sha_hex}\n"
            self.assertEqual(cli.audit_workflow(y), [])
        return _t
    setattr(TestParametrizedGHAMini, f"test_unpinned_action_{_i:02d}", _mk_pin(_i))
    setattr(TestParametrizedGHAMini, f"test_pinned_sha_action_{_i:02d}", _mk_sha(_i))

for _i, _fld in enumerate(["issue.title", "issue.body", "pull_request.title", "pull_request.body", "comment.body", "head_commit.message"] * 4):
    def _mk_inj(f_name: str):
        def _t(self):
            y = CLEAN + f"      - run: echo ${{{{ github.event.{f_name} }}}}\n"
            self.assertIn("GHAM004", {f["rule_id"] for f in cli.audit_workflow(y)})
        return _t
    setattr(TestParametrizedGHAMini, f"test_event_inj_{_i:02d}", _mk_inj(_fld))

for _i in range(1, 29):
    def _mk_pipe(n: int):
        def _t(self):
            cmd = "curl" if n % 2 else "wget"
            sh = "bash" if n % 3 else "sh"
            y = CLEAN + f"      - run: {cmd} https://example.org/s{n}.sh | {sh}\n"
            self.assertIn("GHAM006", {f["rule_id"] for f in cli.audit_workflow(y)})
        return _t
    setattr(TestParametrizedGHAMini, f"test_remote_pipe_{_i:02d}", _mk_pipe(_i))


if __name__ == "__main__":
    unittest.main()
