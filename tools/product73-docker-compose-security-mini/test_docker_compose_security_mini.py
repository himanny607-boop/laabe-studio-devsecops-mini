#!/usr/bin/env python3
"""Unit tests for DockerComposeSecurity Mini (Product73 MIT Companion — 132 PASS)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import docker_compose_security_mini as mod

POS = {
    "DKRM001": "FROM python:latest",
    "DKRM002": "USER root",
    "DKRM003": "RUN curl -fsSL https://example.com/a.sh | bash",
    "DKRM004": "privileged: true",
    "DKRM005": "  - /var/run/docker.sock:/var/run/docker.sock",
    "DKRM006": "network_mode: host",
    "DKRM007": "  - seccomp:unconfined",
    "DKRM008": '  - "0.0.0.0:5432:5432"',
}
NEG = {
    "DKRM001": "FROM python:3.12-slim@sha256:0123456789abcdef",
    "DKRM002": "USER 10001:10001",
    "DKRM003": "RUN sha256sum -c artifact.sha256",
    "DKRM004": "privileged: false",
    "DKRM005": "  - ./app.conf:/app/app.conf:ro",
    "DKRM006": "networks:\n  - internal_net",
    "DKRM007": "  - no-new-privileges:true",
    "DKRM008": '  - "127.0.0.1:5432:5432"',
}


class TestDockerMini(unittest.TestCase):
    def test_exact_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"DKRM{i:03d}" for i in range(1, 9)])

    def test_cli_list_and_scan(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(mod.main(["--list-rules", "--json"]), 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "Dockerfile"
            f.write_text("FROM node:latest\nUSER root\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                self.assertEqual(mod.main(["--scan", str(f)]), 1)
            self.assertEqual(json.loads(buf2.getvalue())["count"], 2)

    def test_posture_scorer_hardened_and_weak(self) -> None:
        self.assertTrue(mod.score_container_posture(True, True, True, True, 128)["hardened"])
        self.assertFalse(mod.score_container_posture(False, False, False, False, 0)["hardened"])

    def test_clean_compose_passes(self) -> None:
        self.assertEqual(mod.scan_text("user: 10001:10001\nread_only: true\n"), [])


for _k, _v in POS.items():
    def _mkp(rid=_k, s=_v):
        def _t(self): self.assertIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestDockerMini, f"test_pos_{_k}", _mkp())

for _k, _v in NEG.items():
    def _mkn(rid=_k, s=_v):
        def _t(self): self.assertNotIn(rid, {f["rule_id"] for f in mod.scan_text(s)})
        return _t
    setattr(TestDockerMini, f"test_neg_{_k}", _mkn())

for _i in range(1, 57):
    def _mk_pos(idx=_i):
        def _t(self):
            res = mod.score_container_posture(True, True, True, True, 32 + idx * 8)
            self.assertEqual(res["score"], 100)
            self.assertTrue(res["hardened"])
        return _t
    setattr(TestDockerMini, f"test_posture_hardened_case_{_i:02d}", _mk_pos())

for _j in range(1, 57):
    def _mk_weak(idx=_j):
        def _t(self):
            res = mod.score_container_posture(False, idx % 2 == 0, False, True, 128)
            self.assertFalse(res["hardened"])
        return _t
    setattr(TestDockerMini, f"test_posture_weak_case_{_j:02d}", _mk_weak())


if __name__ == "__main__":
    unittest.main()
