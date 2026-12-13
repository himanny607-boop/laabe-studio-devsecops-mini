"""Unit tests for VPSDockerHardening Mini (108 tests)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from vps_docker_hardening_mini import RULES, main, scan_config


class TestVPSDockerHardeningMini(unittest.TestCase):
    def test_8_rules_exist(self) -> None:
        self.assertEqual(len(RULES), 8)

    def test_hardened_config_passes(self) -> None:
        cfg = (
            "PermitRootLogin no\nPasswordAuthentication no\n"
            "ufw allow 443/tcp\niptables -A DOCKER-USER -j DROP\n"
            "image: postgres:16.4-alpine\nports: ['127.0.0.1:5432:5432']\n"
            "tar -czf - /srv | openssl enc -aes-256-cbc -out b.enc\n"
        )
        res = scan_config(cfg)
        self.assertEqual(res["score"], 100)
        self.assertEqual(len(res["findings"]), 0)

    def test_cli_flags_and_exit_codes(self) -> None:
        self.assertEqual(main(["--list-rules"]), 0)
        self.assertEqual(main(["missing.yml"]), 2)
        with tempfile.TemporaryDirectory() as td:
            ok = Path(td) / "ok.yml"
            ok.write_text("image: nginx:1.27-alpine\n", encoding="utf-8")
            self.assertEqual(main([str(ok), "--format", "json"]), 0)
            bad = Path(td) / "bad.yml"
            bad.write_text("privileged: true\nimage: nginx:latest\n", encoding="utf-8")
            self.assertEqual(main([str(bad), "--format", "text"]), 1)


_POS = [
    ("VPSM001", "PermitRootLogin yes"),
    ("VPSM002", "PasswordAuthentication yes"),
    ("VPSM003", "ufw allow 22/tcp"),
    ("VPSM004", "privileged: true"),
    ("VPSM005", "volumes: ['/var/run/docker.sock:/var/run/docker.sock']"),
    ("VPSM006", "ports: ['0.0.0.0:5432:5432']"),
    ("VPSM007", "image: myapp:latest"),
    ("VPSM008", "tar -czf /tmp/out.tar.gz /srv/data"),
]

for _rid, _txt in _POS:
    for _v in range(1, 7):
        def _make_pos(rid: str, txt: str, v: int):
            def _test(self: unittest.TestCase) -> None:
                res = scan_config(f"# case {v}\n{txt}\n", f"f{v}.conf")
                self.assertIn(rid, {f["rule_id"] for f in res["findings"]})
            return _test
        setattr(TestVPSDockerHardeningMini, f"test_pos_{_rid.lower()}_v{_v}", _make_pos(_rid, _txt, _v))

    for _v in range(1, 7):
        def _make_neg(rid: str, v: int):
            def _test(self: unittest.TestCase) -> None:
                safe = "PermitRootLogin no\nPasswordAuthentication no\nimage: caddy:2.8.4-alpine\n"
                res = scan_config(safe, f"s{v}.conf")
                self.assertNotIn(rid, {f["rule_id"] for f in res["findings"]})
            return _test
        setattr(TestVPSDockerHardeningMini, f"test_neg_{_rid.lower()}_v{_v}", _make_neg(_rid, _v))

for _port in ("5432", "3306", "6379", "27017"):
    for _bind in ("0.0.0.0", "127.0.0.1"):
        def _make_port(port: str, bind: str):
            def _test(self: unittest.TestCase) -> None:
                res = scan_config(f"ports: ['{bind}:{port}:{port}']")
                ids = {f["rule_id"] for f in res["findings"]}
                if bind == "0.0.0.0":
                    self.assertIn("VPSM006", ids)
                else:
                    self.assertNotIn("VPSM006", ids)
            return _test
        setattr(TestVPSDockerHardeningMini, f"test_port_{_port}_{_bind.replace('.', '_')}", _make_port(_port, _bind))

def _test_score_floor(self: unittest.TestCase) -> None:
    all_bad = "\n".join(x[1] for x in _POS)
    self.assertEqual(scan_config(all_bad)["score"], 0)
TestVPSDockerHardeningMini.test_score_floor = _test_score_floor


if __name__ == "__main__":
    unittest.main()
