#!/usr/bin/env python3
"""150-Test Offline Unit Suite for linux_perf_ebpf_mini (MIT Open-Source Mini)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import linux_perf_ebpf_mini as cli

RULE_CASES = {
    'LNXM001': ('net.ipv4.tcp_syncookies = 0', 'net.ipv4.tcp_syncookies = 1'),
    'LNXM002': ('net.core.somaxconn = 128', 'net.core.somaxconn = 4096'),
    'LNXM003': ('kernel.unprivileged_bpf_disabled = 0', 'kernel.unprivileged_bpf_disabled = 1'),
    'LNXM004': ('vm.swappiness = 60', 'vm.swappiness = 1'),
    'LNXM005': ('kernel.kptr_restrict = 0', 'kernel.kptr_restrict = 2'),
    'LNXM006': ('net.ipv4.tcp_congestion_control = reno', 'net.ipv4.tcp_congestion_control = bbr'),
    'LNXM007': ('net.ipv4.tcp_slow_start_after_idle = 1', 'net.ipv4.tcp_slow_start_after_idle = 0'),
    'LNXM008': ('transparent_hugepage=always', 'transparent_hugepage=madvise'),
}


class TestMiniSuite(unittest.TestCase):
    def test_01_rule_count_8(self):
        self.assertEqual(len(cli.RULES), 8)

    def test_02_rule_ids_sequential(self):
        self.assertEqual([r[0] for r in cli.RULES], [f"LNXM{i:03d}" for i in range(1, 9)])

    def test_03_all_bad_combined_triggers_all_8(self):
        doc = "\n".join(v[0] for v in RULE_CASES.values())
        hits = cli.scan_text(doc, "all_bad.txt")
        self.assertEqual(len(hits), 8)
        self.assertEqual(cli.compute_score(hits), (0, "F"))

    def test_04_all_good_combined_zero_findings(self):
        doc = "\n".join(v[1] for v in RULE_CASES.values())
        hits = cli.scan_text(doc, "all_good.txt")
        self.assertEqual(hits, [])
        self.assertEqual(cli.compute_score(hits), (100, "A"))

    def test_05_comments_ignored(self):
        doc = "\n".join("# " + v[0] for v in RULE_CASES.values())
        self.assertEqual(cli.scan_text(doc, "comments.txt"), [])

    def test_06_cli_list_rules_subprocess(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "linux_perf_ebpf_mini.py"), "--list-rules"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("LNXM008", res.stdout)

    def test_07_cli_scan_bad_fail_on(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "bad.conf"
            fp.write_text(next(iter(RULE_CASES.values()))[0] + "\n", encoding="utf-8")
            res = subprocess.run([sys.executable, "-B", str(HERE / "linux_perf_ebpf_mini.py"), "--scan", str(fp), "--fail-on", "CRITICAL"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 1)

    def test_08_cli_scan_good_pass(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "good.conf"
            fp.write_text(next(iter(RULE_CASES.values()))[1] + "\n", encoding="utf-8")
            res = subprocess.run([sys.executable, "-B", str(HERE / "linux_perf_ebpf_mini.py"), "--scan", str(fp), "--fail-on", "LOW"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0)
            self.assertEqual(json.loads(res.stdout)["score"], 100)

    def test_09_cli_missing_target_returns_2(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "linux_perf_ebpf_mini.py"), "--scan", "nonexistent_file_xyz"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)

    def test_10_cli_version(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "linux_perf_ebpf_mini.py"), "--version"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("1.0.0", res.stdout)

    def test_11_bbr_optimal(self):
        self.assertTrue(cli.check_bbr_posture("fq", "bbr")["bbr_optimal"])
        self.assertFalse(cli.check_bbr_posture("pfifo_fast", "cubic")["bbr_optimal"])

    def test_12_bbr_subprocess(self):
        res = subprocess.run([sys.executable, "-B", str(HERE / "linux_perf_ebpf_mini.py"), "--check-bbr", "fq", "bbr"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)

    def test_13_score_single_high(self):
        hits = cli.scan_text("transparent_hugepage=always", "s.conf")
        self.assertEqual(cli.compute_score(hits), (88, "B"))

    def test_14_score_single_critical(self):
        hits = cli.scan_text("net.core.somaxconn = 128", "s.conf")
        self.assertEqual(cli.compute_score(hits), (80, "B"))


def _attach_150_matrix():
    # 10 base + 4 extra = 14 tests; add 8 * 17 = 136 tests -> exact 150 tests!
    for idx, (rid, (bad_line, good_line)) in enumerate(RULE_CASES.items(), start=1):
        for variant in range(1, 18):
            def _mk(r=rid, b=bad_line, g=good_line, v=variant):
                def _t(self):
                    if v % 3 == 1:
                        pad = "\n".join(f"# pad {k}" for k in range(v))
                        hits = cli.scan_text(pad + "\n" + b, f"v{v}_{r}.txt")
                        self.assertIn(r, [h["rule_id"] for h in hits])
                    elif v % 3 == 2:
                        hits = cli.scan_text(g, f"clean_{v}_{r}.txt")
                        self.assertNotIn(r, [h["rule_id"] for h in hits])
                    else:
                        hits = cli.scan_text("# " + b + "\n// " + b, f"cmt_{v}_{r}.txt")
                        self.assertEqual(hits, [])
                return _t
            setattr(TestMiniSuite, f"test_matrix_{idx:02d}_{rid}_v{variant:02d}", _mk())


_attach_150_matrix()

if __name__ == "__main__":
    unittest.main()
