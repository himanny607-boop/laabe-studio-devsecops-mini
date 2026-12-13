"""Unit tests for APIP99Latency Mini (115 deterministic tests)."""
from __future__ import annotations

import unittest

import api_p99_latency_mini as mod


class TestAPIP99LatencyMini(unittest.TestCase):
    def test_8_rules(self) -> None:
        self.assertEqual(len(mod.RULES), 8)
        self.assertEqual([r.rule_id for r in mod.RULES], [f"APIM{i:03d}" for i in range(1, 9)])

    def test_healthy_baseline_zero_flags(self) -> None:
        res = mod.simulate_p99(
            peak_rps=1000, rate_limit_rps=1500, cdn_hit_pct=45, l2_hit_pct=65,
            origin_p50_ms=20, origin_p99_ms=95, fanout_calls=2, workers=64, slo_p99_ms=200,
        )
        self.assertTrue(res["slo_pass"])
        self.assertEqual(res["flags"], [])

    def test_apim001_throttling(self) -> None:
        self.assertIn("APIM001", mod.simulate_p99(peak_rps=2000, rate_limit_rps=1000)["flags"])

    def test_apim002_low_cache(self) -> None:
        self.assertIn("APIM002", mod.simulate_p99(cdn_hit_pct=5, l2_hit_pct=10)["flags"])

    def test_apim003_saturation(self) -> None:
        self.assertIn("APIM003", mod.simulate_p99(peak_rps=3000, rate_limit_rps=3000, cdn_hit_pct=0, l2_hit_pct=0, origin_p50_ms=50, workers=32)["flags"])

    def test_apim004_high_fanout(self) -> None:
        self.assertIn("APIM004", mod.simulate_p99(fanout_calls=8)["flags"])

    def test_apim005_no_jitter(self) -> None:
        self.assertIn("APIM005", mod.simulate_p99(ttl_jitter=False)["flags"])

    def test_apim006_no_singleflight(self) -> None:
        self.assertIn("APIM006", mod.simulate_p99(singleflight=False)["flags"])

    def test_apim007_slo_breach(self) -> None:
        self.assertIn("APIM007", mod.simulate_p99(origin_p99_ms=350, slo_p99_ms=150)["flags"])

    def test_apim008_dispersion(self) -> None:
        self.assertIn("APIM008", mod.simulate_p99(origin_p50_ms=20, origin_p99_ms=200)["flags"])

    def test_cli_modes(self) -> None:
        self.assertEqual(mod.main(["--list-rules"]), 0)
        self.assertEqual(mod.main(["--peak-rps", "1000", "--cdn-hit", "50", "--l2-hit", "70"]), 0)
        self.assertEqual(mod.main(["--peak-rps", "4000", "--rate-limit-rps", "4000", "--cdn-hit", "0", "--l2-hit", "0", "--fanout", "8"]), 1)

    def test_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            mod.simulate_p99(peak_rps=0)
        with self.assertRaises(ValueError):
            mod.simulate_p99(origin_p50_ms=100, origin_p99_ms=50)
        with self.assertRaises(ValueError):
            mod.simulate_p99(cdn_hit_pct=150)


for _i in range(1, 104):
    def _mk(idx=_i):
        def _fn(self: unittest.TestCase) -> None:
            rps = 200 + idx * 45
            cdn = (idx * 7) % 85
            l2 = (idx * 11) % 85
            fan = (idx % 6) + 1
            res = mod.simulate_p99(peak_rps=rps, rate_limit_rps=rps + 200, cdn_hit_pct=cdn, l2_hit_pct=l2, fanout_calls=fan, workers=96)
            self.assertGreater(res["projected_p99_ms"], 0)
            self.assertGreaterEqual(res["cache_hit_pct"], 0)
            self.assertLessEqual(res["origin_rps"], rps)
        return _fn
    setattr(TestAPIP99LatencyMini, f"test_sim_matrix_{_i:03d}", _mk())


if __name__ == "__main__":
    unittest.main()
