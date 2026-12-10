"""Unit test suite for CronLint Mini (single-file zero-dependency CLI)."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime

import cronlint_mini as cm


class TestCronLintMini(unittest.TestCase):
    def test_01_wildcard_expression(self) -> None:
        parsed = cm.parse_cron("* * * * *")
        self.assertEqual(len(parsed.minutes), 60)
        self.assertEqual(len(parsed.hours), 24)
        self.assertEqual(len(parsed.days_of_month), 31)
        self.assertEqual(len(parsed.months), 12)
        self.assertEqual(len(parsed.days_of_week), 7)

    def test_02_step_and_range_expression(self) -> None:
        parsed = cm.parse_cron("*/15 9-17 * * 1-5")
        self.assertEqual(sorted(parsed.minutes), [0, 15, 30, 45])
        self.assertEqual(sorted(parsed.hours), list(range(9, 18)))
        self.assertEqual(sorted(parsed.days_of_week), [1, 2, 3, 4, 5])

    def test_03_list_and_range_step(self) -> None:
        parsed = cm.parse_cron("0,10-30/10 6,18 1,15 * *")
        self.assertEqual(sorted(parsed.minutes), [0, 10, 20, 30])
        self.assertEqual(sorted(parsed.hours), [6, 18])
        self.assertEqual(sorted(parsed.days_of_month), [1, 15])

    def test_04_month_and_weekday_aliases(self) -> None:
        parsed = cm.parse_cron("30 8 * JAN,DEC MON-FRI")
        self.assertEqual(sorted(parsed.months), [1, 12])
        self.assertEqual(sorted(parsed.days_of_week), [1, 2, 3, 4, 5])

    def test_05_sunday_seven_alias(self) -> None:
        parsed = cm.parse_cron("0 0 * * 7")
        self.assertEqual(sorted(parsed.days_of_week), [0])
        parsed_r = cm.parse_cron("0 0 * * 5-7")
        self.assertEqual(sorted(parsed_r.days_of_week), [0, 5, 6])

    def test_06_macros_supported(self) -> None:
        self.assertEqual(cm.parse_cron("@daily").normalized, "0 0 * * *")
        self.assertEqual(cm.parse_cron("@hourly").normalized, "0 * * * *")
        self.assertEqual(cm.parse_cron("@weekly").normalized, "0 0 * * 0")
        self.assertEqual(cm.parse_cron("@monthly").normalized, "0 0 1 * *")
        self.assertEqual(cm.parse_cron("@yearly").normalized, "0 0 1 1 *")

    def test_07_invalid_field_count_rejected(self) -> None:
        with self.assertRaises(cm.CronSyntaxError):
            cm.parse_cron("0 0 * *")
        with self.assertRaises(cm.CronSyntaxError):
            cm.parse_cron("0 0 * * * *")

    def test_08_out_of_range_values_rejected(self) -> None:
        for expr in ("60 * * * *", "* 24 * * *", "* * 0 * *", "* * 32 * *", "* * * 13 *", "* * * * 8"):
            with self.assertRaises(cm.CronSyntaxError):
                cm.parse_cron(expr)

    def test_09_bad_step_and_reversed_range_rejected(self) -> None:
        for expr in ("*/0 * * * *", "15-5 * * * *", "@bogus", ""):
            with self.assertRaises(cm.CronSyntaxError):
                cm.parse_cron(expr)

    def test_10_impossible_calendar_date_rejected(self) -> None:
        with self.assertRaises(cm.CronSyntaxError):
            cm.parse_cron("0 0 31 2 *")
        with self.assertRaises(cm.CronSyntaxError):
            cm.parse_cron("0 0 31 4 *")

    def test_11_posix_dom_dow_or_matching(self) -> None:
        parsed = cm.parse_cron("0 9 15 * 1")
        # 2026-01-15 is Thursday (DOM matches)
        self.assertTrue(parsed.matches(datetime(2026, 1, 15, 9, 0)))
        # 2026-01-12 is Monday (DOW matches)
        self.assertTrue(parsed.matches(datetime(2026, 1, 12, 9, 0)))
        # 2026-01-13 is Tuesday (neither)
        self.assertFalse(parsed.matches(datetime(2026, 1, 13, 9, 0)))

    def test_12_human_readable_explanations(self) -> None:
        self.assertIn("Every 10 minutes", cm.explain_cron("*/10 * * * *"))
        self.assertIn("04:30", cm.explain_cron("30 4 * * 1-5"))
        self.assertIn("weekdays", cm.explain_cron("30 4 * * 1-5"))
        self.assertIn("weekends", cm.explain_cron("0 10 * * 0,6"))
        self.assertIn("January", cm.explain_cron("0 0 1 1 *"))

    def test_13_forecast_next_n_runs_exact(self) -> None:
        runs = cm.forecast_runs("*/20 8 * * *", count=4, start=datetime(2026, 2, 1, 8, 0))
        expected = [
            datetime(2026, 2, 1, 8, 0),
            datetime(2026, 2, 1, 8, 20),
            datetime(2026, 2, 1, 8, 40),
            datetime(2026, 2, 2, 8, 0),
        ]
        self.assertEqual(runs, expected)

    def test_14_forecast_leap_year_feb_29(self) -> None:
        runs = cm.forecast_runs("0 0 29 2 *", count=1, start=datetime(2026, 1, 1, 0, 0))
        self.assertEqual(runs, [datetime(2028, 2, 29, 0, 0)])

    def test_15_forecast_rounds_up_partial_seconds(self) -> None:
        runs = cm.forecast_runs("0 8 * * *", count=1, start=datetime(2026, 2, 1, 8, 0, 30))
        self.assertEqual(runs, [datetime(2026, 2, 2, 8, 0)])

    def test_16_inspect_expression_dict(self) -> None:
        res = cm.inspect_expression("@daily", count=3, start=datetime(2026, 5, 1, 0, 0))
        self.assertTrue(res["valid"])
        self.assertEqual(res["normalized"], "0 0 * * *")
        self.assertEqual(len(res["next_runs"]), 3)
        self.assertEqual(res["next_runs"][0], "2026-05-01T00:00:00")

    def test_17_cli_json_output(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cm.main(["*/30 9 * * *", "--count", "2", "--start", "2026-06-01T09:00:00", "--format", "json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["valid"])
        self.assertEqual(data["next_runs"], ["2026-06-01T09:00:00", "2026-06-01T09:30:00"])

    def test_18_cli_markdown_output(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cm.main(["0 6 * * 1-5", "--count", "3", "--start", "2026-06-01T00:00:00", "--format", "markdown"])
        self.assertEqual(rc, 0)
        md = buf.getvalue()
        self.assertIn("# CronLint Mini", md)
        self.assertIn("| # | Trigger Timestamp (ISO-8601) |", md)

    def test_19_cli_text_output(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cm.main(["@hourly", "-n", "2", "--start", "2026-06-01T00:00:00"])
        self.assertEqual(rc, 0)
        txt = buf.getvalue()
        self.assertIn("Status      : VALID", txt)
        self.assertIn("2026-06-01T01:00:00", txt)

    def test_20_cli_invalid_cron_exit_code_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cm.main(["99 * * * *"])
        self.assertEqual(rc, 2)
        self.assertIn("INVALID CRON", err.getvalue())

        out = io.StringIO()
        with redirect_stdout(out):
            rc_json = cm.main(["99 * * * *", "--format", "json"])
        self.assertEqual(rc_json, 2)
        self.assertFalse(json.loads(out.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
