#!/usr/bin/env python3
"""Unit tests for S3CloudFrontCostGuard Mini (120+ tests)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import s3_cf_egress_mini as mini


RULE_SAMPLES = [
    ("S3GM001", "block_public_acls = false", "block_public_acls = true"),
    ("S3GM002", 'acl = "public-read"', 'object_ownership = "BucketOwnerEnforced"'),
    ("S3GM003", 'resource "aws_cloudfront_origin_access_identity" "x" {}', 'resource "aws_cloudfront_origin_access_control" "x" {}'),
    ("S3GM004", 'viewer_protocol_policy = "allow-all"', 'viewer_protocol_policy = "redirect-to-https"'),
    ("S3GM005", "ExpiresIn = 86400", "ExpiresIn = 300"),
    ("S3GM006", '{"Action": "s3:*"}', '{"Action": ["s3:GetObject"]}'),
    ("S3GM007", "compress = false", "compress = true"),
    ("S3GM008", "https://media.s3.us-east-1.amazonaws.com/a.mp4", "https://cdn.example.com/a.mp4"),
]


class TestS3CFMini(unittest.TestCase):
    def test_list_rules_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 8)

    def test_egress_cli_and_error(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main(["--egress-gb", "2000"])
        self.assertEqual(rc, 0)
        self.assertGreater(json.loads(buf.getvalue())["monthly_savings_usd"], 50.0)
        with self.assertRaises(ValueError):
            mini.estimate_egress_savings(-1.0)

    def test_cli_scan_file(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.tf"
            bad.write_text('block_public_acls = false\ncompress = false\n', encoding="utf-8")
            good = Path(td) / "good.tf"
            good.write_text('block_public_acls = true\ncompress = true\n', encoding="utf-8")
            buf1, buf2 = io.StringIO(), io.StringIO()
            with redirect_stdout(buf1):
                rc1 = mini.main([str(bad)])
            with redirect_stdout(buf2):
                rc2 = mini.main([str(good)])
            self.assertEqual(rc1, 1)
            self.assertEqual(rc2, 0)

    def test_url_validator_edges(self):
        self.assertTrue(mini.validate_url("https://cdn.example.com/a.pdf?Expires=1900000000")["passed"])
        self.assertFalse(mini.validate_url("http://cdn.example.com/a.pdf?Expires=1900000000")["passed"])
        self.assertFalse(mini.validate_url("https://b.s3.us-east-1.amazonaws.com/a.pdf?Expires=1900000000")["passed"])


def _attach():
    for rid, bad, good in RULE_SAMPLES:
        def _tb(self, r=rid, s=bad):
            self.assertIn(r, {f["rule_id"] for f in mini.scan_text(s)["findings"]})
        def _tg(self, r=rid, s=good):
            self.assertNotIn(r, {f["rule_id"] for f in mini.scan_text(s)["findings"]})
        setattr(TestS3CFMini, f"test_{rid.lower()}_triggers", _tb)
        setattr(TestS3CFMini, f"test_{rid.lower()}_clean", _tg)

    for idx in range(1, 51):
        def _teg(self, i=idx):
            gb = float(i * 150)
            res = mini.estimate_egress_savings(gb)
            self.assertGreaterEqual(res["s3_direct_usd"], res["cloudfront_usd"])
        setattr(TestS3CFMini, f"test_egress_matrix_{idx:02d}", _teg)

    for idx in range(1, 51):
        def _turl(self, i=idx):
            ttl = i * 40
            u = f"https://cdn.example.com/exports/f{i}.bin?X-Amz-Expires={ttl}"
            self.assertEqual(mini.validate_url(u, max_ttl=900)["passed"], ttl <= 900)
        setattr(TestS3CFMini, f"test_ttl_matrix_{idx:02d}", _turl)


_attach()


if __name__ == "__main__":
    unittest.main()
