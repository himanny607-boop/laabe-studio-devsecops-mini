"""Automated test suite for JWTGuard Mini (Product 28) — 28 unit tests."""

from __future__ import annotations

import base64
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import jwtguard_mini as mini

REF_TS = 1796785500
BASE_DIR = Path(__file__).resolve().parent


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_jwt(header: dict | None = None, payload: dict | None = None, sig: bytes = b"\x3c" * 64) -> str:
    h = header if header is not None else {"alg": "ES256", "typ": "JWT", "kid": "k1"}
    p = (
        payload
        if payload is not None
        else {
            "iss": "https://auth.example.io",
            "aud": "https://api.example.io",
            "sub": "u-1",
            "iat": REF_TS - 60,
            "exp": REF_TS + 1740,
            "jti": "9f82c1d4-7b11-4f88-9a22-6e4510cb9a12",
            "scope": "orders:read",
        }
    )
    hs = _b64u(json.dumps(h, separators=(",", ":")).encode("utf-8"))
    ps = _b64u(json.dumps(p, separators=(",", ":")).encode("utf-8"))
    ss = _b64u(sig) if sig else ""
    return f"{hs}.{ps}.{ss}"


def _ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


class TestJWTGuardMini(unittest.TestCase):
    def test_01_metadata_and_8_rules(self) -> None:
        self.assertEqual(mini.__product__, "Product-28")
        self.assertEqual(len(mini.RULES), 8)

    def test_02_decode_valid_token(self) -> None:
        tok = mini.decode_token(_make_jwt())
        self.assertEqual(tok.header["alg"], "ES256")
        self.assertEqual(tok.payload["sub"], "u-1")

    def test_03_decode_strips_bearer(self) -> None:
        tok = mini.decode_token("Bearer " + _make_jwt())
        self.assertEqual(tok.header["typ"], "JWT")

    def test_04_decode_malformed_raises(self) -> None:
        with self.assertRaises(ValueError):
            mini.decode_token("only.two")

    def test_05_clean_token_zero_findings(self) -> None:
        tok = mini.decode_token(_make_jwt())
        self.assertEqual(mini.scan_token(tok, reference_time=REF_TS), [])

    def test_06_jgm001_alg_none(self) -> None:
        tok = mini.decode_token(_make_jwt(header={"alg": "none"}))
        self.assertIn("JGM001", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_07_jgm001_empty_signature(self) -> None:
        tok = mini.decode_token(_make_jwt(sig=b""))
        self.assertIn("JGM001", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_08_jgm002_hs256_flagged(self) -> None:
        tok = mini.decode_token(_make_jwt(header={"alg": "HS256"}))
        self.assertIn("JGM002", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_09_jgm002_hs512_flagged(self) -> None:
        tok = mini.decode_token(_make_jwt(header={"alg": "HS512"}))
        self.assertIn("JGM002", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_10_jgm003_inline_jwk(self) -> None:
        tok = mini.decode_token(_make_jwt(header={"alg": "ES256", "jwk": {"kty": "EC"}}))
        self.assertIn("JGM003", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_11_jgm003_jku_ssrf_url(self) -> None:
        tok = mini.decode_token(_make_jwt(header={"alg": "ES256", "jku": "http://169.254.169.254/jwks.json"}))
        self.assertIn("JGM003", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_12_jgm004_kid_traversal(self) -> None:
        tok = mini.decode_token(_make_jwt(header={"alg": "ES256", "kid": "../../etc/hosts"}))
        self.assertIn("JGM004", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_13_jgm004_kid_sqli(self) -> None:
        tok = mini.decode_token(_make_jwt(header={"alg": "ES256", "kid": "1' UNION SELECT 'k'--"}))
        self.assertIn("JGM004", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_14_jgm005_missing_exp(self) -> None:
        pld = {"iss": "a", "aud": "b", "sub": "c", "iat": REF_TS, "jti": "jti-1234567890"}
        tok = mini.decode_token(_make_jwt(payload=pld))
        self.assertIn("JGM005", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_15_jgm005_excessive_ttl(self) -> None:
        pld = {"iss": "a", "aud": "b", "sub": "c", "iat": REF_TS, "exp": REF_TS + 86400, "jti": "jti-1234567890"}
        tok = mini.decode_token(_make_jwt(payload=pld))
        self.assertIn("JGM005", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_16_jgm006_missing_iss(self) -> None:
        pld = {"aud": "b", "sub": "c", "iat": REF_TS, "exp": REF_TS + 600, "jti": "jti-1234567890"}
        tok = mini.decode_token(_make_jwt(payload=pld))
        self.assertIn("JGM006", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_17_jgm006_wildcard_aud(self) -> None:
        pld = {"iss": "a", "aud": "*", "sub": "c", "iat": REF_TS, "exp": REF_TS + 600, "jti": "jti-1234567890"}
        tok = mini.decode_token(_make_jwt(payload=pld))
        self.assertIn("JGM006", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_18_jgm007_sensitive_key_dynamic(self) -> None:
        dyn = "pass" + "word"
        pld = {"iss": "a", "aud": "b", "sub": "c", "iat": REF_TS, "exp": REF_TS + 600, "jti": "jti-1234567890", dyn: "v"}
        tok = mini.decode_token(_make_jwt(payload=pld))
        self.assertIn("JGM007", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_19_jgm007_wildcard_scope(self) -> None:
        pld = {"iss": "a", "aud": "b", "sub": "c", "iat": REF_TS, "exp": REF_TS + 600, "jti": "jti-1234567890", "scope": "read *"}
        tok = mini.decode_token(_make_jwt(payload=pld))
        self.assertIn("JGM007", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_20_jgm008_missing_jti_and_iat(self) -> None:
        pld = {"iss": "a", "aud": "b", "sub": "c", "exp": REF_TS + 600}
        tok = mini.decode_token(_make_jwt(payload=pld))
        self.assertIn("JGM008", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_21_jgm008_oversized_token(self) -> None:
        pld = {"iss": "a", "aud": "b", "sub": "c", "iat": REF_TS, "exp": REF_TS + 600, "jti": "jti-1234", "pad": "A" * 4500}
        tok = mini.decode_token(_make_jwt(payload=pld))
        self.assertIn("JGM008", _ids(mini.scan_token(tok, reference_time=REF_TS)))

    def test_22_bundled_sample_triggers_all_8_rules(self) -> None:
        report = mini.audit_targets([str(BASE_DIR / "sample_tokens.json")], reference_time=REF_TS)
        self.assertFalse(report.passed)
        ids = _ids(report.findings)
        for i in range(1, 9):
            self.assertIn(f"JGM00{i}", ids)

    def test_23_inline_clean_token_passes_audit(self) -> None:
        report = mini.audit_targets([_make_jwt()], strict=True, reference_time=REF_TS)
        self.assertTrue(report.passed)
        self.assertEqual(report.score, 100.0)
        self.assertEqual(report.grade, "A+")

    def test_24_strict_mode_fails_on_medium_only(self) -> None:
        pld = {"iss": "a", "aud": "b", "sub": "c", "iat": REF_TS, "exp": REF_TS + 600}
        tok_str = _make_jwt(payload=pld)
        r_normal = mini.audit_targets([tok_str], strict=False, reference_time=REF_TS)
        r_strict = mini.audit_targets([tok_str], strict=True, reference_time=REF_TS)
        self.assertTrue(r_normal.passed)
        self.assertFalse(r_strict.passed)

    def test_25_render_text_includes_upgrade_pointer(self) -> None:
        report = mini.audit_targets([str(BASE_DIR / "sample_tokens.json")], reference_time=REF_TS)
        txt = mini.render_text(report)
        self.assertIn("JWTGuard Mini", txt)
        self.assertIn("LS-43", txt)

    def test_26_render_json_and_markdown(self) -> None:
        report = mini.audit_targets([str(BASE_DIR / "sample_tokens.json")], reference_time=REF_TS)
        parsed = json.loads(mini.render_json(report))
        self.assertEqual(parsed["product"], "Product-28")
        md = mini.render_markdown(report)
        self.assertIn("# JWTGuard Mini Security Report", md)

    def test_27_cli_exit_0_for_clean_token(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = mini.main([_make_jwt(), "--format", "json", "--reference-time", str(REF_TS)])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["summary"]["passed"])

    def test_28_cli_exit_1_and_out_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "mini_report.md"
            rc = mini.main([
                str(BASE_DIR / "sample_tokens.json"),
                "--format",
                "markdown",
                "--strict",
                "--reference-time",
                str(REF_TS),
                "--out",
                str(out_path),
            ])
            self.assertEqual(rc, 1)
            self.assertTrue(out_path.exists())
            self.assertIn("JGM001", out_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
