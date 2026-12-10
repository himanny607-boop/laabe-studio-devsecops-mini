"""OAuthGate Mini (Product #31) 自动化单元测试套件（30 项用例）。"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import oauthgate_mini as mini

HERE = Path(__file__).resolve().parent


def _clean_bundle() -> dict:
    return {
        "oidc_discovery": {
            "issuer": "https://auth.example.com",
            "authorization_endpoint": "https://auth.example.com/authorize",
            "token_endpoint": "https://auth.example.com/token",
            "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["ES256", "PS256"],
        },
        "clients": [
            {
                "client_id": "spa-clean",
                "client_type": "spa",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "pkce_required": True,
                "pkce_methods": ["S256"],
                "token_endpoint_auth_method": "none",
                "redirect_uris": ["https://app.example.com/cb"],
                "access_token_ttl_seconds": 900,
                "refresh_token_rotation": True,
                "refresh_token_reuse_detection": True,
                "scopes": ["openid", "profile"],
                "audiences": ["https://api.example.com"],
            }
        ],
        "jwks": {
            "keys": [
                {"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig"}
            ]
        },
    }


class TestOAuthGateMini(unittest.TestCase):
    """覆盖全部 8 条核心规则、报告导出与 CLI 退出码。"""

    def _ids(self, payload: dict, expected_issuer: str | None = None) -> set[str]:
        return {f.rule_id for f in mini.audit_payload(payload, expected_issuer=expected_issuer).findings}

    def test_01_rules_count_is_8(self) -> None:
        self.assertEqual(len(mini.RULES), 8)
        self.assertEqual([r["id"] for r in mini.RULES], [f"OGM00{i}" for i in range(1, 9)])

    def test_02_clean_bundle_scores_100_pass(self) -> None:
        rep = mini.audit_payload(_clean_bundle(), strict=True)
        self.assertEqual(rep.score, 100.0)
        self.assertEqual(rep.grade, "A")
        self.assertTrue(rep.passed)

    def test_03_sample_fixture_triggers_all_8_rules(self) -> None:
        data = json.loads((HERE / "sample_oauth.json").read_text(encoding="utf-8"))
        rep = mini.audit_payload(data, strict=True)
        self.assertFalse(rep.passed)
        self.assertEqual({f.rule_id for f in rep.findings}, {f"OGM00{i}" for i in range(1, 9)})

    def test_04_ogm001_discovery_missing_s256(self) -> None:
        d = _clean_bundle()
        d["oidc_discovery"]["code_challenge_methods_supported"] = []
        self.assertIn("OGM001", self._ids(d))

    def test_05_ogm001_discovery_allows_plain(self) -> None:
        d = _clean_bundle()
        d["oidc_discovery"]["code_challenge_methods_supported"] = ["S256", "plain"]
        self.assertIn("OGM001", self._ids(d))

    def test_06_ogm001_client_pkce_false(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["pkce_required"] = False
        self.assertIn("OGM001", self._ids(d))

    def test_07_ogm001_client_pkce_plain(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["pkce_methods"] = ["plain"]
        self.assertIn("OGM001", self._ids(d))

    def test_08_ogm002_discovery_implicit(self) -> None:
        d = _clean_bundle()
        d["oidc_discovery"]["grant_types_supported"].append("implicit")
        self.assertIn("OGM002", self._ids(d))

    def test_09_ogm002_discovery_ropc(self) -> None:
        d = _clean_bundle()
        d["oidc_discovery"]["grant_types_supported"].append("password")
        self.assertIn("OGM002", self._ids(d))

    def test_10_ogm002_client_token_response_type(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["response_types"] = ["code", "id_token token"]
        self.assertIn("OGM002", self._ids(d))

    def test_11_ogm003_http_issuer(self) -> None:
        d = _clean_bundle()
        d["oidc_discovery"]["issuer"] = "http://auth.example.com"
        self.assertIn("OGM003", self._ids(d))

    def test_12_ogm003_issuer_query_forbidden(self) -> None:
        d = _clean_bundle()
        d["oidc_discovery"]["issuer"] = "https://auth.example.com?a=1"
        self.assertIn("OGM003", self._ids(d))

    def test_13_ogm003_expected_issuer_mismatch(self) -> None:
        d = _clean_bundle()
        self.assertIn("OGM003", self._ids(d, expected_issuer="https://other.example.com"))

    def test_14_ogm003_endpoint_ssrf_metadata(self) -> None:
        d = _clean_bundle()
        d["oidc_discovery"]["token_endpoint"] = "https://169.254.169.254/token"
        self.assertIn("OGM003", self._ids(d))

    def test_15_ogm003_endpoint_http(self) -> None:
        d = _clean_bundle()
        d["oidc_discovery"]["jwks_uri"] = "http://auth.example.com/jwks"
        self.assertIn("OGM003", self._ids(d))

    def test_16_ogm004_wildcard_redirect(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["redirect_uris"] = ["https://*.example.com/cb"]
        self.assertIn("OGM004", self._ids(d))

    def test_17_ogm004_http_web_redirect(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["redirect_uris"] = ["http://app.example.com/cb"]
        self.assertIn("OGM004", self._ids(d))

    def test_18_ogm004_native_loopback_allowed(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["client_type"] = "native"
        d["clients"][0]["redirect_uris"] = ["http://127.0.0.1:49000/cb"]
        self.assertNotIn("OGM004", self._ids(d))

    def test_19_ogm004_fragment_and_open_redirect_param(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["redirect_uris"] = ["https://app.example.com/cb?next=https://evil.test#x"]
        self.assertIn("OGM004", self._ids(d))

    def test_20_ogm004_javascript_scheme(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["redirect_uris"] = ["javascript:alert(1)"]
        self.assertIn("OGM004", self._ids(d))

    def test_21_ogm005_public_client_secret_flagged(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["client_secret"] = "secret123"
        self.assertIn("OGM005", self._ids(d))

    def test_22_ogm006_excessive_access_token_ttl(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["access_token_ttl_seconds"] = 7200
        self.assertIn("OGM006", self._ids(d))

    def test_23_ogm006_missing_refresh_rotation(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["refresh_token_rotation"] = False
        self.assertIn("OGM006", self._ids(d))

    def test_24_ogm007_wildcard_scope(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["scopes"] = ["openid", "admin:*"]
        self.assertIn("OGM007", self._ids(d))

    def test_25_ogm007_missing_audience(self) -> None:
        d = _clean_bundle()
        d["clients"][0]["audiences"] = []
        self.assertIn("OGM007", self._ids(d))

    def test_26_ogm008_private_jwk_leak(self) -> None:
        d = _clean_bundle()
        d["jwks"]["keys"][0]["d"] = "LEAK"
        self.assertIn("OGM008", self._ids(d))

    def test_27_ogm008_discovery_alg_none(self) -> None:
        d = _clean_bundle()
        d["oidc_discovery"]["id_token_signing_alg_values_supported"] = ["none"]
        self.assertIn("OGM008", self._ids(d))

    def test_28_ogm008_token_alg_none(self) -> None:
        d = _clean_bundle()
        d["tokens"] = [{"header": {"alg": "none"}, "payload": {"sub": "u1"}}]
        self.assertIn("OGM008", self._ids(d))

    def test_29_reporters_text_json_markdown(self) -> None:
        data = json.loads((HERE / "sample_oauth.json").read_text(encoding="utf-8"))
        rep = mini.audit_payload(data)
        self.assertIn("OAuthGate Mini", mini.render_report(rep, "text"))
        j = json.loads(mini.render_report(rep, "json"))
        self.assertEqual(j["tool"], "OAuthGate Mini")
        md = mini.render_report(rep, "markdown")
        self.assertIn("OAuthGate Pro (LS-49, $89)", md)
        self.assertIn("ReDoSGuard Pro (LS-50, $99)", md)

    def test_30_cli_flags_and_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(mini.main(["--rules"]), 0)
            self.assertEqual(mini.main([str(HERE / "sample_oauth.json"), "--strict"]), 1)
        with tempfile.TemporaryDirectory() as tmp:
            clean_p = Path(tmp) / "clean.json"
            out_p = Path(tmp) / "rep.md"
            clean_p.write_text(json.dumps(_clean_bundle()), encoding="utf-8")
            rc = mini.main([str(clean_p), "--format", "markdown", "--strict", "--out", str(out_p)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_p.exists())


if __name__ == "__main__":
    unittest.main()
