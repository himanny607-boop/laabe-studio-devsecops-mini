"""Automated test suite for PasskeyGuard Mini (30 unit tests)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import struct
import tempfile
import unittest
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import passkeyguard_mini as pgm

BASE_DIR = Path(__file__).resolve().parent


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _good_challenge(seed: int = 1) -> bytes:
    return bytes((i * 31 + seed * 11 + 3) % 256 for i in range(32))


def _make_ad(
    rp: str = "auth.example.com",
    flags: int = 0x45,
    sign_count: int = 1,
    cose_bytes: bytes | None = None,
) -> bytes:
    buf = hashlib.sha256(rp.encode("utf-8")).digest() + bytes([flags]) + struct.pack(">I", sign_count)
    if flags & 0x40:
        cid = bytes(range(1, 33))
        buf += uuid.UUID("2fc0579f-8113-47ea-b116-bb5a8db9202a").bytes + struct.pack(">H", len(cid)) + cid
        buf += cose_bytes if cose_bytes is not None else pgm.cbor_encode({1: 2, 3: -7, -1: 1, -2: b"\x11" * 32, -3: b"\x22" * 32})
    return buf


def _make_item(
    *,
    rec_id: str = "r1",
    ceremony: str = "registration",
    rp: str = "auth.example.com",
    expected_rp: str = "auth.example.com",
    origin: str = "https://auth.example.com",
    cd_type: str = "webauthn.create",
    challenge: bytes | None = None,
    cross_origin: bool = False,
    flags: int = 0x45,
    sign_count: int = 1,
    prev_sc: int | None = None,
    cose_bytes: bytes | None = None,
    fmt: str | None = "packed",
) -> dict:
    ch = _good_challenge() if challenge is None else challenge
    cd = json.dumps({
        "type": cd_type,
        "challenge": _b64u(ch),
        "origin": origin,
        "crossOrigin": cross_origin,
    }).encode("utf-8")
    ad = _make_ad(rp=rp, flags=flags, sign_count=sign_count, cose_bytes=cose_bytes)
    resp: dict[str, str] = {"clientDataJSON": _b64u(cd)}
    if fmt is not None:
        ao = pgm.cbor_encode({"fmt": fmt, "attStmt": {"alg": -7, "sig": b"\xaa" * 32}, "authData": ad})
        resp["attestationObject"] = _b64u(ao)
    else:
        resp["authenticatorData"] = _b64u(ad)
    item: dict = {
        "id": rec_id,
        "ceremony": ceremony,
        "expectedRpId": expected_rp,
        "response": resp,
    }
    if prev_sc is not None:
        item["previousSignCount"] = prev_sc
    return item


class TestPasskeyGuardMini(unittest.TestCase):
    """30 unit tests covering CBOR codec, PGM001-PGM008, fixtures, reporters & CLI."""

    def test_01_cbor_uint_and_negint_roundtrip(self) -> None:
        for val in (0, 23, 24, 255, 65536, -1, -7, -257, -65535):
            decoded, consumed = pgm.cbor_decode_prefix(pgm.cbor_encode(val))
            self.assertEqual(decoded, val)
            self.assertGreater(consumed, 0)

    def test_02_cbor_map_bytes_and_bool_roundtrip(self) -> None:
        obj = {"fmt": "packed", "bin": b"\x01\x02", "ok": True, "none": None}
        decoded, _ = pgm.cbor_decode_prefix(pgm.cbor_encode(obj))
        self.assertEqual(decoded, obj)

    def test_03_cbor_empty_raises(self) -> None:
        with self.assertRaises(pgm.CBORDecodeError):
            pgm.cbor_decode_prefix(b"")

    def test_04_cbor_truncated_raises(self) -> None:
        with self.assertRaises(pgm.CBORDecodeError):
            pgm.cbor_decode_prefix(b"\x45ab")

    def test_05_parse_auth_data_valid_es256(self) -> None:
        info = pgm.parse_auth_data(_make_ad())
        self.assertTrue(info["UP"])
        self.assertTrue(info["UV"])
        self.assertTrue(info["AT"])
        self.assertEqual(info["cose_alg"], -7)

    def test_06_parse_auth_data_short_raises(self) -> None:
        with self.assertRaises(ValueError):
            pgm.parse_auth_data(b"\x00" * 16)

    def test_07_clean_hardened_record_scores_100(self) -> None:
        rep = pgm.scan_payload(_make_item())
        self.assertTrue(rep.passed)
        self.assertEqual(rep.score, 100.0)
        self.assertEqual(rep.grade, "A")
        self.assertEqual(rep.findings, [])

    def test_08_pgm001_rpid_hash_mismatch(self) -> None:
        rep = pgm.scan_payload(_make_item(rp="evil.example", expected_rp="auth.example.com"))
        self.assertIn("PGM001", {f.rule_id for f in rep.findings})

    def test_09_pgm002_non_https_origin(self) -> None:
        rep = pgm.scan_payload(_make_item(origin="http://auth.example.com"))
        self.assertIn("PGM002", {f.rule_id for f in rep.findings})

    def test_10_pgm002_origin_outside_rp_domain(self) -> None:
        rep = pgm.scan_payload(_make_item(origin="https://phish.other.org", expected_rp="auth.example.com"))
        self.assertIn("PGM002", {f.rule_id for f in rep.findings})

    def test_11_pgm002_valid_subdomain_allowed(self) -> None:
        rep = pgm.scan_payload(_make_item(rp="example.com", expected_rp="example.com", origin="https://login.example.com"))
        self.assertNotIn("PGM002", {f.rule_id for f in rep.findings})

    def test_12_pgm003_short_challenge(self) -> None:
        rep = pgm.scan_payload(_make_item(challenge=b"\x01\x02\x03\x04"))
        self.assertIn("PGM003", {f.rule_id for f in rep.findings})

    def test_13_pgm003_low_entropy_all_zeros(self) -> None:
        rep = pgm.scan_payload(_make_item(challenge=b"\x00" * 32))
        self.assertIn("PGM003", {f.rule_id for f in rep.findings})

    def test_14_pgm003_challenge_replay_across_records(self) -> None:
        ch = _good_challenge(seed=9)
        rep = pgm.scan_payload([_make_item(rec_id="a", challenge=ch), _make_item(rec_id="b", challenge=ch)])
        self.assertIn("PGM003", {f.rule_id for f in rep.findings})

    def test_15_pgm004_up_flag_unset(self) -> None:
        rep = pgm.scan_payload(_make_item(flags=0x44))
        self.assertIn("PGM004", {f.rule_id for f in rep.findings})

    def test_16_pgm004_illegal_bs_without_be(self) -> None:
        rep = pgm.scan_payload(_make_item(flags=0x55))
        self.assertIn("PGM004", {f.rule_id for f in rep.findings})

    def test_17_pgm005_uv_flag_unset(self) -> None:
        rep = pgm.scan_payload(_make_item(flags=0x41))
        self.assertIn("PGM005", {f.rule_id for f in rep.findings})

    def test_18_pgm006_sign_count_rollback_clone(self) -> None:
        rep = pgm.scan_payload(_make_item(ceremony="assertion", cd_type="webauthn.get", flags=0x05, fmt=None, sign_count=3, prev_sc=8))
        self.assertIn("PGM006", {f.rule_id for f in rep.findings})

    def test_19_pgm006_sign_count_equal_nonzero_clone(self) -> None:
        rep = pgm.scan_payload(_make_item(ceremony="assertion", cd_type="webauthn.get", flags=0x05, fmt=None, sign_count=5, prev_sc=5))
        self.assertIn("PGM006", {f.rule_id for f in rep.findings})

    def test_20_pgm006_zero_zero_synced_passkey_allowed(self) -> None:
        rep = pgm.scan_payload(_make_item(ceremony="assertion", cd_type="webauthn.get", flags=0x05, fmt=None, sign_count=0, prev_sc=0))
        self.assertNotIn("PGM006", {f.rule_id for f in rep.findings})

    def test_21_pgm007_deprecated_rs1_alg(self) -> None:
        weak_rsa = pgm.cbor_encode({1: 3, 3: -65535, -1: b"\x80" + b"\xaa" * 255, -2: b"\x01\x00\x01"})
        rep = pgm.scan_payload(_make_item(cose_bytes=weak_rsa))
        self.assertIn("PGM007", {f.rule_id for f in rep.findings})

    def test_22_pgm007_weak_1024_bit_rsa(self) -> None:
        weak_rsa = pgm.cbor_encode({1: 3, 3: -257, -1: b"\x80" + b"\xaa" * 127, -2: b"\x01\x00\x01"})
        rep = pgm.scan_payload(_make_item(cose_bytes=weak_rsa))
        self.assertIn("PGM007", {f.rule_id for f in rep.findings})

    def test_23_pgm008_deprecated_fido_u2f_format(self) -> None:
        rep = pgm.scan_payload(_make_item(fmt="fido-u2f"))
        self.assertIn("PGM008", {f.rule_id for f in rep.findings})

    def test_24_pgm008_cross_origin_flagged(self) -> None:
        rep = pgm.scan_payload(_make_item(cross_origin=True))
        self.assertIn("PGM008", {f.rule_id for f in rep.findings})

    def test_25_pgm008_at_flag_conflict_on_assertion(self) -> None:
        rep = pgm.scan_payload(_make_item(ceremony="assertion", cd_type="webauthn.get", flags=0x45, fmt=None))
        self.assertIn("PGM008", {f.rule_id for f in rep.findings})

    def test_26_sample_passkeys_triggers_all_8_rules(self) -> None:
        rep = pgm.scan_file(BASE_DIR / "sample_passkeys.json")
        self.assertFalse(rep.passed)
        ids = {f.rule_id for f in rep.findings}
        self.assertEqual(ids, {f"PGM00{i}" for i in range(1, 9)})

    def test_27_render_text_and_markdown(self) -> None:
        rep = pgm.scan_file(BASE_DIR / "sample_passkeys.json")
        txt = pgm.render_text(rep)
        self.assertIn("PasskeyGuard Mini", txt)
        self.assertIn("laabe-studio.pages.dev", txt)
        md = pgm.render_markdown(rep)
        self.assertIn("# PasskeyGuard Mini Report", md)

    def test_28_cli_rules_and_version(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(pgm.main(["--version"]), 0)
        self.assertIn("1.0.0", buf.getvalue())

        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(pgm.main(["--rules"]), 0)
        self.assertIn("PGM008", buf.getvalue())

    def test_29_cli_json_output_and_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "res.json"
            rc = pgm.main([str(BASE_DIR / "sample_passkeys.json"), "--format", "json", "--out", str(out_path)])
            self.assertEqual(rc, 1)
            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["records_scanned"], 3)

    def test_30_cli_strict_pass_on_clean_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clean_path = Path(tmp) / "clean.json"
            clean_path.write_text(json.dumps(_make_item()), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = pgm.main([str(clean_path), "--strict", "--format", "markdown"])
            self.assertEqual(rc, 0)
            self.assertIn("PASS", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
