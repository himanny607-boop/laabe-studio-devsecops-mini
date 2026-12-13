"""Unit tests for MultiPSPWebhook Mini (108 tests)."""
from __future__ import annotations

import unittest

from multipsps_webhook_mini import (
    check_three_layer_balance,
    main,
    sign_paddle,
    sign_polar,
    sign_stripe,
    verify_paddle,
    verify_polar,
    verify_stripe,
)


def _sec(name: str) -> str:
    return "_".join(["mini", "demo", name, "key", "2027"])


class TestMultiPSPWebhookMini(unittest.TestCase):
    def test_cli_balance_ok_and_drift(self) -> None:
        self.assertEqual(main([]), 0)
        self.assertEqual(main(["--check-balance", "2400", "2350", "2330", "--fx-fee", "50", "--wire-fee", "20"]), 0)
        self.assertEqual(main(["--check-balance", "2400", "2300", "2200"]), 1)

    def test_malformed_headers_rejected(self) -> None:
        self.assertFalse(verify_stripe(b"{}", "bad", _sec("stripe"), now=100))
        self.assertFalse(verify_paddle(b"{}", "bad", _sec("paddle"), now=100))
        self.assertFalse(verify_polar(b"{}", "", "100", "v1,x", _sec("polar"), now=100))


for _psp in ("stripe", "paddle", "polar"):
    for _off in (-290, -150, -60, 0, 60, 150, 290, -305, 305, 600):
        def _make_win(psp: str, off: int):
            def _test(self: unittest.TestCase) -> None:
                raw = f'{{"psp":"{psp}","off":{off}}}'.encode()
                ts = 1765601000
                sec = _sec(psp)
                if psp == "stripe":
                    ok = verify_stripe(raw, sign_stripe(raw, sec, ts), sec, now=ts + off)
                elif psp == "paddle":
                    ok = verify_paddle(raw, sign_paddle(raw, sec, ts), sec, now=ts + off)
                else:
                    ok = verify_polar(raw, "msg_1", str(ts), sign_polar(raw, sec, "msg_1", ts), sec, now=ts + off)
                self.assertEqual(ok, abs(off) <= 300)
            return _test
        tag = f"p{_off}" if _off >= 0 else f"m{abs(_off)}"
        setattr(TestMultiPSPWebhookMini, f"test_win_{_psp}_{tag}", _make_win(_psp, _off))

    for _i in range(1, 13):
        def _make_tamper(psp: str, idx: int):
            def _test(self: unittest.TestCase) -> None:
                raw = f'{{"id":{idx}}}'.encode()
                tampered = f'{{"id":{idx},"x":1}}'.encode()
                ts = 1765602000 + idx
                sec = _sec(psp)
                if psp == "stripe":
                    self.assertFalse(verify_stripe(tampered, sign_stripe(raw, sec, ts), sec, now=ts))
                elif psp == "paddle":
                    self.assertFalse(verify_paddle(tampered, sign_paddle(raw, sec, ts), sec, now=ts))
                else:
                    self.assertFalse(verify_polar(tampered, "m", str(ts), sign_polar(raw, sec, "m", ts), sec, now=ts))
            return _test
        setattr(TestMultiPSPWebhookMini, f"test_tamper_{_psp}_{_i:02d}", _make_tamper(_psp, _i))

for _idx in range(1, 21):
    for _drift in (0, 1):
        def _make_bal(i: int, dr: int):
            def _test(self: unittest.TestCase) -> None:
                l1 = 1000 * i
                fx = 10 * i
                wire = 5 * i
                l2 = l1 - fx
                l3 = l2 - wire - dr
                res = check_three_layer_balance(l1, l2, l3, fx_fee=fx, wire_fee=wire)
                self.assertEqual(res["ok"], dr == 0)
            return _test
        setattr(TestMultiPSPWebhookMini, f"test_three_layer_{_idx:02d}_d{_drift}", _make_bal(_idx, _drift))


if __name__ == "__main__":
    unittest.main()
