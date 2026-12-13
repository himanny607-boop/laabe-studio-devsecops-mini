#!/usr/bin/env python3
"""MultiPSPWebhook Mini (MIT) — Zero-dep Stripe, Paddle & Polar.sh HMAC verifier + 3-layer balance check."""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
import time


def sign_stripe(raw: bytes, secret: str, ts: int) -> str:
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


def verify_stripe(raw: bytes, header: str, secret: str, now: int | None = None, tol: int = 300) -> bool:
    parts = dict(p.strip().split("=", 1) for p in header.split(",") if "=" in p)
    if "t" not in parts or "v1" not in parts:
        return False
    ts = int(parts["t"])
    if abs((int(time.time()) if now is None else now) - ts) > tol:
        return False
    exp = hmac.new(secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(exp, parts["v1"])


def sign_paddle(raw: bytes, secret: str, ts: int) -> str:
    sig = hmac.new(secret.encode(), f"{ts}:".encode() + raw, hashlib.sha256).hexdigest()
    return f"ts={ts};h1={sig}"


def verify_paddle(raw: bytes, header: str, secret: str, now: int | None = None, tol: int = 300) -> bool:
    parts = dict(p.strip().split("=", 1) for p in header.split(";") if "=" in p)
    if "ts" not in parts or "h1" not in parts:
        return False
    ts = int(parts["ts"])
    if abs((int(time.time()) if now is None else now) - ts) > tol:
        return False
    exp = hmac.new(secret.encode(), f"{ts}:".encode() + raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(exp, parts["h1"])


def sign_polar(raw: bytes, secret: str, wid: str, ts: int) -> str:
    dig = hmac.new(secret.encode(), f"{wid}.{ts}.".encode() + raw, hashlib.sha256).digest()
    return "v1," + base64.b64encode(dig).decode("ascii")


def verify_polar(raw: bytes, wid: str, ts_str: str, sig_hdr: str, secret: str, now: int | None = None, tol: int = 300) -> bool:
    if not (wid and ts_str and sig_hdr and secret):
        return False
    ts = int(ts_str)
    if abs((int(time.time()) if now is None else now) - ts) > tol:
        return False
    exp = base64.b64encode(hmac.new(secret.encode(), f"{wid}.{ts}.".encode() + raw, hashlib.sha256).digest()).decode("ascii")
    for tok in sig_hdr.split():
        if tok.startswith("v1,") and hmac.compare_digest(exp, tok[3:]):
            return True
    return False


def check_three_layer_balance(l1_net: int, l2_payout: int, l3_bank: int, fx_fee: int = 0, wire_fee: int = 0) -> dict:
    l1_l2_delta = l2_payout - (l1_net - fx_fee)
    l2_l3_delta = (l3_bank + wire_fee) - l2_payout
    ok = (l1_l2_delta == 0) and (l2_l3_delta == 0)
    return {"ok": ok, "l1_l2_delta_cents": l1_l2_delta, "l2_l3_delta_cents": l2_l3_delta}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="MultiPSPWebhook Mini (MIT companion for LS-153 $24)")
    p.add_argument("--check-balance", nargs=3, type=int, metavar=("L1_NET", "L2_PAYOUT", "L3_BANK"))
    p.add_argument("--fx-fee", type=int, default=0)
    p.add_argument("--wire-fee", type=int, default=0)
    args = p.parse_args(argv)
    if args.check_balance:
        res = check_three_layer_balance(*args.check_balance, fx_fee=args.fx_fee, wire_fee=args.wire_fee)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    print("MultiPSPWebhook Mini: Stripe / Paddle / Polar.sh HMAC & 3-Layer Balance Check")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
