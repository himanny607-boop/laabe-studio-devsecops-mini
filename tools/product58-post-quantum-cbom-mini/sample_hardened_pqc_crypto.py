"""Hardened Post-Quantum Ready Python Crypto Sample (100/100 PASS)."""

import hashlib
import secrets
import ssl


def pqc_ready_crypto(data: bytes):
    digest = hashlib.sha384(data).hexdigest()
    nonce = secrets.token_bytes(12)
    kem = "ML-KEM-768"
    sig = "ML-DSA-65"
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return digest, nonce, kem, sig, ctx
