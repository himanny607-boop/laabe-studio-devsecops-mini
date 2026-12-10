"""Vulnerable Python Crypto Sample (triggers PQCM003, PQCM004, PQCM005, PQCM006, PQCM007, PQCM008)."""

import hashlib
import ssl

JWT_SECRET = "DEMO_STATIC_JWT_SIGNING_SECRET_999999"
DEMO_PEM = "-----BEGIN RSA PRIVATE KEY-----\nDEMO_PLACEHOLDER_ONLY\n-----END RSA PRIVATE KEY-----"


def legacy_crypto(data: bytes):
    h1 = hashlib.sha1(data).hexdigest()
    h2 = hashlib.md5(data).hexdigest()
    alg = "AES/ECB/PKCS5Padding"
    rsa_weak = "RSA_1024"
    rsa_hndl = "RSA_2048"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    ctx.verify_mode = ssl.CERT_NONE
    return h1, h2, alg, rsa_weak, rsa_hndl, ctx
