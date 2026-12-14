# AWS S3 & Cloudflare R2 Presigned URL & Leak Shield Mini (MIT · `LS-206` Companion)

Zero-dependency 8-rule S3/R2 public bucket, KMS encryption & presigned URL TTL audit CLI.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B s3_r2_presigned_shield_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B s3_r2_presigned_shield_mini.py --check-key tenants/acme tenants/acme/doc.pdf
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_s3_r2_presigned_shield_mini.py
```

Need all **22 rules (`OBJL001`–`OBJL022`)**, `--verify-presigned`, SARIF 2.1.0, Py+TS Starters & Offline Workbench HTML? Upgrade to **`LS-206` (`$19`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
