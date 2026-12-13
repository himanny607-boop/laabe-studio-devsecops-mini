# S3CloudFrontCostGuard Mini (MIT Open-Source Companion for `LS-164` `$29`)

Zero-dependency Python 3.11+ offline validator checking **8 core rules (`S3GM001`–`S3GM008`)** for AWS S3 + CloudFront presigned URLs & egress bills — plus live URL TTL checking and egress savings estimation.

> Need the full **24-Rule Auditor CLI (`S3G001`–`S3G024`), Hardened Terraform S3+CloudFront OAC/Origin Shield/WAF Blueprint, Least-Privilege IAM Policy, Anti-Hotlink CloudFront Function JS, Custom Policy Builder, SARIF/HTML & QuickStart PDF**?
> Upgrade to **`LS-164` (`$29` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B s3_cf_egress_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
