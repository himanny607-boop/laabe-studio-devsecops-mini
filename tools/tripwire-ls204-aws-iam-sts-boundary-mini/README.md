# AWS IAM & STS Cross-Account Boundary Mini (MIT · `LS-204` Companion)

Zero-dependency 8-rule AWS IAM least-privilege, STS ExternalId & permission boundary audit CLI.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B aws_iam_sts_boundary_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B aws_iam_sts_boundary_mini.py --check-boundary s3:GetObject s3:GetObject,kms:Decrypt
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_aws_iam_sts_boundary_mini.py
```

Need all **26 rules (`IAMB001`–`IAMB026`)**, `--simulate-escalation`, `--verify-trust`, SARIF 2.1.0, Py+TS Starters & Offline Workbench HTML? Upgrade to **`LS-204` (`$29`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
