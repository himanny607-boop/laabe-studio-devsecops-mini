# Terraform & OpenTofu Drift & StateLock Mini (MIT · `LS-207` Companion)

Zero-dependency 8-rule Terraform/OpenTofu remote state lock, encryption, drift & destructive plan audit CLI.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B tf_opentofu_drift_lock_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B tf_opentofu_drift_lock_mini.py --check-plan aws_db_instance destroy
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_tf_opentofu_drift_lock_mini.py
```

Need all **26 rules (`TFDG001`–`TFDG026`)**, `--simulate-plan`, `--verify-state-lock`, SARIF 2.1.0, Py+TS Starters & Offline Workbench HTML? Upgrade to **`LS-207` (`$29`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
