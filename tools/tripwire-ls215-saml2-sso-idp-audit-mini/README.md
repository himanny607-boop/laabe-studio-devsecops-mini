# Enterprise SAML 2.0 SSO IdP Assertion Signature & XSW Audit Mini (MIT · `LS-215` Companion)

Zero-dependency 8-rule SAML 2.0 XML Signature Wrapping (XSW), XXE, NameID comment injection & tenant domain-lock audit CLI.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B saml2_sso_idp_audit_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B saml2_sso_idp_audit_mini.py --check-assertion rsa-sha256 1 alice@acme.example acme.example
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_saml2_sso_idp_audit_mini.py
```

Need all **22 rules (`SAML001`–`SAML022`)**, `--verify-assertion`, `--check-xsw`, SARIF 2.1.0, Py+TS Starters & Dark-Gold Offline Workbench HTML? Upgrade to **`LS-215` (`$19`)** at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
