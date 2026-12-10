# K8sAdmission Mini (`Product43`) — Free MIT Kubernetes Webhook & Kyverno Bypass Scanner

> **Single-File Pure Python 3 Zero-Dependency Kubernetes Admission Control Scanner**  
> **License**: MIT Open Source (`$0+` PWYW) · **Vendor**: QuanTong Master Inc (Brand: Laabe Studio) · https://laabe-studio.pages.dev/

## 8 Core Bypass Detection Rules (`KADM001`–`KADM008`)

1. **`KADM001` (CRITICAL)** — Webhook `failurePolicy: Ignore` fail-open admission bypass.
2. **`KADM002` (HIGH)** — Webhook does not exclude `kube-system` (cluster control-plane deadlock risk).
3. **`KADM003` (CRITICAL)** — Plaintext `http://` endpoint in `clientConfig.url`.
4. **`KADM004` (CRITICAL)** — Missing TLS `caBundle` (without `cert-manager` CA injection annotation).
5. **`KADM005` (HIGH)** — Wildcard `*` matchers in `apiGroups`, `resources`, or `operations`.
6. **`KADM006` (CRITICAL)** — Kyverno `ClusterPolicy`/`Policy` stuck in `Audit` mode instead of `Enforce`.
7. **`KADM007` (CRITICAL)** — Kyverno policy `failurePolicy: Ignore` fail-open bypass.
8. **`KADM008` (HIGH)** — Permissive Kyverno `exclude` backdoor (`*`, `system:authenticated`, `prod`) or weakened `verifyImages` digest enforcement.

## Quick Start

```bash
python3 -B k8s_admission_mini.py --list-rules
python3 -B k8s_admission_mini.py sample_vulnerable_webhooks.yaml sample_vulnerable_kyverno.yaml
python3 -B k8s_admission_mini.py sample_hardened_webhooks.yaml --format json --fail-on HIGH
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_k8s_admission_mini.py -v
```

## Upgrade to Pro or Enterprise

- **K8sAdmissionGuard Pro (`LS-82`, `$89`)**: All **28 rules (`KAD001`–`KAD028`)**, OPA Gatekeeper `ConstraintTemplate` Rego safety & `Constraint` auditing, Kubernetes native CEL `ValidatingAdmissionPolicy`, custom `--policy` overrides, HTML & **SARIF 2.1.0** for GitHub Code Scanning.
- **Complete 600-SKU Enterprise Master Vault (`LS-72`, `$499`, 50 Perpetual Seats)**: Unlock every Laabe Studio DevSecOps CLI at https://laabe-studio.pages.dev/
