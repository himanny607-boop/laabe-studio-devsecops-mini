# CloudFinOps Mini (`Product55` — Free `$0+` MIT Lead Magnet)

> **Single-File Zero-Dependency Multi-Cloud & Kubernetes Cost Waste Scanner**  
> **Vendor**: QuanTong Master Inc (Brand: Laabe Studio) | **Website**: https://laabe-studio.pages.dev/  
> **License**: MIT Open Source | **Python**: `>= 3.11` (0 Third-Party Dependencies)

## 8 Core Rules (`FINM001`–`FINM008`)

- `FINM001` (HIGH): Unattached AWS EBS volume or legacy `gp2` volume waste
- `FINM002` (HIGH): S3 / GCS / Azure Storage bucket missing lifecycle policy
- `FINM003` (CRITICAL): AWS NAT Gateway without S3/DynamoDB Gateway VPC Endpoint
- `FINM004` (CRITICAL): On-Demand GPU node (`p4d`/`g5`/`a2-highgpu`/`Standard_NC`) without Spot/Preemptible
- `FINM005` (CRITICAL): Kubernetes Deployment/StatefulSet/DaemonSet missing `resources.requests` or `resources.limits`
- `FINM006` (HIGH): Static high-replica Kubernetes Deployment (`>= 3`) missing `HorizontalPodAutoscaler`
- `FINM007` (HIGH): Oversized Kubernetes PVC (`>= 500Gi`) or infinite CloudWatch Log retention
- `FINM008` (MEDIUM): Cloud resources missing FinOps allocation tags (`cost_center`, `owner`, `environment`)

## Quick Start

```bash
python3 -B cloud_finops_mini.py --list-rules
python3 -B cloud_finops_mini.py sample_vulnerable_finops.tf sample_vulnerable_k8s_cost.yml --fail-on NONE
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest test_cloud_finops_mini.py -v
```

## Upgrade to Full Multi-Cloud FinOps & Enterprise DevSecOps

- **120th Edition Dark-Gold Flagship (`LS-120`, `$129`)**: **120th Edition MultiCloud FinOps & Kubernetes CostGuard Pro** — all **32 rules (`FIN001`–`FIN032`)**, full `cost_estimator.py` + `--savings-report` Monthly/Annual CFO Bill, Dark-Gold Executive HTML, `--policy`, `--fail-on`, CloudFormation & native **SARIF 2.1.0**.
- **300-Seat Enterprise Ultimate Crown (`LS-115`, `$799` = `$2.66/seat`)**: **900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite** — cross-domain compliance matrix + 300 perpetual engineering seats.
- Visit: https://laabe-studio.pages.dev/
