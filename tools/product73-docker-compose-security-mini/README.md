# DockerComposeSecurity Mini (MIT Open-Source Companion for `Product73` `$9`)

Zero-dependency Python 3.11+ offline validator checking **8 core Dockerfile & Docker Compose least-privilege rules (`DKRM001`–`DKRM008`)** plus a container hardening posture scorer.

> Need the full **100-Control Docker Compose & Multi-Stage Playbook (`DKR001`–`DKR100` in synced MD/JSON/CSV), 20-Rule CLI Auditor + 4-Stack Hardened Template Generator & Offline Zero-CDN HTML Generator**?
> Upgrade to **`Product73` (`$9` one-time buyout)** at https://whop.com/laabe-studio/ or https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B docker_compose_security_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
