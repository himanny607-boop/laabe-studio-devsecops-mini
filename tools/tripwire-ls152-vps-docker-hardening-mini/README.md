# VPSDockerHardening Mini (MIT Open-Source Companion for `LS-152` `$29`)

Zero-dependency Python 3.11+ offline scanner checking **8 core rules (`VPSM001`–`VPSM008`)** for SSH root/password auth, UFW `DOCKER-USER` bypass, privileged Docker Compose containers, exposed DB ports & unencrypted backups.

> Need the full **Ubuntu/Debian UFW+DOCKER-USER/Fail2ban/SSH/Sysctl Scripts + Non-Root Compose & Encrypted Rotating Offsite Backup Templates + 24-Rule Auditor CLI + QuickStart PDF**?
> Upgrade to **`LS-152` (`$29` one-time buyout — use `NEWYEAR2027` for 20% OFF)** at https://laabe-studio.pages.dev/

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B vps_docker_hardening_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
