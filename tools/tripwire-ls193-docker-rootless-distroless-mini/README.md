# DockerRootlessDistroless Mini (MIT Open-Source Companion for `LS-193`)

Zero-dependency Python 3.11+ offline validator (8 core rules `DRDM001`–`DRDM008` + `--check-rootless`).

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B docker_rootless_distroless_mini.py --list-rules
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p 'test_*.py'
```

**Need the full commercial pack?** Upgrade to **`LS-193` (`$24`)** — 24-Rule Py+TS Zero-Trust Docker Rootless, Podman & Distroless Image Hardening Kit at https://laabe-studio.pages.dev/ (use **`NEWYEAR2027`** for **20% OFF**).
