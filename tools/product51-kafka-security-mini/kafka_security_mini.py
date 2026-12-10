#!/usr/bin/env python3
"""
KafkaSecurity Mini (Product 51 — Free MIT Lead Magnet)
Zero-Dependency Offline Apache Kafka & Strimzi Plaintext / ACL / Durability Scanner.

Vendor  : QuanTong Master Inc (Brand: Laabe Studio)
Website : https://laabe-studio.pages.dev/
License : MIT License
Upgrade : LS-106 ApacheKafkaEventStreamingGuard Pro ($89, 30 rules KFK001-KFK030 + MSK/Redpanda + --policy + SARIF 2.1.0 + HTML)
          LS-100 100th Centennial 800-SKU Enterprise 200-Seat DevSecOps Crown Suite ($699 = $3.50/seat)
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__sku__ = "Product51"
__version__ = "1.0.0"

SUPPORTED_EXTENSIONS = {".properties", ".conf", ".cfg", ".yaml", ".yml"}

SEVERITY_ORDER: Dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_PENALTY: Dict[str, int] = {"CRITICAL": 22, "HIGH": 12, "MEDIUM": 6, "LOW": 2, "INFO": 0}


@dataclasses.dataclass(frozen=True)
class MiniRule:
    rule_id: str
    title: str
    severity: str
    description: str
    remediation: str
    reference: str

    def to_dict(self) -> Dict[str, str]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class MiniFinding:
    rule_id: str
    title: str
    severity: str
    message: str
    file_path: str
    line: int
    remediation: str
    reference: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


RULES: List[MiniRule] = [
    MiniRule(
        "KFKM001",
        "Plaintext Broker Listener Exposed",
        "CRITICAL",
        "Kafka server.properties or Strimzi Kafka listener exposes unencrypted PLAINTEXT or SASL_PLAINTEXT traffic.",
        "Replace PLAINTEXT:// with SASL_SSL:// or SSL:// and set tls: true on Strimzi listeners.",
        "CIS Kafka 1.1",
    ),
    MiniRule(
        "KFKM002",
        "Default-Allow ACL Bypass (allow.everyone.if.no.acl.found=true)",
        "CRITICAL",
        "allow.everyone.if.no.acl.found=true grants full access to topics lacking explicit ACL entries.",
        "Set allow.everyone.if.no.acl.found=false to enforce default-deny ACL evaluation.",
        "CIS Kafka 3.2",
    ),
    MiniRule(
        "KFKM003",
        "Missing Authorizer Configuration",
        "CRITICAL",
        "Neither authorizer.class.name (StandardAuthorizer/AclAuthorizer) nor Strimzi authorization block is configured.",
        "Configure authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer or spec.kafka.authorization.",
        "CIS Kafka 3.1",
    ),
    MiniRule(
        "KFKM004",
        "Plaintext Inter-Broker Replication Protocol",
        "CRITICAL",
        "security.inter.broker.protocol uses PLAINTEXT or SASL_PLAINTEXT, leaking internal replication traffic.",
        "Set security.inter.broker.protocol=SSL or SASL_SSL.",
        "CIS Kafka 1.2",
    ),
    MiniRule(
        "KFKM005",
        "Missing SASL_SSL or Mandatory mTLS Client Auth",
        "HIGH",
        "Broker or Strimzi listener lacks SASL_SSL or mandatory mTLS (ssl.client.auth=required).",
        "Enforce ssl.client.auth=required or SASL_SSL with SCRAM-SHA-512 / OAUTHBEARER.",
        "CIS Kafka 2.1",
    ),
    MiniRule(
        "KFKM006",
        "Automatic Topic Creation Enabled",
        "HIGH",
        "auto.create.topics.enable=true permits any client to create arbitrary topics.",
        "Set auto.create.topics.enable=false and provision topics through GitOps.",
        "CIS Kafka 4.1",
    ),
    MiniRule(
        "KFKM007",
        "Unclean Leader Election Enabled",
        "HIGH",
        "unclean.leader.election.enable=true risks silent message loss during broker outages.",
        "Set unclean.leader.election.enable=false across all production brokers.",
        "CIS Kafka 5.1",
    ),
    MiniRule(
        "KFKM008",
        "Weak Replication Durability (min.insync.replicas < 2 or RF < 3)",
        "HIGH",
        "min.insync.replicas < 2 or default.replication.factor < 3 weakens fault tolerance and durability.",
        "Configure min.insync.replicas=2 and default.replication.factor=3.",
        "CIS Kafka 5.2 / 5.3",
    ),
]

RULE_MAP: Dict[str, MiniRule] = {r.rule_id: r for r in RULES}


def _strip_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def _to_int(val: Optional[str]) -> Optional[int]:
    if val is None:
        return None
    try:
        return int(val.strip())
    except ValueError:
        return None


def _add(findings: List[MiniFinding], rule_id: str, file_path: str, line: int, message: str) -> None:
    r = RULE_MAP[rule_id]
    findings.append(
        MiniFinding(
            rule_id=r.rule_id,
            title=r.title,
            severity=r.severity,
            message=message,
            file_path=file_path,
            line=max(1, line),
            remediation=r.remediation,
            reference=r.reference,
        )
    )


def scan_properties_text(text: str, file_path: str) -> List[MiniFinding]:
    props: Dict[str, Tuple[str, int]] = {}
    for idx, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith(("#", "!")):
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            props[k.strip()] = (v.strip(), idx)

    findings: List[MiniFinding] = []
    # KFKM001
    for lk in ("listeners", "advertised.listeners", "listener.security.protocol.map"):
        if lk in props:
            val, ln = props[lk]
            if re.search(r"(^|[:,])\s*(PLAINTEXT|SASL_PLAINTEXT)(://|,|$)", val, re.IGNORECASE):
                _add(findings, "KFKM001", file_path, ln, f"{lk} exposes plaintext traffic: {val}.")
                break

    # KFKM002
    if "allow.everyone.if.no.acl.found" in props:
        val, ln = props["allow.everyone.if.no.acl.found"]
        if val.lower() == "true":
            _add(findings, "KFKM002", file_path, ln, "allow.everyone.if.no.acl.found=true bypasses default-deny ACLs.")

    # KFKM003
    authz = props.get("authorizer.class.name")
    if not authz or not authz[0].strip():
        _add(findings, "KFKM003", file_path, authz[1] if authz else 1, "authorizer.class.name is missing or empty.")

    # KFKM004
    if "security.inter.broker.protocol" in props:
        val, ln = props["security.inter.broker.protocol"]
        if val.upper() in ("PLAINTEXT", "SASL_PLAINTEXT"):
            _add(findings, "KFKM004", file_path, ln, f"security.inter.broker.protocol={val} sends inter-broker traffic in plaintext.")

    # KFKM005
    lval, l_ln = props.get("listeners", ("", 1))
    pmap, _ = props.get("listener.security.protocol.map", ("", 1))
    sauth, sa_ln = props.get("ssl.client.auth", ("", 1))
    smechs, _ = props.get("sasl.enabled.mechanisms", ("", 1))
    has_sasl_ssl = ("SASL_SSL" in lval.upper()) or ("SASL_SSL" in pmap.upper()) or bool(smechs)
    has_mtls = sauth.lower() == "required"
    if (lval or sauth or smechs) and not (has_sasl_ssl or has_mtls):
        _add(findings, "KFKM005", file_path, sa_ln if sauth else l_ln, "Neither SASL_SSL nor mandatory mTLS (ssl.client.auth=required) is configured.")

    # KFKM006
    if "auto.create.topics.enable" in props:
        val, ln = props["auto.create.topics.enable"]
        if val.lower() == "true":
            _add(findings, "KFKM006", file_path, ln, "auto.create.topics.enable=true allows rogue topic creation.")

    # KFKM007
    if "unclean.leader.election.enable" in props:
        val, ln = props["unclean.leader.election.enable"]
        if val.lower() == "true":
            _add(findings, "KFKM007", file_path, ln, "unclean.leader.election.enable=true risks silent data loss.")

    # KFKM008
    misr_val, misr_ln = props.get("min.insync.replicas", (None, 1))
    rf_val, rf_ln = props.get("default.replication.factor", (None, 1))
    if _to_int(misr_val) is not None and _to_int(misr_val) < 2:
        _add(findings, "KFKM008", file_path, misr_ln, f"min.insync.replicas={misr_val} is below minimum 2.")
    elif _to_int(rf_val) is not None and _to_int(rf_val) < 3:
        _add(findings, "KFKM008", file_path, rf_ln, f"default.replication.factor={rf_val} is below minimum 3.")

    return findings


def scan_strimzi_yaml_text(text: str, file_path: str) -> List[MiniFinding]:
    findings: List[MiniFinding] = []
    lines = text.splitlines()
    is_kafka_crd = any(re.match(r"^\s*kind:\s*Kafka\s*$", ln) for ln in lines)
    if not is_kafka_crd:
        return findings

    in_listeners = False
    listeners_indent = -1
    item_indent = -1
    listeners: List[Dict[str, Any]] = []
    cur: Dict[str, Any] = {}
    has_authz = False
    in_config = False
    config_indent = -1
    config_props: Dict[str, Tuple[str, int]] = {}

    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if s.startswith("listeners:"):
            in_listeners = True
            listeners_indent = indent
            item_indent = -1
            in_config = False
            continue
        if s.startswith("authorization:"):
            has_authz = True
            if cur:
                listeners.append(cur)
                cur = {}
            in_listeners = False
            in_config = False
            continue
        if s.startswith("config:") and indent >= 4:
            if cur:
                listeners.append(cur)
                cur = {}
            in_listeners = False
            in_config = True
            config_indent = indent
            continue

        if in_listeners:
            if indent <= listeners_indent and not s.startswith("-"):
                if cur:
                    listeners.append(cur)
                    cur = {}
                in_listeners = False
            else:
                if s.startswith("- ") and (item_indent == -1 or indent <= item_indent):
                    item_indent = indent
                    if cur:
                        listeners.append(cur)
                    cur = {"line": idx, "tls": False, "has_auth": False}
                    rest = s[2:].strip()
                    if ":" in rest:
                        k, v = rest.split(":", 1)
                        cur[k.strip()] = _strip_quotes(v)
                elif ":" in s and cur:
                    k, v = s.split(":", 1)
                    key = k.strip().lstrip("- ")
                    val = _strip_quotes(v)
                    if key == "tls":
                        cur["tls"] = val.lower() == "true"
                    elif key == "authentication":
                        cur["has_auth"] = True
                    elif key == "name" and "name" not in cur:
                        cur["name"] = val
                continue

        if in_config:
            if indent <= config_indent:
                in_config = False
            elif ":" in s:
                k, v = s.split(":", 1)
                config_props[k.strip()] = (_strip_quotes(v), idx)

    if cur:
        listeners.append(cur)

    for lst in listeners:
        if not lst.get("tls", False) or str(lst.get("name", "")).lower() == "plain":
            _add(findings, "KFKM001", file_path, lst["line"], f"Strimzi Kafka listener '{lst.get('name', 'unnamed')}' does not set tls: true.")
        if not lst.get("has_auth", False):
            _add(findings, "KFKM005", file_path, lst["line"], f"Strimzi Kafka listener '{lst.get('name', 'unnamed')}' lacks authentication block.")

    if not has_authz:
        _add(findings, "KFKM003", file_path, 1, "Strimzi Kafka resource omits spec.kafka.authorization.")

    if "allow.everyone.if.no.acl.found" in config_props and config_props["allow.everyone.if.no.acl.found"][0].lower() == "true":
        _add(findings, "KFKM002", file_path, config_props["allow.everyone.if.no.acl.found"][1], "Strimzi config sets allow.everyone.if.no.acl.found=true.")
    if "auto.create.topics.enable" in config_props and config_props["auto.create.topics.enable"][0].lower() == "true":
        _add(findings, "KFKM006", file_path, config_props["auto.create.topics.enable"][1], "Strimzi config sets auto.create.topics.enable=true.")
    if "unclean.leader.election.enable" in config_props and config_props["unclean.leader.election.enable"][0].lower() == "true":
        _add(findings, "KFKM007", file_path, config_props["unclean.leader.election.enable"][1], "Strimzi config sets unclean.leader.election.enable=true.")
    misr = config_props.get("min.insync.replicas")
    rf = config_props.get("default.replication.factor")
    if misr and _to_int(misr[0]) is not None and _to_int(misr[0]) < 2:
        _add(findings, "KFKM008", file_path, misr[1], f"Strimzi config min.insync.replicas={misr[0]} is below 2.")
    elif rf and _to_int(rf[0]) is not None and _to_int(rf[0]) < 3:
        _add(findings, "KFKM008", file_path, rf[1], f"Strimzi config default.replication.factor={rf[0]} is below 3.")

    return findings


def scan_paths(paths: List[Path], fail_on: str = "HIGH") -> Dict[str, Any]:
    files: List[Path] = []
    for p in paths:
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in SUPPORTED_EXTENSIONS:
                    files.append(child)

    findings: List[MiniFinding] = []
    for f in files:
        text = f.read_text(encoding="utf-8", errors="replace")
        ext = f.suffix.lower()
        if ext in (".yaml", ".yml"):
            findings.extend(scan_strimzi_yaml_text(text, str(f)))
        else:
            findings.extend(scan_properties_text(text, str(f)))

    findings.sort(key=lambda x: (x.file_path, x.line, x.rule_id))
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 0)

    score = max(0.0, 100.0 - min(100.0, float(penalty)))
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    threshold = SEVERITY_ORDER.get(fail_on.upper(), 3)
    status = "FAIL" if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings) else "PASS"

    return {
        "sku": __sku__,
        "version": __version__,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files_scanned": len(files),
        "rules_evaluated": len(RULES),
        "score": round(score, 2),
        "grade": grade,
        "status": status,
        "severity_counts": counts,
        "findings": [f.to_dict() for f in findings],
        "upgrade_paths": {
            "pro_single_tool": "LS-106 ApacheKafkaEventStreamingGuard Pro ($89 — 30 rules KFK001-KFK030, MSK/Redpanda, --policy, HTML & SARIF 2.1.0)",
            "enterprise_200_seat": "LS-100 100th Centennial 800-SKU Enterprise 200-Seat DevSecOps Crown Suite ($699 = $3.50/seat)",
            "website": "https://laabe-studio.pages.dev/",
        },
    }


def render_text(report: Dict[str, Any]) -> str:
    lines = [
        "=" * 76,
        f"KafkaSecurity Mini ({report['sku']}) — Free Zero-Dep Kafka & Strimzi Scanner",
        "=" * 76,
        f"Status: {report['status']} | Score: {report['score']:.1f}/100 (Grade {report['grade']}) | Files: {report['files_scanned']}",
        f"Findings: {len(report['findings'])} (CRITICAL={report['severity_counts']['CRITICAL']}, HIGH={report['severity_counts']['HIGH']})",
        "-" * 76,
    ]
    if not report["findings"]:
        lines.append("PASS — Zero core Kafka/Strimzi plaintext or ACL findings detected.")
    else:
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"[{i:02d}] [{f['severity']}] {f['rule_id']} ({f['file_path']}:{f['line']}) — {f['title']}")
            lines.append(f"     Detail: {f['message']} [{f['reference']}]")
            lines.append(f"     Fix   : {f['remediation']}")
    lines.append("-" * 76)
    lines.append("Need 30 full rules (MSK, Redpanda, Retention, --policy, SARIF 2.1.0 & HTML)?")
    lines.append("-> Upgrade to LS-106 ($89) or LS-100 200-Seat Crown Suite ($699): https://laabe-studio.pages.dev/")
    lines.append("=" * 76)
    return "\n".join(lines) + "\n"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# KafkaSecurity Mini (`{report['sku']}`) Scan Report",
        "",
        f"- **Status**: `{report['status']}` | **Score**: **{report['score']:.1f}/100** (`Grade {report['grade']}`)",
        f"- **Files Scanned**: `{report['files_scanned']}` | **Findings**: `{len(report['findings'])}`",
        "",
    ]
    if not report["findings"]:
        lines.append("All 8 core KafkaSecurity Mini checks passed.")
    else:
        lines.extend(["| # | Severity | Rule | Location | Message |", "| :---: | :---: | :--- | :--- | :--- |"])
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"| {i} | **{f['severity']}** | `{f['rule_id']}` | `{f['file_path']}:{f['line']}` | {f['message']} |")
    lines.append("")
    lines.append("> Upgrade to **LS-106 ApacheKafkaEventStreamingGuard Pro (`$89`)** for 30 rules + SARIF 2.1.0, or **LS-100 (`$699`)** for 200 enterprise seats at https://laabe-studio.pages.dev/.")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kafka_security_mini.py",
        description="KafkaSecurity Mini (Product 51) — Free Zero-Dependency Apache Kafka & Strimzi Plaintext/ACL Scanner",
    )
    p.add_argument("targets", nargs="*", help="Kafka server.properties or Strimzi Kafka YAML files/directories.")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", help="Write report to file instead of stdout.")
    p.add_argument("--list-rules", action="store_true", help="List all 8 built-in rules (KFKM001-KFKM008).")
    p.add_argument("--version", action="store_true", help="Show version and exit.")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.version:
        sys.stdout.write(f"KafkaSecurity Mini ({__sku__}) v{__version__}\n")
        return 0

    if args.list_rules:
        if args.format == "json":
            sys.stdout.write(json.dumps([r.to_dict() for r in RULES], indent=2, ensure_ascii=False) + "\n")
        else:
            for r in RULES:
                sys.stdout.write(f"{r.rule_id} [{r.severity:<8}] {r.title} [{r.reference}]\n")
        return 0

    if not args.targets:
        parser.error("Provide at least one target file or directory (or use --list-rules / --version).")

    report = scan_paths([Path(t) for t in args.targets], fail_on=args.fail_on)
    if args.format == "json":
        rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        rendered = render_markdown(report)
    else:
        rendered = render_text(report)

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return 1 if report["status"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
