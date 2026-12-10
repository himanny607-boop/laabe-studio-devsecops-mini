#!/usr/bin/env python3
"""CloudTrailSIEM Mini — Free Zero-Dependency AWS CloudTrail Threat Scanner (MIT License).

Single-file pure Python 3.11+ CLI implementing 8 high-signal AWS CloudTrail anti-tampering
and privilege-escalation detection rules (CTDM001-CTDM008).

Need all 28 MITRE ATT&CK rules (CTD001-CTD028), forensic attack timeline reconstruction
(--timeline), custom Detection-as-Code policies, HTML reports, and native SARIF 2.1.0?
  -> CloudTrailSIEMGuard Pro (LS-79, $89): https://laabe-studio.pages.dev/
  -> Complete 600-SKU Enterprise Master Vault (LS-72, 50 Seats, $499): https://laabe-studio.pages.dev/
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
from dataclasses import dataclass
from typing import Any, Sequence

TOOL_NAME = "CloudTrailSIEM Mini"
__version__ = "1.0.0"

SEVERITY_ORDER: dict[str, int] = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SENSITIVE_PORTS = {22, 23, 3389, 3306, 5432, 6379, 9200, 27017}


@dataclass(frozen=True)
class MiniRule:
    rule_id: str
    severity: str
    mitre: str
    title: str
    remediation: str


RULES: dict[str, MiniRule] = {
    "CTDM001": MiniRule(
        "CTDM001",
        "CRITICAL",
        "MITRE-T1562.008",
        "CloudTrail Logging Stopped or Trail Deleted (StopLogging / DeleteTrail)",
        "Re-enable CloudTrail immediately and block trail tampering with an AWS Organizations SCP.",
    ),
    "CTDM002": MiniRule(
        "CTDM002",
        "CRITICAL",
        "MITRE-T1078.004",
        "AWS Root Account Activity Detected",
        "Stop daily Root usage, remove root access keys, require hardware MFA, and delegate to IAM roles.",
    ),
    "CTDM003": MiniRule(
        "CTDM003",
        "CRITICAL",
        "MITRE-T1078",
        "AWS Console Login Without MFA",
        "Require hardware/FIDO2 MFA for all console users via aws:MultiFactorAuthPresent=true.",
    ),
    "CTDM004": MiniRule(
        "CTDM004",
        "HIGH",
        "MITRE-T1098.001",
        "Long-Lived Access Key Created for Another User or Root",
        "Revoke the created access key and transition workloads to short-lived STS role credentials.",
    ),
    "CTDM005": MiniRule(
        "CTDM005",
        "CRITICAL",
        "MITRE-T1098.003",
        "AdministratorAccess or Wildcard IAM Privilege Escalation",
        "Detach AdministratorAccess/wildcard policies and enforce least-privilege permission boundaries.",
    ),
    "CTDM006": MiniRule(
        "CTDM006",
        "CRITICAL",
        "MITRE-T1485",
        "AWS KMS Key Deletion Scheduled or Disabled (ScheduleKeyDeletion / DisableKey)",
        "Run CancelKeyDeletion immediately and restrict kms:ScheduleKeyDeletion via SCP.",
    ),
    "CTDM007": MiniRule(
        "CTDM007",
        "CRITICAL",
        "MITRE-T1530",
        "S3 Bucket Exposed Publicly (PutBucketPolicy / DeletePublicAccessBlock / Public ACL)",
        "Enable S3 Block Public Access and remove unconditioned Principal='*' or public ACLs.",
    ),
    "CTDM008": MiniRule(
        "CTDM008",
        "CRITICAL",
        "MITRE-T1562.007",
        "Security Group Sensitive Port Exposed to 0.0.0.0/0 or ::/0",
        "Revoke 0.0.0.0/0 ingress on SSH/RDP/DB/all-ports and use SSM Session Manager or private CIDRs.",
    ),
}


@dataclass
class MiniFinding:
    rule_id: str
    severity: str
    mitre: str
    title: str
    file_path: str
    line: int
    event_time: str
    actor: str
    source_ip: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "mitre": self.mitre,
            "title": self.title,
            "file_path": self.file_path,
            "line": self.line,
            "event_time": self.event_time,
            "actor": self.actor,
            "source_ip": self.source_ip,
            "detail": self.detail,
            "remediation": self.remediation,
        }


def _read_text(path: str) -> str:
    if path.lower().endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def parse_events(path: str) -> list[tuple[int, dict[str, Any]]]:
    text = _read_text(path).strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            if isinstance(parsed.get("Records"), list):
                return [(i, r) for i, r in enumerate(parsed["Records"], 1) if isinstance(r, dict) and r.get("eventName")]
            if parsed.get("eventName"):
                return [(1, parsed)]
            return []
        if isinstance(parsed, list):
            return [(i, r) for i, r in enumerate(parsed, 1) if isinstance(r, dict) and r.get("eventName")]
    except json.JSONDecodeError:
        pass

    out: list[tuple[int, dict[str, Any]]] = []
    for ln, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("eventName"):
            out.append((ln, obj))
    return out


def collect_files(targets: list[str]) -> list[str]:
    exts = (".json", ".jsonl", ".ndjson", ".log", ".json.gz", ".jsonl.gz")
    out: list[str] = []
    for t in targets:
        if os.path.isfile(t) and t.lower().endswith(exts):
            out.append(t)
        elif os.path.isdir(t):
            for root, dirs, files in os.walk(t):
                dirs.sort()
                for n in sorted(files):
                    full = os.path.join(root, n)
                    if full.lower().endswith(exts):
                        out.append(full)
    return sorted(set(out))


def _parse_policy(val: Any) -> dict[str, Any]:
    if isinstance(val, dict):
        return val
    if isinstance(val, str):
        try:
            d = json.loads(val)
            return d if isinstance(d, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def scan_records(file_path: str, records: list[tuple[int, dict[str, Any]]]) -> list[MiniFinding]:
    findings: list[MiniFinding] = []

    def add(rid: str, line: int, rec: dict[str, Any], detail: str) -> None:
        r = RULES[rid]
        uid = rec.get("userIdentity") if isinstance(rec.get("userIdentity"), dict) else {}
        actor = str(uid.get("arn") or uid.get("userName") or uid.get("type") or "unknown")
        findings.append(
            MiniFinding(
                rule_id=r.rule_id,
                severity=r.severity,
                mitre=r.mitre,
                title=r.title,
                file_path=file_path,
                line=line,
                event_time=str(rec.get("eventTime") or ""),
                actor=actor,
                source_ip=str(rec.get("sourceIPAddress") or ""),
                detail=detail,
                remediation=r.remediation,
            )
        )

    for line, rec in records:
        name = str(rec.get("eventName") or "")
        uid = rec.get("userIdentity") if isinstance(rec.get("userIdentity"), dict) else {}
        actor_type = str(uid.get("type") or "")
        actor_user = str(uid.get("userName") or "")
        req = rec.get("requestParameters") if isinstance(rec.get("requestParameters"), dict) else {}
        resp = rec.get("responseElements") if isinstance(rec.get("responseElements"), dict) else {}
        extra = rec.get("additionalEventData") if isinstance(rec.get("additionalEventData"), dict) else {}

        # CTDM001: StopLogging / DeleteTrail
        if name in ("StopLogging", "DeleteTrail"):
            trail = str(req.get("name") or "unknown-trail")
            add("CTDM001", line, rec, f"{name} executed against CloudTrail trail '{trail}'.")

        # CTDM002: Root activity
        if actor_type == "Root":
            add("CTDM002", line, rec, f"AWS Root account invoked {name}.")

        # CTDM003: ConsoleLogin without MFA
        if name == "ConsoleLogin" and str(resp.get("ConsoleLogin") or "") != "Failure":
            if str(extra.get("MFAUsed") or "").lower() == "no":
                add("CTDM003", line, rec, "ConsoleLogin succeeded with MFAUsed=No.")

        # CTDM004: CreateAccessKey for another user or root
        if name == "CreateAccessKey":
            target = str(req.get("userName") or "")
            if actor_type == "Root" or (target and target != actor_user):
                add("CTDM004", line, rec, f"CreateAccessKey issued for target '{target or 'Root'}' by '{actor_user or actor_type}'.")

        # CTDM005: AdministratorAccess or wildcard inline policy
        if name in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"):
            parn = str(req.get("policyArn") or "")
            if "AdministratorAccess" in parn or "IAMFullAccess" in parn:
                add("CTDM005", line, rec, f"Privileged policy '{parn}' attached via {name}.")
        elif name in ("PutUserPolicy", "PutRolePolicy"):
            doc = _parse_policy(req.get("policyDocument"))
            stmts = doc.get("Statement") if isinstance(doc.get("Statement"), list) else ([doc["Statement"]] if isinstance(doc.get("Statement"), dict) else [])
            for st in stmts:
                if isinstance(st, dict) and str(st.get("Effect", "")).lower() == "allow":
                    acts = st.get("Action")
                    ress = st.get("Resource")
                    alist = [acts] if isinstance(acts, str) else (acts if isinstance(acts, list) else [])
                    rlist = [ress] if isinstance(ress, str) else (ress if isinstance(ress, list) else [])
                    if any(a in ("*", "*:*") for a in alist) and "*" in rlist:
                        add("CTDM005", line, rec, f"Wildcard Action='*' Resource='*' policy written via {name}.")
                        break

        # CTDM006: KMS ScheduleKeyDeletion / DisableKey
        if name in ("ScheduleKeyDeletion", "DisableKey"):
            kid = str(req.get("keyId") or "kms-key")
            add("CTDM006", line, rec, f"KMS destructive action {name} on key '{kid}'.")

        # CTDM007: S3 public exposure
        if name in ("DeleteBucketPublicAccessBlock", "DeletePublicAccessBlock"):
            add("CTDM007", line, rec, f"S3 PublicAccessBlock removed ({name}) on '{req.get('bucketName', 'account')}'.")
        elif name == "PutBucketAcl" and str(req.get("ACL") or req.get("x-amz-acl") or "").lower() in ("public-read", "public-read-write"):
            add("CTDM007", line, rec, f"S3 bucket '{req.get('bucketName', 's3')}' ACL set public.")
        elif name == "PutBucketPolicy":
            doc = _parse_policy(req.get("bucketPolicy") or req.get("policy"))
            stmts = doc.get("Statement") if isinstance(doc.get("Statement"), list) else ([doc["Statement"]] if isinstance(doc.get("Statement"), dict) else [])
            for st in stmts:
                if isinstance(st, dict) and str(st.get("Effect", "")).lower() == "allow":
                    p = st.get("Principal")
                    if (p == "*" or (isinstance(p, dict) and p.get("AWS") == "*")) and not st.get("Condition"):
                        add("CTDM007", line, rec, f"S3 bucket '{req.get('bucketName', 's3')}' granted unconditioned Principal='*'.")
                        break

        # CTDM008: SecurityGroup 0.0.0.0/0 or ::/0 on sensitive port
        if name == "AuthorizeSecurityGroupIngress":
            sg = str(req.get("groupId") or "sg-unknown")
            ip_perms = req.get("ipPermissions")
            items = ip_perms.get("items", []) if isinstance(ip_perms, dict) else (ip_perms if isinstance(ip_perms, list) else [])
            for perm in items:
                if not isinstance(perm, dict):
                    continue
                proto = str(perm.get("ipProtocol") or "")
                fp, tp = perm.get("fromPort"), perm.get("toPort")
                cidrs = []
                for key, field_name in (("ipRanges", "cidrIp"), ("ipv6Ranges", "cidrIpv6")):
                    box = perm.get(key)
                    r_items = box.get("items", []) if isinstance(box, dict) else (box if isinstance(box, list) else [])
                    cidrs.extend(str(x.get(field_name, "")) for x in r_items if isinstance(x, dict))
                if any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
                    sensitive = proto == "-1" or (
                        isinstance(fp, int) and isinstance(tp, int) and any(fp <= sp <= tp for sp in SENSITIVE_PORTS)
                    )
                    if sensitive:
                        add("CTDM008", line, rec, f"Security group '{sg}' exposed port(s) {fp}-{tp} (proto={proto}) to {cidrs}.")
                        break

    return findings


def scan_files(files: list[str]) -> dict[str, Any]:
    total_events = 0
    all_findings: list[MiniFinding] = []
    for path in files:
        recs = parse_events(path)
        total_events += len(recs)
        all_findings.extend(scan_records(path, recs))
    all_findings.sort(key=lambda f: (f.event_time, f.file_path, f.line, f.rule_id))
    return {
        "tool": TOOL_NAME,
        "version": __version__,
        "scanned_files": files,
        "events_analyzed": total_events,
        "total_findings": len(all_findings),
        "findings": [f.to_dict() for f in all_findings],
        "upgrade_pro": "Upgrade to CloudTrailSIEMGuard Pro (LS-79, $89) for 28 MITRE rules + --timeline + SARIF 2.1.0, or LS-72 ($499, 50 Seats, 600 SKUs) at https://laabe-studio.pages.dev/",
    }


def render_output(result: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result, indent=2, ensure_ascii=False)
    if fmt == "markdown":
        lines = [
            f"# {result['tool']} v{result['version']} — CloudTrail Scan Report",
            "",
            f"- **Files**: `{len(result['scanned_files'])}` | **Events**: `{result['events_analyzed']}` | **Findings**: `{result['total_findings']}`",
            "",
        ]
        if not result["findings"]:
            lines.append("> **PASS**: Zero core CloudTrail threat indicators detected.")
        else:
            lines.append("| # | Severity | Rule | MITRE | Actor | Detail |")
            lines.append("| :-: | :-: | :--- | :--- | :--- | :--- |")
            for i, f in enumerate(result["findings"], 1):
                lines.append(f"| {i} | **{f['severity']}** | `{f['rule_id']}` | `{f['mitre']}` | `{f['actor']}` | {f['detail']} |")
        lines.extend(["", f"> {result['upgrade_pro']}"])
        return "\n".join(lines)

    lines = [
        f"{result['tool']} v{result['version']} — Free AWS CloudTrail Threat Scanner (8 Core Rules)",
        f"Files: {len(result['scanned_files'])} | Events: {result['events_analyzed']} | Findings: {result['total_findings']}",
        "-" * 78,
    ]
    if not result["findings"]:
        lines.append("PASS: Zero threats detected across CTDM001-CTDM008.")
    else:
        for i, f in enumerate(result["findings"], 1):
            lines.append(f"[{i:02d}] [{f['severity']}] {f['rule_id']} ({f['mitre']}) {f['title']}")
            lines.append(f"     Location: {f['file_path']}:{f['line']} | Actor: {f['actor']} | IP: {f['source_ip'] or '-'}")
            lines.append(f"     Detail:   {f['detail']}")
            lines.append(f"     Fix:      {f['remediation']}")
    lines.append("-" * 78)
    lines.append(result["upgrade_pro"])
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cloudtrail_mini.py",
        description=f"{TOOL_NAME} v{__version__} — Free Zero-Dependency AWS CloudTrail Threat Scanner (MIT)",
    )
    p.add_argument("targets", nargs="*", help="CloudTrail JSON, JSONL, or .gz files/directories")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--output", "-o", help="Write report to file")
    p.add_argument("--fail-on", choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"], default="HIGH")
    p.add_argument("--list-rules", action="store_true", help="List all 8 core rules (CTDM001-CTDM008)")
    p.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        for rid in sorted(RULES):
            r = RULES[rid]
            print(f"{r.rule_id} [{r.severity:<8}] [{r.mitre:<15}] {r.title}")
        return 0
    if not args.targets:
        parser.error("Provide at least one CloudTrail JSON/JSONL/GZ file or directory.")
    for t in args.targets:
        if not os.path.exists(t):
            print(f"ERROR: Target path not found: {t}", file=sys.stderr)
            return 2
    files = collect_files(list(args.targets))
    if not files:
        print("ERROR: No CloudTrail log files found.", file=sys.stderr)
        return 2
    res = scan_files(files)
    rendered = render_output(res, args.format)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    else:
        print(rendered)
    if args.fail_on == "NONE":
        return 0
    thresh = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f["severity"], 0) >= thresh for f in res["findings"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
