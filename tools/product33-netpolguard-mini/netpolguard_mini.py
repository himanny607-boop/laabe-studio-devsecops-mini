#!/usr/bin/env python3
"""NetPolGuard Mini — Free Zero-Dependency Offline Kubernetes NetworkPolicy Fast Scanner.

Gumroad Product #33 ($0+, MIT License)
Vendor: QuanTong Master Inc (Brand: Laabe Studio) — https://laabe-studio.pages.dev/
Upgrade to NetPolGuard Pro (LS-53, $89) for 24 rules, Pod/Namespace zero-trust matrix & SARIF 2.1.0.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__version__ = "1.0.0"
__tool_name__ = "NetPolGuard Mini"

HIGH_RISK_PORTS = {22, 2375, 2376, 2379, 3306, 3389, 5432, 6379, 9200, 10250, 27017}
RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
IMDS_IP = ipaddress.ip_address("169.254.169.254")
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_PENALTY = {"CRITICAL": 25.0, "HIGH": 12.0, "MEDIUM": 6.0, "LOW": 2.0}


@dataclass
class MiniFinding:
    """单条 Mini 扫描器告警。"""

    rule_id: str
    severity: str
    title: str
    source: str
    line: int
    location: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "source": self.source,
            "line": self.line,
            "location": self.location,
            "message": self.message,
            "remediation": self.remediation,
        }


# ---------------- 内置零依赖多文档 YAML 解析器 ----------------


def _strip_comment(line: str) -> str:
    in_s = False
    in_d = False
    esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_d:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_d = False
            continue
        if in_s:
            if ch == "'":
                in_s = False
            continue
        if ch == '"':
            in_d = True
        elif ch == "'":
            in_s = True
        elif ch == "#" and (idx == 0 or line[idx - 1] in (" ", "\t")):
            return line[:idx]
    return line


def _split_flow(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    d_b = 0
    d_k = 0
    in_s = False
    in_d = False
    for ch in text:
        if ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "'" and not in_d:
            in_s = not in_s
        elif not in_s and not in_d:
            if ch == "{":
                d_b += 1
            elif ch == "}":
                d_b = max(0, d_b - 1)
            elif ch == "[":
                d_k += 1
            elif ch == "]":
                d_k = max(0, d_k - 1)
            elif ch == "," and d_b == 0 and d_k == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _find_colon(text: str) -> int:
    d_b = 0
    d_k = 0
    in_s = False
    in_d = False
    for idx, ch in enumerate(text):
        if ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "'" and not in_d:
            in_s = not in_s
        elif not in_s and not in_d:
            if ch == "{":
                d_b += 1
            elif ch == "}":
                d_b = max(0, d_b - 1)
            elif ch == "[":
                d_k += 1
            elif ch == "]":
                d_k = max(0, d_k - 1)
            elif ch == ":" and d_b == 0 and d_k == 0:
                nxt = text[idx + 1] if idx + 1 < len(text) else ""
                if nxt in ("", " ", "\t"):
                    return idx
    return -1


def _parse_scalar(token: str) -> Any:
    s = token.strip()
    if not s:
        return None
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_flow(inner):
            c = _find_colon(item)
            if c < 0:
                c = item.find(":")
            if c >= 0:
                out[str(_parse_scalar(item[:c]))] = _parse_scalar(item[c + 1 :])
        return out
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        return [] if not inner else [_parse_scalar(x) for x in _split_flow(inner)]
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    low = s.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if (s.isdigit() or (s[0] == "-" and s[1:].isdigit())) and not (len(s) > 1 and s[0] == "0"):
        return int(s)
    return s


class _MiniYamlParser:
    def __init__(self, lines: list[tuple[int, str]]) -> None:
        self.lines = lines
        self.pos = 0

    def _peek(self) -> tuple[int, int, str] | None:
        while self.pos < len(self.lines):
            ln, raw = self.lines[self.pos]
            cleaned = _strip_comment(raw).rstrip()
            if not cleaned.strip():
                self.pos += 1
                continue
            ind = len(cleaned) - len(cleaned.lstrip(" "))
            return ln, ind, cleaned[ind:]
        return None

    def parse(self, min_indent: int = 0) -> Any:
        nxt = self._peek()
        if nxt is None or nxt[1] < min_indent:
            return None
        _, ind, content = nxt
        if content == "-" or content.startswith("- "):
            return self._parse_seq(ind)
        if _find_colon(content) >= 0:
            return self._parse_map(ind)
        self.pos += 1
        return _parse_scalar(content)

    def _parse_seq(self, seq_indent: int) -> list[Any]:
        items: list[Any] = []
        while True:
            nxt = self._peek()
            if nxt is None or nxt[1] != seq_indent:
                break
            _, _, content = nxt
            if not (content == "-" or content.startswith("- ")):
                break
            self.pos += 1
            rest = content[1:].lstrip(" ")
            if not rest:
                cp = self._peek()
                items.append(self.parse(cp[1]) if cp and cp[1] > seq_indent else None)
                continue
            c = _find_colon(rest)
            if c >= 0 and not rest.startswith("{") and not rest.startswith("["):
                in_indent = seq_indent + (len(content) - len(rest))
                d = self._parse_kv(rest, c, in_indent)
                while True:
                    sp = self._peek()
                    if sp is None or sp[1] < in_indent:
                        break
                    sc = _find_colon(sp[2])
                    if sc < 0:
                        break
                    self.pos += 1
                    d.update(self._parse_kv(sp[2], sc, sp[1]))
                items.append(d)
            else:
                items.append(_parse_scalar(rest))
        return items

    def _parse_kv(self, text: str, colon: int, indent: int) -> dict[str, Any]:
        k = str(_parse_scalar(text[:colon]))
        raw_v = text[colon + 1 :].strip()
        if raw_v != "":
            return {k: _parse_scalar(raw_v)}
        cp = self._peek()
        if cp and (cp[1] > indent or (cp[1] == indent and (cp[2] == "-" or cp[2].startswith("- ")))):
            return {k: self.parse(cp[1])}
        return {k: None}

    def _parse_map(self, map_indent: int) -> dict[str, Any]:
        out: dict[str, Any] = {}
        while True:
            nxt = self._peek()
            if nxt is None or nxt[1] != map_indent:
                break
            _, _, content = nxt
            if content == "-" or content.startswith("- "):
                break
            c = _find_colon(content)
            if c < 0:
                break
            self.pos += 1
            out.update(self._parse_kv(content, c, map_indent))
        return out


def parse_yaml_docs(text: str) -> list[tuple[int, dict[str, Any]]]:
    """解析多文档 YAML，返回 (起始行号, 字典对象) 列表。"""
    chunks: list[list[tuple[int, str]]] = []
    cur: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        st = line.strip()
        if st == "---" or st.startswith("--- ") or st == "...":
            if cur:
                chunks.append(cur)
                cur = []
            continue
        cur.append((lineno, line))
    if cur:
        chunks.append(cur)

    docs: list[tuple[int, dict[str, Any]]] = []
    for ch in chunks:
        non_empty = [(ln, t) for ln, t in ch if _strip_comment(t).strip()]
        if not non_empty:
            continue
        data = _MiniYamlParser(ch).parse(0)
        if isinstance(data, dict):
            docs.append((non_empty[0][0], data))
    return docs


# ---------------- 8 条核心高危规则（NPM001–NPM008） ----------------


def _effective_ptypes(spec: dict[str, Any]) -> set[str]:
    pt = spec.get("policyTypes")
    if isinstance(pt, list) and pt:
        return {str(x) for x in pt}
    s = {"Ingress"}
    if spec.get("egress") is not None:
        s.add("Egress")
    return s


def _ip_allowed(ip_addr: ipaddress.IPv4Address, ipb: dict[str, Any]) -> bool:
    cidr = ipb.get("cidr")
    if not isinstance(cidr, str):
        return False
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if net.version != 4 or ip_addr not in net:
        return False
    for exc in ipb.get("except") or []:
        if isinstance(exc, str):
            try:
                ex_net = ipaddress.ip_network(exc, strict=False)
                if ex_net.version == 4 and ip_addr in ex_net:
                    return False
            except ValueError:
                pass
    return True


def _allows_coredns(rule: dict[str, Any]) -> bool:
    ports = rule.get("ports")
    dns_port_ok = False
    if not isinstance(ports, list) or not ports:
        dns_port_ok = True
    else:
        for p in ports:
            if isinstance(p, dict) and (p.get("port") in (53, "dns", "dns-udp", "dns-tcp") or p.get("port") is None):
                dns_port_ok = True
                break
    if not dns_port_ok:
        return False
    to_peers = rule.get("to")
    if to_peers is None or (isinstance(to_peers, list) and not to_peers):
        return True
    if not isinstance(to_peers, list):
        return False
    for peer in to_peers:
        if not isinstance(peer, dict):
            continue
        if len(peer) == 0:
            return True
        ns_sel = peer.get("namespaceSelector")
        pod_sel = peer.get("podSelector")
        if isinstance(ns_sel, dict):
            ml = ns_sel.get("matchLabels") if isinstance(ns_sel.get("matchLabels"), dict) else {}
            if len(ns_sel) == 0 or ml.get("kubernetes.io/metadata.name") == "kube-system":
                return True
        if isinstance(pod_sel, dict):
            ml = pod_sel.get("matchLabels") if isinstance(pod_sel.get("matchLabels"), dict) else {}
            if ml.get("k8s-app") == "kube-dns":
                return True
    return False


def scan_yaml_texts(texts: list[tuple[str, str]]) -> dict[str, Any]:
    """扫描一个或多个 YAML 文本并返回结构化审计结果。"""
    findings: list[MiniFinding] = []
    ns_policies: dict[str, list[tuple[str, int, str, dict[str, Any]]]] = defaultdict(list)

    for src, content in texts:
        for line, doc in parse_yaml_docs(content):
            if doc.get("kind") != "NetworkPolicy":
                continue
            meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
            name = str(meta.get("name", "unnamed"))
            ns = str(meta.get("namespace") or "default")
            spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
            ns_policies[ns].append((src, line, name, spec))

    # 命名空间级规则：NPM001（Default-Deny 缺失）& NPM004（CoreDNS 死锁）
    for ns, pols in sorted(ns_policies.items()):
        src0, line0, _, _ = pols[0]
        has_dd_in = any(
            isinstance(sp.get("podSelector"), dict)
            and len(sp["podSelector"]) == 0
            and "Ingress" in _effective_ptypes(sp)
            and not sp.get("ingress")
            for _, _, _, sp in pols
        )
        has_dd_out = any(
            isinstance(sp.get("podSelector"), dict)
            and len(sp["podSelector"]) == 0
            and "Egress" in _effective_ptypes(sp)
            and not sp.get("egress")
            for _, _, _, sp in pols
        )
        if not has_dd_in or not has_dd_out:
            missing = []
            if not has_dd_in:
                missing.append("Ingress")
            if not has_dd_out:
                missing.append("Egress")
            findings.append(
                MiniFinding(
                    "NPM001",
                    "CRITICAL",
                    "Missing Namespace Default-Deny Policy",
                    src0,
                    line0,
                    f"namespace/{ns}",
                    f"Namespace '{ns}' lacks Default-Deny NetworkPolicy for: {', '.join(missing)}.",
                    "Add a namespace-wide podSelector: {} policy declaring policyTypes: [Ingress, Egress] with no allow rules.",
                )
            )

        egress_pols = [p for p in pols if "Egress" in _effective_ptypes(p[3])]
        if egress_pols:
            dns_ok = any(
                isinstance(sp.get("egress"), list) and any(_allows_coredns(r) for r in sp["egress"] if isinstance(r, dict))
                for _, _, _, sp in egress_pols
            )
            if not dns_ok:
                findings.append(
                    MiniFinding(
                        "NPM004",
                        "CRITICAL",
                        "CoreDNS UDP/TCP 53 Egress Deadlock",
                        egress_pols[0][0],
                        egress_pols[0][1],
                        f"namespace/{ns}",
                        f"Namespace '{ns}' enforces Egress isolation without permitting CoreDNS UDP/TCP 53 egress.",
                        "Add an explicit egress rule allowing UDP/TCP port 53 to kube-system/kube-dns.",
                    )
                )

    # 逐策略规则：NPM002 / NPM003 / NPM005 / NPM006 / NPM007 / NPM008
    for ns, pols in sorted(ns_policies.items()):
        for src, line, name, spec in pols:
            loc = f"{ns}/{name}"
            if not isinstance(spec.get("policyTypes"), list) or not spec.get("policyTypes"):
                findings.append(
                    MiniFinding(
                        "NPM008",
                        "HIGH",
                        "Missing Explicit policyTypes or Unrestricted Ports",
                        src,
                        line,
                        loc,
                        f"NetworkPolicy '{name}' omits explicit spec.policyTypes.",
                        "Always set spec.policyTypes explicitly ([Ingress], [Egress], or both).",
                    )
                )

            for direction, list_key, peer_key in (("Ingress", "ingress", "from"), ("Egress", "egress", "to")):
                rules = spec.get(list_key)
                if not isinstance(rules, list):
                    continue
                for r_idx, rule in enumerate(rules):
                    rloc = f"{loc}.{list_key}[{r_idx}]"
                    if not isinstance(rule, dict) or len(rule) == 0:
                        findings.append(
                            MiniFinding(
                                "NPM002",
                                "CRITICAL",
                                "Wildcard Allow-All Ingress/Egress Rule",
                                src,
                                line,
                                rloc,
                                f"Wildcard {direction} rule ({list_key}: [{{}}]) allows all traffic unconditionally.",
                                f"Scope {direction} peers and ports explicitly.",
                            )
                        )
                        continue

                    peers = rule.get(peer_key)
                    ports = rule.get("ports")
                    is_broad = peers is None or (isinstance(peers, list) and len(peers) == 0)

                    if is_broad:
                        findings.append(
                            MiniFinding(
                                "NPM002",
                                "CRITICAL",
                                "Wildcard Allow-All Ingress/Egress Rule",
                                src,
                                line,
                                rloc,
                                f"{direction} rule omits '{peer_key}', allowing all cluster and external peers.",
                                f"Add explicit '{peer_key}' podSelector/namespaceSelector/ipBlock constraints.",
                            )
                        )
                    elif isinstance(peers, list):
                        # NPM003: AND vs OR 误写陷阱
                        has_ns_only = any(isinstance(p, dict) and "namespaceSelector" in p and "podSelector" not in p for p in peers)
                        has_pod_only = any(isinstance(p, dict) and "podSelector" in p and "namespaceSelector" not in p for p in peers)
                        if has_ns_only and has_pod_only:
                            findings.append(
                                MiniFinding(
                                    "NPM003",
                                    "CRITICAL",
                                    "AND vs OR namespaceSelector + podSelector Leak Trap",
                                    src,
                                    line,
                                    rloc,
                                    f"{direction} '{peer_key}' splits namespaceSelector and podSelector into separate YAML list items (logical OR instead of AND).",
                                    "Combine namespaceSelector and podSelector inside a single YAML list item for logical AND.",
                                )
                            )

                        for peer in peers:
                            if not isinstance(peer, dict):
                                continue
                            if len(peer) == 0:
                                is_broad = True
                                findings.append(
                                    MiniFinding(
                                        "NPM002",
                                        "CRITICAL",
                                        "Wildcard Allow-All Ingress/Egress Rule",
                                        src,
                                        line,
                                        rloc,
                                        f"Empty wildcard peer '{{}}' inside {direction} '{peer_key}' permits all peers.",
                                        "Remove '{}' and define explicit least-privilege selectors.",
                                    )
                                )
                                continue
                            if peer.get("namespaceSelector") == {} and "podSelector" not in peer:
                                is_broad = True
                            ipb = peer.get("ipBlock")
                            if isinstance(ipb, dict) and isinstance(ipb.get("cidr"), str):
                                try:
                                    net = ipaddress.ip_network(ipb["cidr"], strict=False)
                                except ValueError:
                                    net = None
                                if net is not None and net.prefixlen == 0:
                                    is_broad = True
                                    # NPM005: 公网 0.0.0.0/0 缺少 RFC1918 私网排除
                                    exc_nets = []
                                    for ex in ipb.get("except") or []:
                                        try:
                                            exc_nets.append(ipaddress.ip_network(str(ex), strict=False))
                                        except ValueError:
                                            pass
                                    missing_priv = [
                                        str(r) for r in RFC1918_NETS if not any(r.subnet_of(e) for e in exc_nets if e.version == 4)
                                    ]
                                    if missing_priv:
                                        findings.append(
                                            MiniFinding(
                                                "NPM005",
                                                "CRITICAL",
                                                "Public 0.0.0.0/0 Exposure Without Private CIDR Except",
                                                src,
                                                line,
                                                rloc,
                                                f"{direction} ipBlock '{ipb['cidr']}' omits RFC1918 except CIDRs: {', '.join(missing_priv)}.",
                                                "Add 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, and 169.254.0.0/16 to ipBlock.except.",
                                            )
                                        )
                                # NPM006: Egress 未阻断 169.254.169.254/32 云元数据 IMDS
                                if direction == "Egress" and net is not None and net.version == 4 and IMDS_IP in net:
                                    if _ip_allowed(IMDS_IP, ipb):
                                        findings.append(
                                            MiniFinding(
                                                "NPM006",
                                                "CRITICAL",
                                                "Cloud Metadata Service (169.254.169.254/32) Not Blocked in Egress",
                                                src,
                                                line,
                                                rloc,
                                                f"Egress ipBlock '{ipb['cidr']}' allows access to Cloud IMDS 169.254.169.254/32.",
                                                "Exclude 169.254.169.254/32 (or 169.254.0.0/16) inside ipBlock.except.",
                                            )
                                        )

                    if ports is None or (isinstance(ports, list) and len(ports) == 0):
                        findings.append(
                            MiniFinding(
                                "NPM008",
                                "HIGH",
                                "Missing Explicit policyTypes or Unrestricted Ports",
                                src,
                                line,
                                rloc,
                                f"{direction} allow rule omits 'ports', opening all 65,535 TCP/UDP/SCTP ports.",
                                "Declare only required protocol and port entries explicitly.",
                            )
                        )
                    elif isinstance(ports, list) and is_broad:
                        exposed = sorted(
                            {
                                p["port"]
                                for p in ports
                                if isinstance(p, dict) and isinstance(p.get("port"), int) and p["port"] in HIGH_RISK_PORTS
                            }
                        )
                        if exposed:
                            findings.append(
                                MiniFinding(
                                    "NPM007",
                                    "HIGH",
                                    "High-Risk Admin/Database Port Exposed Broadly",
                                    src,
                                    line,
                                    rloc,
                                    f"High-risk port(s) {exposed} exposed to public/wildcard peers.",
                                    "Restrict admin/database ports strictly to explicit application podSelectors.",
                                )
                            )

    findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.rule_id, f.source, f.line))
    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0.0
    for f in findings:
        summary[f.severity] = summary.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 0.0)
    score = round(max(0.0, 100.0 - penalty), 2)
    grade = "A" if score >= 95 else "B" if score >= 85 else "C" if score >= 70 else "D" if score >= 50 else "F"

    return {
        "tool": __tool_name__,
        "version": __version__,
        "scanned_files": [s for s, _ in texts],
        "network_policies": sum(len(v) for v in ns_policies.values()),
        "score": score,
        "grade": grade,
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
    }


def render_report(report: dict[str, Any], fmt: str) -> str:
    """渲染 Text / JSON / Markdown 报告。"""
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if fmt in ("md", "markdown"):
        lines = [
            f"# {report['tool']} Report (v{report['version']})",
            "",
            f"- **Score:** `{report['score']:.2f} / 100` (Grade **{report['grade']}**)",
            f"- **NetworkPolicies:** `{report['network_policies']}`",
            f"- **Summary:** CRITICAL=`{report['summary']['CRITICAL']}`, HIGH=`{report['summary']['HIGH']}`",
            "",
        ]
        if not report["findings"]:
            lines.append("All 8 core Kubernetes NetworkPolicy checks passed.")
        else:
            lines.extend(["| # | Severity | Rule | Location | Message |", "| ---: | --- | --- | --- | --- |"])
            for idx, f in enumerate(report["findings"], 1):
                msg = f["message"].replace("|", "\\|")
                lines.append(f"| {idx} | **{f['severity']}** | `{f['rule_id']}` | `{f['location']}` | {msg} |")
        lines.extend(
            [
                "",
                "> Need 24 rules, Pod/Namespace Zero-Trust Reachability Matrix, SARIF 2.1.0 & GraphQL DoS auditing?",
                "> Upgrade to **NetPolGuard Pro (`LS-53`, $89)** or **Complete Enterprise Vault (`LS-34`, $299 / 54 tools)** at https://laabe-studio.pages.dev/",
            ]
        )
        return "\n".join(lines) + "\n"

    lines = [
        f"{report['tool']} v{report['version']} — Free Zero-Dependency K8s NetworkPolicy Fast Scanner",
        "=" * 78,
        f"Scanned Files   : {len(report['scanned_files'])} | NetworkPolicies: {report['network_policies']}",
        f"Score           : {report['score']:.2f} / 100 (Grade {report['grade']})",
        f"Summary         : CRITICAL={report['summary']['CRITICAL']}  HIGH={report['summary']['HIGH']}",
        "-" * 78,
    ]
    if not report["findings"]:
        lines.append("No core Kubernetes NetworkPolicy traps detected.")
    else:
        for idx, f in enumerate(report["findings"], 1):
            lines.append(f"[{idx:02d}] [{f['severity']}] {f['rule_id']} — {f['title']}")
            lines.append(f"     Location    : {f['source']}:{f['line']} :: {f['location']}")
            lines.append(f"     Detail      : {f['message']}")
            lines.append(f"     Remediation : {f['remediation']}")
    lines.append("-" * 78)
    lines.append("Upgrade: NetPolGuard Pro (LS-53, $89) | GraphQLShield Pro (LS-54, $99) | Vault (LS-34, $299)")
    lines.append("Catalog: https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    """CLI 主入口。"""
    parser = argparse.ArgumentParser(
        prog="netpolguard_mini.py",
        description=f"{__tool_name__} v{__version__} — Free single-file offline Kubernetes NetworkPolicy fast scanner.",
    )
    parser.add_argument("targets", nargs="+", help="YAML file(s) or directory(ies) to scan")
    parser.add_argument("-f", "--format", choices=["text", "json", "markdown", "md"], default="text")
    parser.add_argument("-o", "--output", help="Write report to file")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if any finding is detected")
    parser.add_argument("--version", action="version", version=f"{__tool_name__} {__version__}")
    args = parser.parse_args(argv)

    files: list[Path] = []
    try:
        for t in args.targets:
            p = Path(t)
            if p.is_file():
                files.append(p)
            elif p.is_dir():
                files.extend(sorted(c for c in p.rglob("*") if c.is_file() and c.suffix.lower() in (".yaml", ".yml")))
            else:
                raise FileNotFoundError(f"Path not found: {t}")
        texts = [(str(f), f.read_text(encoding="utf-8")) for f in files]
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2

    report = scan_yaml_texts(texts)
    out = render_report(report, args.format)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)

    if args.strict and report["findings"]:
        return 1
    if report["summary"]["CRITICAL"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
