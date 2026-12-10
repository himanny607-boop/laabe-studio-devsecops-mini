#!/usr/bin/env python3
"""ProtoGate Mini — 单文件零依赖离线 gRPC/Protobuf 快速规范与破坏性变更扫描器（MIT 免费版）。

Gumroad Product #32 | Laabe Studio (QuanTong Master Inc) | https://laabe-studio.pages.dev/
需要 24 条完整规则、Edition 2023 全特性、SARIF 2.1.0 与目录级 Diff？升级至 ProtoGate Pro (LS-51)。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

__version__ = "1.0.0"
__product__ = "Product #32"

# Protobuf 标量类型到 Wire Type 的精简映射
SCALAR_WIRE: dict[str, str] = {
    "int32": "VARINT",
    "int64": "VARINT",
    "uint32": "VARINT",
    "uint64": "VARINT",
    "sint32": "VARINT",
    "sint64": "VARINT",
    "bool": "VARINT",
    "fixed64": "I64",
    "sfixed64": "I64",
    "double": "I64",
    "string": "LEN",
    "bytes": "LEN",
    "fixed32": "I32",
    "sfixed32": "I32",
    "float": "I32",
}

SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "private_key",
    "ssn",
    "credit_card",
    "cvv",
)

REDACTION_MARKERS: tuple[str, ...] = (
    "@sensitive",
    "@pii",
    "redact",
    "masked",
    "encrypted",
    "debug_redact",
)

SEVERITY_PENALTY: dict[str, float] = {
    "CRITICAL": 25.0,
    "HIGH": 15.0,
    "MEDIUM": 8.0,
    "LOW": 3.0,
}

SEVERITY_RANK: dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


@dataclass
class MiniFinding:
    """单条审计问题记录。"""

    rule_id: str
    severity: str
    title: str
    source: str
    location: str
    line: int
    message: str
    remediation: str


@dataclass
class MiniField:
    """精简字段节点。"""

    name: str
    field_type: str
    number: int
    label: str = ""
    line: int = 1
    comments: str = ""
    has_debug_redact: bool = False


@dataclass
class MiniMessage:
    """精简消息节点。"""

    name: str
    line: int
    fields: list[MiniField] = field(default_factory=list)
    reserved_numbers: set[int] = field(default_factory=set)
    reserved_names: set[str] = field(default_factory=set)


@dataclass
class MiniEnum:
    """精简枚举节点。"""

    name: str
    line: int
    values: list[tuple[str, int, int]] = field(default_factory=list)  # (name, number, line)


@dataclass
class MiniRpc:
    """精简 gRPC 方法节点。"""

    service: str
    name: str
    req_type: str
    resp_type: str
    client_stream: bool
    server_stream: bool
    line: int


@dataclass
class MiniSchema:
    """单文件精简 Protobuf AST。"""

    source: str
    syntax: str = ""
    edition: str = ""
    package: str = ""
    messages: list[MiniMessage] = field(default_factory=list)
    enums: list[MiniEnum] = field(default_factory=list)
    rpcs: list[MiniRpc] = field(default_factory=list)


def _expand_reserved_line(expr: str) -> tuple[set[int], set[str]]:
    nums: set[int] = set()
    names: set[str] = set()
    for part in expr.split(","):
        p = part.strip().rstrip(";")
        if not p:
            continue
        m_str = re.match(r'^["\']([^"\']+)["\']$', p)
        if m_str:
            names.add(m_str.group(1))
            continue
        m_rng = re.match(r"^(\d+)\s+to\s+(\d+|max)$", p)
        if m_rng:
            start = int(m_rng.group(1))
            end = min(int(m_rng.group(2)), start + 1000) if m_rng.group(2) != "max" else start + 1000
            nums.update(range(start, end + 1))
            continue
        if p.isdigit():
            nums.add(int(p))
    return nums, names


def parse_proto_mini(source_text: str, source_name: str = "<memory>") -> MiniSchema:
    """轻量零依赖 .proto 解析器（提取 syntax/edition、package、message、enum、reserved、RPC 与注释）。"""
    schema = MiniSchema(source=source_name)
    lines = source_text.splitlines()

    cur_kind: str | None = None  # "message" | "enum" | "service"
    cur_obj: Any = None
    brace_depth = 0
    pending_comments: list[str] = []

    for lineno, raw in enumerate(lines, 1):
        # 分离行尾注释
        comment_part = ""
        code = raw
        if "//" in raw:
            idx = raw.index("//")
            code = raw[:idx]
            comment_part = raw[idx + 2 :].strip()

        stripped = code.strip()
        if not stripped:
            if comment_part:
                pending_comments.append(comment_part)
            else:
                pending_comments.clear()
            continue

        if cur_kind is None:
            m_syn = re.match(r'^syntax\s*=\s*"([^"]+)"\s*;', stripped)
            if m_syn:
                schema.syntax = m_syn.group(1)
                pending_comments.clear()
                continue
            m_ed = re.match(r'^edition\s*=\s*"([^"]+)"\s*;', stripped)
            if m_ed:
                schema.edition = m_ed.group(1)
                pending_comments.clear()
                continue
            m_pkg = re.match(r"^package\s+([A-Za-z0-9_.]+)\s*;", stripped)
            if m_pkg:
                schema.package = m_pkg.group(1)
                pending_comments.clear()
                continue
            m_msg = re.match(r"^message\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", stripped)
            if m_msg:
                cur_obj = MiniMessage(name=m_msg.group(1), line=lineno)
                schema.messages.append(cur_obj)
                cur_kind = "message"
                brace_depth = stripped.count("{") - stripped.count("}")
                if brace_depth <= 0:
                    cur_kind = None
                pending_comments.clear()
                continue
            m_enum = re.match(r"^enum\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", stripped)
            if m_enum:
                cur_obj = MiniEnum(name=m_enum.group(1), line=lineno)
                schema.enums.append(cur_obj)
                cur_kind = "enum"
                brace_depth = stripped.count("{") - stripped.count("}")
                if brace_depth <= 0:
                    cur_kind = None
                pending_comments.clear()
                continue
            m_svc = re.match(r"^service\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", stripped)
            if m_svc:
                cur_obj = m_svc.group(1)
                cur_kind = "service"
                brace_depth = stripped.count("{") - stripped.count("}")
                if brace_depth <= 0:
                    cur_kind = None
                pending_comments.clear()
                continue
            pending_comments.clear()
            continue

        # 处于 block 内部
        if cur_kind == "message":
            m_res = re.match(r"^reserved\s+(.+?)\s*;", stripped)
            if m_res:
                rnums, rnames = _expand_reserved_line(m_res.group(1))
                cur_obj.reserved_numbers.update(rnums)
                cur_obj.reserved_names.update(rnames)
            else:
                m_map = re.match(
                    r"^(map\s*<[^>]+>)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)\s*(\[[^\]]*\])?\s*;",
                    stripped,
                )
                m_fld = re.match(
                    r"^(?:(optional|repeated|required)\s+)?([A-Za-z0-9_.]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)\s*(\[[^\]]*\])?\s*;",
                    stripped,
                )
                if m_map:
                    opts_str = m_map.group(4) or ""
                    all_c = " ".join(pending_comments + ([comment_part] if comment_part else []))
                    cur_obj.fields.append(
                        MiniField(
                            name=m_map.group(2),
                            field_type=m_map.group(1).replace(" ", ""),
                            number=int(m_map.group(3)),
                            label="map",
                            line=lineno,
                            comments=all_c,
                            has_debug_redact=bool(re.search(r"debug_redact\s*=\s*true", opts_str, re.I)),
                        )
                    )
                elif m_fld and m_fld.group(2) not in ("option", "reserved", "message", "enum", "oneof", "extensions"):
                    opts_str = m_fld.group(5) or ""
                    all_c = " ".join(pending_comments + ([comment_part] if comment_part else []))
                    cur_obj.fields.append(
                        MiniField(
                            name=m_fld.group(3),
                            field_type=m_fld.group(2),
                            number=int(m_fld.group(4)),
                            label=m_fld.group(1) or "",
                            line=lineno,
                            comments=all_c,
                            has_debug_redact=bool(re.search(r"debug_redact\s*=\s*true", opts_str, re.I)),
                        )
                    )
        elif cur_kind == "enum":
            m_ev = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)", stripped)
            if m_ev and m_ev.group(1) != "option":
                cur_obj.values.append((m_ev.group(1), int(m_ev.group(2)), lineno))
        elif cur_kind == "service":
            m_rpc = re.match(
                r"^rpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)",
                stripped,
            )
            if m_rpc:
                schema.rpcs.append(
                    MiniRpc(
                        service=str(cur_obj),
                        name=m_rpc.group(1),
                        req_type=m_rpc.group(3),
                        resp_type=m_rpc.group(5),
                        client_stream=bool(m_rpc.group(2)),
                        server_stream=bool(m_rpc.group(4)),
                        line=lineno,
                    )
                )

        brace_depth += stripped.count("{") - stripped.count("}")
        if brace_depth <= 0:
            cur_kind = None
            cur_obj = None
        pending_comments.clear()

    return schema


def _wire_of(ftype: str, enum_names: set[str]) -> str:
    if ftype.startswith("map<"):
        return "LEN"
    t = ftype.lstrip(".")
    if t in SCALAR_WIRE:
        return SCALAR_WIRE[t]
    if t in enum_names or t.split(".")[-1] in enum_names:
        return "VARINT"
    return "LEN"


def audit_schema_mini(
    candidate: MiniSchema,
    baseline: MiniSchema | None = None,
) -> dict[str, Any]:
    """执行 8 条核心 Protobuf 安全与破坏性变更规则（PGM001–PGM008）。"""
    findings: list[MiniFinding] = []

    # PGM001: 缺少显式 syntax / edition
    if not candidate.syntax and not candidate.edition:
        findings.append(
            MiniFinding(
                rule_id="PGM001",
                severity="HIGH",
                title="Missing Explicit syntax/edition Declaration",
                source=candidate.source,
                location="file-header",
                line=1,
                message='Missing explicit `syntax = "proto3";` or `edition = "2023";` header.',
                remediation='Add `syntax = "proto3";` (or `edition = "2023";`) at the top of the .proto file.',
            )
        )

    for msg in candidate.messages:
        seen_tags: dict[int, MiniField] = {}
        for fld in msg.fields:
            loc = f"message {msg.name}.{fld.name}"
            # PGM002: 重复字段编号
            if fld.number in seen_tags:
                prev = seen_tags[fld.number]
                findings.append(
                    MiniFinding(
                        rule_id="PGM002",
                        severity="CRITICAL",
                        title="Duplicate Field Number",
                        source=candidate.source,
                        location=loc,
                        line=fld.line,
                        message=f"Tag {fld.number} is already used by '{prev.name}' (line {prev.line}).",
                        remediation="Assign a unique positive field tag to every field in the message.",
                    )
                )
            else:
                seen_tags[fld.number] = fld

            # PGM003: 保留段 19000–19999 或越界编号
            if fld.number < 1 or fld.number > 536_870_911 or (19_000 <= fld.number <= 19_999):
                findings.append(
                    MiniFinding(
                        rule_id="PGM003",
                        severity="CRITICAL",
                        title="Field Tag in Reserved Range (19000–19999) or Out of Bounds",
                        source=candidate.source,
                        location=loc,
                        line=fld.line,
                        message=f"Field tag {fld.number} violates Protobuf allowed tag range (1..536870911, excluding 19000..19999).",
                        remediation="Move the field number outside 19000–19999 and within 1..536870911.",
                    )
                )

            # PGM004: 与 reserved 编号或名称冲突
            if fld.number in msg.reserved_numbers or fld.name in msg.reserved_names:
                findings.append(
                    MiniFinding(
                        rule_id="PGM004",
                        severity="CRITICAL",
                        title="Field Collides With Active reserved Declaration",
                        source=candidate.source,
                        location=loc,
                        line=fld.line,
                        message=f"Field '{fld.name} = {fld.number}' collides with reserved numbers/names in '{msg.name}'.",
                        remediation="Never reuse a tombstoned reserved tag or field name.",
                    )
                )

            # PGM006: 敏感/PII 字段缺少脱敏注释或 debug_redact
            lname = fld.name.lower()
            matched_kw = next((kw for kw in SENSITIVE_KEYWORDS if kw in lname), None)
            if matched_kw and not fld.has_debug_redact:
                c_low = fld.comments.lower()
                if not any(m in c_low for m in REDACTION_MARKERS):
                    findings.append(
                        MiniFinding(
                            rule_id="PGM006",
                            severity="HIGH",
                            title="Sensitive/PII Field Missing Redaction Annotation",
                            source=candidate.source,
                            location=loc,
                            line=fld.line,
                            message=f"Sensitive field '{fld.name}' (matched '{matched_kw}') lacks '[debug_redact = true]' or '// @sensitive REDACTED'.",
                            remediation="Add `[debug_redact = true]` or a `// @sensitive REDACTED` comment.",
                        )
                    )

    # PGM005: Enum 缺少 *_UNSPECIFIED = 0
    for en in candidate.enums:
        zeros = [v for v in en.values if v[1] == 0]
        if not zeros or not zeros[0][0].endswith("_UNSPECIFIED"):
            findings.append(
                MiniFinding(
                    rule_id="PGM005",
                    severity="HIGH",
                    title="Enum Missing *_UNSPECIFIED = 0 Default Value",
                    source=candidate.source,
                    location=f"enum {en.name}",
                    line=en.line,
                    message=f"Enum '{en.name}' must define a `<PREFIX>_UNSPECIFIED = 0` zero value.",
                    remediation="Add `<ENUM_NAME>_UNSPECIFIED = 0;` as the first enum member.",
                )
            )

    # Baseline <-> Candidate 核心破坏性变更检测（PGM007 & PGM008）
    if baseline is not None:
        b_enums = {e.name for e in baseline.enums}
        c_enums = {e.name for e in candidate.enums}
        c_msgs = {m.name: m for m in candidate.messages}
        for b_msg in baseline.messages:
            c_msg = c_msgs.get(b_msg.name)
            if c_msg is None:
                findings.append(
                    MiniFinding(
                        rule_id="PGM007",
                        severity="CRITICAL",
                        title="Breaking Diff: Message or Field Deleted Without Reservation",
                        source=candidate.source,
                        location=f"message {b_msg.name}",
                        line=1,
                        message=f"Baseline message '{b_msg.name}' was deleted in candidate schema.",
                        remediation="Keep the message deprecated rather than deleting it in place.",
                    )
                )
                continue
            c_by_tag = {f.number: f for f in c_msg.fields}
            for b_fld in b_msg.fields:
                c_fld = c_by_tag.get(b_fld.number)
                if c_fld is None:
                    if b_fld.number not in c_msg.reserved_numbers:
                        findings.append(
                            MiniFinding(
                                rule_id="PGM007",
                                severity="CRITICAL",
                                title="Breaking Diff: Field Deleted Without `reserved` Tag",
                                source=candidate.source,
                                location=f"message {c_msg.name}",
                                line=c_msg.line,
                                message=f"Field '{b_fld.name}' (tag {b_fld.number}) was deleted without `reserved {b_fld.number};`.",
                                remediation=f'Add `reserved {b_fld.number};` and `reserved "{b_fld.name}";`.',
                            )
                        )
                    continue
                bw = _wire_of(b_fld.field_type, b_enums)
                cw = _wire_of(c_fld.field_type, c_enums)
                if bw != cw:
                    findings.append(
                        MiniFinding(
                            rule_id="PGM008",
                            severity="CRITICAL",
                            title="Breaking Diff: Incompatible Wire Type or RPC Signature Change",
                            source=candidate.source,
                            location=f"message {c_msg.name}.{c_fld.name}",
                            line=c_fld.line,
                            message=f"Tag {b_fld.number} wire type changed incompatibly: '{b_fld.field_type}' ({bw}) -> '{c_fld.field_type}' ({cw}).",
                            remediation="Keep the original wire type on existing tags; allocate a new tag for new types.",
                        )
                    )

        # PGM008: gRPC RPC 请求/响应/流式签名破坏性变更
        c_rpcs = {(r.service, r.name): r for r in candidate.rpcs}
        for b_rpc in baseline.rpcs:
            c_rpc = c_rpcs.get((b_rpc.service, b_rpc.name))
            if c_rpc is None or (
                b_rpc.req_type != c_rpc.req_type
                or b_rpc.resp_type != c_rpc.resp_type
                or b_rpc.client_stream != c_rpc.client_stream
                or b_rpc.server_stream != c_rpc.server_stream
            ):
                findings.append(
                    MiniFinding(
                        rule_id="PGM008",
                        severity="CRITICAL",
                        title="Breaking Diff: Incompatible Wire Type or RPC Signature Change",
                        source=candidate.source,
                        location=f"service {b_rpc.service}.{b_rpc.name}",
                        line=c_rpc.line if c_rpc else 1,
                        message=f"gRPC RPC '{b_rpc.service}.{b_rpc.name}' was deleted or altered its request/response/streaming contract.",
                        remediation="Preserve existing RPC signatures and add a new RPC method name for breaking changes.",
                    )
                )

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.line, f.rule_id))
    penalty = sum(SEVERITY_PENALTY[f.severity] for f in findings)
    score = round(max(0.0, 100.0 - penalty), 2)
    grade = "A" if score >= 95 else "B" if score >= 85 else "C" if score >= 70 else "D" if score >= 50 else "F"
    summary = {k: sum(1 for f in findings if f.severity == k) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}

    return {
        "tool": "ProtoGate Mini",
        "version": __version__,
        "product": __product__,
        "source": candidate.source,
        "baseline": baseline.source if baseline else None,
        "score": score,
        "grade": grade,
        "passed": len(findings) == 0,
        "summary": summary,
        "findings": [asdict(f) for f in findings],
    }


def render_mini_report(report: dict[str, Any], fmt: str) -> str:
    """渲染 Text / JSON / Markdown 报告。"""
    key = fmt.lower()
    if key == "json":
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if key in ("md", "markdown"):
        lines = [
            f"# ProtoGate Mini Report (`{report['product']}`)",
            "",
            f"- **Target:** `{report['source']}`",
            f"- **Score:** `{report['score']:.2f} / 100` (Grade **{report['grade']}**)",
            f"- **Status:** **{'PASS' if report['passed'] else 'FAIL'}**",
            "",
        ]
        if not report["findings"]:
            lines.append("No Protobuf violations found.")
            return "\n".join(lines) + "\n"
        lines.extend(["| # | Severity | Rule | Location | Message |", "| ---: | --- | --- | --- | --- |"])
        for idx, f in enumerate(report["findings"], 1):
            lines.append(
                f"| {idx} | **{f['severity']}** | `{f['rule_id']}` | `{f['location']}` (L{f['line']}) | {f['message']} |"
            )
        return "\n".join(lines) + "\n"

    lines = [
        f"ProtoGate Mini v{report['version']} ({report['product']}) — Fast Offline Protobuf Scanner",
        "=" * 74,
        f"Target  : {report['source']}",
        f"Score   : {report['score']:.2f} / 100 (Grade {report['grade']}) | Status: {'PASS' if report['passed'] else 'FAIL'}",
        (
            f"Summary : CRITICAL={report['summary']['CRITICAL']}  HIGH={report['summary']['HIGH']}  "
            f"MEDIUM={report['summary']['MEDIUM']}  LOW={report['summary']['LOW']}"
        ),
        "-" * 74,
    ]
    if not report["findings"]:
        lines.append("No Protobuf schema or breaking-change violations detected.")
    else:
        for idx, f in enumerate(report["findings"], 1):
            lines.append(f"[{idx:02d}] [{f['severity']}] {f['rule_id']} — {f['title']}")
            lines.append(f"     Location    : {f['source']}:{f['line']} :: {f['location']}")
            lines.append(f"     Detail      : {f['message']}")
            lines.append(f"     Remediation : {f['remediation']}")
    lines.append("")
    lines.append("Upgrade to ProtoGate Pro (LS-51, $89) for 24 rules, Edition 2023 AST & SARIF 2.1.0: https://laabe-studio.pages.dev/")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="protogate_mini.py",
        description="ProtoGate Mini — Free Single-File Zero-Dependency Offline Protobuf Scanner (MIT)",
    )
    parser.add_argument("target", help="Target .proto file to audit.")
    parser.add_argument("--baseline", "-b", help="Optional baseline .proto file for breaking-change diff.")
    parser.add_argument("--format", choices=["text", "json", "markdown", "md"], default="text")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 if any finding is reported.")
    args = parser.parse_args(argv)

    cand_path = Path(args.target)
    cand_schema = parse_proto_mini(cand_path.read_text(encoding="utf-8"), str(cand_path))
    base_schema = None
    if args.baseline:
        bp = Path(args.baseline)
        base_schema = parse_proto_mini(bp.read_text(encoding="utf-8"), str(bp))

    report = audit_schema_mini(cand_schema, base_schema)
    sys.stdout.write(render_mini_report(report, args.format))
    if args.strict and not report["passed"]:
        return 1
    if report["summary"]["CRITICAL"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
