#!/usr/bin/env python3
"""EnvGuard Mini — Free Zero-Dependency Dotenv Diff & Required-Key CLI (Product 21).

Copyright (c) 2026 QuanTong Master Inc (Brand: Laabe Studio)
Website: https://laabe-studio.pages.dev/

Pure Python 3.11+ standard library single-file CLI for:
  1. Two-file `.env` diff (missing, added, changed, identical keys + parity %).
  2. Required-key validation against `--required KEY1,KEY2` or a `.env.example` file.
  3. Safe automatic value masking for sensitive variable names.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Sequence

__version__ = "1.0.0"
__product__ = "Product-21"

KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SENSITIVE_HINTS = ("TOKEN", "SALT", "SIGNING", "CREDENTIAL", "AUTH", "CERT", "HMAC")


@dataclass(slots=True)
class DiffRow:
    """Single key comparison between two dotenv files."""

    key: str
    status: str  # "identical" | "changed" | "missing_in_target" | "only_in_target"
    base_value: str | None
    target_value: str | None
    sensitive: bool = False

    def to_dict(self, mask: bool = True) -> dict[str, Any]:
        return {
            "key": self.key,
            "status": self.status,
            "sensitive": self.sensitive,
            "base_value": _mask_val(self.base_value, self.sensitive, mask),
            "target_value": _mask_val(self.target_value, self.sensitive, mask),
        }


def _is_sensitive(key: str) -> bool:
    upper = key.upper()
    return any(hint in upper for hint in SENSITIVE_HINTS)


def _mask_val(value: str | None, sensitive: bool, mask: bool) -> str | None:
    if value is None:
        return None
    if sensitive and mask and value != "":
        return "***MASKED***"
    return value


def _strip_inline_comment(raw: str) -> str:
    for idx, ch in enumerate(raw):
        if ch == "#" and idx > 0 and raw[idx - 1].isspace():
            return raw[:idx].rstrip()
    return raw.strip()


def parse_dotenv_text(text: str) -> tuple[dict[str, str], list[str]]:
    """Parse dotenv text into an ordered key-value dict and syntax warnings."""
    if text.startswith("\ufeff"):
        text = text[1:]
    data: dict[str, str] = {}
    warnings: list[str] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export ") or stripped.startswith("export\t"):
            stripped = stripped[6:].lstrip()
        if "=" not in stripped:
            warnings.append(f"Line {line_no}: missing '=' separator.")
            continue
        raw_key, raw_val = stripped.split("=", 1)
        key = raw_key.strip()
        if not KEY_RE.match(key):
            warnings.append(f"Line {line_no}: invalid key identifier '{key}'.")
            continue

        val = raw_val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        else:
            val = _strip_inline_comment(val)

        if key in data:
            warnings.append(f"Line {line_no}: duplicate key '{key}' overwritten.")
        data[key] = val

    return data, warnings


def parse_dotenv_file(path: str | Path) -> tuple[dict[str, str], list[str]]:
    """Read and parse a `.env` file from disk."""
    content = Path(path).read_text(encoding="utf-8")
    return parse_dotenv_text(content)


def diff_dotenv(base: dict[str, str], target: dict[str, str]) -> dict[str, Any]:
    """Compare two dotenv dictionaries and return structured diff metrics."""
    ordered_keys = list(dict.fromkeys([*base.keys(), *target.keys()]))
    rows: list[DiffRow] = []
    identical = changed = missing_in_target = only_in_target = 0

    for key in ordered_keys:
        in_base = key in base
        in_target = key in target
        b_val = base.get(key)
        t_val = target.get(key)
        if in_base and not in_target:
            status = "missing_in_target"
            missing_in_target += 1
        elif not in_base and in_target:
            status = "only_in_target"
            only_in_target += 1
        elif b_val == t_val:
            status = "identical"
            identical += 1
        else:
            status = "changed"
            changed += 1
        rows.append(
            DiffRow(
                key=key,
                status=status,
                base_value=b_val,
                target_value=t_val,
                sensitive=_is_sensitive(key),
            )
        )

    total = len(ordered_keys)
    shared = identical + changed
    parity_pct = round((shared / total) * 100.0, 2) if total else 100.0
    return {
        "total_keys": total,
        "identical": identical,
        "changed": changed,
        "missing_in_target": missing_in_target,
        "only_in_target": only_in_target,
        "parity_pct": parity_pct,
        "rows": rows,
    }


def check_required_keys(
    env_data: dict[str, str],
    required_keys: Sequence[str],
    allow_empty: bool = False,
) -> dict[str, Any]:
    """Verify that every required key is present (and non-empty unless allow_empty=True)."""
    missing: list[str] = []
    empty: list[str] = []
    present: list[str] = []

    for key in dict.fromkeys(k.strip() for k in required_keys if k.strip()):
        if key not in env_data:
            missing.append(key)
        elif not allow_empty and env_data[key] == "":
            empty.append(key)
        else:
            present.append(key)

    passed = len(missing) == 0 and len(empty) == 0
    return {
        "passed": passed,
        "checked_count": len(missing) + len(empty) + len(present),
        "present": present,
        "missing": missing,
        "empty": empty,
    }


def _format_diff_text(result: dict[str, Any], base_label: str, target_label: str, mask: bool) -> str:
    lines = [
        f"=== EnvGuard Mini Diff ({base_label} -> {target_label}) ===",
        f"Keys: {result['total_keys']} | Parity: {result['parity_pct']:.2f}% | "
        f"Missing: {result['missing_in_target']} | Added: {result['only_in_target']} | "
        f"Changed: {result['changed']} | Identical: {result['identical']}",
    ]
    for row in result["rows"]:
        d = row.to_dict(mask=mask)
        if row.status == "identical":
            continue
        lines.append(
            f"  [{row.status:17s}] {row.key}: {d['base_value']!r} -> {d['target_value']!r}"
        )
    if result["missing_in_target"] == 0 and result["only_in_target"] == 0 and result["changed"] == 0:
        lines.append("  Files are 100% identical.")
    return "\n".join(lines)


def _format_diff_markdown(result: dict[str, Any], base_label: str, target_label: str, mask: bool) -> str:
    lines = [
        "# EnvGuard Mini — Two-File Diff Report",
        "",
        f"- **Base**: `{base_label}` | **Target**: `{target_label}`",
        f"- **Key Parity**: `{result['parity_pct']:.2f}%` ({result['total_keys']} total keys)",
        f"- **Missing in Target**: {result['missing_in_target']} | **Only in Target**: {result['only_in_target']} | **Changed**: {result['changed']}",
        "",
        f"| Key | Status | {base_label} | {target_label} |",
        "|---|---|---|---|",
    ]
    for row in result["rows"]:
        d = row.to_dict(mask=mask)
        b_txt = "`<MISSING>`" if d["base_value"] is None else f"`{d['base_value']}`"
        t_txt = "`<MISSING>`" if d["target_value"] is None else f"`{d['target_value']}`"
        lines.append(f"| `{row.key}` | `{row.status}` | {b_txt} | {t_txt} |")
    lines.append("")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envguard-mini",
        description="EnvGuard Mini — Free zero-dependency dotenv two-file diff & required-key checker.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_diff = sub.add_parser("diff", help="Diff two .env files.")
    p_diff.add_argument("base_file", help="Baseline .env or .env.example file.")
    p_diff.add_argument("target_file", help="Target .env file.")
    p_diff.add_argument("--format", choices=["text", "json", "md"], default="text")
    p_diff.add_argument("--no-mask", action="store_true", help="Show sensitive values unmasked.")
    p_diff.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Exit with code 1 if target is missing any baseline key.",
    )

    p_check = sub.add_parser(
        "check", help="Validate required keys against --required list or a .env.example file."
    )
    p_check.add_argument("env_file", help="Target .env file to validate.")
    p_check.add_argument(
        "--required",
        default="",
        help="Comma-separated list of required variable names.",
    )
    p_check.add_argument(
        "--example",
        help="Optional .env.example file whose keys are treated as required.",
    )
    p_check.add_argument(
        "--allow-empty",
        action="store_true",
        help="Allow required keys to be declared with empty values.",
    )
    p_check.add_argument("--format", choices=["text", "json"], default="text")

    sub.add_parser("version", help="Print EnvGuard Mini version.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print(f"EnvGuard Mini v{__version__} ({__product__}) — Laabe Studio")
        return 0

    if args.command == "diff":
        base_data, base_warn = parse_dotenv_file(args.base_file)
        target_data, target_warn = parse_dotenv_file(args.target_file)
        result = diff_dotenv(base_data, target_data)
        mask = not args.no_mask
        if args.format == "json":
            payload = {
                "tool": "EnvGuard Mini",
                "version": __version__,
                "base_file": args.base_file,
                "target_file": args.target_file,
                "parse_warnings": base_warn + target_warn,
                "total_keys": result["total_keys"],
                "identical": result["identical"],
                "changed": result["changed"],
                "missing_in_target": result["missing_in_target"],
                "only_in_target": result["only_in_target"],
                "parity_pct": result["parity_pct"],
                "rows": [r.to_dict(mask=mask) for r in result["rows"]],
            }
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        elif args.format == "md":
            print(_format_diff_markdown(result, args.base_file, args.target_file, mask=mask))
        else:
            print(_format_diff_text(result, args.base_file, args.target_file, mask=mask))
        if args.fail_on_missing and result["missing_in_target"] > 0:
            return 1
        return 0

    if args.command == "check":
        env_data, parse_warn = parse_dotenv_file(args.env_file)
        req_keys: list[str] = []
        if args.required:
            req_keys.extend(k.strip() for k in args.required.split(",") if k.strip())
        if args.example:
            ex_data, ex_warn = parse_dotenv_file(args.example)
            parse_warn.extend(ex_warn)
            req_keys.extend(ex_data.keys())

        report = check_required_keys(env_data, req_keys, allow_empty=args.allow_empty)
        report["parse_warnings"] = parse_warn
        if args.format == "json":
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            status = "PASS" if report["passed"] else "FAIL"
            print(
                f"=== EnvGuard Mini Required-Key Check: {status} ===\n"
                f"Checked: {report['checked_count']} | Present: {len(report['present'])} | "
                f"Missing: {len(report['missing'])} | Empty: {len(report['empty'])}"
            )
            if report["missing"]:
                print(f"Missing keys: {', '.join(report['missing'])}")
            if report["empty"]:
                print(f"Empty keys: {', '.join(report['empty'])}")
        return 0 if report["passed"] else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
