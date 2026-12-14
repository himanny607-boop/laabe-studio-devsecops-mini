#!/usr/bin/env python3
"""AiSupportDeflection Mini (LS-296 Companion) — Open-Source MIT Companion to LS-296 ($29)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
PROFILES: dict[str, list[Any]] = {
    "WEBRTC_VOICE_AGENT_650MS_SLA": [
        "Realtime-SIP-WebRTC-VAD-Guard",
        0.64,
        268000,
        64.0
    ],
    "ZENDESK_INTERCOM_L1_DEFLECT": [
        "KB-Cited-Chat-58Pct-Contain",
        0.63,
        256000,
        63.0
    ],
    "REFUND_CREDIT_HITL_APPROVAL": [
        "Zero-AutoRefund>$50-HITL-Gate",
        0.65,
        282000,
        65.0
    ],
    "VIP_ARR_INSTANT_HUMAN_BRIDGE": [
        "TopTier-ARR-Direct-AE-CSM-Route",
        0.62,
        246000,
        62.0
    ],
    "FRUSTRATION_3TURN_LOOP_BREAKER": [
        "Detect-Anger-Escalate-3Turns",
        0.63,
        252000,
        63.0
    ],
    "PCI_PII_LIVE_TRANSCRIPT_MASK": [
        "DTMF-Card-SSN-LiveAudio-Scrub",
        0.64,
        270000,
        64.0
    ]
}
RULES = [
    ('AISLM001', 'CRITICAL', 'Voice Turn Latency <= 650ms', 'Keep end-to-end AI voice turn-taking latency (VAD + STT + LLM + TTS) <= 650ms p95', lambda c: 0 < float(c.get('max_voice_latency_ms', 999999)) <= 650.0),
    ('AISLM002', 'CRITICAL', 'Refund & Billing Action HITL Cap', 'Require human-in-the-loop approval or strict deterministic policy gate for refunds, credits, or account changes', lambda c: bool(c.get('refund_hitl_approval_enforced'))),
    ('AISLM003', 'CRITICAL', 'Strict Verified KB Grounding', 'Mandate inline verified help-center/policy Doc-ID citations for every factual answer; refuse ungrounded claims', lambda c: bool(c.get('kb_citation_grounding_enforced'))),
    ('AISLM004', 'CRITICAL', 'Loop & Frustration Escalation <= 3', 'Escalate immediately to human agent within <= 3 failed turns or on high-frustration sentiment detection', lambda c: 0 < float(c.get('max_retry_turns_before_handoff', 999999)) <= 3.0),
    ('AISLM005', 'CRITICAL', 'Live PCI & PII Transcript Scrub', 'Mask credit cards (DTMF/speech), SSNs, and passwords in real time before LLM context or transcript storage', lambda c: bool(c.get('live_pii_pci_redacted'))),
    ('AISLM006', 'CRITICAL', 'Warm Handoff Context Packet', 'Transfer verified user identity, sentiment, attempted steps, and ticket summary cleanly to human queue', lambda c: bool(c.get('warm_handoff_context_passed'))),
    ('AISLM007', 'CRITICAL', 'Zero Unauthorized Policy Promises', 'Enforce output policy classifier blocking custom SLAs, legal waivers, or unapproved discounts', lambda c: bool(c.get('unauthorized_promise_blocked'))),
    ('AISLM008', 'CRITICAL', 'Prompt-Injection & Auth Bypass', 'Sanitize user inputs and verify signed session JWT before calling CRM/order-lookup tools', lambda c: bool(c.get('support_prompt_injection_shield'))),
]


def audit_config(cfg: dict[str, Any]) -> list[dict[str, str]]:
    return [{"rule_id": rid, "severity": sev, "category": cat, "title": title} for rid, sev, cat, title, fn in RULES if not fn(cfg)]


def analyze_scenario(profile: str, v1: float, v2: float, v3: float) -> dict[str, Any]:
    k = profile.strip().upper()
    if k not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    stack, f1, _, _ = PROFILES[k]
    a, b, c = max(1.0, float(v1)), max(0.01, float(v2)), max(0.5, float(v3))
    monthly = round((a * 0.28 * f1) + (b * 22.0) + (c * 145.0), 2)
    annual = round(monthly * 12.0, 2)
    sha = hashlib.sha256(f"{k}:{a:.2f}:{b:.2f}:{c:.2f}:{annual:.2f}".encode("utf-8")).hexdigest()
    return {"profile": k, "stack": stack, "monthly_protected_usd": monthly, "annual_protected_usd": annual, "sha256": sha}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description='AiSupportDeflection Mini (LS-296 Companion)')
    p.add_argument("--list-rules", action="store_true")
    p.add_argument("--audit", type=str)
    p.add_argument('--analyze-support-sla', nargs=4, metavar=('PROFILE', 'MONTHLY_TICKETS_K', 'AI_DEFLECTION_PCT', 'HUMAN_TICKET_COST_USD'))
    args = p.parse_args(argv)
    if args.list_rules:
        print(json.dumps([{"rule_id": r[0], "severity": r[1], "category": r[2], "title": r[3]} for r in RULES], indent=2))
        return 0
    val = getattr(args, 'analyze_support_sla')
    if val:
        pr, x1, x2, x3 = val
        print(json.dumps(analyze_scenario(pr, float(x1), float(x2), float(x3)), indent=2))
        return 0
    if args.audit:
        findings = audit_config(json.loads(Path(args.audit).read_text(encoding="utf-8")))
        print(json.dumps({"findings": findings, "failed_count": len(findings)}, indent=2))
        return 0 if not findings else 2
    p.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
