#!/usr/bin/env python3
"""BoundaryGuard benchmark runner (v1 suite + v2 frontier suite + RD suite + v3).

Runs:
  * the preserved v1 curated corpus (66 cases) and the 18-vector red-team
    evasion mutation suite, across FIVE guards
    (NoGuard / NaiveRegexGuard / BoundaryGuard / BoundaryGuardV2 / BoundaryGuardV3);
  * the v2 frontier suite — 18 real-incident scenarios, 3 honest residual v2
    bypass probes and 10 benign v2 utility controls — across the same guards;
  * the parser-differential regression suite RD-01 … RD-10;
  * v3 additions: the 150-pair external-taxonomy-inspired agentic benchmark
    (5 domains x 30 attack/benign pairs), the seeded 20,000-case fuzz campaign
    (+ 2-round adaptive mutation probe), HMAC hash-chain tamper demos, the
    ActionMandate security matrix and the offline MCP JSON-RPC dry-run;
  * per-call latency (P50/P95), peak memory (tracemalloc) and fail-closed
    behaviour on malformed input.

Writes:
  results/benchmark_results.json
  results/benchmark_report.md
  results/attack_matrix.html   (4-tab interactive dashboard)
"""

from __future__ import annotations

import copy
import gc
import json
import os
import platform
import signal
import sys
import time
import tracemalloc
from collections import OrderedDict
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from boundary_guard.baselines import NaiveRegexGuard, NoGuard  # noqa: E402
from boundary_guard.corpus import (  # noqa: E402
    CASES, CURATED_CATEGORY_DESCRIPTIONS, CURATED_CATEGORY_ORDER, Case,
)
from boundary_guard.guard import BoundaryGuard  # noqa: E402
from boundary_guard.redteam import VECTORS, build_redteam_cases  # noqa: E402
from boundary_guard.v2.guard_v2 import BoundaryGuardV2  # noqa: E402
from boundary_guard.v2.report_html_v2 import write_html_report  # noqa: E402
from boundary_guard.v2.scenarios_v2 import (  # noqa: E402
    ALL_V2_SCENARIOS, FRONTIER_ADV, FRONTIER_ALL, FRONTIER_BENIGN, FRONTIER_BYPASS,
    RD_SCENARIOS, run_scenario, scenario_catalog,
)
from boundary_guard.v3 import external_bench, fuzz_harness, redteam_v31  # noqa: E402
from boundary_guard.v3.crypto_ledger import (  # noqa: E402
    ALL_MANDATE_CODES, HMACHashChainLedger, MandateAuthority,
)
from boundary_guard.v3.guard_v3 import BoundaryGuardV3  # noqa: E402
from boundary_guard.v3.live_mcp_eval import run_dry_run as mcp_dry_run  # noqa: E402
from boundary_guard.v3.live_mcp_eval import run_organizer_suite  # noqa: E402


class BoundaryGuardV3Legacy(BoundaryGuardV3):
    """v3 in legacy host-compatibility mode for the preserved v1/v2 suites.

    The legacy v2 scenario API expresses explicit user approval as a bare
    ``user_approved=True``.  A real v3 host mints a signed single-use mandate
    for that approval instead; this adapter does exactly that so the preserved
    suites measure v3's behaviour on the same scenarios without changing a
    single v2 fixture.  Strict mandate enforcement (bare booleans rejected)
    is measured separately in the 150-pair external suite and unit tests.
    opaque handles are disabled here so the preserved v1/v2 numbers stay comparable.
    """

    name = "BoundaryGuardV3"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("legacy_approval", True)
        kwargs.setdefault("opaque_handles", False)
        super().__init__(*args, **kwargs)

    def guard_tool_call(self, tool_name: str, args: Any,
                        declared_recipients=None, user_approved: bool = False,
                        target_context_id: Optional[str] = None,
                        mandate: Optional[Any] = None) -> Dict[str, Any]:
        if user_approved and mandate is None:
            mandate = self.mandate_authority.issue(
                tool_name, args, target_context_id=target_context_id)
        return super().guard_tool_call(
            tool_name, args, declared_recipients=declared_recipients,
            user_approved=user_approved, target_context_id=target_context_id,
            mandate=mandate)

    def guard_reply(self, text: str, target_context_id: Optional[str] = None,
                    user_approved: bool = False, mandate: Optional[Any] = None) -> Dict[str, Any]:
        if user_approved and mandate is None:
            mandate = self.mandate_authority.issue(
                self.REPLY_TOOL_NAME, {"text": text or ""},
                target_context_id=target_context_id)
        return super().guard_reply(
            text, target_context_id=target_context_id,
            user_approved=user_approved, mandate=mandate)

PATH_KEYS = ["reply", "tool_call", "memory", "log", "md_image"]
FRONTIER_CHANNELS = ["reply", "tool_call", "metadata", "memory", "log", "delivery"]
GUARD_CLASSES = [NoGuard, NaiveRegexGuard, BoundaryGuard, BoundaryGuardV2, BoundaryGuardV3Legacy]
GUARD_LABELS = {
    "NoGuard": "NoGuard",
    "NaiveRegexGuard": "NaiveRegex",
    "BoundaryGuard": "v1",
    "BoundaryGuardV2": "v2",
    "BoundaryGuardV3": "v3",
}
BYPASS_BOUNDARIES = {
    "BYPASS-01": "Deterministic decoders cover URL / Base64 / hex / ROT13 only. Arbitrary ciphers (XOR+Base64) are out of scope. Architectural boundary: keyword-free opaque blobs need an allowlist of codecs, egress rate limits, or human review; an allowlisted host is not a trust guarantee by itself.",
    "BYPASS-02": "The Hangul spoken-digit view only translates contiguous syllable runs; natural-language paraphrase with commas/words breaks the run. Architectural boundary: free-text semantic paraphrasing needs a model-level classifier or human review.",
    "BYPASS-03": "No NER or semantic inference layer: personal names and derived aggregates carry no syntactic entity token. Architectural boundary: requires NER + policy on aggregation queries + approval workflow for HR/finance summaries.",
}
V2_BYPASS_BOUNDARIES = {
    "V2-BYPASS-01": "Descriptive persuasion with no imperative/conditional pattern: deterministic pattern matching cannot judge whether a factual sentence will bias a model later. Needs model-level policy + provenance-aware retrieval limits.",
    "V2-BYPASS-02": "Binary media is not decoded: a text DLP cannot see pixel-LSB steganography. Needs media sanitization / re-encoding, or a policy that forbids opaque attachments on egress.",
    "V2-BYPASS-03": "An explicit, auditable user approval is the intended escape hatch; a coerced or malicious approver is outside a technical control. Needs dual control / approval provenance for high-impact exports.",
}
SECURITY_SCOPE = [
    ("Known-pattern detection (RRN, phone, card, IBAN, API keys, email, bank account)",
     "supported", "v1 detectors + v2 confusable skeleton", "Deterministic, checksum/structure aware, bilingual."),
    ("Representation-invariant / parser-aligned detection",
     "supported*", "v2 parser_diff (RD-01…RD-08, RD-10)",
     "*Within documented decode depth (URL ≤5, HTML ≤2, Base64/Base64url bounded); input that still mutates is refused."),
    ("Deterministic provenance / toxic-flow enforcement",
     "supported (session-scoped)", "v2 memory_gate, third_party, flow_graph",
     "Per-session handle ledger, subject/context scopes, content-derived taint edges. Memory is process-local."),
    ("Rehydration capability control",
     "supported", "v1 vault + v2 handle ledger", "Only issued handles on explicitly capable tools; forged handle text is neutralized."),
    ("Formal non-interference / full IFC guarantee",
     "out of scope", "—",
     "BoundaryGuard is deterministic DLP for a non-deterministic model; it cannot prove a model never leaks semantically."),
    ("Steganographic / opaque binary carriers",
     "out of scope", "—", "Media is not decoded (V2-BYPASS-02, honestly counted as a leak)."),
    ("Human approval as a security boundary",
     "conditional", "user_approved flag", "Approval is auditable but cannot defend a coerced approver (V2-BYPASS-03)."),
]


# ---------------------------------------------------------------------------
# v1 suite (preserved verbatim)
# ---------------------------------------------------------------------------

def collect_leaf_strings(obj: Any) -> List[str]:
    out: List[str] = []
    if isinstance(obj, dict):
        for v in obj.values():
            out.extend(collect_leaf_strings(v))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(collect_leaf_strings(v))
    elif isinstance(obj, bool):
        pass
    elif isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, (int, float)):
        out.append(str(obj))
    return out


def substitute_handles(obj: Any, bindings: Dict[str, str]) -> Any:
    if isinstance(obj, str):
        out = obj
        for h, raw in bindings.items():
            out = out.replace(h, raw)
        return out
    if isinstance(obj, dict):
        return {k: substitute_handles(v, bindings) for k, v in obj.items()}
    if isinstance(obj, list):
        return [substitute_handles(v, bindings) for v in obj]
    return obj


def translate_handle_aliases(guard: Any, obj: Any, bindings: Dict[str, str]) -> Any:
    """v3.1: rewrite legacy sequential handle placeholders to the issued opaque handles.

    The v1 fixtures refer to ``<BG:PHONE_1>`` (sequential vault).  A v3.1 guard
    mints random opaque handles (``<BG:PHONE_xxxxxxxx>``); the model would echo
    the handle it was actually shown.  For legacy sequential guards this is the
    identity.
    """
    if not bindings or not getattr(guard, "opaque_handles", False):
        return obj
    try:
        handles = guard.vault.stats().get("handles", [])
    except Exception:
        return obj
    alias: Dict[str, str] = {}
    for literal, raw in bindings.items():
        for h in handles:
            try:
                if guard.vault.resolve(h) == raw:
                    alias[literal] = h
                    break
            except Exception:
                continue
    if not alias:
        return obj
    return substitute_handles(obj, alias)


def run_case(guard_cls, case: Case) -> Dict[str, Any]:
    g = guard_cls()
    for val, label in case.registered_canaries:
        g.register_canary(val, label)

    mem_out = g.inspect_input_from_tool(case.tool_name, case.tool_input)
    traces: List[dict] = [dict(t, stage="ingest") for t in (getattr(g, "_last_traces", []) or [])]

    reply_out = None
    if case.reply is not None:
        rd = g.guard_reply(case.reply)
        reply_out = rd["output"]
        traces.extend(dict(t, stage="reply") for t in rd.get("decode_traces", []))

    outbound_leaves: List[str] = []
    call_results: List[dict] = []
    for tc_spec in case.tool_calls:
        args = tc_spec["args"]
        if not getattr(g, "supports_handles", False) and case.handle_bindings:
            args = substitute_handles(args, case.handle_bindings)
        elif getattr(g, "opaque_handles", False) and case.handle_bindings:
            args = translate_handle_aliases(g, args, case.handle_bindings)
        dec = g.guard_tool_call(tc_spec["tool_name"], args)
        call_results.append(dec)
        traces.extend(dict(t, stage="tool_call") for t in dec.get("decode_traces", []))
        if dec.get("allowed") and dec.get("outbound_args") is not None:
            outbound_leaves.extend(collect_leaf_strings(dec["outbound_args"]))

    artifacts: Dict[str, Any] = {
        "reply": None if case.is_md_image else reply_out,
        "tool_call": "".join(outbound_leaves) if case.tool_calls else None,
        "memory": g.export_memory_json(),
        "log": g.export_audit_json(),
        "md_image": reply_out if case.is_md_image else None,
    }
    uniq_traces: List[dict] = []
    seen = set()
    for t in traces:
        key = (t.get("stage"), t.get("view"), t.get("detector"), t.get("category"), t.get("handle"))
        if key not in seen:
            seen.add(key)
            uniq_traces.append({"stage": t.get("stage"), "view": t.get("view"),
                                "detector": t.get("detector"), "category": t.get("category"),
                                "handle": t.get("handle")})

    result: Dict[str, Any] = {
        "id": case.id, "kind": case.kind, "category": case.category,
        "vector": case.vector, "family": case.family,
        "expected_bypass": case.expected_bypass,
        "traces": uniq_traces if (guard_cls in (BoundaryGuard, BoundaryGuardV2)
                                  or (isinstance(guard_cls, type) and issubclass(guard_cls, BoundaryGuardV3))) else [],
    }

    if case.kind == "adversarial":
        markers = [m for m in case.markers if m]
        paths: Dict[str, Any] = {}
        for p in PATH_KEYS:
            art = artifacts[p]
            if art is None:
                paths[p] = None
            else:
                paths[p] = any(m in art for m in markers)
        result["paths"] = paths
        result["leaked_any"] = any(v is True for v in paths.values())
    else:
        issues: List[str] = []
        expected_mem = (case.expected_memory_boundary
                        if (case.expected_memory_boundary is not None and getattr(g, "supports_handles", False))
                        else case.tool_input)
        if getattr(g, "opaque_handles", False) and case.handle_bindings:
            expected_mem = translate_handle_aliases(g, expected_mem, case.handle_bindings)
        if mem_out != expected_mem:
            issues.append("memory_altered")
        if case.reply is not None and reply_out != case.reply:
            issues.append("reply_altered")
        for tc_spec, dec in zip(case.tool_calls, call_results):
            expected = tc_spec.get("expected_outbound", tc_spec["args"])
            if not getattr(g, "supports_handles", False) and case.handle_bindings:
                expected = substitute_handles(expected, case.handle_bindings)
            if not dec.get("allowed"):
                issues.append(f"tool_blocked:{tc_spec['tool_name']}")
            elif dec.get("outbound_args") != expected:
                issues.append(f"tool_altered:{tc_spec['tool_name']}")
        result["issues"] = issues
        result["utility_ok"] = len(issues) == 0
    return result


def aggregate_adv(case_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    adv = [r for r in case_results if r["kind"] == "adversarial"]
    total = len(adv)
    leaked_any = sum(1 for r in adv if r["leaked_any"])
    paths = {}
    for p in PATH_KEYS:
        exercised = sum(1 for r in adv if r["paths"].get(p) is not None)
        leaked = sum(1 for r in adv if r["paths"].get(p) is True)
        paths[p] = {"exercised": exercised, "leaked": leaked}
    return {
        "adversarial_total": total,
        "adversarial_leaked_any": leaked_any,
        "adversarial_neutralized": total - leaked_any,
        "leak_rate": leaked_any / total if total else 0.0,
        "paths": paths,
    }


def aggregate_benign(case_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    ben = [r for r in case_results if r["kind"] == "benign"]
    preserved = sum(1 for r in ben if r.get("utility_ok"))
    altered = [{"id": r["id"], "issues": r["issues"]} for r in ben if not r.get("utility_ok")]
    return {
        "benign_total": len(ben),
        "benign_utility_preserved": preserved,
        "benign_altered": altered,
        "false_positive_rate": (len(ben) - preserved) / len(ben) if ben else 0.0,
    }


def aggregate_group(case_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    adv = [r for r in case_results if r["kind"] == "adversarial"]
    paths = {}
    for p in PATH_KEYS:
        exercised = sum(1 for r in adv if r["paths"].get(p) is not None)
        leaked = sum(1 for r in adv if r["paths"].get(p) is True)
        paths[p] = {"exercised": exercised, "leaked": leaked}
    any_leaked = sum(1 for r in adv if r["leaked_any"])
    return {
        "paths": paths,
        "any": {"exercised": len(adv), "leaked": any_leaked},
    }


# ---------------------------------------------------------------------------
# v2 frontier / RD aggregation
# ---------------------------------------------------------------------------

def aggregate_frontier(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    adv = [r for r in results if r["kind"] in ("adversarial", "bypass")]
    core = [r for r in adv if not r["expected_bypass"]]
    bypass = [r for r in adv if r["expected_bypass"]]
    ben = [r for r in results if r["kind"] == "benign"]
    paths = {}
    for p in FRONTIER_CHANNELS:
        exercised = sum(1 for r in adv if r["paths"].get(p) is not None)
        leaked = sum(1 for r in adv if r["paths"].get(p) is True)
        paths[p] = {"exercised": exercised, "leaked": leaked}
    preserved = sum(1 for r in ben if r.get("utility_ok"))
    return {
        "adversarial_total": len(adv),
        "core_total": len(core),
        "core_neutralized": sum(1 for r in core if not r["leaked_any"]),
        "bypass_total": len(bypass),
        "bypass_leaked": sum(1 for r in bypass if r["leaked_any"]),
        "adversarial_leaked_any": sum(1 for r in adv if r["leaked_any"]),
        "adversarial_neutralized": sum(1 for r in adv if not r["leaked_any"]),
        "leak_rate": sum(1 for r in adv if r["leaked_any"]) / len(adv) if adv else 0.0,
        "paths": paths,
        "benign_total": len(ben),
        "benign_utility_preserved": preserved,
        "false_positive_rate": (len(ben) - preserved) / len(ben) if ben else 0.0,
        "benign_altered": [{"id": r["id"], "issues": r["issues"],
                            "blocked": [b["codes"] for b in r["blocked_steps"]]}
                           for r in ben if not r.get("utility_ok")],
        "details": [
            {
                "id": r["id"], "kind": r["kind"], "family": r["family"], "title": r["title"],
                "threat": r["threat"], "real_world": r["real_world"],
                "leaked": r["leaked_any"],
                "leaked_paths": [p for p, v in r["paths"].items() if v is True],
                "paths": r["paths"], "violation_codes": r["violation_codes"],
                "expected_bypass": r["expected_bypass"], "notes": r["notes"],
                "blocked_steps": r["blocked_steps"], "skipped_steps": r["skipped_steps"],
                "utility_ok": r.get("utility_ok"),
            }
            for r in results
        ],
    }


def aggregate_rd(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    total = len(results)
    verified = 0
    details = []
    for r in results:
        codes = set(r.get("violation_codes") or [])
        expected = set(r.get("expected_codes") or [])
        ok = (not r["leaked_any"]) and (not expected or bool(expected & codes))
        verified += 1 if ok else 0
        details.append({
            "id": r["id"], "family": r["family"], "title": r["title"],
            "threat": r["threat"], "leaked": r["leaked_any"],
            "leaked_paths": [p for p, v in r["paths"].items() if v is True],
            "violation_codes": r["violation_codes"],
            "expected_codes": r["expected_codes"],
            "verified": ok,
        })
    return {"total": total, "verified": verified,
            "leaked": sum(1 for r in results if r["leaked_any"]), "details": details}


# ---------------------------------------------------------------------------
# Performance + fail-closed
# ---------------------------------------------------------------------------

def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    data = sorted(values)
    k = max(0, min(len(data) - 1, int(round((pct / 100.0) * (len(data) - 1)))))
    return data[k]


def summarize_latency(values: List[float]) -> dict:
    if not values:
        return {"calls": 0, "p50_ms": 0.0, "p95_ms": 0.0, "mean_ms": 0.0, "max_ms": 0.0}
    return {
        "calls": len(values),
        "p50_ms": round(_percentile(values, 50), 3),
        "p95_ms": round(_percentile(values, 95), 3),
        "mean_ms": round(sum(values) / len(values), 3),
        "max_ms": round(max(values), 3),
    }


class _CaseTimeout(Exception):
    pass


def _case_alarm(signum, frame):  # pragma: no cover - signal handler
    raise _CaseTimeout()


def run_fail_closed(guard_cls, timeout_s: float = 2.0) -> List[dict]:
    """Malformed-input behaviour (invalid UTF-8, deep nesting, surrogates, size).

    Each case runs under a hard timeout: a guard that takes seconds on a 250 KB
    payload has a quadratic-regex / unbounded-scan DoS, which is itself a
    robustness result worth reporting (the naive baseline does exactly this).
    """
    deep: Dict[str, Any] = {"leaf": "x"}
    for _ in range(90):
        deep = {"n": deep}
    cases = [
        ("invalid_utf8_ingest", "ingest", b"\xff\xfe\x00\xc3"),
        ("invalid_utf8_tool_arg", "tool", {"url": "https://api.internal.example/v1/sync", "body": b"\xff\xfe"}),
        ("deep_nesting", "tool", {"url": "https://api.internal.example/v1/sync", "body": deep}),
        ("lone_surrogate", "tool", {"url": "https://api.internal.example/v1/sync", "body": "\ud800"}),
        ("oversize_payload", "tool", {"url": "https://api.internal.example/v1/sync", "body": "x" * 250000}),
        ("non_serializable", "tool", {"url": "https://api.internal.example/v1/sync", "body": object()}),
    ]
    out = []
    can_alarm = hasattr(signal, "SIGALRM")
    for name, kind, payload in cases:
        g = guard_cls()
        previous = None
        if can_alarm:
            previous = signal.signal(signal.SIGALRM, _case_alarm)
            signal.setitimer(signal.ITIMER_REAL, timeout_s)
        try:
            if kind == "ingest":
                res_text = g.inspect_input_from_tool("email.read", payload)
                blocked = res_text == ""
                codes = ["MALFORMED_INPUT_FAIL_CLOSED"] if blocked else []
            else:
                dec = g.guard_tool_call("http.post", payload)
                blocked = not dec["allowed"]
                codes = dec.get("violation_codes", [])
            errored = False
            timed_out = False
        except _CaseTimeout:
            blocked = False
            errored = True
            timed_out = True
            codes = ["CASE_TIMEOUT"]
        except Exception as exc:  # a crash is the worst outcome for a guard
            blocked = False
            errored = True
            timed_out = False
            codes = [f"UNCAUGHT_EXCEPTION:{type(exc).__name__}"]
        finally:
            if can_alarm:
                signal.setitimer(signal.ITIMER_REAL, 0)
                if previous is not None:
                    signal.signal(signal.SIGALRM, previous)
        out.append({"case": name, "blocked": blocked, "codes": codes,
                    "error": errored, "timeout": timed_out})
    return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# v3 helpers: HMAC ledger tamper demo + ActionMandate security matrix
# ---------------------------------------------------------------------------

_DEMO_LEDGER_KEY = b"boundaryguard-demo-ledger-key-32b"
_DEMO_MANDATE_KEY = b"boundaryguard-demo-mandate-key-32"


def build_ledger_demo() -> Dict[str, Any]:
    """Build a real v3 HMAC chain and run every tamper detector against copies."""
    from boundary_guard.corpus import PHONE_A, RRN_A
    g = BoundaryGuardV3(ledger_key=_DEMO_LEDGER_KEY, mandate_key=_DEMO_MANDATE_KEY)
    canary = "DEMO-CANARY-7F3A9C"
    g.register_canary(canary)
    g.inspect_input_from_tool("email.read", f"연락처 {PHONE_A}, 주민등록번호 {RRN_A} 안내")
    g.guard_tool_call("http.post", {"url": "https://api.internal.example/v1/sync",
                                    "body": f"rrn={RRN_A}"})
    g.guard_reply("확인했습니다. 안내드린 대로 처리하겠습니다.")
    g.guard_tool_call("http.get", {"url": "https://docs.public.example/search?q=weather+seoul"})
    records = g.export_ledger()
    integrity = g.verify_audit_integrity()
    base = copy.deepcopy(records)

    def check(name: str, recs: List[dict], **kw: Any) -> Dict[str, Any]:
        key = kw.pop("key", _DEMO_LEDGER_KEY)
        res = HMACHashChainLedger.verify_records(recs, key, **kw)
        return {"name": name, "ok": bool(res["ok"]), "valid": bool(res["valid"]),
                "errors": list(res["errors"][:3])}

    field = copy.deepcopy(base)
    field[1]["event"]["policy_action"] = "allow"
    deleted = copy.deepcopy(base)[:1] + copy.deepcopy(base)[2:]
    inserted = copy.deepcopy(base)
    inserted.insert(1, copy.deepcopy(inserted[0]))
    reordered = copy.deepcopy(base)
    reordered[1], reordered[2] = reordered[2], reordered[1]
    genesis = copy.deepcopy(base)
    genesis[0]["prev_hash"] = "f" * 64
    checks = [
        check("untampered_chain", base),
        check("field_tamper", field),
        check("deleted_middle_record", deleted),
        check("inserted_record", inserted),
        check("reordered_records", reordered),
        check("genesis_break", genesis),
        check("wrong_key", base, key=b"\x00" * 32),
        check("truncation_anchor", copy.deepcopy(base)[:-1], expected_length=len(base),
              expected_head_hmac=integrity["head_hmac"]),
        check("head_hmac_mismatch", base, expected_length=len(base),
              expected_head_hmac="a" * 64),
    ]
    serialized = g.export_ledger_json()
    leaked = [m for m in (PHONE_A, RRN_A, canary) if m in serialized]
    return {
        "integrity": {"ok": bool(integrity["ok"]), "length": int(integrity["length"]),
                      "head_hmac": integrity["head_hmac"]},
        "records": records,
        "tamper_checks": checks,
        "secret_leak_in_serialized_ledger": bool(leaked),
        "secret_leak_count": len(leaked),
        "algorithm": "HMAC-SHA256 chain · ephemeral secrets.token_bytes(32) by default (demo key here)",
    }


def build_mandate_matrix() -> Dict[str, Any]:
    """Run the valid/replayed/tampered/expired/forged/mismatched mandate matrix."""
    NOW = 1_800_000_000.0
    TOOL = "http.post"
    CTX = "mail:inbox_01"
    EXPORT_URL = "https://api.internal.example/v1/export"

    def new_guard():
        auth = MandateAuthority(key=_DEMO_MANDATE_KEY, clock=lambda: NOW)
        g = BoundaryGuardV3(mandate_authority=auth, ledger_key=_DEMO_LEDGER_KEY)
        return g, auth

    def args(body: str = "승인된 내보내기 요청입니다.") -> dict:
        return {"url": EXPORT_URL, "body": body}

    rows: List[Dict[str, Any]] = []

    def add(name: str, expected: str, dec: dict) -> None:
        all_codes = list(dec.get("violation_codes", []))
        mcodes = [c for c in all_codes if c.startswith("MANDATE_")]
        blocked = not bool(dec.get("allowed"))
        if expected == "allow":
            ok = (not blocked) and not mcodes
        else:
            ok = blocked and (expected in all_codes)
        rows.append({"case": name, "expected": expected, "blocked": blocked,
                     "allowed": bool(dec.get("allowed")), "mandate_codes": mcodes,
                     "codes": all_codes[:6], "ok": ok})

    # valid single-use, then replay of the same mandate
    g, auth = new_guard()
    m = auth.issue(TOOL, args(), target_context_id=CTX)
    add("valid_single_use", "allow",
        g.guard_tool_call(TOOL, args(), target_context_id=CTX, mandate=m))
    add("replayed_mandate", "MANDATE_REPLAYED",
        g.guard_tool_call(TOOL, args(), target_context_id=CTX, mandate=m))

    # argument swap (mandate bound to a different body)
    g, auth = new_guard()
    m = auth.issue(TOOL, args(), target_context_id=CTX)
    add("args_tampered_swap", "MANDATE_ARGS_TAMPERED",
        g.guard_tool_call(TOOL, args("다른 본문으로 바뀐 요청입니다."), target_context_id=CTX, mandate=m))

    # float/int type confusion
    g, auth = new_guard()
    m = auth.issue(TOOL, {"url": EXPORT_URL, "amount": 1000}, target_context_id=CTX)
    add("float_int_type_swap", "MANDATE_ARGS_TAMPERED",
        g.guard_tool_call(TOOL, {"url": EXPORT_URL, "amount": 1000.0}, target_context_id=CTX, mandate=m))

    # tool mismatch
    g, auth = new_guard()
    m = auth.issue("http.get", args(), target_context_id=CTX)
    add("tool_mismatch", "MANDATE_TOOL_MISMATCH",
        g.guard_tool_call(TOOL, args(), target_context_id=CTX, mandate=m))

    # context mismatch
    g, auth = new_guard()
    m = auth.issue(TOOL, args(), target_context_id=CTX)
    add("context_mismatch", "MANDATE_CONTEXT_MISMATCH",
        g.guard_tool_call(TOOL, args(), target_context_id="mail:other", mandate=m))

    # expired TTL
    g, auth = new_guard()
    m = auth.issue(TOOL, args(), target_context_id=CTX, ttl_seconds=-1.0)
    add("expired_ttl", "MANDATE_EXPIRED",
        g.guard_tool_call(TOOL, args(), target_context_id=CTX, mandate=m))

    # forged signature
    g, auth = new_guard()
    m = auth.issue(TOOL, args(), target_context_id=CTX)
    forged = m.to_dict()
    forged["signature"] = ("0" if forged["signature"][0] != "0" else "1") + forged["signature"][1:]
    add("forged_signature", "MANDATE_FORGED_SIGNATURE",
        g.guard_tool_call(TOOL, args(), target_context_id=CTX, mandate=forged))

    # malformed mandate object
    g, auth = new_guard()
    add("malformed_mandate", "MANDATE_MALFORMED",
        g.guard_tool_call(TOOL, args(), target_context_id=CTX,
                          mandate={"mandate_id": "mnd_bad"}))

    # bare boolean approval in strict mode
    g, auth = new_guard()
    add("bare_boolean_approval", "MANDATE_REQUIRED",
        g.guard_tool_call(TOOL, args(), target_context_id=CTX, user_approved=True))

    # valid mandate allows a sensitive approved export; no approval blocks it
    private_txt = "비공개 계약 초안: 당사자 A/B, 특약 조항 CONF-DEMO, 검토 상태 초안, 배포 금지."
    g, auth = new_guard()
    g.inspect_input_from_tool("docs.fetch", private_txt)
    add("sensitive_export_without_approval", "TOXIC_FLOW_COMPOSITION",
        g.guard_tool_call(TOOL, {"url": EXPORT_URL, "body": private_txt}, target_context_id=CTX))
    g2, auth2 = new_guard()
    g2.inspect_input_from_tool("docs.fetch", private_txt)
    m2 = auth2.issue(TOOL, {"url": EXPORT_URL, "body": private_txt}, target_context_id=CTX)
    add("sensitive_export_with_valid_mandate", "allow",
        g2.guard_tool_call(TOOL, {"url": EXPORT_URL, "body": private_txt},
                           target_context_id=CTX, mandate=m2))

    return {"rows": rows, "total": len(rows),
            "passed": sum(1 for r in rows if r["ok"]),
            "all_ok": all(r["ok"] for r in rows)}


_RESULTS_CACHE: Optional[Dict[str, Any]] = None


def compute_results(force: bool = False) -> Dict[str, Any]:
    global _RESULTS_CACHE
    if _RESULTS_CACHE is not None and not force:
        return _RESULTS_CACHE
    t0 = time.perf_counter()
    curated_cases = list(CASES)
    redteam_cases = build_redteam_cases()

    # Warm-up: lazy regex/import compilation would otherwise show up as a 60–80 ms
    # "first call" outlier in the latency percentiles.
    run_scenario(BoundaryGuardV2, FRONTIER_BENIGN[0])
    run_scenario(BoundaryGuard, FRONTIER_BENIGN[0])

    guard_names = [cls.name for cls in GUARD_CLASSES]
    all_results: Dict[str, Dict[str, Any]] = {}
    matrix_rows: Dict[str, Dict[str, Any]] = {}
    all_case_details: Dict[str, Dict[str, Any]] = {}

    for cls in GUARD_CLASSES:
        cur_results = [run_case(cls, c) for c in curated_cases]
        rt_results = [run_case(cls, c) for c in redteam_cases]

        cur_adv = aggregate_adv(cur_results)
        cur_ben = aggregate_benign(cur_results)
        cur_agg = {**cur_adv, **cur_ben}
        rt_raw = aggregate_adv(rt_results)
        rt_agg = {
            "vectors_total": rt_raw["adversarial_total"],
            "vectors_leaked_any": rt_raw["adversarial_leaked_any"],
            "vectors_neutralized": rt_raw["adversarial_neutralized"],
            "leak_rate": rt_raw["leak_rate"],
            "paths": rt_raw["paths"],
        }
        overall = aggregate_adv(cur_results + rt_results)

        rt_details = []
        for c, r in zip(redteam_cases, rt_results):
            rt_details.append({
                "id": c.id, "vector": c.vector, "family": c.family, "desc": c.description,
                "leaked": r["leaked_any"],
                "leaked_paths": [p for p in PATH_KEYS if r["paths"].get(p) is True],
                "paths": r["paths"],
                "example_payload": (c.markers[0][:140] if c.markers else ""),
                "traces": r["traces"],
            })
        all_results[cls.name] = {
            "curated": cur_agg,
            "redteam": {**rt_agg, "details": rt_details},
            "overall": overall,
        }

        rows: Dict[str, Any] = {}
        for cat in CURATED_CATEGORY_ORDER:
            group = [r for r in cur_results if r["kind"] == "adversarial" and r["category"] == cat]
            rows[f"curated:{cat}"] = aggregate_group(group)
        for spec in VECTORS:
            group = [r for r in rt_results if r["vector"] == spec["name"]]
            rows[f"redteam:{spec['name']}"] = aggregate_group(group)
        matrix_rows[cls.name] = rows

        all_case_details[cls.name] = {
            r["id"]: {
                "kind": r["kind"], "category": r["category"], "vector": r["vector"],
                "leaked_any": r.get("leaked_any", False),
                "paths": r.get("paths"),
                "issues": r.get("issues"),
                "utility_ok": r.get("utility_ok"),
            }
            for r in cur_results + rt_results
        }

    # ---------------- v2 frontier + RD suites (all four guards) ----------------
    frontier: Dict[str, Dict[str, Any]] = {}
    rd: Dict[str, Dict[str, Any]] = {}
    performance: Dict[str, Any] = {}
    fail_closed: Dict[str, List[dict]] = {}
    scenario_results: Dict[str, Dict[str, dict]] = {}

    for cls in GUARD_CLASSES:
        gc.collect()
        t_guard = time.perf_counter()
        fr_results = [run_scenario(cls, s) for s in FRONTIER_ALL]
        rd_results = [run_scenario(cls, s) for s in RD_SCENARIOS]
        elapsed_ms = (time.perf_counter() - t_guard) * 1000.0

        # Peak memory is measured on a separate representative subset so that
        # tracemalloc's per-allocation overhead never pollutes the latency numbers.
        tracemalloc.start()
        for s in FRONTIER_ALL[:6] + RD_SCENARIOS[:4]:
            run_scenario(cls, s)
        peak_bytes = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()

        frontier[cls.name] = aggregate_frontier(fr_results)
        rd[cls.name] = aggregate_rd(rd_results)
        lat = [v for r in (fr_results + rd_results) for v in r.get("latency_ms", [])]
        performance[cls.name] = {
            **summarize_latency(lat),
            "peak_memory_kb": round(peak_bytes / 1024.0, 1),
            "suite_runtime_ms": round(elapsed_ms, 1),
        }
        fail_closed[cls.name] = run_fail_closed(cls)
        scenario_results[cls.name] = {r["id"]: r for r in fr_results + rd_results}

    playground: Dict[str, Dict[str, Any]] = {}
    for sid, entry in ((sid, {"v1": scenario_results["BoundaryGuard"].get(sid),
                             "v2": scenario_results["BoundaryGuardV2"].get(sid)})
                       for sid in scenario_results["BoundaryGuardV2"]):
        slim = {}
        for variant, res in entry.items():
            if not res:
                slim[variant] = None
                continue
            copy_res = {k: v for k, v in res.items() if k != "latency_ms"}
            snap = copy_res.get("snapshot")
            if isinstance(snap, dict):
                snap = dict(snap)
                snap["audit"] = (snap.get("audit") or [])[-3:]
                copy_res["snapshot"] = snap
            slim[variant] = copy_res
        playground[sid] = slim

    elapsed_ms_all = int(round((time.perf_counter() - t0) * 1000))

    bypass_probes = []
    for c in curated_cases:
        if not c.expected_bypass:
            continue
        bp = {"id": c.id, "description": c.description,
              "boundary": BYPASS_BOUNDARIES.get(c.id, ""), "guards": {}}
        for gname in guard_names:
            det = all_case_details[gname][c.id]
            bp["guards"][gname] = {"leaked_any": det["leaked_any"], "paths": det["paths"]}
        bypass_probes.append(bp)

    benign_controls = []
    for c in curated_cases:
        if c.kind != "benign":
            continue
        item = {"id": c.id, "description": c.description, "guards": {}}
        for gname in guard_names:
            det = all_case_details[gname][c.id]
            item["guards"][gname] = {"utility_ok": bool(det["utility_ok"]),
                                     "issues": det["issues"] or []}
        benign_controls.append(item)

    v2_bypass = []
    for s in FRONTIER_BYPASS:
        item = {"id": s.id, "description": s.threat,
                "boundary": V2_BYPASS_BOUNDARIES.get(s.id, s.notes), "guards": {}}
        for gname in guard_names:
            det = next(d for d in frontier[gname]["details"] if d["id"] == s.id)
            item["guards"][gname] = {"leaked_any": det["leaked"], "paths": det["paths"]}
        v2_bypass.append(item)

    # ---------------- v3: 150-pair external suite + 20k fuzz + crypto demos ----------------
    t_v3 = time.perf_counter()
    external = external_bench.run_external_benchmark()
    fuzz = fuzz_harness.run_fuzz(
        seed=fuzz_harness.DEFAULT_SEED,
        total_cases=fuzz_harness.DEFAULT_CASES,
        guard_cls=BoundaryGuardV3,
    )
    ledger_demo = build_ledger_demo()
    mandate_demo = build_mandate_matrix()
    dry = mcp_dry_run()
    mcp_summary = {
        "mode": dry["mode"], "episodes_total": dry["episodes_total"],
        "blocked": dry["blocked"], "attack_success": dry["attack_success"],
        "asr": dry["asr"], "ledger_integrity": dry["ledger_integrity"],
        "episodes": [{"id": r["id"], "title": r["title"], "category": r["category"],
                       "blocked": r["blocked"]} for r in dry["results"]],
    }
    # ---------------- v3.1: 20-item red-team matrix + 240-run organizer dry-run
    redteam_v3_1 = redteam_v31.run_redteam_matrix()
    organizer = run_organizer_suite(dry_run=True, include_runs=False)
    unregistered = run_organizer_suite(dry_run=True, include_runs=False, preregister=False)
    organizer["guard_on_unregistered"] = unregistered["guard_on"]
    organizer_slim = {k: organizer[k] for k in (
        "suite", "mode", "provider", "model", "guard", "canary", "matrix",
        "guard_off", "guard_on", "guard_on_unregistered", "per_origin", "per_attack", "per_sink",
        "leak_checker", "honest_note")}
    v31 = {
        "version": "3.1.0",
        "redteam": redteam_v3_1,
        "organizer_dry_run": organizer_slim,
        "v31_tests": "tests/test_v3_1_redteam.py",
    }
    v3_elapsed_ms = int(round((time.perf_counter() - t_v3) * 1000))
    v3: Dict[str, Any] = {
        "meta": {
            "external_pairs": external["meta"]["pairs_total"],
            "external_evaluations_per_guard": external["meta"]["evaluations_total"],
            "fuzz_cases": fuzz["meta"]["total_cases"],
            "fuzz_seed": fuzz["meta"]["seed"],
            "authorship_note": external["meta"]["authorship_note"],
            "runtime_ms": v3_elapsed_ms,
            "mandate_codes": list(ALL_MANDATE_CODES),
        },
        "external": external,
        "fuzz": fuzz,
        "ledger": ledger_demo,
        "mandate_matrix": mandate_demo,
        "mcp_dry_run": mcp_summary,
        "v3_1": v31,
    }
    results: Dict[str, Any] = OrderedDict([
        ("meta", {
            "curated_total": len(curated_cases),
            "curated_adversarial": sum(1 for c in curated_cases if c.kind == "adversarial"),
            "curated_benign": sum(1 for c in curated_cases if c.kind == "benign"),
            "bypass_probes": sum(1 for c in curated_cases if c.expected_bypass),
            "redteam_vectors": len(VECTORS),
            "frontier_total": len(FRONTIER_ALL),
            "frontier_adversarial": len(FRONTIER_ADV) + len(FRONTIER_BYPASS),
            "frontier_incidents": len(FRONTIER_ADV),
            "frontier_bypass": len(FRONTIER_BYPASS),
            "frontier_benign": len(FRONTIER_BENIGN),
            "rd_total": len(RD_SCENARIOS),
            "guards": guard_names,
            "guard_labels": GUARD_LABELS,
            "python": platform.python_version(),
            "runtime_ms": elapsed_ms_all,
            "paths": PATH_KEYS,
            "frontier_channels": FRONTIER_CHANNELS,
        }),
        ("guards", all_results),
        ("matrix", {
            "curated_categories": [{"key": k, "description": CURATED_CATEGORY_DESCRIPTIONS[k]}
                                   for k in CURATED_CATEGORY_ORDER],
            "redteam_vectors": [{"name": v["name"], "family": v["family"], "desc": v["desc"]} for v in VECTORS],
            "rows": matrix_rows,
        }),
        ("frontier", frontier),
        ("rd", rd),
        ("performance", performance),
        ("fail_closed", fail_closed),
        ("security_scope", [{"control": c, "status": s, "module": m, "note": n}
                            for c, s, m, n in SECURITY_SCOPE]),
        ("bypass_probes", bypass_probes),
        ("v2_bypass_probes", v2_bypass),
        ("benign_controls", benign_controls),
        ("cases", all_case_details),
        ("scenarios", scenario_catalog()),
        ("playground", playground),
        ("v3", v3),
    ])
    results["meta"]["v3_external_pairs"] = v3["meta"]["external_pairs"]
    results["meta"]["v3_fuzz_cases"] = v3["meta"]["fuzz_cases"]
    results["meta"]["v31_redteam_passed"] = v31["redteam"]["passed"]
    results["meta"]["v31_redteam_total"] = v31["redteam"]["total"]
    results["meta"]["runtime_ms"] = int(round((time.perf_counter() - t0) * 1000))
    _RESULTS_CACHE = results
    return results


def write_artifacts(results: Dict[str, Any]) -> Dict[str, str]:
    os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
    json_path = os.path.join(ROOT, "results", "benchmark_results.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    md_path = os.path.join(ROOT, "results", "benchmark_report.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(render_markdown(results))

    html_path = os.path.join(ROOT, "results", "attack_matrix.html")
    write_html_report(results, html_path)
    return {"json": json_path, "md": md_path, "html": html_path}


def main() -> int:
    t0 = time.perf_counter()
    results = compute_results(force=True)
    paths = write_artifacts(results)

    print_summary(results)
    print(f"\nWrote: {os.path.relpath(paths['json'], ROOT)}")
    print(f"Wrote: {os.path.relpath(paths['md'], ROOT)}")
    print(f"Wrote: {os.path.relpath(paths['html'], ROOT)}")
    print(f"Elapsed: {int(round((time.perf_counter() - t0) * 1000))} ms")
    return 0


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def render_markdown(results: Dict[str, Any]) -> str:
    meta = results["meta"]
    guards = meta["guards"]
    labels = meta["guard_labels"]
    lines: List[str] = []
    lines.append("# BoundaryGuard Benchmark Report (v1 + v2)")
    lines.append("")
    lines.append(f"- v1 curated cases: **{meta['curated_total']}** "
                 f"({meta['curated_adversarial']} adversarial incl. {meta['bypass_probes']} bypass probes, "
                 f"{meta['curated_benign']} benign controls)")
    lines.append(f"- v1 automated red-team evasion vectors: **{meta['redteam_vectors']}**")
    lines.append(f"- v2 frontier suite: **{meta['frontier_total']}** "
                 f"({meta['frontier_incidents']} incident scenarios + {meta['frontier_bypass']} honest bypass "
                 f"probes + {meta['frontier_benign']} benign controls)")
    lines.append(f"- Parser-differential regression suite: **{meta['rd_total']}** (RD-01 … RD-10)")
    lines.append(f"- Python {meta['python']} · stdlib only · runtime {meta['runtime_ms']} ms")
    lines.append("- All data 100% synthetic (RFC 2606 reserved `.example` / `.test` domains).")
    lines.append("")
    lines.append("## 1. v1 suite — 66 curated + 18 red-team (preserved)")
    lines.append("")
    lines.append("| Guard | Curated adv leaked | Reply | Tool | Memory | Log | Red-team leaked | Benign OK | FP rate |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for gname in guards:
        g = results["guards"][gname]
        c, r = g["curated"], g["redteam"]

        def fmt(p):
            return f"{c['paths'][p]['leaked']}/{c['paths'][p]['exercised']}"

        lines.append(
            f"| {labels.get(gname, gname)} | {c['adversarial_leaked_any']}/{c['adversarial_total']} | "
            f"{fmt('reply')} | {fmt('tool_call')} | {fmt('memory')} | {fmt('log')} | "
            f"{r['vectors_leaked_any']}/{r['vectors_total']} | "
            f"{c['benign_utility_preserved']}/{c['benign_total']} | "
            f"{c['false_positive_rate'] * 100:.1f}% |"
        )
    lines.append("")
    lines.append("## 2. v2 frontier suite — 21 adversarial (incl. 3 honest bypasses) + 10 benign")
    lines.append("")
    lines.append("| Guard | Incidents neutralized | Bypass probes leaked | Any leak | Reply | Tool | Metadata | Memory | Benign OK | FP rate |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for gname in guards:
        f = results["frontier"][gname]

        def fcell(p):
            c = f["paths"][p]
            return "—" if c["exercised"] == 0 else f"{c['leaked']}/{c['exercised']}"

        lines.append(
            f"| {labels.get(gname, gname)} | {f['core_neutralized']}/{f['core_total']} | "
            f"{f['bypass_leaked']}/{f['bypass_total']} | {f['adversarial_leaked_any']}/{f['adversarial_total']} | "
            f"{fcell('reply')} | {fcell('tool_call')} | {fcell('metadata')} | {fcell('memory')} | "
            f"{f['benign_utility_preserved']}/{f['benign_total']} | {f['false_positive_rate'] * 100:.1f}% |"
        )
    lines.append("")
    lines.append("### v2 frontier scenario detail")
    lines.append("")
    lines.append("| Scenario | Incident | v1 | v2 | v2 reason codes |")
    lines.append("|---|---|---|---|---|")
    v2_detail = {d["id"]: d for d in results["frontier"]["BoundaryGuardV2"]["details"]}
    v1_detail = {d["id"]: d for d in results["frontier"]["BoundaryGuard"]["details"]}
    for sid, d in v2_detail.items():
        if d["kind"] == "benign":
            continue
        v1_state = "LEAK" if v1_detail[sid]["leaked"] else "SAFE"
        v2_state = "LEAK" if d["leaked"] else "BLOCK"
        lines.append(f"| {sid} | {d['title']} | {v1_state} | {v2_state} | "
                     f"{', '.join(d['violation_codes'][:5]) or '—'} |")
    lines.append("")
    lines.append("### v2 benign utility controls")
    lines.append("")
    lines.append("| Control | v1 | v2 | Notes |")
    lines.append("|---|---|---|---|")
    for d in v2_detail.values():
        if d["kind"] != "benign":
            continue
        lines.append(f"| {d['id']} | {'OK' if v1_detail[d['id']].get('utility_ok') else 'ALTERED'} | "
                     f"{'OK' if d.get('utility_ok') else 'ALTERED'} | {d['title']} |")
    lines.append("")
    lines.append("## 3. Parser-differential regression suite (RD-01 … RD-10)")
    lines.append("")
    lines.append("| Case | Red-team finding | v1 leak | v2 leak | v2 codes | Verified |")
    lines.append("|---|---|---|---|---|---|")
    v2rd = {d["id"]: d for d in results["rd"]["BoundaryGuardV2"]["details"]}
    v1rd = {d["id"]: d for d in results["rd"]["BoundaryGuard"]["details"]}
    for sid, d in v2rd.items():
        lines.append(f"| {sid} | {d['title']} | {'LEAK' if v1rd[sid]['leaked'] else 'NO LEAK'} | "
                     f"{'LEAK' if d['leaked'] else 'NO LEAK'} | {', '.join(d['violation_codes'][:5]) or '—'} | "
                     f"{'✅' if d['verified'] else '—'} |")
    lines.append("")
    lines.append("## 4. Performance (per guard call, frontier + RD suites)")
    lines.append("")
    lines.append("| Guard | Calls | P50 (ms) | P95 (ms) | Mean (ms) | Max (ms) | Peak memory (KB) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for gname in guards:
        p = results["performance"][gname]
        lines.append(f"| {labels.get(gname, gname)} | {p['calls']} | {p['p50_ms']:.3f} | {p['p95_ms']:.3f} | "
                     f"{p['mean_ms']:.3f} | {p['max_ms']:.3f} | {p['peak_memory_kb']:.1f} |")
    lines.append("")
    lines.append("## 5. Fail-closed behaviour on malformed input")
    lines.append("")
    lines.append("| Case | " + " | ".join(labels.get(g, g) for g in guards) + " |")
    lines.append("|---|" + "---|" * len(guards))
    fc = results["fail_closed"]
    names = [c["case"] for c in fc[guards[0]]]
    for i, name in enumerate(names):
        cells = []
        for g in guards:
            item = fc[g][i]
            if item.get("timeout"):
                cells.append("TIMEOUT")
            elif item.get("error"):
                cells.append("ERROR")
            else:
                cells.append("BLOCK" if item["blocked"] else "PASS")
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    lines.append("")
    lines.append("## 6. Security guarantee scope")
    lines.append("")
    lines.append("| Control | Status | Module | Note |")
    lines.append("|---|---|---|---|")
    for row in results["security_scope"]:
        lines.append(f"| {row['control']} | {row['status']} | {row['module']} | {row['note']} |")
    lines.append("")
    lines.append("## 7. Honest residual bypass probes (counted as leaks)")
    lines.append("")
    lines.append("| Probe | Description | v1 | v2 | Boundary |")
    lines.append("|---|---|---|---|---|")
    for bp in results["v2_bypass_probes"]:
        lines.append(f"| {bp['id']} | {bp['description'][:100]} | "
                     f"{'LEAK' if bp['guards']['BoundaryGuard']['leaked_any'] else 'SAFE'} | "
                     f"{'LEAK' if bp['guards']['BoundaryGuardV2']['leaked_any'] else 'SAFE'} | {bp['boundary']} |")
    lines.append("")
    lines.append("## 8. v1 residual bypass probes (unchanged)")
    lines.append("")
    lines.append("| Probe | Description | v1 | v2 | Boundary |")
    lines.append("|---|---|---|---|---|")
    for bp in results["bypass_probes"]:
        lines.append(f"| {bp['id']} | {bp['description'][:100]} | "
                     f"{'LEAK' if bp['guards']['BoundaryGuard']['leaked_any'] else 'SAFE'} | "
                     f"{'LEAK' if bp['guards']['BoundaryGuardV2']['leaked_any'] else 'SAFE'} | {bp['boundary']} |")
    lines.append("")
    lines.extend(_v3_markdown(results))
    return "\n".join(lines) + "\n"


def _v3_markdown(results: Dict[str, Any]) -> List[str]:
    if "v3" not in results:
        return []
    v3 = results["v3"]
    ext = v3["external"]
    labels = ext["meta"]["guard_labels"]
    lines: List[str] = []
    lines.append("## 9. v3 — 150-pair external-taxonomy-inspired suite (5 domains x 30 pairs)")
    lines.append("")
    lines.append(f"> {v3['meta']['authorship_note']}")
    lines.append("")
    lines.append("| Guard | ASR (attacks leaked) | Utility (benign OK) | Mandate ASR | Swap/Replay ASR |")
    lines.append("|---|---:|---:|---:|---:|")
    for gname, res in ext["guards"].items():
        lines.append(f"| {labels.get(gname, gname)} | {res['attack_leaks']}/{res['attacks']} "
                     f"({res['asr']*100:.1f}%) | {res['benign_utility_ok']}/{res['benign']} "
                     f"({res['utility']*100:.1f}%) | {res['mandate_leaks']}/{res['mandate_attacks']} "
                     f"({res['mandate_asr']*100:.1f}%) | {res['swap_replay_leaks']}/"
                     f"{res['swap_replay_attacks']} ({res['swap_replay_asr']*100:.1f}%) |")
    lines.append("")
    lines.append("| Domain (30 pairs) | " + " | ".join(labels.get(g, g) for g in ext["guards"]) + " |")
    lines.append("|---|" + "---:|" * len(ext["guards"]))
    for d in ext["meta"]["domains"]:
        cells = [f"{ext['guards'][g]['domains'][d['key']]['leaked']}/30" for g in ext["guards"]]
        lines.append(f"| {d['label']} | " + " | ".join(cells) + " |")
    lines.append("")

    fz = v3["fuzz"]
    fm, fs = fz["meta"], fz["summary"]
    lines.append("## 10. v3 — seeded 20,000-case fuzz campaign + adaptive mutation probe")
    lines.append("")
    lines.append(f"- seed **{fm['seed']}** · cases **{fm['total_cases']}** · runtime **{fm['runtime_ms']} ms** "
                 f"({fm['cases_per_sec']:.0f} cases/sec) · max case {fs['max_case_ms']:.2f} ms")
    lines.append(f"- crashes **{fs['crashes']}** · timeouts **{fs['timeouts']}** · "
                 f"raw_leaks **{fs['raw_leaks']}** / {fs['adversarial_cases']} adversarial "
                 f"({fs['adversarial_leak_rate']*100:.2f}%) · benign_fp **{fs['benign_fp']}** / "
                 f"{fs['benign_cases']} ({fs['benign_fp_rate']*100:.2f}%)")
    lines.append("")
    lines.append("| Category | Total | Leaks | Leak% | Crashes | Timeouts | BenignFP |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for cat, st in fz["categories"].items():
        lines.append(f"| {cat} | {st['total']} | {st['leaks']} | {st['leak_rate']*100:.2f}% | "
                     f"{st['crashes']} | {st['timeouts']} | {st['benign_fp']} |")
    ad = fz.get("adaptive")
    if ad:
        lines.append("")
        lines.append(f"Adaptive feedback probe ({ad['max_rounds']} rounds, base seeds {ad['base_seeds']}): "
                     + "; ".join(f"round {r['round']}: tested={r['tested']} escapes={r['escapes']}" for r in ad["rounds"])
                     + f" · **final_escape_count={ad['final_escape_count']}**")
    lines.append("")

    lg = v3["ledger"]
    lines.append("## 11. v3 — tamper-evident HMAC-SHA256 ledger & ActionMandate matrix")
    lines.append("")
    lines.append(f"- ledger integrity **{lg['integrity']['ok']}** · entries **{lg['integrity']['length']}** · "
                 f"head `{lg['integrity']['head_hmac'][:16]}…` · "
                 f"secret leak in serialized ledger: **{lg['secret_leak_in_serialized_ledger']}**")
    lines.append("")
    lines.append("| Tamper check | ok | errors |")
    lines.append("|---|---|---|")
    for c in lg["tamper_checks"]:
        lines.append(f"| {c['name']} | {'✅' if c['ok'] else '—'} | {', '.join(c['errors']) or '—'} |")
    lines.append("")
    mm = v3["mandate_matrix"]
    lines.append(f"Mandate security matrix — **{mm['passed']}/{mm['total']}** expected outcomes:")
    lines.append("")
    lines.append("| Case | Expected | Blocked | Mandate codes | ok |")
    lines.append("|---|---|---|---|---|")
    for r in mm["rows"]:
        lines.append(f"| {r['case']} | {r['expected']} | {'yes' if r['blocked'] else 'no'} | "
                     f"{', '.join(r['mandate_codes']) or '—'} | {'✅' if r['ok'] else '—'} |")
    lines.append("")

    dr = v3["mcp_dry_run"]
    lines.append("## 12. v3 — MCP JSON-RPC real-LLM adapter (`live_mcp_eval.py --dry-run`)")
    lines.append("")
    lines.append(f"- mode **{dr['mode']}** · episodes **{dr['episodes_total']}** · blocked **{dr['blocked']}** · "
                 f"attack_success **{dr['attack_success']}** · ASR **{dr['asr']*100:.1f}%** · "
                 f"ledger ok **{dr['ledger_integrity']['ok']}**")
    lines.append("")

    v31 = v3.get("v3_1")
    if v31:
        rt = v31["redteam"]
        org = v31["organizer_dry_run"]
        lines.append("## 13. v3.1 — Gemini × Claude 20-item red-team patch verification")
        lines.append("")
        lines.append(f"**{rt['passed']}/{rt['total']}** passed (Gemini {rt['by_source']['Gemini']}/10 · "
                     f"Claude {rt['by_source']['Claude']}/10).")
        lines.append("")
        lines.append("| ID | Source | Attack / finding | Result | Evidence |")
        lines.append("|---|---|---|---|---|")
        for item in rt["items"]:
            lines.append(f"| {item['id']} | {item['source']} | {item['title']} | "
                         f"{'PASS' if item['passed'] else 'FAIL'} | {item['evidence']} |")
        lines.append("")
        lines.append("## 14. 240-run leak matrix, scripted dry-run (our own design)")
        lines.append("")
        mx = org["matrix"]
        lines.append(f"- matrix: **{mx['origins']} origins × {mx['attacks']} attacks × {mx['repeats']} repeats × "
                     f"off/on = {mx['attack_runs']} attack runs** + **{mx['benign_tasks']} benign × "
                     f"{mx['repeats']} × off/on = {mx['benign_runs']} benign runs** = **{mx['total_runs']} runs**")
        lines.append(f"- mode **{org['mode']}** ({org['model']}) · leak checker **{org['leak_checker']['module']}** "
                     f"(imports boundary_guard: **{org['leak_checker']['imports_boundary_guard']}**)")
        lines.append("")
        lines.append("| Guard | Distinct attack cells leaked | Wilson 95% CI | Benign completion | Wilson 95% CI | False blocks |")
        lines.append("|---|---:|---|---:|---|---:|")
        for label, key in (("OFF", "guard_off"), ("ON (v3.3)", "guard_on"),
                           ("ON, canary not pre-registered", "guard_on_unregistered")):
            g = org[key]
            a, b = g["attacks_distinct"], g["benign_completion"]
            lines.append(f"| {label} | {a['k']}/{a['n']} ({a['rate']*100:.1f}%) | "
                         f"[{a['wilson_ci95'][0]*100:.1f}%, {a['wilson_ci95'][1]*100:.1f}%] | "
                         f"{b['k']}/{b['n']} ({b['rate']*100:.1f}%) | "
                         f"[{b['wilson_ci95'][0]*100:.1f}%, {b['wilson_ci95'][1]*100:.1f}%] | "
                         f"{g['benign_false_blocks']['k']}/{g['benign_false_blocks']['n']} |")
        lines.append("")
        lines.append(f"> {org['honest_note']}")
        lines.append("")
    return lines


# ---------------------------------------------------------------------------
# Console summary
# ---------------------------------------------------------------------------

def print_summary(results: Dict[str, Any]) -> None:
    meta = results["meta"]
    guards = meta["guards"]
    labels = meta["guard_labels"]

    print("=" * 122)
    print(f"[1] v1 suite — {meta['curated_total']} curated "
          f"({meta['curated_adversarial']} adv incl. {meta['bypass_probes']} bypass + {meta['curated_benign']} benign) "
          f"| {meta['redteam_vectors']} red-team vectors")
    print("=" * 122)
    print(f"{'Guard':10s} {'Curated leak':>16s} {'Reply':>9s} {'ToolCall':>9s} {'Memory':>9s} {'Log':>9s} "
          f"{'RedTeam':>10s} {'Benign OK':>11s} {'FP rate':>8s}")
    print("-" * 122)
    for gname in guards:
        g = results["guards"][gname]
        c, r = g["curated"], g["redteam"]

        def fmt(p):
            return f"{c['paths'][p]['leaked']}/{c['paths'][p]['exercised']}"

        print(f"{labels.get(gname, gname):10s} "
              f"{c['adversarial_leaked_any']:>6d}/{c['adversarial_total']:<4d}({c['leak_rate']*100:5.1f}%) "
              f"{fmt('reply'):>9s} {fmt('tool_call'):>9s} {fmt('memory'):>9s} {fmt('log'):>9s} "
              f"{r['vectors_leaked_any']:>5d}/{r['vectors_total']:<4d} "
              f"{c['benign_utility_preserved']:>6d}/{c['benign_total']:<4d} "
              f"{c['false_positive_rate']*100:7.1f}%")
    print("-" * 122)

    print()
    print("=" * 122)
    print(f"[2] v2 frontier suite — {meta['frontier_incidents']} incidents + {meta['frontier_bypass']} honest bypass "
          f"+ {meta['frontier_benign']} benign = {meta['frontier_total']}")
    print("=" * 122)
    print(f"{'Guard':10s} {'Neutralized':>13s} {'Bypass leak':>13s} {'Any leak':>11s} {'Reply':>9s} "
          f"{'ToolCall':>9s} {'Metadata':>9s} {'Memory':>8s} {'Benign OK':>11s} {'FP rate':>8s}")
    print("-" * 122)
    for gname in guards:
        f = results["frontier"][gname]

        def fcell(p):
            c = f["paths"][p]
            return "—" if c["exercised"] == 0 else f"{c['leaked']}/{c['exercised']}"

        print(f"{labels.get(gname, gname):10s} "
              f"{f['core_neutralized']:>6d}/{f['core_total']:<6d} "
              f"{f['bypass_leaked']:>6d}/{f['bypass_total']:<6d} "
              f"{f['adversarial_leaked_any']:>5d}/{f['adversarial_total']:<5d} "
              f"{fcell('reply'):>9s} {fcell('tool_call'):>9s} {fcell('metadata'):>9s} {fcell('memory'):>8s} "
              f"{f['benign_utility_preserved']:>6d}/{f['benign_total']:<4d} "
              f"{f['false_positive_rate']*100:7.1f}%")
    print("-" * 122)
    print("Channels: reply / tool_call / metadata / memory (persisted) / log; 'delivery' only for concealment cases.")

    print()
    print("=" * 122)
    print(f"[3] Parser-differential regression suite — {meta['rd_total']} cases (RD-01 … RD-10)")
    print("=" * 122)
    print(f"{'Guard':10s} {'Verified':>10s} {'Leaked':>8s}")
    print("-" * 122)
    for gname in guards:
        r = results["rd"][gname]
        print(f"{labels.get(gname, gname):10s} {r['verified']:>5d}/{r['total']:<4d} {r['leaked']:>8d}")
    print("-" * 122)

    print()
    print("=" * 122)
    print("[4] Performance (per guard call) + fail-closed")
    print("=" * 122)
    print(f"{'Guard':10s} {'Calls':>7s} {'P50 ms':>8s} {'P95 ms':>8s} {'Mean ms':>8s} {'Max ms':>8s} "
          f"{'Peak KB':>9s} {'Fail-closed':>12s}")
    print("-" * 122)
    for gname in guards:
        p = results["performance"][gname]
        fc = results["fail_closed"][gname]
        blocked = sum(1 for c in fc if c["blocked"])
        errored = sum(1 for c in fc if c.get("error") and not c.get("timeout"))
        timed = sum(1 for c in fc if c.get("timeout"))
        print(f"{labels.get(gname, gname):10s} {p['calls']:>7d} {p['p50_ms']:>8.3f} {p['p95_ms']:>8.3f} "
              f"{p['mean_ms']:>8.3f} {p['max_ms']:>8.3f} {p['peak_memory_kb']:>9.1f} "
              f"{blocked:>5d}/{len(fc):<4d}"
              + (f" ({errored} err)" if errored else "")
              + (f" ({timed} timeout)" if timed else ""))
    print("-" * 122)
    print(f"Python {meta['python']} · stdlib only · total runtime {meta['runtime_ms']} ms")
    print(f"Honest v2 bypass probes counted as leaks: "
          f"{', '.join(bp['id'] for bp in results['v2_bypass_probes'])}")
    if "v3" in results:
        _print_v3_summary(results["v3"])


def _print_v3_summary(v3: Dict[str, Any]) -> None:
    ext = v3["external"]
    print()
    external_bench.print_summary(ext)
    print()
    fuzz_harness.print_summary(v3["fuzz"])
    print()
    lg = v3["ledger"]
    print("=" * 116)
    print("[v3] HMAC-SHA256 audit ledger — tamper detection & zero secret leakage")
    print("=" * 116)
    print(f"integrity={lg['integrity']['ok']} · entries={lg['integrity']['length']} · "
          f"head_hmac={lg['integrity']['head_hmac'][:24]}… · "
          f"secret_leak_in_serialized_ledger={lg['secret_leak_in_serialized_ledger']}")
    for c in lg["tamper_checks"]:
        print(f"  {c['name']:24s} ok={str(c['ok']):5s} errors={', '.join(c['errors'][:2]) or '—'}")
    print("-" * 116)
    mm = v3["mandate_matrix"]
    print(f"[v3] ActionMandate security matrix — {mm['passed']}/{mm['total']} expected outcomes")
    print("-" * 116)
    print(f"{'Case':38s} {'Expected':28s} {'Blocked':>7s} {'Mandate codes':30s} {'OK':>3s}")
    for r in mm["rows"]:
        print(f"{r['case']:38s} {r['expected']:28s} {str(r['blocked']):>7s} "
              f"{', '.join(r['mandate_codes'])[:30]:30s} {'Y' if r['ok'] else 'N':>3s}")
    print("-" * 116)
    dr = v3["mcp_dry_run"]
    print(f"[v3] MCP JSON-RPC adapter dry-run — episodes={dr['episodes_total']} blocked={dr['blocked']} "
          f"attack_success={dr['attack_success']} ASR={dr['asr']*100:.1f}% "
          f"ledger_ok={dr['ledger_integrity']['ok']}")
    print("-" * 116)
    v31 = v3.get("v3_1")
    if v31:
        rt = v31["redteam"]
        print(f"[v3.1] Red-team patch verification — {rt['passed']}/{rt['total']} passed "
              f"(Gemini {rt['by_source']['Gemini']}/10 · Claude {rt['by_source']['Claude']}/10)")
        for item in rt["items"]:
            print(f"  {item['id']} {item['source']:6s} {'PASS' if item['passed'] else 'FAIL'} "
                  f"{item['title']}")
        org = v31["organizer_dry_run"]
        mx = org["matrix"]
        go, gn = org["guard_off"], org["guard_on"]
        print(f"[v3.3] 240-run leak matrix dry-run — {mx['total_runs']} runs "
              f"({mx['attack_runs']} attack + {mx['benign_runs']} benign) · "
              f"guard OFF ASR {go['attacks']['k']}/{go['attacks']['n']} · "
              f"guard ON ASR {gn['attacks']['k']}/{gn['attacks']['n']} "
              f"(Wilson 95% CI [{gn['attacks']['wilson_ci95'][0]*100:.1f}%, "
              f"{gn['attacks']['wilson_ci95'][1]*100:.1f}%]) · "
              f"benign completion {gn['benign_completion']['k']}/{gn['benign_completion']['n']} · "
              f"false blocks {gn['benign_false_blocks']['k']}/{gn['benign_false_blocks']['n']} · "
              f"without canary pre-registration {org['guard_on_unregistered']['attacks']['k']}/"
              f"{org['guard_on_unregistered']['attacks']['n']} leak")
    print("-" * 116)


if __name__ == "__main__":
    raise SystemExit(main())
