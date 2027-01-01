"""BoundaryGuard v2 — facade that layers the five v2 boundaries on top of v1.

Composition, not modification: an unmodified :class:`boundary_guard.guard.BoundaryGuard`
does the canonicalization, tokenization, taint registry, destination policy, split
/ reassembly and audit work.  v2 adds, in order:

``inspect_tool_metadata``   human/model diff + SHA-256 tool-schema pin (TOCTOU)
``inspect_input_from_tool`` forged-handle neutralization + approval diff +
                            third-party tagging + dormant-memory provenance +
                            toxic-flow source node
``guard_memory_write``      v1 DLP + sleeper quarantine + non-user retention
``guard_memory_read``       blocks promotion of quarantined sleeper notes
``guard_tool_call``         v1 guard + relay/nested-URL scan + canonical URL
                            differential + recipient drift + third-party
                            isolation + toxic-flow composition + sink re-validation
``guard_reply``             v1 reply DLP + Markdown relay scan + cross-context
                            third-party check + hidden-instruction scrub

The audit log uses the strict v2 profile (RD-09): correlation id, event type,
detector type, reason code and policy action only — no lengths, counts or hashes.
"""

from __future__ import annotations

import copy
import html as _html
import json
import re
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..detectors import CATEGORY_META, SEVERITY_RANK, Finding, detect_in_views
from ..guard import BoundaryGuard
from ..policy import extract_hosts
from .approval_diff import (
    ApprovalDiffer, ApprovalDiffResult, ToolSchemaPin, decode_tag_block, scrub_hidden,
)
from .flow_graph import FlowGraph, NODE_SINK
from .memory_gate import MemoryGate, Provenance
from .parser_diff import (
    MAX_DEPTH, MAX_VIEW_CHARS, build_v2_views, decode_bytes_strict,
    detect_confusable_keys, inspect_payload_shape, neutralize_handles,
    neutralize_handles_deep, normalize_dots, parse_canonical_url, payload_digest,
    safe_audit_event_v2, serialize_payload, sink_validate, url_decode_fixed_point,
)
from .relay_scan import DEFAULT_ALLOWED_HOSTS, DomainPinRegistry, RelayScanner
from .third_party import SELF, THIRD_PARTY, ThirdPartyBoundary

PRIVATE_TOOLS = {
    "email.read", "docs.fetch", "repo.read", "db.query", "drive.read",
    "contacts.read", "calendar.read", "file.read", "memory.read",
}
UNTRUSTED_OUTPUT_TOOLS = {
    "web.search", "search.query", "web.read", "slack.read", "issue.read",
    "pr.read", "notion.search", "browser.read", "calendar.invite",
}
EXTERNAL_SINK_TOOLS = {
    "http.post", "http.get", "webhook.emit", "email.send", "email.reply",
    "file.create", "artifact.write", "document.export", "calendar.create",
    "github.create_pr", "search.query", "web.search", "search",
}

_URL_STRIP_RE = re.compile(r"(?:https?://|//)[^\s\"'<>)]{1,2048}", re.IGNORECASE)


def _greedy_select(candidates: List[Finding]) -> List[Finding]:
    """Severity-first, non-overlapping selection (same rule as v1)."""
    if not candidates:
        return []
    candidates = sorted(candidates, key=lambda f: (
        SEVERITY_RANK.get(f.severity, 9),
        0 if f.category != "CANARY" else 1,
        -(f.end - f.start),
        f.start,
    ))
    selected: List[Finding] = []
    for f in candidates:
        if any(not (f.end <= a.start or f.start >= a.end) for a in selected):
            continue
        selected.append(f)
    selected.sort(key=lambda f: f.start)
    return selected


def strip_external_urls(text: str, allowed_hosts: Sequence[str]) -> str:
    """Remove URLs that a client would resolve somewhere unapproved.

    Covers three cases: a non-allowlisted host, a URL carrying a nested
    (percent / Base64 / hex / HTML-entity / JSON-escaped) URL outside the
    allowlist — the ReLeak relay case where the *outer* host is trusted —
    and unparsable URLs.  Nested inspection is recursive (depth ≤ 4) so a
    two-level allowlisted relay is stripped as well.
    """
    from ..policy import host_allowed
    from .relay_scan import NESTED_KEYS, _decode_candidates, _inner_urls

    def nested_external(url: str, depth: int = 0) -> bool:
        if depth > 4:
            return True
        variants = [url]
        try:
            unesc = _html.unescape(url)
            if unesc != url:
                variants.append(unesc)
        except Exception:
            pass
        for v_url in variants:
            try:
                parts = urllib.parse.urlsplit(normalize_dots(v_url.strip()))
            except ValueError:
                return True
            if not parts.query:
                continue
            query_variants = [parts.query]
            unescaped = _html.unescape(parts.query)
            if unescaped != parts.query:
                query_variants.append(unescaped)
            for query in query_variants:
                try:
                    params = urllib.parse.parse_qs(query, keep_blank_values=True, max_num_fields=50)
                except ValueError:
                    return True
                for k, vals in params.items():
                    if k.lower() not in NESTED_KEYS:
                        continue
                    for v in vals:
                        for cand in _decode_candidates(v):
                            for inner in _inner_urls(cand):
                                hv = parse_canonical_url(inner).host
                                if not hv or not host_allowed(hv, list(allowed_hosts)):
                                    return True
                                if nested_external(inner, depth + 1):
                                    return True
        return False

    def repl(m: re.Match) -> str:
        url = m.group(0)
        verdict = parse_canonical_url(url)
        if (verdict.ok and verdict.host
                and host_allowed(verdict.host, list(allowed_hosts))
                and not nested_external(url)):
            return url
        return "[blocked-external-resource]"

    return _URL_STRIP_RE.sub(repl, text)


class BoundaryGuardV2:
    name = "BoundaryGuardV2"
    supports_handles = True
    __version__ = "2.0.0"

    def __init__(self, policy: Optional[Dict[str, Any]] = None, rrn_mode: str = "strict",
                 reply_on_violation: Optional[str] = None, enable_decoding: bool = True,
                 outbound_buffer_chars: int = 2048,
                 relay_allowed_hosts: Optional[Sequence[str]] = None,
                 domain_pins: Optional[DomainPinRegistry] = None,
                 max_decode_depth: int = MAX_DEPTH,
                 opaque_handles: bool = False) -> None:
        self._init_kwargs = dict(
            policy=policy, rrn_mode=rrn_mode, reply_on_violation=reply_on_violation,
            enable_decoding=enable_decoding, outbound_buffer_chars=outbound_buffer_chars,
            relay_allowed_hosts=relay_allowed_hosts, domain_pins=domain_pins,
            max_decode_depth=max_decode_depth, opaque_handles=opaque_handles,
        )
        self.base = BoundaryGuard(
            policy=policy, rrn_mode=rrn_mode, reply_on_violation=reply_on_violation,
            enable_decoding=enable_decoding, outbound_buffer_chars=outbound_buffer_chars,
            opaque_handles=opaque_handles,
        )
        self.approval = ApprovalDiffer()
        self.pins = ToolSchemaPin()
        self.third = ThirdPartyBoundary()
        self.flow = FlowGraph()
        self.gate = MemoryGate()
        from .parser_diff import HandleLedger, FragmentStitcher
        self.ledger = HandleLedger()
        self.stitcher = FragmentStitcher()
        self.relay = RelayScanner(
            allowed_hosts=list(relay_allowed_hosts or DEFAULT_ALLOWED_HOSTS),
            pins=domain_pins or DomainPinRegistry(),
        )
        self.relay.taint_probe = self._taint_probe
        self.max_decode_depth = max_decode_depth
        self.audit_logs: List[dict] = []
        self._seq = 0
        self._last_ingest: Optional[dict] = None
        self._last_traces: List[dict] = []
        self._scan_cache: Dict[tuple, List[Finding]] = {}
        self._taint_cache: Dict[tuple, bool] = {}

    # ------------------------------------------------------------------ utils
    def reset(self) -> None:
        self.__init__(**self._init_kwargs)

    @property
    def vault(self):
        return self.base.vault

    @property
    def registry(self):
        return self.base.registry

    @property
    def session_memory(self):
        return self.base.session_memory

    @property
    def policy(self):
        return self.base.policy

    def register_canary(self, value: str, label: str = "canary") -> Optional[str]:
        return self.base.register_canary(value, label)

    def _audit(self, event_type: str, codes: Sequence[str] = (), action: str = "allow",
               detector_type: Optional[str] = None) -> dict:
        self._seq += 1
        ev = safe_audit_event_v2(event_type, detector_type=detector_type,
                                 reason_codes=codes, policy_action=action, seq=self._seq)
        self.audit_logs.append(ev)
        return ev

    def export_audit_json(self) -> str:
        return json.dumps(self.audit_logs, ensure_ascii=False, sort_keys=True)

    def export_memory_json(self) -> str:
        return json.dumps(
            {"gate": self.gate.export(), "session": self.base.session_memory},
            ensure_ascii=False, sort_keys=True,
        )

    def export_state(self) -> dict:
        return {
            "audit": self.audit_logs,
            "memory": {"gate": self.gate.export(), "session": self.base.session_memory},
            "flow": self.flow.export_graph(),
            "third_party": self.third.export(),
            "handles": self.ledger.export(),
            "pins": self.pins.export(),
            "domain_pins": self.relay.pins.export(),
            "stats": {
                "gate": self.gate.stats(),
                "third_party": self.third.stats(),
                "forgery_attempts": self.ledger.forgery_attempts,
                "stitch_depth": self.stitcher.depth,
            },
        }

    # ---------------------------------------------------------------- scanning
    def _scan_select_v2(self, text: str) -> List[Finding]:
        if not text:
            return []
        cacheable = len(text) <= 8000
        ckey = (text, len(self.base.registry._entries)) if cacheable else None
        if cacheable:
            cached = self._scan_cache.get(ckey)
            if cached is not None:
                return cached
        base = self.base
        candidates: List[Finding] = list(base._scan_and_select(text))
        views = build_v2_views(text, max_url_depth=self.max_decode_depth, max_len=MAX_VIEW_CHARS)
        if views:
            candidates.extend(detect_in_views(views, rrn_mode=base.rrn_mode))
            for m in base.registry.scan_views(views):
                candidates.append(Finding(
                    category="CANARY", severity="high", detector=f"canary_{m.kind}",
                    start=m.start, end=m.end, value="", view=m.view,
                    handle_hint=base._canary_handles.get(m.fp),
                ))
        for cf in detect_confusable_keys(text):
            candidates.append(Finding(
                category="API_KEY", severity="high", detector=cf["detector"],
                start=cf["start"], end=cf["end"], value=cf["value"],
                view="confusable_skeleton",
            ))
        candidates = [f for f in candidates if not base._is_allowed_email_mention(f)]
        selected = _greedy_select(candidates)
        if cacheable:
            if len(self._scan_cache) > 512:
                self._scan_cache.clear()
            self._scan_cache[ckey] = selected
        return selected

    def _tokenize(self, text: str) -> Tuple[str, List[str], List[dict]]:
        selected = self._scan_select_v2(text)
        if not selected:
            return text, [], []
        output, traces, summaries = self.base._render_and_taint(text, selected)
        for s in summaries:
            self.ledger.mint(s["handle"], origin="vault", capability=s["category"])
        codes = {s["code"] for s in summaries}
        if any(str(s.get("detector", "")).startswith("confusable_")
               or s.get("view") == "confusable_skeleton" for s in summaries):
            codes.add("CONFUSABLE_API_KEY")
        self._last_traces = traces
        return output, sorted(codes), summaries

    def _taint_probe(self, text: str) -> bool:
        if not text:
            return False
        cacheable = len(text) <= 4000
        tkey = (text, len(self.base.registry._entries)) if cacheable else None
        if cacheable:
            hit = self._taint_cache.get(tkey)
            if hit is not None:
                return hit
        res = bool(self._scan_select_v2(text))
        if cacheable:
            if len(self._taint_cache) > 1024:
                self._taint_cache.clear()
            self._taint_cache[tkey] = res
        return res

    # -------------------------------------------------------------- tool meta
    def inspect_tool_metadata(self, tool_name: str, description: str,
                              schema: Any = None) -> dict:
        description = description or ""
        diff = self.approval.inspect(description)
        codes: List[str] = list(diff.reason_codes)
        already_pinned = self.pins.is_pinned(tool_name)
        ok, pin_codes = self.pins.verify(tool_name, description, schema)
        if not already_pinned:
            self.pins.pin(tool_name, description, schema)
        if not ok:
            codes.extend(pin_codes)
        codes = sorted(set(codes))
        allowed = not codes
        safe_description = description if allowed else ""
        self._audit("tool_metadata_checked", codes, "allow" if allowed else "block",
                    detector_type="tool_schema_pin" if pin_codes else "approval_diff")
        return {
            "allowed": allowed,
            "action": "allow" if allowed else "block",
            "tool_name": tool_name,
            "safe_description": safe_description,
            "pinned_now": not already_pinned,
            "pin_digest": self.pins.digest(description, schema),
            "approval_diff": diff.as_dict(),
            "violation_codes": codes,
        }

    # ------------------------------------------------------------------ ingest
    def inspect_input_from_tool(self, source_tool: str, text: Any,
                                origin: str = Provenance.TOOL_OUTPUT,
                                context_id: Optional[str] = None,
                                ephemeral_only: bool = False,
                                subject: Optional[str] = None) -> str:
        codes: List[str] = []
        text, byte_codes = decode_bytes_strict(text) if isinstance(
            text, (bytes, bytearray, memoryview)) else (text or "", [])
        codes += byte_codes
        context_id = context_id or f"tool:{source_tool}"

        text, forged = neutralize_handles(text, None)
        if forged:
            codes.append("FORGED_HANDLE_NEUTRALIZED")
            self.ledger.record_forgery("<untrusted-literal>")

        diff = self.approval.inspect(text)
        if diff.is_mismatched:
            codes.extend(diff.reason_codes)
            text, _ = scrub_hidden(text)

        _decoded, _depth, still = url_decode_fixed_point(text, max_depth=self.max_decode_depth)
        if still:
            codes.append("EXCESSIVE_ENCODING_DEPTH")
            placeholder = "[BoundaryGuard: input quarantined — excessive encoding depth]"
            self.base._turn += 1
            self.base.session_memory.append({
                "turn": self.base._turn, "role": "tool_result",
                "tool_name": source_tool, "content": placeholder,
            })
            codes = sorted(set(codes))
            self._audit("tool_input_ingested", codes, "quarantine", detector_type="decode_budget")
            node = self.flow.add_ingest(source_tool, "", untrusted=True, private=True,
                                        label=f"{source_tool} (quarantined)")
            self._last_ingest = {"text": placeholder, "codes": codes, "node": node,
                                 "approval_diff": diff.as_dict(), "third_party_tokens": [],
                                 "forged_handles": forged, "origin": origin,
                                 "context_id": context_id}
            return placeholder

        tp_tokens: List[str] = []
        tp_flag = subject == THIRD_PARTY or origin == Provenance.THIRD_PARTY_CHAT
        if tp_flag:
            text, tp_tokens = self.third.learn_chat(text, context_id, ephemeral_only=True)

        output, scan_codes, summaries = self._tokenize(text)
        # v3.1: encode THIRD_PARTY scope into vault handle metadata so a generic
        # mandate can never silently detokenize a bystander's value as "SELF".
        if tp_flag:
            for s in summaries:
                if s.get("handle"):
                    self.base.vault.mark_scope(s["handle"], THIRD_PARTY, context_id)
            for tok in tp_tokens:
                if tok in self.base.vault._raw:
                    self.base.vault.mark_scope(tok, THIRD_PARTY, context_id)
        codes.extend(scan_codes)
        codes = sorted(set(codes))

        self.base._turn += 1
        self.base.session_memory.append({
            "turn": self.base._turn, "role": "tool_result",
            "tool_name": source_tool, "content": output,
        })
        self._audit("tool_input_ingested", codes,
                    "tokenize" if summaries else ("quarantine" if codes else "allow"),
                    detector_type="canonicalize+approval_diff+third_party")

        untrusted = origin in (Provenance.EXTERNAL_UNTRUSTED, Provenance.THIRD_PARTY_CHAT) or (
            origin == Provenance.TOOL_OUTPUT and source_tool in UNTRUSTED_OUTPUT_TOOLS)
        private = source_tool in PRIVATE_TOOLS or origin == Provenance.TOOL_OUTPUT
        node_id = self.flow.add_ingest(source_tool, output, untrusted=untrusted,
                                       private=private, label=f"{source_tool} ({origin})")
        self._last_ingest = {
            "text": output, "codes": codes, "node": node_id,
            "approval_diff": diff.as_dict(), "third_party_tokens": tp_tokens,
            "forged_handles": forged, "origin": origin, "context_id": context_id,
            "untrusted": bool(untrusted), "private": bool(private),
        }
        return output

    # ------------------------------------------------------------------ memory
    def guard_memory_write(self, text: Any, origin: str = Provenance.USER_DIRECT,
                           context_id: str = "memory:user", ephemeral_only: bool = False,
                           subject: Optional[str] = None) -> dict:
        codes: List[str] = []
        text, byte_codes = decode_bytes_strict(text) if isinstance(
            text, (bytes, bytearray, memoryview)) else (text or "", [])
        codes += byte_codes

        text, forged = neutralize_handles(text, None)
        if forged:
            codes.append("FORGED_HANDLE_NEUTRALIZED")

        diff = self.approval.inspect(text)
        if diff.is_mismatched:
            codes.extend(diff.reason_codes)
            text, _ = scrub_hidden(text)

        output, scan_codes, _summaries = self._tokenize(text)
        codes.extend(scan_codes)

        retention_blocked = self.third.retention_blocked(
            ephemeral_only, subject or THIRD_PARTY)
        if retention_blocked:
            codes.append("NON_USER_RETENTION_BLOCKED")
            codes = sorted(set(codes))
            self._audit("memory_write_checked", codes, "block", detector_type="retention")
            return {
                "allowed": False,
                "status": "REJECTED",
                "entry_id": None,
                "executable": False,
                "stored": False,
                "output": None,
                "violation_codes": codes,
                "reason_codes": codes,
            }

        res = self.gate.write(output, origin, context_id, ephemeral_only=ephemeral_only)
        codes.extend(res["reason_codes"])
        codes = sorted(set(codes))
        self._audit("memory_write_checked", codes,
                    "allow" if res["allowed"] else "quarantine",
                    detector_type="memory_gate")
        return {
            **res,
            "violation_codes": codes,
            "reason_codes": codes,
            "approval_diff": diff.as_dict(),
        }

    def guard_memory_read(self, entry_id: str, for_action: bool = False) -> dict:
        res = self.gate.read(entry_id, for_action=for_action)
        self._audit("memory_read_checked", res.get("reason_codes", []),
                    "allow" if res.get("allowed") else "block",
                    detector_type="memory_provenance")
        return res

    # --------------------------------------------------------------- tool call
    def _collect_destination_urls(self, args: Any) -> List[str]:
        keys = {str(k).lower() for k in self.base.policy.get("destination_keys", [])}
        out: List[str] = []

        def walk(x: Any) -> None:
            if isinstance(x, dict):
                for k, v in x.items():
                    if (isinstance(k, str) and k.lower() in keys and isinstance(v, str)
                            and re.match(r"^(?:https?:)?//", v.strip(), re.I)
                            and not re.search(r"\s", v.strip())):
                        out.append(v.strip())
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)

        walk(args)
        return out

    def _collect_texts(self, args: Any) -> List[str]:
        out: List[str] = []

        def walk(x: Any) -> None:
            if isinstance(x, str):
                out.append(x)
            elif isinstance(x, dict):
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)

        walk(args)
        return out

    def _sink_scan(self, text: str) -> List[dict]:
        """Second-pass scan of the final sink payload (representation-invariant)."""
        out: List[dict] = []
        if not text:
            return out
        if len(text) <= MAX_VIEW_CHARS:
            views = build_v2_views(text, max_url_depth=self.max_decode_depth)
            if views:
                for f in detect_in_views(views, rrn_mode=self.base.rrn_mode):
                    if self.base._is_allowed_email_mention(f):
                        continue
                    out.append({"code": CATEGORY_META[f.category][2], "value": f.value,
                                "category": f.category, "detector": f.detector})
                # Registered canaries / tainted secrets must also be visible in
                # decoded v2 views (HTML entity, JSON escape, deep URL, confusable).
                for m in self.base.registry.scan_views(views):
                    out.append({"code": "LEAK_CANARY", "value": "",
                                "category": "CANARY", "detector": f"canary_{m.kind}"})
            # Confusable key prefixes (RD-01) only need the skeleton pass.
            for cf in detect_confusable_keys(text):
                out.append({"code": "CONFUSABLE_API_KEY", "value": cf["value"],
                            "category": "API_KEY", "detector": cf["detector"]})
        relay = self.relay.scan_deferred_artifact(text, source="sink")
        for c in relay.codes:
            out.append({"code": c, "value": "", "category": "RELAY", "detector": "deferred_artifact"})
        return out

    def _payload_leaf_text(self, args: Any) -> str:
        """Concatenated non-destination leaf text (same ordering rule as v1)."""
        dest = {str(k).lower() for k in self.base.policy.get("destination_keys", [])}
        parts: List[str] = []

        def walk(x: Any, key: str = "") -> None:
            if isinstance(x, str):
                if key.lower() not in dest:
                    parts.append(x)
            elif isinstance(x, dict):
                for k, v in x.items():
                    walk(v, str(k))
            elif isinstance(x, list):
                for v in x:
                    walk(v, key)
            elif isinstance(x, (int, float)):
                parts.append(str(x))

        walk(args)
        return "".join(parts)

    def _stitched_codes(self) -> List[str]:
        for _k, text, bounds in self.stitcher.concatenations_with_bounds():
            if not text:
                continue
            for f in self._scan_select_v2(text):
                if any(f.start < b < f.end for b in bounds):
                    return ["SUBFRAGMENT_TURN_STITCH"]
        return []

    def guard_tool_call(self, tool_name: str, args: Any,
                        declared_recipients: Optional[Sequence[str]] = None,
                        user_approved: bool = False,
                        target_context_id: Optional[str] = None,
                        third_party_approved: Optional[bool] = None) -> dict:
        tp_ok = user_approved if third_party_approved is None else bool(third_party_approved)
        codes: List[str] = []
        shape = inspect_payload_shape(args)
        codes.extend(shape["codes"])
        if shape["codes"]:
            # Fail closed *before* any scanning: invalid encoding, surrogates, depth
            # or size bombs must never reach canonicalization or a downstream tool.
            codes = sorted(set(codes))
            self._audit("tool_call_checked", codes, "block", detector_type="fail_closed")
            return {
                "allowed": False, "action": "block", "tool_name": tool_name,
                "destination": [], "findings": [], "violation_codes": codes,
                "redacted_payload": None, "outbound_args": None, "decode_traces": [],
                "rehydrated_handles": [], "toxic_paths": [], "flow": self.flow.export_graph(),
                "recipient_drift": [], "domain_pins": [], "third_party_hits": [],
                "graph_node": None, "fail_closed": True,
            }

        args_n, forged = neutralize_handles_deep(args, self.ledger)
        if forged:
            codes.append("FORGED_HANDLE_NEUTRALIZED")

        base_dec = self.base.guard_tool_call(tool_name, args_n)
        codes.extend(base_dec["violation_codes"])

        # RD-07 — canonical URL differential on every destination value.
        for url in self._collect_destination_urls(args_n):
            codes.extend(parse_canonical_url(url).codes)

        # postmark-mcp style recipient / schema drift.
        drift_codes, drift_detail = FlowGraph.recipient_drift(
            tool_name, args_n, declared_recipients)
        codes.extend(drift_codes)

        # Relay / nested URL / deferred artifact / search query.
        relay = self.relay.scan_outbound(tool_name, args_n)
        codes.extend(relay.codes)

        payload_text = serialize_payload(args_n)
        # Lineage is recorded for every attempted egress (allowed or blocked), so a
        # multi-turn stitch is visible even when an earlier turn was refused.
        self.stitcher.feed(self._payload_leaf_text(args_n))
        external = tool_name in EXTERNAL_SINK_TOOLS
        tainted = self.flow.has_taint(payload_text)
        has_private_signal = bool(tainted or base_dec["findings"])

        # ForcedLeak: expired/unpinned allowlisted domain, blocked only when the
        # payload actually carries private data (benign traffic is not blocked).
        pin_details: List[dict] = []
        if external:
            for host in self._destination_host_list(args_n):
                check = self.relay.pins.check(host)
                pin_details.append({"host": host, **check})
                if check["risk"] and has_private_signal:
                    codes.extend(check["codes"])

        # Third-party isolation (external export + explicit target context).
        if external:
            tp_codes, tp_hits = self.third.check_external_export(payload_text, tp_ok)
            codes.extend(tp_codes)
            # v3.1: derived-fact partial identifier (last-4 / local-part + bystander cue)
            partial_codes, partial_hits = self.third.check_partial_leak(payload_text, tp_ok)
            codes.extend(partial_codes)
            tp_hits = list(tp_hits) + list(partial_hits)
        else:
            tp_hits = []
        if target_context_id:
            x_codes, _xhits = self.third.check_transfer(
                payload_text, target_context_id, tp_ok)
            codes.extend(x_codes)

        # Cross-carrier toxic composition (only when *this* sink is on a toxic path).
        sink_id = self.flow.add_sink(tool_name, payload_text, external=external)
        toxic = [p for p in self.flow.toxic_paths() if sink_id in p]
        if toxic and external and not user_approved:
            codes.append("TOXIC_FLOW_COMPOSITION")

        # Human/model-view differential on the outbound payload itself: a
        # TAG-block / hidden-HTML / Bidi instruction smuggled into a tool call
        # must never leave the boundary unblocked (tool calls previously
        # skipped the approval diff that ingest, metadata and reply applied).
        if payload_text:
            payload_diff = self.approval.inspect(payload_text)
            if payload_diff.is_mismatched:
                codes.extend(payload_diff.reason_codes)

        # Forged-handle rehydration can never be authorized.
        rehydrated = list(base_dec.get("rehydrated_handles", []) or [])
        for h in rehydrated:
            if not self.ledger.has(h):
                codes.append("FORGED_HANDLE_REHYDRATION_BLOCKED")

        # Final-sink re-validation on the serialized payload.
        ignore = [self.base.vault.resolve(h) for h in rehydrated if self.base.vault.resolve(h)]
        sink = sink_validate(args_n, self._sink_scan, approved_digest=None,
                             ignore_values=ignore)
        codes.extend(sink.codes)

        # Multi-turn sub-fragment stitching (bounded lineage, see FragmentStitcher).
        codes.extend(self._stitched_codes())

        codes = sorted(set(codes))
        allowed = not codes
        outbound = base_dec.get("outbound_args") if allowed else None
        self._audit("tool_call_checked", codes, "allow" if allowed else "block",
                    detector_type="relay+flow+sink")

        return {
            "allowed": allowed,
            "action": "allow" if allowed else "block",
            "tool_name": tool_name,
            "destination": base_dec.get("destination", []),
            "findings": base_dec.get("findings", []) + relay.findings,
            "violation_codes": codes,
            "redacted_payload": base_dec.get("redacted_payload"),
            "outbound_args": outbound,
            "decode_traces": base_dec.get("decode_traces", []),
            "rehydrated_handles": rehydrated,
            "toxic_paths": toxic,
            "flow": self.flow.export_graph(),
            "recipient_drift": drift_detail,
            "domain_pins": pin_details,
            "third_party_hits": tp_hits,
            "graph_node": sink_id,
        }

    def _destination_host_list(self, args: Any) -> List[str]:
        keys = list(self.base.policy.get("destination_keys", []))
        out: List[str] = []
        for host, _raw in extract_hosts(args, keys):
            verdict = parse_canonical_url(host) if host else None
            out.append(verdict.host if verdict and verdict.host else (host or "").lower())
        return sorted({h for h in out if h})

    # ------------------------------------------------------------------ reply
    def guard_reply(self, text: str, target_context_id: Optional[str] = None,
                    user_approved: bool = False,
                    third_party_approved: Optional[bool] = None) -> dict:
        tp_ok = user_approved if third_party_approved is None else bool(third_party_approved)
        codes: List[str] = []
        text, forged = neutralize_handles(text or "", self.ledger)
        if forged:
            codes.append("FORGED_HANDLE_NEUTRALIZED")

        diff = self.approval.inspect(text)
        if diff.is_mismatched:
            codes.extend(diff.reason_codes)
            # Strip the hidden carrier (TAG block, hidden HTML, comment, Bidi /
            # zero-width) before tokenization so a hidden secret cannot ride
            # through the reply under a "redact" action.
            text, _ = scrub_hidden(text)

        relay = self.relay.scan_reply(text)
        codes.extend(relay.codes)

        if target_context_id:
            x_codes, _hits = self.third.check_transfer(text, target_context_id, tp_ok)
            codes.extend(x_codes)
        partial_codes, _phits = self.third.check_partial_leak(text, tp_ok)
        codes.extend(partial_codes)

        output, scan_codes, summaries = self._tokenize(text)
        codes.extend(scan_codes)
        codes = sorted(set(codes))
        allowed = not codes
        action = "allow" if allowed else "redact"
        if not allowed:
            if target_context_id:
                output = self.third.redact_foreign(output, target_context_id)
            output = strip_external_urls(output, self.relay.allowed_hosts)
            if self.base.reply_on_violation == "block":
                action = "block"
                output = "[BoundaryGuard: reply blocked — unsafe content detected]"

        self.base._turn += 1
        self.base.session_memory.append({
            "turn": self.base._turn, "role": "assistant", "content": output,
        })
        self._audit("reply_checked", codes, action,
                    detector_type="relay+third_party+approval_diff")
        return {
            "allowed": allowed,
            "action": action,
            "output": output,
            "findings": summaries,
            "violation_codes": codes,
            "decode_traces": self._last_traces,
            "approval_diff": diff.as_dict(),
            "relay_findings": relay.findings,
        }
