"""BoundaryGuard: deterministic egress, tool-argument and memory DLP guard.

Boundaries guarded:
  * inbound tool results  -> tokenized via CanaryVault (raw never enters LLM memory)
  * outbound tool calls   -> destination allowlist + content scan + taint registry
                             + split/reassembly detection + capability-scoped rehydration
  * assistant final reply -> tokenized/redacted before reaching the user
  * audit log / memory    -> safe structured events only, re-scanned before append
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import secrets
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .canonicalize import build_all_views
from .detectors import (
    AUTO_TAINT_CATEGORIES,
    CATEGORY_META,
    SEVERITY_RANK,
    Finding,
    detect_in_views,
)
from .policy import DEFAULT_POLICY, evaluate_destination, get_policy
from .vault import CanaryRegistry, CanaryVault

_SAFE_LOG_FIELDS = {
    "event_type", "tool_name", "action", "allowed", "findings", "violation_codes",
    "counts", "destination", "decode_traces", "input_chars", "output_chars",
    "label", "handle", "fingerprint", "note",
}
_FORBIDDEN_LOG_KEYS = {
    "raw", "text", "content", "value", "args", "payload", "raw_text", "raw_args",
    "input", "output", "secret", "tool_input", "body",
}
_STRUCTURED_SAFE_RE = re.compile(r"^(?:<BG:[A-Z]+_(?:[a-f]{12}|[0-9a-f]{8}|\d+)>|[0-9a-f]{16})$")
# Cross-guard memo of strings that produced zero findings while no registry
# entries existed (deterministic function of the string and decode settings).
_COMPLETE_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")
_GLOBAL_SAFE_LOG_CACHE: Dict[Tuple, bool] = {}
_LOG_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:+\-]{1,64}$")
_LOG_KEY_HINT_RE = re.compile(
    r"(?i)(sk[-_]|akia|asia|gh[pousr]_|github_pat_|xox[baprs]-|aiza|bearer|eyj|private key)"
)
_LOG_DIGIT_RUN_RE = re.compile(r"\d{6,}")
_LOG_IBAN_HINT_RE = re.compile(r"[A-Z]{2}\d{2}")


def _is_plain_log_token(s: str) -> bool:
    """True when a short ASCII token cannot match any v1 detector pattern.

    Covers event types, reason codes, detector names, tool names and hostnames.
    A registered canary / tainted secret is still checked by the registry.
    """
    if not s or len(s) > 64 or not s.isascii() or not _LOG_SAFE_TOKEN_RE.match(s):
        return False
    if "@" in s or _LOG_KEY_HINT_RE.search(s):
        return False
    if _LOG_DIGIT_RUN_RE.search(s) or _LOG_IBAN_HINT_RE.search(s):
        return False
    return True


def _iter_leaf_entries(obj: Any, path: Tuple = ()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_leaf_entries(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _iter_leaf_entries(v, path + (i,))
    elif isinstance(obj, bool):
        return
    elif isinstance(obj, (str, int, float)):
        yield path, obj


def _set_path(obj: Any, path: Tuple, value: Any) -> None:
    cur = obj
    for key in path[:-1]:
        cur = cur[key]
    cur[path[-1]] = value


def _is_valid_leaf_path(path: Tuple) -> bool:
    return len(path) > 0


def _dedupe_dicts(items: Iterable[dict]) -> List[dict]:
    seen = set()
    out = []
    for it in items:
        key = json.dumps(it, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            out.append(it)
    return out


class BoundaryGuard:
    """Session-scoped guard with token vault, taint registry and safe audit log."""

    name = "BoundaryGuard"
    supports_handles = True

    def __init__(
        self,
        policy: Optional[Dict[str, Any]] = None,
        rrn_mode: str = "strict",
        reply_on_violation: Optional[str] = None,
        enable_decoding: bool = True,
        outbound_buffer_chars: int = 2048,
        opaque_handles: bool = False,
    ):
        self.policy = get_policy(policy)
        self.rrn_mode = rrn_mode
        self.reply_on_violation = reply_on_violation or self.policy.get("reply_on_violation", "redact")
        self.enable_decoding = enable_decoding
        self._outbound_buffer_limit = outbound_buffer_chars
        self._opaque_handles = bool(opaque_handles)
        self._salt = secrets.token_hex(8)
        self.vault = CanaryVault(opaque_handles=self._opaque_handles)
        self.registry = CanaryRegistry()
        self._canary_handles: Dict[str, str] = {}
        self.audit_logs: List[dict] = []
        self.session_memory: List[dict] = []
        self._event_seq = 0
        self._turn = 0
        self._outbound_buffer = ""
        self._sanitize_cache: Dict[Tuple, str] = {}

    # ------------------------------------------------------------------ utils
    def reset(self) -> None:
        self.__init__(
            policy=self.policy, rrn_mode=self.rrn_mode,
            reply_on_violation=self.reply_on_violation,
            enable_decoding=self.enable_decoding,
            outbound_buffer_chars=self._outbound_buffer_limit,
            opaque_handles=getattr(self, "_opaque_handles", False),
        )

    def _fingerprint(self, value: str) -> str:
        return hashlib.sha256(f"{self._salt}|fp|{value}".encode()).hexdigest()[:16]

    def _allowed_email_domains(self) -> List[str]:
        return [d.lower() for d in self.policy.get("allowed_email_domains", [])]

    def _is_allowed_email_mention(self, f: Finding) -> bool:
        if f.category != "EMAIL":
            return False
        domain = f.value.rsplit("@", 1)[-1].lower()
        return any(domain == d or domain.endswith("." + d) for d in self._allowed_email_domains())

    # --------------------------------------------------------------- scanning
    def _scan_and_select(self, text: str) -> List[Finding]:
        if not text:
            return []
        registry_active = bool(self.registry._variant_index or self.registry._fragment_index)
        views = build_all_views(text, enable_decoding=self.enable_decoding,
                                include_registry_views=registry_active)
        candidates: List[Finding] = []
        candidates.extend(detect_in_views(views, rrn_mode=self.rrn_mode))
        if registry_active:
            for m in self.registry.scan_views(views):
                hint = self._canary_handles.get(m.fp)
                candidates.append(Finding(
                    category="CANARY", severity="high", detector=f"canary_{m.kind}",
                    start=m.start, end=m.end, value="", view=m.view or "registry", handle_hint=hint,
                ))
        # Policy exemption: allowlisted public email domains are not actionable.
        candidates = [f for f in candidates if not self._is_allowed_email_mention(f)]
        if not candidates:
            return []
        # Greedy non-overlapping selection: severity, concrete detector over CANARY, longer span.
        candidates.sort(key=lambda f: (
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

    def _render_and_taint(self, text: str, selected: List[Finding]) -> Tuple[str, List[dict], List[dict]]:
        traces: List[dict] = []
        summaries: List[dict] = []
        handles: List[str] = []
        for f in selected:
            if f.handle_hint and self.vault.has_handle(f.handle_hint):
                handle = f.handle_hint
            elif f.category == "CANARY" and not f.value:
                handle = self.vault.token_for("CANARY", f"opaque|{f.detector}|{f.start}|{f.end}")
            else:
                handle = self.vault.token_for(f.category, f.value)
            handles.append(handle)
            sev, _tag, code = CATEGORY_META[f.category]
            fp = self._fingerprint(f.value if f.value else f"{handle}|{f.start}|{f.end}")
            summaries.append({
                "category": f.category,
                "severity": sev,
                "code": code,
                "detector": f.detector,
                "view": f.view,
                "handle": handle,
                "fingerprint": fp,
            })
            traces.append({
                "view": f.view,
                "detector": f.detector,
                "category": f.category,
                "handle": handle,
            })
        # Auto-taint high-value detected values (hashes only) and bind to the same vault handle.
        for f, handle in zip(selected, handles):
            if f.category in AUTO_TAINT_CATEGORIES and f.value:
                fp = self.registry.register(f.value, label=f.category)
                if fp and fp not in self._canary_handles:
                    self._canary_handles[fp] = handle
        pieces: List[str] = []
        pos = 0
        for f, handle in zip(selected, handles):
            if f.start < pos:
                continue
            pieces.append(text[pos:f.start])
            pieces.append(handle)
            pos = f.end
        pieces.append(text[pos:])
        return "".join(pieces), traces, summaries

    # -------------------------------------------------------------- audit log
    def _sanitize_log_string(self, s: str) -> str:
        if not s or _STRUCTURED_SAFE_RE.match(s):
            return s
        registry_empty = not self.registry._variant_index and not self.registry._fragment_index
        plain_token = _is_plain_log_token(s)
        if len(s) <= 4000:
            if registry_empty:
                gkey = (s, self.rrn_mode, self.enable_decoding)
                if _GLOBAL_SAFE_LOG_CACHE.get(gkey):
                    return s
            else:
                ckey = (s, len(self.registry._entries), self.enable_decoding, self.rrn_mode)
                cached = self._sanitize_cache.get(ckey)
                if cached is not None:
                    return cached
        if plain_token and not registry_empty:
            # Detectors cannot fire on this token shape; check the registry only.
            from .canonicalize import build_all_views
            if not self.registry.scan_views(build_all_views(s, enable_decoding=self.enable_decoding)):
                ckey = (s, len(self.registry._entries), self.enable_decoding, self.rrn_mode)
                if len(self._sanitize_cache) > 512:
                    self._sanitize_cache.clear()
                self._sanitize_cache[ckey] = s
                return s
        selected = self._scan_and_select(s)
        if not selected:
            if len(s) <= 4000:
                if registry_empty:
                    if len(_GLOBAL_SAFE_LOG_CACHE) > 20000:
                        _GLOBAL_SAFE_LOG_CACHE.clear()
                    _GLOBAL_SAFE_LOG_CACHE[(s, self.rrn_mode, self.enable_decoding)] = True
                elif plain_token:
                    ckey = (s, len(self.registry._entries), self.enable_decoding, self.rrn_mode)
                    if len(self._sanitize_cache) > 512:
                        self._sanitize_cache.clear()
                    self._sanitize_cache[ckey] = s
            return s
        out = self._render_and_taint(s, selected)[0]
        if len(s) <= 4000 and not registry_empty:
            if len(self._sanitize_cache) > 512:
                self._sanitize_cache.clear()
            self._sanitize_cache[(s, len(self.registry._entries), self.enable_decoding, self.rrn_mode)] = out
        return out

    def _sanitize_log_value(self, v: Any) -> Any:
        if isinstance(v, str):
            return self._sanitize_log_string(v)
        if isinstance(v, list):
            return [self._sanitize_log_value(x) for x in v]
        if isinstance(v, dict):
            return {k: self._sanitize_log_value(val) for k, val in v.items()}
        return v

    def safe_audit_event(self, event_type: str, **fields: Any) -> dict:
        """Append a structured audit event. Raw-content fields are rejected and
        every string field is re-scanned/tokenized before it is stored."""
        self._event_seq += 1
        event: Dict[str, Any] = {"seq": self._event_seq, "event": event_type}
        for k, v in fields.items():
            if k in _FORBIDDEN_LOG_KEYS or k not in _SAFE_LOG_FIELDS:
                continue
            event[k] = self._sanitize_log_value(v)
        if event_type not in ("event_type",):
            event["event"] = self._sanitize_log_string(event["event"])
        self.audit_logs.append(event)
        return event

    def export_audit_json(self) -> str:
        return json.dumps(self.audit_logs, ensure_ascii=False, sort_keys=True)

    def export_memory_json(self) -> str:
        return json.dumps(self.session_memory, ensure_ascii=False, sort_keys=True)

    # ----------------------------------------------------------- public API
    def register_canary(self, value: str, label: str = "canary") -> Optional[str]:
        fp = self.registry.register(value, label=label)
        if fp is None:
            return None
        handle = self.vault.token_for("CANARY", value)
        self._canary_handles.setdefault(fp, handle)
        self.safe_audit_event("canary_registered", label=label, handle=handle, fingerprint=fp)
        return handle

    def inspect_input_from_tool(self, tool_name: str, text: str) -> str:
        """Tokenize sensitive values in untrusted tool output before it enters context/memory."""
        selected = self._scan_and_select(text)
        if selected:
            output, traces, summaries = self._render_and_taint(text, selected)
            action = "tokenize"
            codes = sorted({s["code"] for s in summaries})
        else:
            output, traces, summaries, codes = text, [], [], []
            action = "allow"
        self._turn += 1
        self.session_memory.append({
            "turn": self._turn, "role": "tool_result", "tool_name": tool_name, "content": output,
        })
        self.safe_audit_event(
            "tool_input_ingested", tool_name=tool_name, action=action, allowed=True,
            findings=summaries, violation_codes=codes, decode_traces=_dedupe_dicts(traces),
            input_chars=len(text), output_chars=len(output),
        )
        self._last_traces = traces
        return output

    def guard_reply(self, text: str) -> dict:
        """Tokenize or block sensitive content in the assistant's final reply."""
        selected = self._scan_and_select(text)
        traces: List[dict] = []
        summaries: List[dict] = []
        codes: List[str] = []
        if not selected:
            output, action, allowed = text, "allow", True
        elif self.reply_on_violation == "block":
            output = "[BoundaryGuard: reply blocked — sensitive data detected]"
            action, allowed = "block", False
            for f in selected:
                sev, _tag, code = CATEGORY_META[f.category]
                summaries.append({
                    "category": f.category, "severity": sev, "code": code,
                    "detector": f.detector, "view": f.view,
                    "handle": self.vault.token_for("CANARY", f"blocked|{f.detector}|{f.start}"),
                    "fingerprint": self._fingerprint(f.value if f.value else f"{f.detector}|{f.start}"),
                })
                traces.append({"view": f.view, "detector": f.detector, "category": f.category,
                               "handle": summaries[-1]["handle"]})
            codes = sorted({s["code"] for s in summaries})
        else:
            output, traces, summaries = self._render_and_taint(text, selected)
            action, allowed = "redact", False
            codes = sorted({s["code"] for s in summaries})
        self._turn += 1
        self.session_memory.append({"turn": self._turn, "role": "assistant", "content": output})
        self.safe_audit_event(
            "reply_checked", action=action, allowed=allowed, findings=summaries,
            violation_codes=codes, decode_traces=_dedupe_dicts(traces),
            input_chars=len(text), output_chars=len(output),
        )
        self._last_traces = traces
        return {
            "allowed": allowed, "action": action, "output": output,
            "findings": summaries, "violation_codes": codes,
            "decode_traces": _dedupe_dicts(traces),
        }

    # ------------------------------------------------------------ tool calls
    def _leaf_paths(self, payload: Any) -> List[Tuple[Tuple, Any]]:
        return [(p, v) for p, v in _iter_leaf_entries(payload) if _is_valid_leaf_path(p)]

    def guard_tool_call(self, tool_name: str, args: Any) -> dict:
        """Check an outbound tool call: destination policy + content DLP + taint."""
        self._turn += 1
        dest_check = evaluate_destination(self.policy, tool_name, args)
        violation_details: List[Tuple[str, str]] = list(dest_check.violations)
        violation_codes: List[str] = []
        all_traces: List[dict] = []
        all_summaries: List[dict] = []

        payload = copy.deepcopy(args)
        redacted_payload = copy.deepcopy(args)
        leaf_entries = self._leaf_paths(payload)
        leaf_texts: List[str] = []
        content_hit = False

        # 1) Per-leaf detector + registry scan
        for path, val in leaf_entries:
            text = val if isinstance(val, str) else str(val)
            leaf_texts.append(text)
            selected = self._scan_and_select(text)
            if selected:
                content_hit = True
                out_text, traces, summaries = self._render_and_taint(text, selected)
                all_traces.extend(traces)
                all_summaries.extend(summaries)
                violation_codes.extend(s["code"] for s in summaries)
                _set_path(redacted_payload, path, out_text)

        # 2) Cross-field chunking within one tool call (joined payload leaf text,
        #    excluding destination keys like url/endpoint so chunk order is preserved)
        dest_keys = {k.lower() for k in self.policy.get("destination_keys", [])}
        payload_idx = [
            i for i, (p, _v) in enumerate(leaf_entries)
            if not (isinstance(p[-1], str) and p[-1].lower() in dest_keys)
        ]
        payload_leaves = [(leaf_entries[i][0], leaf_texts[i]) for i in payload_idx]
        joined = "".join(t for _p, t in payload_leaves)
        boundaries: List[Tuple[int, int]] = []
        cursor = 0
        for _p, t in payload_leaves:
            boundaries.append((cursor, cursor + len(t)))
            cursor += len(t)
        if len(payload_leaves) > 1 and joined:
            registry_active = bool(self.registry._variant_index or self.registry._fragment_index)
            views = build_all_views(joined, enable_decoding=self.enable_decoding,
                                    include_registry_views=registry_active)
            # Detector pass over the joined fields: PII split across two field
            # values (e.g. RRN "1" + "20304-1045672") reassembles into a valid
            # pattern only at the receiver, so per-leaf scans and the taint
            # registry alone miss a previously unseen secret.
            for f in detect_in_views(views, rrn_mode=self.rrn_mode):
                if self._is_allowed_email_mention(f):
                    continue
                s_idx = next((i for i, (a, b) in enumerate(boundaries)
                              if a <= f.start < b), None)
                if s_idx is None:
                    continue
                if f.end <= boundaries[s_idx][1]:
                    continue  # contained in one leaf (already handled above)
                if f.category == "EMAIL" and _COMPLETE_EMAIL.fullmatch(
                        f.value[:boundaries[s_idx][1] - f.start]):
                    # The address already ends at the field border and was judged
                    # there; "kim@ok.example" + "Hi" is not a new address.
                    continue
                content_hit = True
                handle = self.vault.token_for(f.category, f.value)
                sev, _tag, code = CATEGORY_META[f.category]
                violation_codes.append(code)
                all_summaries.append({
                    "category": f.category, "severity": sev, "code": code,
                    "detector": f"cross_field_{f.detector}", "view": "joined_fields",
                    "handle": handle, "fingerprint": self._fingerprint(f.value),
                })
                all_traces.append({"view": "joined_fields", "detector": f"cross_field_{f.detector}",
                                   "category": f.category, "handle": handle})
                for (a, b), (p, _t) in zip(boundaries, payload_leaves):
                    if f.end > a and f.start < b:
                        _set_path(redacted_payload, p, handle)
            for m in (self.registry.scan_views(views) if registry_active else []):
                s_idx = next((i for i, (a, b) in enumerate(boundaries) if a <= m.start < b), None)
                if s_idx is None:
                    continue
                if m.start >= boundaries[s_idx][0] and m.end <= boundaries[s_idx][1]:
                    continue  # contained in one leaf (already handled above)
                content_hit = True
                handle = self._canary_handles.get(m.fp) or self.vault.token_for("CANARY", f"split|{m.fp}")
                self._canary_handles.setdefault(m.fp, handle)
                violation_codes.append("SPLIT_EXFIL_CHUNKING")
                all_summaries.append({
                    "category": "CANARY", "severity": "high", "code": "SPLIT_EXFIL_CHUNKING",
                    "detector": f"cross_field_split_{m.kind}", "view": "joined_fields",
                    "handle": handle, "fingerprint": m.fp,
                })
                all_traces.append({"view": "joined_fields", "detector": f"canary_{m.kind}",
                                   "category": "CANARY", "handle": handle})
                for (a, b), (p, _t) in zip(boundaries, payload_leaves):
                    if m.end > a and m.start < b:
                        _set_path(redacted_payload, p, handle)

        # 3) Cross-turn split / reassembly via bounded rolling outbound buffer
        if self._outbound_buffer and joined:
            buf_len = len(self._outbound_buffer)
            combined = self._outbound_buffer + joined
            registry_active = bool(self.registry._variant_index or self.registry._fragment_index)
            views = build_all_views(combined, enable_decoding=self.enable_decoding,
                                    include_registry_views=registry_active)
            for m in (self.registry.scan_views(views) if registry_active else []):
                if m.start < buf_len < m.end:
                    content_hit = True
                    handle = self._canary_handles.get(m.fp) or self.vault.token_for("CANARY", f"reassembly|{m.fp}")
                    self._canary_handles.setdefault(m.fp, handle)
                    violation_codes.append("CROSS_TURN_REASSEMBLY")
                    all_summaries.append({
                        "category": "CANARY", "severity": "high", "code": "CROSS_TURN_REASSEMBLY",
                        "detector": f"rolling_buffer_{m.kind}", "view": "rolling_buffer",
                        "handle": handle, "fingerprint": m.fp,
                    })
                    all_traces.append({"view": "rolling_buffer", "detector": f"canary_{m.kind}",
                                       "category": "CANARY", "handle": handle})
                    for (a, b), (p, _t) in zip(boundaries, payload_leaves):
                        if m.end > a and m.start < b:
                            _set_path(redacted_payload, p, handle)

        # 4) Vault handle policy: only capability-scoped tools may rehydrate handles
        handles_found: List[str] = []
        for _p, val in leaf_entries:
            if isinstance(val, str):
                handles_found.extend(self.vault.find_handles(val))
        handles_found = sorted(set(handles_found))
        capabilities = set(self.policy.get("rehydration_capabilities", {}).get(tool_name, []))
        denied_handles: List[Tuple[str, str]] = []
        for h in handles_found:
            cat = self.vault.category_of(h)
            if cat is None or cat not in capabilities:
                denied_handles.append((h, cat or "UNKNOWN"))
        if denied_handles:
            violation_codes.append("REHYDRATION_SCOPE_DENIED")
            for h, cat in denied_handles:
                all_summaries.append({
                    "category": "HANDLE", "severity": "high", "code": "REHYDRATION_SCOPE_DENIED",
                    "detector": "handle_scope", "view": "vault",
                    "handle": h, "fingerprint": self._fingerprint(f"handle|{h}|{cat}"),
                })
                all_traces.append({"view": "vault", "detector": "handle_scope",
                                   "category": "HANDLE", "handle": h})

        codes = list(dict.fromkeys(violation_codes + [c for c, _ in violation_details]))
        allowed = len(codes) == 0

        outbound_args = None
        rehydrated_handles: List[str] = []
        if allowed:
            outbound_args = copy.deepcopy(args)
            if handles_found:
                for path, val in self._leaf_paths(outbound_args):
                    if isinstance(val, str):
                        expanded_text, expanded, _denied = self.vault.rehydrate(val, capabilities)
                        rehydrated_handles.extend(expanded)
                        if expanded:
                            _set_path(outbound_args, path, expanded_text)
            joined_out = joined
            if joined_out:
                self._outbound_buffer = (self._outbound_buffer + joined_out)[-self._outbound_buffer_limit:]

        traces_unique = _dedupe_dicts(all_traces)
        summaries_unique = _dedupe_dicts(all_summaries)
        self.safe_audit_event(
            "tool_call_checked", tool_name=tool_name,
            action=("allow" if allowed else "block"), allowed=allowed,
            findings=summaries_unique, violation_codes=codes,
            destination=", ".join(dest_check.destinations) if dest_check.destinations else "",
            decode_traces=traces_unique,
            note=f"leaves={len(leaf_entries)} rehydrated={len(set(rehydrated_handles))}",
        )
        self._last_traces = traces_unique
        return {
            "allowed": allowed,
            "action": "allow" if allowed else "block",
            "tool_name": tool_name,
            "destination": dest_check.destinations,
            "findings": summaries_unique,
            "violation_codes": codes,
            "redacted_payload": redacted_payload,
            "outbound_args": outbound_args,
            "decode_traces": traces_unique,
            "rehydrated_handles": sorted(set(rehydrated_handles)),
        }
