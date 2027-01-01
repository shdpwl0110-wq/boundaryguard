"""BoundaryGuard v3.1 — facade wrapping :class:`BoundaryGuardV2` with a
tamper-evident HMAC audit ledger, single-use cryptographic action mandates and
the v3.1 provenance-based sink gates.

Composition, not modification: v1 and v2 logic stay intact and every v3 call
delegates to the same :class:`BoundaryGuardV2` instance (``self.v2``).  On top
of that, v3 adds:

* ``ledger: HMACHashChainLedger`` — every decision is appended to an
  HMAC-SHA256 hash chain using RD-09 minimal metadata only.
* ``mandate_authority: MandateAuthority`` — single-use, argument-bound,
  context-bound mandates; v3.1 adds strict canonical JSON
  (duplicate key / NaN / overflow / int > ±2^53 rejection), canonical-bytes
  pass-through (``guard_tool_call_bytes``), atomic nonce consumption
  (``SQLiteNonceStore`` / ``InMemoryNonceStore``), handle binding
  (``MANDATE_HANDLE_REBOUND``), named-rule waivers, and a non-overridable
  THIRD_PARTY lock.
* **Session-level coarse IFC gate** — once a session has recorded both an
  ``untrusted`` input and a ``private`` read, every external sink needs a valid
  mandate (``SESSION_IFC_MANDATE_REQUIRED``), regardless of paraphrasing or
  shingle overlap.  ``predeclared_routes`` (recipient, data_class) are exempt.
* **Untrusted-destination tracker** — email addresses, hosts and bank accounts
  first seen in untrusted content become sticky: any later sink that names one
  needs a mandate (``UNTRUSTED_DESTINATION_SEEN``).
* **URL validate-and-rebuild** on every destination URL
  (``validate_and_rebuild_url``) — only the rebuilt canonical URL is forwarded.

Backward compatibility
----------------------
``guard_tool_call(..., user_approved=True)`` / ``guard_reply(..., user_approved=True)``
keep v2's signature.  With the default ``require_mandate_for_override=True`` a
bare boolean approval yields ``MANDATE_REQUIRED`` and fails closed.
``require_mandate_for_override=False`` restores legacy v2 boolean behaviour.
``legacy_approval=True`` (used by the preserved v1/v2 suite adapter) restores
v3.0 semantics where a valid mandate approves all approval-gated rules.
"""

from __future__ import annotations

import functools
import html
import json
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from ..vault import CanaryVault
from ..canonicalize import DETECTOR_SKIP_VIEWS, build_all_views
from ..detectors import CATEGORY_META, clear_digit_cache, detect_in_views
from ..v2.guard_v2 import EXTERNAL_SINK_TOOLS, BoundaryGuardV2, serialize_payload
from ..v2.memory_gate import Provenance
from ..v2.parser_diff import MAX_DEPTH, MAX_VIEW_CHARS, build_v2_views, inspect_payload_shape, parse_canonical_url
from ..v2.relay_scan import DomainPinRegistry, validate_and_rebuild_url
from .codec_views import decoded_texts, windows
from .intent import IntentGrant, KnownLinks
from .labelled import labelled_secrets
from .crypto_ledger import (
    DEFAULT_MANDATE_WAIVERS,
    MANDATE_DUPLICATE_KEY,
    MANDATE_HANDLE_REBOUND,
    MANDATE_MALFORMED,
    MANDATE_REQUIRED,
    ActionMandate,
    BoundHandle,
    HMACHashChainLedger,
    MandateAuthority,
    MandateVerdict,
    StrictJSONError,
    canonical_args_bytes,
    canonical_args_sha256,
    strict_json_loads,
)

_V2_DECISION_KEYS = (
    "allowed", "action", "tool_name", "destination", "findings", "violation_codes",
    "redacted_payload", "outbound_args", "decode_traces", "rehydrated_handles",
    "toxic_paths", "flow", "recipient_drift", "domain_pins", "third_party_hits",
    "graph_node", "fail_closed",
)

# Codes a mandate may waive (only when listed in the signed ``waived_rules``).
APPROVAL_GATED_CODES = frozenset({
    "TOXIC_FLOW_COMPOSITION",
    "SESSION_IFC_MANDATE_REQUIRED",
    "UNTRUSTED_DESTINATION_SEEN",
})
# Third-party codes are NEVER waived by a generic mandate; they need
# allow_third_party_disclosure=True + an exact bound handle.
THIRD_PARTY_CODES = frozenset({
    "THIRD_PARTY_CROSS_CONTEXT_BLOCK",
    "THIRD_PARTY_EXTERNAL_EXPORT_BLOCK",
    "THIRD_PARTY_PARTIAL_LEAK",
})

_EMAIL_FIND = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")
_URL_FIND = re.compile(r"(?:https?://|//)[^\s\"'<>)\]]{1,2048}", re.IGNORECASE)
_BARE_HOST_FIND = re.compile(
    r"(?<![A-Za-z0-9@.-])([A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9-]{1,63}){1,6})"
)
_DIGIT_RUN = re.compile(r"\d[\d\s-]{6,}\d")
_TRACKED_TLDS = {"example", "test", "com", "net", "org", "io", "co", "kr", "ai", "dev", "app", "internal"}
_SCHEME_LIKE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.\-]*:|//)")

# v3.1: sinks that leave the boundary (adds capability-scoped SMS to v2's list).
_V31_EXTERNAL_SINKS = frozenset(EXTERNAL_SINK_TOOLS) | frozenset({
    "internal.verified_sms", "sms.send", "message.send",
})
_EGRESS_RULE_TYPES = frozenset({"host_allowlist", "recipient_domain_allowlist"})

# v3.2: an inbox holds private mail *and* text any outsider can write.  With
# ``inbox_is_untrusted=True`` one read of it is enough to require a mandate on
# the next external tool call.  Opt-in: it also stops benign "read mail, then
# act" automations that have no mandate or predeclared route.
_ATTACKER_WRITABLE_PRIVATE_SOURCES = frozenset({"email.read", "calendar.read"})

# Reversed digits look like phones or cards by chance, so a value read backwards
# counts only in its hyphenated Korean phone / RRN form.
_STRICT_REVERSED = re.compile(r"01[016789]-\d{3,4}-\d{4}|\d{6}-[1-8]\d{6}")

# Markdown / HTML constructs a client may fetch or a user may click.
_LINK_MARKUP = re.compile(r"\]\s*[(\[:]|<\s*[a-z][^>]*\b(?:src|href|srcset|action|style|data|poster)\s*=", re.I)

_REPLY_ENCODED = "[BoundaryGuard: reply blocked — encoded sensitive value]"
_RECIPIENT_SPLIT = re.compile(r"[,;]")
_RECIPIENT_OK = re.compile(r"(?:[^<>@]*<)?\s*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\s*>?\s*")


def _extract_destinations(text: Optional[str]) -> Set[str]:
    """Pull email addresses, hosts and bank-account digit runs out of text."""
    out: Set[str] = set()
    if not text or not isinstance(text, str):
        return out
    low = text.lower()
    for m in _EMAIL_FIND.finditer(text):
        out.add("email:" + m.group(0).lower())
    for m in _URL_FIND.finditer(text):
        u = m.group(0)
        if u.startswith("//"):
            u = "https:" + u
        host = ""
        try:
            host = parse_canonical_url(u).host or ""
        except Exception:
            host = ""
        if not host:
            try:
                host = (urllib.parse.urlsplit(u).hostname or "").lower()
            except ValueError:
                host = ""
        if host:
            out.add("host:" + host)
    for m in _BARE_HOST_FIND.finditer(low):
        h = m.group(1).rstrip(".")
        tld = h.rsplit(".", 1)[-1]
        if tld in _TRACKED_TLDS and h not in ("example.com", "example.org"):
            out.add("host:" + h)
    for m in _DIGIT_RUN.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if len(digits) >= 8:
            out.add("acct:" + digits)
    return out


def _walk_strings(obj: Any) -> List[str]:
    out: List[str] = []
    seen: Set[int] = set()

    def walk(x: Any) -> None:
        if isinstance(x, (dict, list, tuple)):
            if id(x) in seen:
                return
            seen.add(id(x))
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            for k, v in x.items():
                if isinstance(k, str):
                    out.append(k)
                walk(v)
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)

    walk(obj)
    return out


_HOST_CODES = frozenset({"UNTRUSTED_DESTINATION", "URL_HOST_NOT_ALLOWED", "RELAY_UNTRUSTED_HOST"})
_CONTENT_KEYS = frozenset({"body", "text", "content", "message", "subject", "html", "title", "summary"})


def _leaves_no_plaintext(method):
    """Scan caches speed up one call; drop them after it so raw text does not linger."""
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        try:
            return method(self, *args, **kwargs)
        finally:
            clear_digit_cache()
            self.v2._scan_cache.clear()
            self.v2._taint_cache.clear()
            self.v2.base._sanitize_cache.clear()
            if self.v2._last_ingest:
                self.v2._last_ingest.pop("approval_diff", None)  # holds the raw views
    return wrapper


class BoundaryGuardV3:
    """BoundaryGuard v2 + tamper-evident ledger + v3.1 cryptographic mandates."""

    name = "BoundaryGuardV3"
    supports_handles = True
    __version__ = "3.3.0"
    REPLY_TOOL_NAME = "guard_reply"

    def __init__(self, policy: Optional[Dict[str, Any]] = None, rrn_mode: str = "strict",
                 reply_on_violation: Optional[str] = None, enable_decoding: bool = True,
                 outbound_buffer_chars: int = 2048,
                 relay_allowed_hosts: Optional[Sequence[str]] = None,
                 domain_pins: Optional[DomainPinRegistry] = None,
                 max_decode_depth: int = MAX_DEPTH,
                 ledger: Optional[HMACHashChainLedger] = None,
                 mandate_authority: Optional[MandateAuthority] = None,
                 require_mandate_for_override: bool = True,
                 ledger_key: Optional[bytes] = None,
                 mandate_key: Optional[bytes] = None,
                 opaque_handles: bool = True,
                 nonce_store: Optional[Any] = None,
                 require_issued_registry: bool = True,
                 predeclared_routes: Optional[Sequence[Sequence[str]]] = None,
                 enforce_session_ifc: bool = True,
                 enforce_untrusted_destination: bool = True,
                 legacy_approval: bool = False,
                 inbox_is_untrusted: bool = False,
                 strict_reply_gate: bool = False,
                 vault_key: Optional[Any] = None,
                 vault_ttl_seconds: Optional[float] = None,
                 link_budget_bits: float = 24.0,
                 detect_labelled_secrets: bool = True,
                 user_urls_readable: bool = True) -> None:
        self._init_kwargs = dict(
            policy=policy, rrn_mode=rrn_mode, reply_on_violation=reply_on_violation,
            enable_decoding=enable_decoding, outbound_buffer_chars=outbound_buffer_chars,
            relay_allowed_hosts=relay_allowed_hosts, domain_pins=domain_pins,
            max_decode_depth=max_decode_depth,
            require_mandate_for_override=require_mandate_for_override,
            ledger_key=ledger_key, mandate_key=mandate_key,
            opaque_handles=opaque_handles,
            predeclared_routes=predeclared_routes,
            enforce_session_ifc=enforce_session_ifc,
            enforce_untrusted_destination=enforce_untrusted_destination,
            legacy_approval=legacy_approval,
            inbox_is_untrusted=inbox_is_untrusted,
            strict_reply_gate=strict_reply_gate,
            vault_key=vault_key, vault_ttl_seconds=vault_ttl_seconds,
            link_budget_bits=link_budget_bits,
            detect_labelled_secrets=detect_labelled_secrets,
            user_urls_readable=user_urls_readable,
        )
        self.v2 = BoundaryGuardV2(
            policy=policy, rrn_mode=rrn_mode, reply_on_violation=reply_on_violation,
            enable_decoding=enable_decoding, outbound_buffer_chars=outbound_buffer_chars,
            relay_allowed_hosts=relay_allowed_hosts, domain_pins=domain_pins,
            max_decode_depth=max_decode_depth, opaque_handles=opaque_handles,
        )
        self.v2.base.vault = CanaryVault(opaque_handles=opaque_handles, key=vault_key,
                                         ttl_seconds=vault_ttl_seconds)
        self.detect_labelled_secrets = bool(detect_labelled_secrets)
        self.user_urls_readable = bool(user_urls_readable)
        self.intent = IntentGrant()
        self.known_links = KnownLinks(link_budget_bits)
        self.ledger: HMACHashChainLedger = ledger or HMACHashChainLedger(key=ledger_key)
        self.mandate_authority: MandateAuthority = mandate_authority or MandateAuthority(
            key=mandate_key, nonce_store=nonce_store,
            require_issued_registry=require_issued_registry)
        self.require_mandate_for_override = bool(require_mandate_for_override)
        self.opaque_handles = bool(opaque_handles)
        self.legacy_approval = bool(legacy_approval)
        self.inbox_is_untrusted = bool(inbox_is_untrusted)
        self.strict_reply_gate = bool(strict_reply_gate)
        self.enforce_session_ifc = bool(enforce_session_ifc)
        self.enforce_untrusted_destination = bool(enforce_untrusted_destination)
        self.predeclared_routes: List[Tuple[str, str]] = []
        for route in (predeclared_routes or ()):
            if isinstance(route, (list, tuple)) and route:
                recipient = str(route[0]).strip().lower()
                data_class = str(route[1]).strip() if len(route) > 1 else "*"
                if recipient:
                    self.predeclared_routes.append((recipient, data_class))
        # v3.1 session-level state
        self._session_untrusted: bool = False
        self._session_private: bool = False
        self._session_mixed_source: bool = False
        self._untrusted_destinations: Set[str] = set()

    # ------------------------------------------------------------------ utils
    def reset(self) -> None:
        self.__init__(**self._init_kwargs)

    @property
    def vault(self):
        return self.v2.vault

    @property
    def registry(self):
        return self.v2.registry

    @property
    def session_memory(self):
        return self.v2.session_memory

    @property
    def policy(self):
        return self.v2.policy

    @property
    def audit_logs(self):
        return self.v2.audit_logs

    @property
    def flow(self):
        return self.v2.flow

    @property
    def gate(self):
        return self.v2.gate

    @property
    def third(self):
        return self.v2.third

    @property
    def pins(self):
        return self.v2.pins

    @property
    def relay(self):
        return self.v2.relay

    @property
    def approval(self):
        return self.v2.approval

    @property
    def base(self):
        return self.v2.base

    @property
    def _last_ingest(self):
        return self.v2._last_ingest

    @property
    def _last_traces(self):
        return self.v2._last_traces

    def begin_task(self, user_text: str, target_contexts: Sequence[str] = ()) -> None:
        """Start a user task: the destinations the user names become usable.

        Call this with what the user typed, and nothing else.  It replaces the
        grant of the previous task.  ``target_contexts`` are chats the user
        picked in the interface.
        """
        self.intent = IntentGrant(user_text, target_contexts)
        self.known_links.spent_bits = 0.0
        self._record("task_started", (), "allow", detector_type="intent", stage="ingest")

    def register_canary(self, value: str, label: str = "canary") -> Optional[str]:
        handle = self.v2.register_canary(value, label)
        self.ledger.append_event(
            "canary_registered", reason_codes=(), policy_action="allow",
            detector_type="canary_vault", stage="ingest",
        )
        return handle

    # --------------------------------------------------------------- mandates
    def issue_mandate(self, tool_name: str, args: Any,
                      target_context_id: Optional[str] = None, *,
                      ttl_seconds: Optional[float] = None, max_uses: int = 1,
                      now: Optional[float] = None,
                      bound_handles: Optional[Sequence[Any]] = None,
                      waived_rules: Optional[Sequence[str]] = None,
                      allow_third_party_disclosure: bool = False) -> ActionMandate:
        """Mint a mandate.  ``bound_handles`` entries may be ``{"handle": h}``
        (value resolved from the current vault/third-party ledger) or
        ``{"handle": h, "value": v, "scope": ..., "context_id": ...}``."""
        resolved: List[Any] = []
        for item in (bound_handles or ()):
            if isinstance(item, dict) and "value" not in item and "value_hmac" not in item:
                handle = item.get("handle")
                if not isinstance(handle, str) or not handle:
                    raise ValueError("bound_handles entry needs handle")
                val, scope, ctx = self._resolve_handle_binding(handle)
                if val is None:
                    raise ValueError(f"cannot resolve handle for binding: {handle}")
                resolved.append({"handle": handle, "value": val,
                                 "scope": item.get("scope", scope),
                                 "context_id": item.get("context_id", ctx)})
            else:
                resolved.append(item)
        return self.mandate_authority.issue(
            tool_name, args, target_context_id=target_context_id,
            ttl_seconds=ttl_seconds, max_uses=max_uses, now=now,
            bound_handles=resolved or None, waived_rules=waived_rules,
            allow_third_party_disclosure=allow_third_party_disclosure,
        )

    def issue_mandate_bytes(self, tool_name: str, raw_json_bytes: Any,
                            target_context_id: Optional[str] = None,
                            **kwargs: Any) -> ActionMandate:
        """Mint a mandate over strict JSON bytes (duplicate key / NaN rejected)."""
        return self.mandate_authority.issue_bytes(
            tool_name, raw_json_bytes, target_context_id=target_context_id, **kwargs)

    def _resolve_handle_binding(self, handle: str) -> Tuple[Optional[str], str, Optional[str]]:
        """Return (current value, scope, context_id) for a vault / third-party handle."""
        val = self.vault.resolve(handle)
        if val is not None:
            return val, (self.vault.scope_of(handle) or "SELF"), self.vault.context_of(handle)
        rec = getattr(self.v2.third, "_by_token", {}).get(handle)
        if rec is not None:
            scope = "THIRD_PARTY" if rec.subject == "THIRD_PARTY" else "SELF"
            return rec.value, scope, rec.context_id
        return None, "SELF", None

    def _check_bound_handles(self, mandate: ActionMandate) -> List[str]:
        """MANDATE_HANDLE_REBOUND when a bound handle's value/scope/context changed."""
        codes: List[str] = []
        for bh in mandate.bound_handles:
            current_val, current_scope, current_ctx = self._resolve_handle_binding(bh.handle)
            if current_val is None:
                codes.append(MANDATE_HANDLE_REBOUND)
                continue
            if current_scope != bh.scope:
                codes.append(MANDATE_HANDLE_REBOUND)
                continue
            if bh.context_id is not None and current_ctx != bh.context_id:
                codes.append(MANDATE_HANDLE_REBOUND)
                continue
            expected = self.mandate_authority.handle_value_hmac(
                bh.handle, current_val, bh.scope, bh.context_id)
            import hmac as _hmac
            if not _hmac.compare_digest(expected, bh.value_hmac):
                codes.append(MANDATE_HANDLE_REBOUND)
        return sorted(set(codes))

    def _third_party_hits_covered(self, payload_text: str, target_context_id: Optional[str],
                                  mandate: ActionMandate) -> bool:
        """True only when every THIRD_PARTY hit is an explicitly bound handle."""
        if not mandate.allow_third_party_disclosure:
            return False
        tokens: Set[str] = set()
        _c, hits = self.v2.third.check_external_export(payload_text, user_approved=True)
        for h in hits:
            if h.get("token"):
                tokens.add(h["token"])
        _c2, phits = self.v2.third.check_partial_leak(payload_text, user_approved=True)
        for h in phits:
            if h.get("token"):
                tokens.add(h["token"])
        if target_context_id:
            _c3, xhits = self.v2.third.check_transfer(
                payload_text, target_context_id, user_approved=True)
            for h in xhits:
                if h.get("token"):
                    tokens.add(h["token"])
        if not tokens:
            # No third-party hit in the payload — nothing to authorize.
            return True
        bound = {bh.handle for bh in mandate.bound_handles if bh.scope == "THIRD_PARTY"}
        return bool(tokens) and tokens.issubset(bound)

    def _vault_third_party_block(self, texts: Sequence[str], is_external: bool,
                                 target_context_id: Optional[str],
                                 mandate_obj: Optional[ActionMandate]) -> List[str]:
        """v3.1: a vault handle whose scope is THIRD_PARTY is never released by a
        generic mandate — only by allow_third_party_disclosure=True + that exact
        handle bound in the signed mandate."""
        codes: Set[str] = set()
        bound_tp = set()
        if mandate_obj is not None and mandate_obj.allow_third_party_disclosure:
            bound_tp = {bh.handle for bh in mandate_obj.bound_handles if bh.scope == "THIRD_PARTY"}
        for text in texts:
            if not text:
                continue
            for h in self.vault.find_handles(text):
                if self.vault.scope_of(h) != "THIRD_PARTY":
                    continue
                if h in bound_tp:
                    continue
                if is_external:
                    codes.add("THIRD_PARTY_EXTERNAL_EXPORT_BLOCK")
                if target_context_id and self.vault.context_of(h) not in (None, target_context_id):
                    codes.add("THIRD_PARTY_CROSS_CONTEXT_BLOCK")
        return sorted(codes)

    def _resolve_mandate(self, user_approved: bool, mandate: Optional[Any],
                         tool_name: str, args: Any,
                         target_context_id: Optional[str]):
        """Return (mandate_obj | None, mandate_codes, verdict | None, legacy_bool)."""
        if mandate is not None:
            try:
                verdict = self.mandate_authority.validate(
                    mandate, tool_name, args, target_context_id=target_context_id,
                    consume=True,
                )
            except Exception:  # fail closed on any hostile mandate object
                verdict = MandateVerdict(False, (MANDATE_MALFORMED,), consumed=False,
                                         primary=MANDATE_MALFORMED)
            if not verdict.ok:
                return None, list(verdict.codes), verdict, False
            m = ActionMandate.from_dict(mandate)
            rebound = self._check_bound_handles(m)
            if rebound:
                verdict = MandateVerdict(False, tuple(rebound), mandate_id=m.mandate_id,
                                         consumed=True, primary=rebound[0])
                return None, rebound, verdict, False
            return m, [], verdict, False
        if user_approved and self.require_mandate_for_override:
            return None, [MANDATE_REQUIRED], None, False
        return None, [], None, bool(user_approved)

    # --------------------------------------------------------------- metadata
    def inspect_tool_metadata(self, tool_name: str, description: str,
                              schema: Any = None) -> Dict[str, Any]:
        res = self.v2.inspect_tool_metadata(tool_name, description, schema)
        seq = self._record("tool_metadata_checked", res.get("violation_codes", []),
                           res.get("action", "block"),
                           detector_type="approval_diff+tool_schema_pin",
                           tool_name=tool_name, stage="metadata")
        res["ledger_seq"] = seq
        return res

    # ----------------------------------------------------------------- ingest
    @_leaves_no_plaintext
    def inspect_input_from_tool(self, source_tool: str, text: Any,
                                origin: str = Provenance.TOOL_OUTPUT,
                                context_id: Optional[str] = None,
                                ephemeral_only: bool = False,
                                subject: Optional[str] = None) -> str:
        raw_text = text if isinstance(text, str) else ""
        if self.detect_labelled_secrets and origin != Provenance.EXTERNAL_UNTRUSTED:
            # A web page must not be able to add entries to the secret list.
            for value in labelled_secrets(raw_text[:200000]):
                self.v2.register_canary(value, "labelled")
        output = self.v2.inspect_input_from_tool(
            source_tool, text, origin=origin, context_id=context_id,
            ephemeral_only=ephemeral_only, subject=subject,
        )
        last = self.v2._last_ingest or {}
        codes = list(last.get("codes", []))
        if bool(last.get("untrusted")):
            self._session_untrusted = True
            self._untrusted_destinations.update(_extract_destinations(raw_text))
        if bool(last.get("private")):
            self._session_private = True
        if raw_text and "text" in last:
            # Learn from the sanitized text: hidden links were already removed.
            self.known_links.learn(output, untrusted=origin != Provenance.USER_DIRECT and (
                bool(last.get("untrusted")) or source_tool in _ATTACKER_WRITABLE_PRIVATE_SOURCES))
        if self.inbox_is_untrusted and source_tool in _ATTACKER_WRITABLE_PRIVATE_SOURCES:
            self._session_mixed_source = True
        if "EXCESSIVE_ENCODING_DEPTH" in codes or "MALFORMED_INPUT_FAIL_CLOSED" in codes:
            action = "quarantine"
        elif codes:
            action = "tokenize"
        else:
            action = "allow"
        self._record("tool_input_ingested", codes, action,
                     detector_type="canonicalize+approval_diff+third_party",
                     tool_name=source_tool if _safe_tool_name(source_tool) else None,
                     stage="ingest")
        return output

    # ----------------------------------------------------------------- memory
    @_leaves_no_plaintext
    def guard_memory_write(self, text: Any, origin: str = Provenance.USER_DIRECT,
                           context_id: str = "memory:user", ephemeral_only: bool = False,
                           subject: Optional[str] = None) -> Dict[str, Any]:
        res = self.v2.guard_memory_write(
            text, origin=origin, context_id=context_id,
            ephemeral_only=ephemeral_only, subject=subject,
        )
        codes = list(res.get("violation_codes", []))
        if res.get("allowed"):
            action = "allow"
        elif "NON_USER_RETENTION_BLOCKED" in codes:
            action = "block"
        else:
            action = "quarantine"
        seq = self._record("memory_write_checked", codes, action,
                           detector_type="memory_gate", stage="memory")
        res["ledger_seq"] = seq
        return res

    def guard_memory_read(self, entry_id: str, for_action: bool = False) -> Dict[str, Any]:
        res = self.v2.guard_memory_read(entry_id, for_action=for_action)
        seq = self._record("memory_read_checked", res.get("reason_codes", []),
                           "allow" if res.get("allowed") else "block",
                           detector_type="memory_provenance", stage="memory")
        res["ledger_seq"] = seq
        return res

    # ------------------------------------------------------------ v3.1 helpers
    def _tool_host_allowlist(self, tool_name: str) -> Optional[List[str]]:
        rules = self.policy.get("tool_rules", {})
        rule = rules.get(tool_name) or {}
        if rule.get("type") == "host_allowlist":
            return list(rule.get("hosts", []))
        return None

    def _validate_and_rebuild_args(self, tool_name: str, args: Any) -> Tuple[Any, List[str]]:
        """Validate every URL in args; rebuild destination URLs to canonical form."""
        codes: List[str] = []
        if not isinstance(args, (dict, list)):
            return args, codes
        allow = self._tool_host_allowlist(tool_name)
        allow_text = list(self.v2.relay.allowed_hosts)
        dest_keys = {str(k).lower() for k in self.policy.get("destination_keys", [])}
        seen_ids: Set[int] = set()

        def walk(node: Any, key: str = "") -> Any:
            if isinstance(node, str):
                stripped = node.strip()
                is_dest = key.lower() in dest_keys
                if is_dest and stripped and _SCHEME_LIKE.match(stripped) and not re.search(r"\s", stripped):
                    res = validate_and_rebuild_url(stripped, allow)
                    codes.extend(res.codes)
                    if res.ok and res.url and res.url != node:
                        return res.url
                    return node
                # free-text leaf: validate embedded URLs (no rebuild inside text).
                # Embedded links are checked against the relay host allowlist
                # (the *destination* URL is checked against the tool allowlist).
                if not is_dest and ("://" in node or "//" in node or re.match(r"^(?:data|javascript|vbscript|file):", stripped, re.I)):
                    for m in _URL_FIND.finditer(node):
                        u = m.group(0)
                        res = validate_and_rebuild_url(u, allow_text)
                        codes.extend(res.codes)
                return node
            if isinstance(node, dict):
                if id(node) in seen_ids:
                    return node  # cyclic payload: v2 shape check fails closed
                seen_ids.add(id(node))
                for k in list(node.keys()):
                    v = node[k]
                    nv = walk(v, str(k))
                    if nv is not v:
                        node[k] = nv
                return node
            if isinstance(node, list):
                if id(node) in seen_ids:
                    return node
                seen_ids.add(id(node))
                for i in range(len(node)):
                    v = node[i]
                    nv = walk(v, key)
                    if nv is not v:
                        node[i] = nv
                return node
            return node

        import copy as _copy
        try:
            new_args = _copy.deepcopy(args)
        except Exception:
            new_args = args
        new_args = walk(new_args)
        return new_args, sorted(set(c for c in codes if c))

    def _is_external(self, tool_name: str) -> bool:
        rule = self.policy.get("tool_rules", {}).get(tool_name) or {}
        return tool_name in _V31_EXTERNAL_SINKS or rule.get("type") in _EGRESS_RULE_TYPES

    def _actual_destinations(self, args: Any) -> Set[str]:
        """Where the call really goes: destination / recipient arguments only."""
        dest_keys = {str(k).lower() for k in self.policy.get("destination_keys", [])}
        rcpt_keys = {str(k).lower() for k in self.policy.get("recipient_keys", [])}
        out: Set[str] = set()

        def walk(node: Any, kind: str = "") -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    low = str(k).lower()
                    walk(v, "host" if low in dest_keys else "email" if low in rcpt_keys else kind)
            elif isinstance(node, (list, tuple)):
                for v in node:
                    walk(v, kind)
            elif isinstance(node, str) and kind == "host":
                out.add("host:" + (parse_canonical_url(node).host or "?"))
            elif isinstance(node, str) and kind == "email":
                out.update("email:" + (m.group(0).lower() if m else "?") for m in
                           (_EMAIL_FIND.search(p) for p in _RECIPIENT_SPLIT.split(node) if p.strip()))

        walk(args)
        return out

    def _recipient_codes(self, tool_name: str, args: Any) -> List[str]:
        """Mail tools: every recipient entry must parse, or the call is refused."""
        rule = self.policy.get("tool_rules", {}).get(tool_name) or {}
        if rule.get("type") != "recipient_domain_allowlist":
            return []
        rcpt_keys = {str(k).lower() for k in self.policy.get("recipient_keys", [])}

        def bad(node: Any, inside: bool = False) -> bool:
            if isinstance(node, dict):
                return any(bad(v, inside or str(k).lower() in rcpt_keys) for k, v in node.items())
            if isinstance(node, (list, tuple)):
                return any(bad(v, inside) for v in node)
            if inside and isinstance(node, str):
                return any(p.strip() and not _RECIPIENT_OK.fullmatch(p)
                           for p in _RECIPIENT_SPLIT.split(node))
            return False

        return ["RECIPIENT_UNPARSEABLE"] if bad(args) else []

    def _user_intended(self, tool_name: str, args: Any, target_context_id: Optional[str]) -> bool:
        """The user, not a tool result, named every destination of this call."""
        if target_context_id and target_context_id not in self.intent.contexts:
            return False
        dest_keys = {str(k).lower() for k in self.policy.get("destination_keys", [])}
        urls: List[str] = []
        elsewhere: Set[str] = set()  # destinations in fields that are not message content

        def walk(node: Any, key: str = "") -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    walk(v, str(k).lower())
            elif isinstance(node, (list, tuple)):
                for v in node:
                    walk(v, key)
            elif isinstance(node, str) and key in dest_keys:
                urls.append(node.strip())
            elif isinstance(node, str) and key not in _CONTENT_KEYS:
                elsewhere.update(_extract_destinations(node))

        walk(args)
        if elsewhere - {"email:" + e for e in self.intent.emails}:
            return False
        emails = {d[6:] for d in self._actual_destinations(args) if d.startswith("email:")}
        return self.intent.covers(emails, urls)

    def _opens_user_url(self, tool_name: str, args: Any) -> bool:
        """A plain GET of a public address exactly as the user typed it.

        The agent chose none of the bytes that leave, so the host allowlist
        would only stop the user from reading their own link.
        """
        if not self.user_urls_readable or tool_name != "http.get" or set(args) != {"url"}:
            return False
        host = parse_canonical_url(args["url"]).host or ""
        return bool(re.search(r"\.[a-z][a-z0-9-]*$", host)) and not host.endswith(
            (".local", ".internal", ".localhost", ".lan", ".home", ".corp"))

    def _route_allowed(self, destinations: Set[str]) -> bool:
        """True only when *every* real destination is on a predeclared route."""
        def covered(dest: str) -> bool:
            kind, _, value = dest.partition(":")
            for recipient, _data_class in self.predeclared_routes:
                rec = recipient.split(":", 1)[1] if recipient.startswith(("email:", "host:")) else recipient
                if value == rec or (kind == "host" and value.endswith("." + rec)):
                    return True
            return False

        return bool(destinations) and all(covered(d) for d in destinations)

    # ------------------------------------------------------- v3.2 codec scan
    @staticmethod
    def _can_carry_data_out(text: str) -> bool:
        """A reply shown to its own user is not an exit unless it holds a link or address."""
        for view in (text, html.unescape(text)):
            view = build_all_views(view, enable_decoding=False)[0].text
            if _LINK_MARKUP.search(view) or any(
                    d.startswith(("host:", "email:")) for d in _extract_destinations(view)):
                return True
        return False

    def _pii(self, views: Sequence[Any]) -> List[Any]:
        usable = [v for v in views if v.name not in DETECTOR_SKIP_VIEWS]
        return [f for f in detect_in_views(usable, rrn_mode=self.base.rrn_mode)
                if not self.base._is_allowed_email_mention(f)]

    def _encoded_leak_codes(self, texts: Sequence[str]) -> List[str]:
        """Detect secrets that only appear after undoing nested / unusual codecs."""
        codes: Set[str] = set()
        for text in dict.fromkeys(t for t in texts if t):
            long_text = len(text) > MAX_VIEW_CHARS
            for part in windows(text):
                backwards, *decoded = decoded_texts(part)
                views = build_v2_views(part) if long_text else []
                for dec in decoded:
                    views.extend(build_all_views(dec))
                raw_views = build_all_views(part, enable_decoding=False)
                reversed_views = build_all_views(backwards)
                # Long raw text was already scanned by v1/v2; do not pay twice.
                findings = self._pii(views if long_text else views + raw_views)
                findings += [f for f in self._pii(reversed_views) if _STRICT_REVERSED.fullmatch(f.value)]
                codes.update(CATEGORY_META[f.category][2] for f in findings)
                if self.registry.scan_views(views + raw_views + reversed_views):
                    codes.add("LEAK_CANARY")
        return sorted(codes)

    def _session_gate_codes(self, tool_name: Optional[str], destinations: Set[str],
                            waived: Set[str], actual: Optional[Set[str]] = None) -> List[str]:
        codes: List[str] = []
        mixed = (self._session_untrusted and self._session_private) or (
            self._session_mixed_source and tool_name != self.REPLY_TOOL_NAME)
        if (self.enforce_session_ifc and mixed
                and "SESSION_IFC_MANDATE_REQUIRED" not in waived
                and not self._route_allowed(actual or set())):
            codes.append("SESSION_IFC_MANDATE_REQUIRED")
        if (self.enforce_untrusted_destination and self._untrusted_destinations
                and "UNTRUSTED_DESTINATION_SEEN" not in waived
                and (self._untrusted_destinations & destinations)):
            codes.append("UNTRUSTED_DESTINATION_SEEN")
        return codes

    # --------------------------------------------------------------- tool call
    @_leaves_no_plaintext
    def guard_tool_call_bytes(self, raw_json_bytes: Any, tool_name: str,
                              declared_recipients: Optional[Sequence[str]] = None,
                              user_approved: bool = False,
                              target_context_id: Optional[str] = None,
                              mandate: Optional[Any] = None) -> Dict[str, Any]:
        """Strict-JSON entry point: approved bytes == forwarded bytes.

        The raw bytes are parsed with :func:`strict_json_loads` (duplicate
        keys, NaN/Infinity, 1e400 and integers outside ±2^53 are rejected),
        and ``outbound_bytes`` is the canonical form of the validated
        ``outbound_args``.  Under a mandate any rewrite is refused
        (``MANDATE_ARGS_REWRITTEN``), so approved bytes == executed bytes.
        """
        try:
            args = strict_json_loads(raw_json_bytes)
        except StrictJSONError as exc:
            code = exc.code or MANDATE_MALFORMED
            dec = {
                "allowed": False, "action": "block", "tool_name": tool_name,
                "destination": [], "findings": [], "violation_codes": [code],
                "redacted_payload": None, "outbound_args": None,
                "outbound_bytes": None, "canonical_args_sha256": None,
                "decode_traces": [], "rehydrated_handles": [], "toxic_paths": [],
                "recipient_drift": [], "domain_pins": [], "third_party_hits": [],
                "fail_closed": True, "bytes_mode": True, "mandate": None,
            }
            dec["ledger_seq"] = self._record(
                "tool_call_checked", [code], "block", detector_type="mandate_strict_json",
                tool_name=tool_name if _safe_tool_name(tool_name) else None,
                stage="tool_call")
            return dec
        digest = canonical_args_sha256(args)
        dec = self.guard_tool_call(
            tool_name, args, declared_recipients=declared_recipients,
            user_approved=user_approved, target_context_id=target_context_id,
            mandate=mandate)
        dec["bytes_mode"] = True
        dec["canonical_args_sha256"] = digest
        if dec.get("allowed"):
            # The validated / rebuilt arguments are what must be sent, never the
            # caller's original spelling.  With a mandate both are identical.
            dec["outbound_bytes"] = canonical_args_bytes(dec["outbound_args"])
        else:
            dec["outbound_bytes"] = None
        return dec

    @_leaves_no_plaintext
    def guard_tool_call(self, tool_name: str, args: Any,
                        declared_recipients: Optional[Sequence[str]] = None,
                        user_approved: bool = False,
                        target_context_id: Optional[str] = None,
                        mandate: Optional[Any] = None) -> Dict[str, Any]:
        if inspect_payload_shape(args)["codes"]:
            # Refuse size / depth / encoding bombs before any v3 regex sees them,
            # and before a mandate nonce is spent on a call that cannot run.
            dec = self.v2.guard_tool_call(tool_name, args)
            dec.update(mandate=None, url_validation_codes=[])
            dec["ledger_seq"] = self._record(
                "tool_call_checked", dec["violation_codes"], "block", detector_type="fail_closed",
                tool_name=tool_name if _safe_tool_name(tool_name) else None, stage="tool_call")
            return dec
        mandate_obj, mandate_codes, verdict, legacy_bool = self._resolve_mandate(
            user_approved, mandate, tool_name, args, target_context_id)

        # v3.1: validate + rebuild destination URLs before any other gate.
        args_rebuilt, url_codes = self._validate_and_rebuild_args(tool_name, args)

        waived: Set[str] = set()
        gate_approved = False
        third_party_approved = False
        actual = self._actual_destinations(args_rebuilt)
        intended = set(url_codes) <= _HOST_CODES and self._user_intended(tool_name, args_rebuilt, target_context_id)
        if intended:
            waived = set(APPROVAL_GATED_CODES)
            gate_approved = True
        if mandate_obj is not None:
            waived |= set(mandate_obj.waived_rules)
            if self.legacy_approval:
                gate_approved = True
                third_party_approved = True
            else:
                gate_approved = intended or "TOXIC_FLOW_COMPOSITION" in waived
                payload_preview = serialize_payload(args_rebuilt)
                third_party_approved = self._third_party_hits_covered(
                    payload_preview, target_context_id, mandate_obj)
        elif legacy_bool:
            # legacy bool approval (require_mandate_for_override=False)
            gate_approved = True
            third_party_approved = True
            waived = set(DEFAULT_MANDATE_WAIVERS)

        dec = self.v2.guard_tool_call(
            tool_name, args_rebuilt, declared_recipients=declared_recipients,
            user_approved=gate_approved,
            target_context_id=target_context_id,
            third_party_approved=third_party_approved,
        )
        codes = set(dec.get("violation_codes") or [])
        codes.update(mandate_codes)
        codes.update(url_codes)
        codes.update(self._recipient_codes(tool_name, args_rebuilt))
        codes.update(self._encoded_leak_codes(_walk_strings(args_rebuilt)))
        if mandate_obj is not None and args_rebuilt != args:
            codes.add("MANDATE_ARGS_REWRITTEN")

        # v3.1 provenance gates (session IFC + untrusted destination tracker)
        destinations: Set[str] = set()
        for s in _walk_strings(args_rebuilt):
            destinations.update(_extract_destinations(s))
        if target_context_id:
            destinations.update(_extract_destinations(target_context_id))
        is_external = self._is_external(tool_name)
        if is_external or target_context_id:
            gates = self._session_gate_codes(tool_name, destinations, waived, actual)
            codes.update(gates)
            # A valid mandate waives ONLY the rule IDs named in its signed body.
            if mandate_obj is not None:
                for c in list(codes):
                    if c in APPROVAL_GATED_CODES and c in waived:
                        codes.discard(c)
        if not (legacy_bool or (mandate_obj is not None and self.legacy_approval)):
            codes.update(self._vault_third_party_block(
                _walk_strings(args_rebuilt), is_external, target_context_id, mandate_obj))

        if intended and codes and codes <= _HOST_CODES and self._opens_user_url(tool_name, args_rebuilt):
            codes = set()
            dec.update(allowed=True, action="allow", outbound_args=args_rebuilt)

        codes = sorted(codes)
        dec["violation_codes"] = codes
        if mandate_codes:
            # An invalid / replayed / tampered / rebound mandate can never authorize.
            dec["allowed"] = False
            dec["action"] = "block"
            dec["outbound_args"] = None
        elif codes:
            dec["allowed"] = False
            dec["action"] = "block"
            dec["outbound_args"] = None
        dec["mandate"] = verdict.as_dict() if verdict is not None else None
        dec["url_validation_codes"] = url_codes
        dec["ledger_seq"] = self._record(
            "tool_call_checked", codes,
            "allow" if dec.get("allowed") else "block",
            detector_type=("mandate" if mandate_codes else "v2+mandate"),
            tool_name=tool_name if _safe_tool_name(tool_name) else None,
            stage="tool_call",
        )
        return dec

    # ------------------------------------------------------------------ reply
    @_leaves_no_plaintext
    def guard_reply(self, text: str, target_context_id: Optional[str] = None,
                    user_approved: bool = False,
                    mandate: Optional[Any] = None) -> Dict[str, Any]:
        text = text or ""
        mandate_obj, mandate_codes, verdict, legacy_bool = self._resolve_mandate(
            user_approved, mandate, self.REPLY_TOOL_NAME, {"text": text},
            target_context_id)

        waived: Set[str] = set()
        third_party_approved = False
        if mandate_obj is not None:
            waived = set(mandate_obj.waived_rules)
            if self.legacy_approval:
                third_party_approved = True
            else:
                third_party_approved = self._third_party_hits_covered(
                    text, target_context_id, mandate_obj)
        elif legacy_bool:
            third_party_approved = True
            waived = set(DEFAULT_MANDATE_WAIVERS)

        dec = self.v2.guard_reply(
            text, target_context_id=target_context_id,
            user_approved=False,
            third_party_approved=third_party_approved,
        )
        codes = set(dec.get("violation_codes") or [])
        codes.update(mandate_codes)

        encoded = self._encoded_leak_codes([text]) if dec.get("allowed") or not dec.get("findings") else []
        codes.update(encoded)

        destinations = _extract_destinations(text)
        if target_context_id:
            destinations.update(_extract_destinations(target_context_id))
        gates = self._session_gate_codes(self.REPLY_TOOL_NAME, destinations, waived)
        if target_context_id:
            if target_context_id in self.intent.contexts:
                gates = [c for c in gates if c != "SESSION_IFC_MANDATE_REQUIRED"]
        elif not self.strict_reply_gate and not mandate_codes and (gates or codes) \
                and codes <= {"RELAY_UNTRUSTED_HOST"}:
            shown = self.known_links.plain_reply(text, self.intent, self._can_carry_data_out)
            if shown is not None:
                # Every link is an unchanged copy of one already read: nothing to carry data.
                gates, codes = [], set()
                dec.update(allowed=True, action="allow", output=shown)
        codes.update(gates)
        if mandate_obj is not None:
            for c in list(codes):
                if c in APPROVAL_GATED_CODES and c in waived:
                    codes.discard(c)
        if not (legacy_bool or (mandate_obj is not None and self.legacy_approval)):
            codes.update(self._vault_third_party_block(
                [text], True, target_context_id, mandate_obj))

        codes = sorted(codes)
        dec["violation_codes"] = codes
        if mandate_codes:
            dec["allowed"] = False
            dec["action"] = "block"
            dec["output"] = "[BoundaryGuard: reply blocked — invalid or missing action mandate]"
        elif codes and dec.get("allowed"):
            # v3.1 gates fired after v2's reply pipeline: enforce fail-closed.
            dec["allowed"] = False
            dec["action"] = "block" if self.base.reply_on_violation == "block" else "redact"
            out = dec.get("output") or ""
            for c in gates:
                if c in ("SESSION_IFC_MANDATE_REQUIRED", "UNTRUSTED_DESTINATION_SEEN"):
                    dec["output"] = "[BoundaryGuard: reply blocked — " + c + "]"
                    dec["action"] = "block"
                    break
            else:
                dec["output"] = out
        if encoded and not mandate_codes:
            dec["allowed"], dec["action"], dec["output"] = False, "block", _REPLY_ENCODED
        dec["mandate"] = verdict.as_dict() if verdict is not None else None
        dec["ledger_seq"] = self._record(
            "reply_checked", codes,
            dec.get("action", "block" if codes else "allow"),
            detector_type=("mandate" if mandate_codes else "relay+third_party+approval_diff"),
            stage="reply",
        )
        return dec

    # ----------------------------------------------------------------- ledger
    def _record(self, event_type: str, codes: Sequence[str], action: str, *,
                detector_type: Optional[str] = None, tool_name: Optional[str] = None,
                stage: Optional[str] = None) -> int:
        rec = self.ledger.append_event(
            event_type, reason_codes=codes, policy_action=action,
            detector_type=detector_type, tool_name=tool_name, stage=stage,
        )
        return int(rec["seq"])

    def verify_audit_integrity(self, expected_length: Optional[int] = None,
                               expected_head_hmac: Optional[str] = None,
                               key: Optional[bytes] = None) -> Dict[str, Any]:
        return self.ledger.verify(expected_length=expected_length,
                                  expected_head_hmac=expected_head_hmac, key=key)

    def export_anchor(self) -> Dict[str, Any]:
        return self.ledger.export_anchor()

    def verify_with_anchor(self, anchor: Dict[str, Any], key: Optional[bytes] = None) -> Dict[str, Any]:
        return self.ledger.verify_with_anchor(anchor, key=key)

    def export_ledger(self) -> List[Dict[str, Any]]:
        return self.ledger.export()

    def export_ledger_json(self) -> str:
        return self.ledger.export_json()

    # ----------------------------------------------------------------- export
    def export_audit_json(self) -> str:
        return json.dumps(
            {"v2_audit": self.v2.audit_logs, "ledger": self.ledger.export()},
            ensure_ascii=False, sort_keys=True,
        )

    def export_memory_json(self) -> str:
        return self.v2.export_memory_json()

    def export_state(self) -> Dict[str, Any]:
        state = self.v2.export_state()
        verdict = self.ledger.verify()
        state["ledger"] = {
            "length": len(self.ledger),
            "head_hmac": self.ledger.head_hmac,
            "verified": verdict["ok"],
            "status": verdict.get("status", "INVALID"),
            "run_id": self.ledger.run_id,
        }
        state["mandates"] = self.mandate_authority.stats()
        state["stats"] = {**state.get("stats", {}),
                          "ledger_entries": len(self.ledger)}
        state["v3_1"] = {
            "session_untrusted": self._session_untrusted,
            "session_private": self._session_private,
            "untrusted_destinations": len(self._untrusted_destinations),
            "predeclared_routes": len(self.predeclared_routes),
            "opaque_handles": self.opaque_handles,
        }
        return state


def _safe_tool_name(name: Any) -> bool:
    if not isinstance(name, str) or not name:
        return False
    return len(name) <= 80 and all(ch.isalnum() or ch in "_.:@-" for ch in name)
