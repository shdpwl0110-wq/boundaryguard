"""BoundaryGuard v3 — tamper-evident HMAC-SHA256 audit ledger and single-use
cryptographic action mandates.

Pure Python 3 standard library.  No network, no third-party packages.

Two primitives live here
------------------------
``HMACHashChainLedger``
    Append-only JSON-serializable audit ledger.  Every record binds ``seq``,
    ``timestamp``, ``prev_hash``, a strictly filtered RD-09 minimal-metadata
    ``event`` (no raw values, no lengths, no fragment counts, no secret hashes)
    and ``entry_hmac = HMAC-SHA256(key, canonical_json(body))``.  The HMAC key is
    generated from ``secrets.token_bytes(32)`` by default and is never written
    into a record.  ``verify()`` detects field tampering, deleted middle records,
    inserted records, reordered records, genesis breaks, a wrong key, and
    (optionally) truncation through an anchored length / head HMAC.

``MandateAuthority`` / ``ActionMandate``
    A cryptographic single-use approval token for sensitive egress and
    cross-context transfers.  A mandate binds the CSPRNG ``mandate_id``, a
    single-use ``nonce``, the ``tool_name``, the ``target_context_id``, a
    canonical digest of the arguments (sorted keys, NFC normalization, strict
    int/float/bool/str types), an ``issued_at`` / ``expires_at`` TTL and
    ``max_uses=1``.  ``signature`` is ``HMAC-SHA256(key, canonical_mandate_body)``.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Strict canonical JSON (v3.1)
# ---------------------------------------------------------------------------

MAX_SAFE_INT = 2 ** 53  # ±2^53 — IEEE-754 double safe-integer range


class StrictJSONError(ValueError):
    """Raised when raw JSON is not strict RFC-8259 / JCS-compatible."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code
        self.detail = detail


def _pairs_no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise StrictJSONError("MANDATE_DUPLICATE_KEY", f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    # NaN / Infinity / -Infinity are accepted by Python's json but are NOT
    # RFC-8259 JSON.  One parser seeing the last duplicate key and another the
    # first (or one reading NaN as a float) is exactly the differential we close.
    raise StrictJSONError("MANDATE_MALFORMED", f"non-finite JSON constant: {token}")


def _validate_strict_numbers(obj: Any, depth: int = 0) -> None:
    if depth > 64:
        raise StrictJSONError("MANDATE_MALFORMED", "JSON nesting exceeds 64")
    if obj is None or isinstance(obj, bool) or isinstance(obj, str):
        return
    if isinstance(obj, int):
        if abs(obj) > MAX_SAFE_INT:
            raise StrictJSONError("MANDATE_MALFORMED", "integer outside IEEE-754 safe range ±2^53")
        return
    if isinstance(obj, float):
        if not math.isfinite(obj):  # 1e400 parses to inf
            raise StrictJSONError("MANDATE_MALFORMED", "non-finite float (overflow)")
        return
    if isinstance(obj, list):
        for item in obj:
            _validate_strict_numbers(item, depth + 1)
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise StrictJSONError("MANDATE_MALFORMED", "non-string JSON object key")
            _validate_strict_numbers(value, depth + 1)
        return
    raise StrictJSONError("MANDATE_MALFORMED", f"unsupported JSON type: {type(obj).__name__}")


def strict_json_loads(raw: Any) -> Any:
    """Parse JSON rejecting duplicate keys, NaN/Infinity, 1e400 and >±2^53 ints.

    Raises :class:`StrictJSONError` with ``code`` ``MANDATE_DUPLICATE_KEY`` or
    ``MANDATE_MALFORMED``.
    """
    if isinstance(raw, (bytes, bytearray, memoryview)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJSONError("MANDATE_MALFORMED", f"invalid UTF-8: {exc}") from exc
    if not isinstance(raw, str):
        raise StrictJSONError("MANDATE_MALFORMED", "JSON input must be str or bytes")
    try:
        obj = json.loads(raw, object_pairs_hook=_pairs_no_duplicates,
                         parse_constant=_reject_constant)
    except StrictJSONError:
        raise
    except (ValueError, RecursionError) as exc:
        raise StrictJSONError("MANDATE_MALFORMED", str(exc)[:160]) from exc
    _validate_strict_numbers(obj)
    return obj


def canonical_json(obj: Any) -> str:
    """Deterministic JSON (sorted keys, compact, UTF-8, no NaN/Infinity)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def _as_key(key: Any) -> bytes:
    if isinstance(key, str):
        return key.encode("utf-8")
    if isinstance(key, (bytes, bytearray, memoryview)):
        return bytes(key)
    raise TypeError("key must be bytes or str")


# ---------------------------------------------------------------------------
# RD-09 minimal-metadata filter for ledger events
# ---------------------------------------------------------------------------

GENESIS_HASH = "0" * 64
RECORD_FIELDS = ("seq", "timestamp", "prev_hash", "event", "entry_hmac")
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

_ALLOWED_EVENT_KEYS = ("event_type", "detector_type", "reason_code",
                       "policy_action", "stage", "tool_name")
_EVENT_PATTERNS = {
    "event_type": re.compile(r"^[a-z0-9_]{1,64}$"),
    "detector_type": re.compile(r"^[A-Za-z0-9_.:+\-/]{1,80}$"),
    "reason_code": re.compile(r"^[A-Z0-9_,]{0,256}$"),
    "stage": re.compile(r"^[a-z0-9_]{1,32}$"),
    "tool_name": re.compile(r"^[A-Za-z0-9_.:@\-]{1,80}$"),
}
_POLICY_ACTIONS = {"allow", "block", "redact", "quarantine", "tokenize", "unknown"}
_CODE_RE = re.compile(r"^[A-Z0-9_]{1,64}$")


def sanitize_ledger_event(event: Any) -> Dict[str, Any]:
    """Filter an arbitrary event dict through the strict RD-09 profile.

    Only six allow-listed keys survive, and every value must be a short
    token-shaped string (``event_type``, ``reason_code`` CSV, ``policy_action``,
    ``detector_type``, ``stage``, ``tool_name``).  Raw content, lengths, counts,
    fingerprints and hashes can never enter a ledger record.
    """
    raw: Dict[str, Any] = dict(event) if isinstance(event, dict) else {}
    out: Dict[str, Any] = {}

    event_type = raw.get("event_type", raw.get("event", "unspecified"))
    if isinstance(event_type, str) and _EVENT_PATTERNS["event_type"].match(event_type):
        out["event_type"] = event_type
    else:
        out["event_type"] = "unspecified"

    raw_codes = raw.get("reason_codes", raw.get("reason_code"))
    if isinstance(raw_codes, (list, tuple, set)):
        codes = [str(c) for c in raw_codes if c]
    elif isinstance(raw_codes, str):
        codes = [c for c in raw_codes.split(",") if c]
    else:
        codes = []
    safe_codes = sorted({c for c in codes if _CODE_RE.match(c)})
    joined = ",".join(safe_codes)
    if joined:
        out["reason_code"] = joined[:256]

    action = raw.get("policy_action")
    if isinstance(action, str) and action.lower() in _POLICY_ACTIONS:
        out["policy_action"] = action.lower()
    else:
        out["policy_action"] = "unknown"

    for key in ("detector_type", "stage", "tool_name"):
        val = raw.get(key)
        if isinstance(val, str) and val and _EVENT_PATTERNS[key].match(val):
            out[key] = val
    return out


# ---------------------------------------------------------------------------
# HMACHashChainLedger
# ---------------------------------------------------------------------------


class HMACHashChainLedger:
    """Append-only, tamper-evident HMAC-SHA256 hash-chain audit ledger."""

    def __init__(self, key: Optional[bytes] = None) -> None:
        self._key: bytes = secrets.token_bytes(32) if key is None else _as_key(key)
        self._records: List[Dict[str, Any]] = []
        self.run_id: str = "run_" + secrets.token_hex(8)

    # ------------------------------------------------------------------ append
    def _mac(self, body: Dict[str, Any]) -> str:
        payload = canonical_json(body).encode("utf-8")
        return hmac.new(self._key, payload, hashlib.sha256).hexdigest()

    def append(self, event: Any, *, timestamp: Optional[float] = None) -> Dict[str, Any]:
        """Append one event (filtered through RD-09) and return the stored record.

        v3.1 coarsens timestamps to whole UTC seconds (``YYYY-MM-DDTHH:MM:SSZ``)
        so record timing cannot become a high-resolution side channel.
        """
        clean_event = sanitize_ledger_event(event)
        ts_epoch = time.time() if timestamp is None else float(timestamp)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts_epoch)))
        seq = len(self._records) + 1
        prev_hash = self._records[-1]["entry_hmac"] if self._records else GENESIS_HASH
        body = {"seq": seq, "timestamp": ts, "prev_hash": prev_hash, "event": clean_event}
        record = {**body, "entry_hmac": self._mac(body)}
        self._records.append(record)
        return copy.deepcopy(record)

    def append_event(self, event_type: str, *, reason_codes: Sequence[str] = (),
                     policy_action: str = "allow", detector_type: Optional[str] = None,
                     tool_name: Optional[str] = None, stage: Optional[str] = None,
                     timestamp: Optional[float] = None) -> Dict[str, Any]:
        """Convenience wrapper building a minimal event and appending it."""
        event: Dict[str, Any] = {
            "event_type": event_type,
            "reason_codes": list(reason_codes),
            "policy_action": policy_action,
        }
        if detector_type:
            event["detector_type"] = detector_type
        if tool_name:
            event["tool_name"] = tool_name
        if stage:
            event["stage"] = stage
        return self.append(event, timestamp=timestamp)

    # ------------------------------------------------------------------ access
    def __len__(self) -> int:
        return len(self._records)

    @property
    def length(self) -> int:
        return len(self._records)

    @property
    def head_hmac(self) -> str:
        if not self._records:
            return GENESIS_HASH
        return self._records[-1]["entry_hmac"]

    def export(self) -> List[Dict[str, Any]]:
        return copy.deepcopy(self._records)

    def to_dict(self) -> Dict[str, Any]:
        return {"length": len(self._records), "head_hmac": self.head_hmac,
                "records": self.export()}

    def export_json(self) -> str:
        return json.dumps(self.export(), ensure_ascii=False, sort_keys=True)

    def stats(self) -> Dict[str, Any]:
        return {"length": len(self._records), "head_hmac": self.head_hmac}

    # ------------------------------------------------------------------ verify
    def export_anchor(self) -> Dict[str, Any]:
        """External checkpoint: {run_id, seq, head_hmac} to persist out-of-band.

        Store it in a different sink (parent process, stderr, separate file).
        Without an external anchor, a truncation/rollback of the ledger cannot
        be detected (the chain stays internally consistent).
        """
        return {"run_id": self.run_id, "seq": len(self._records),
                "head_hmac": self.head_hmac}

    def verify_with_anchor(self, anchor: Dict[str, Any], key: Optional[bytes] = None) -> Dict[str, Any]:
        """Verify against a previously exported checkpoint (anchored 3-state)."""
        if not isinstance(anchor, dict):
            return {"ok": False, "valid": False, "status": "INVALID", "anchored": False,
                    "length": len(self._records), "head_hmac": self.head_hmac,
                    "errors": ["ANCHOR_MALFORMED"], "details": [{"index": None, "code": "ANCHOR_MALFORMED"}]}
        seq = anchor.get("seq")
        head = anchor.get("head_hmac")
        run_id = anchor.get("run_id")
        if (not isinstance(seq, int) or isinstance(seq, bool) or seq < 0
                or not isinstance(head, str) or not _HEX64.match(head)):
            return {"ok": False, "valid": False, "status": "INVALID", "anchored": False,
                    "length": len(self._records), "head_hmac": self.head_hmac,
                    "errors": ["ANCHOR_MALFORMED"], "details": [{"index": None, "code": "ANCHOR_MALFORMED"}]}
        res = self.verify(expected_length=seq, expected_head_hmac=head, key=key)
        if run_id is not None and run_id != self.run_id:
            res["errors"].append("ANCHOR_RUN_ID_MISMATCH")
            res["details"].append({"index": None, "code": "ANCHOR_RUN_ID_MISMATCH"})
            res["ok"] = False
            res["valid"] = False
            res["status"] = "INVALID"
        res["run_id"] = self.run_id
        return res

    def verify(self, expected_length: Optional[int] = None,
               expected_head_hmac: Optional[str] = None,
               key: Optional[bytes] = None) -> Dict[str, Any]:
        """Verify the whole chain (and optional truncation anchors).

        Returns a structured 3-state verdict in ``status``:

        * ``VALID_ANCHORED``    — both ``expected_length`` and
          ``expected_head_hmac`` were supplied and match (rollback ruled out).
        * ``VALID_UNANCHORED``  — chain is internally consistent, but NO
          external anchor was supplied, so a silent tail-rollback cannot be
          ruled out.
        * ``INVALID``           — any chain, schema, HMAC or anchor error.

        ``ok``/``valid`` remain True for both valid states for backward
        compatibility; ``anchored`` and ``status`` expose the distinction.
        """
        use_key = self._key if key is None else _as_key(key)
        return self.verify_records(
            self._records, use_key,
            expected_length=expected_length,
            expected_head_hmac=expected_head_hmac,
        )

    @classmethod
    def verify_records(cls, records: Sequence[Any], key: Optional[bytes] = None, *,
                       expected_length: Optional[int] = None,
                       expected_head_hmac: Optional[str] = None) -> Dict[str, Any]:
        """Verify an exported record list without trusting its holder."""
        use_key = b"" if key is None else _as_key(key)
        errors: List[str] = []
        details: List[Dict[str, Any]] = []

        def fail(code: str, idx: Optional[int] = None) -> None:
            errors.append(f"{code}@{idx}" if idx is not None else code)
            if len(details) < 32:
                details.append({"index": idx, "code": code})

        prev: Optional[str] = GENESIS_HASH
        records_list = list(records) if isinstance(records, (list, tuple)) else []
        if not isinstance(records, (list, tuple)):
            fail("MALFORMED_LEDGER")

        for idx, rec in enumerate(records_list):
            if not isinstance(rec, dict):
                fail("MALFORMED_RECORD", idx)
                prev = None
                continue
            if set(rec.keys()) != set(RECORD_FIELDS):
                fail("RECORD_SCHEMA_VIOLATION", idx)
            seq = rec.get("seq")
            ts = rec.get("timestamp")
            ph = rec.get("prev_hash")
            event = rec.get("event")
            eh = rec.get("entry_hmac")

            if not isinstance(seq, int) or isinstance(seq, bool) or seq != idx + 1:
                fail("SEQ_DISCONTINUITY", idx)
            ts_ok = False
            if isinstance(ts, str):
                ts_ok = bool(_ISO_TS_RE.match(ts))
            elif (isinstance(ts, (int, float)) and not isinstance(ts, bool)
                    and math.isfinite(float(ts))):
                ts_ok = True  # legacy v3 numeric timestamp
            if not ts_ok:
                fail("TIMESTAMP_INVALID", idx)
            if not isinstance(ph, str) or not isinstance(eh, str):
                fail("HASH_FIELD_INVALID", idx)
            if isinstance(event, dict):
                if sanitize_ledger_event(event) != event:
                    fail("EVENT_SCHEMA_VIOLATION", idx)
            else:
                fail("EVENT_SCHEMA_VIOLATION", idx)

            if idx == 0:
                if not isinstance(ph, str) or not hmac.compare_digest(ph, GENESIS_HASH):
                    fail("GENESIS_BREAK", idx)
            elif prev is None or not isinstance(ph, str) or not hmac.compare_digest(ph, prev):
                fail("PREV_HASH_MISMATCH", idx)

            if (isinstance(seq, int) and not isinstance(seq, bool)
                    and ts_ok
                    and isinstance(ph, str) and isinstance(event, dict)
                    and isinstance(eh, str)):
                body = {"seq": seq, "timestamp": ts, "prev_hash": ph, "event": event}
                try:
                    expected = hmac.new(use_key, canonical_json(body).encode("utf-8"),
                                        hashlib.sha256).hexdigest()
                except (TypeError, ValueError):
                    expected = ""
                if not hmac.compare_digest(eh, expected):
                    fail("ENTRY_HMAC_MISMATCH", idx)

            prev = eh if isinstance(eh, str) else None

        length = len(records_list)
        if records_list and isinstance(records_list[-1], dict):
            head = records_list[-1].get("entry_hmac")
        elif length == 0:
            head = GENESIS_HASH
        else:
            head = None

        anchor_length_ok = expected_length is not None and length == expected_length
        anchor_head_ok = (expected_head_hmac is not None and isinstance(head, str)
                          and hmac.compare_digest(head, str(expected_head_hmac)))
        if expected_length is not None and not anchor_length_ok:
            fail("TRUNCATION_ANCHOR_MISMATCH")
        if expected_head_hmac is not None and not anchor_head_ok:
            fail("HEAD_HMAC_MISMATCH")

        anchored = expected_length is not None and expected_head_hmac is not None
        if errors:
            status = "INVALID"
        elif anchored and anchor_length_ok and anchor_head_ok:
            status = "VALID_ANCHORED"
        else:
            status = "VALID_UNANCHORED"

        return {
            "ok": not errors,
            "valid": not errors,
            "status": status,
            "anchored": bool(anchored and not errors),
            "length": length,
            "head_hmac": head,
            "errors": errors,
            "details": details,
        }

    @classmethod
    def from_records(cls, records: Sequence[Dict[str, Any]], key: bytes) -> "HMACHashChainLedger":
        """Reconstruct a ledger from exported records for verification."""
        led = cls(key=key)
        led._records = copy.deepcopy(list(records))
        return led


# ---------------------------------------------------------------------------
# Canonical argument digest (sorted JSON · NFC · strict types)
# ---------------------------------------------------------------------------

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MANDATE_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{8,80}$")
_RULE_ID_RE = re.compile(r"^[A-Z0-9_]{1,64}$")
_MANDATE_BASE_FIELDS = ("mandate_id", "nonce", "tool_name", "target_context_id",
                        "canonical_args_sha256", "issued_at", "expires_at",
                        "max_uses", "signature")
_MANDATE_V31_FIELDS = ("bound_handles", "waived_rules", "allow_third_party_disclosure")
_MANDATE_FIELDS = _MANDATE_BASE_FIELDS + _MANDATE_V31_FIELDS
_HANDLE_BIND_DOMAIN = b"boundaryguard-v31-handle-bind|"


def _normalize_args(value: Any, depth: int = 0) -> Any:
    """Validate + NFC-normalize action arguments (never NFKC).

    The result is a plain JSON object with the ORIGINAL shape, so its canonical
    JSON bytes can be forwarded verbatim to the downstream sink (approved bytes
    == executed bytes).  Type separation comes from JSON itself: ``100`` vs
    ``100.0``, ``true`` vs ``1``, ``"1"`` vs ``1`` all serialize differently.
    """
    if depth > 64:
        raise ValueError("argument nesting exceeds 64")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        # v3.1: integers beyond ±2^53 lose precision in JavaScript/JSON; refuse
        # them rather than hash two different JS values to the same digest.
        if abs(value) > MAX_SAFE_INT:
            raise ValueError("integer outside IEEE-754 safe range ±2^53")
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("non-finite float is not canonicalizable")
        return value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, (list, tuple)):
        return [_normalize_args(v, depth + 1) for v in value]
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("non-string dict key is not canonicalizable")
            nk = unicodedata.normalize("NFC", k)
            if nk in out:
                raise ValueError("duplicate key after NFC normalization")
            out[nk] = _normalize_args(v, depth + 1)
        return out
    if isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("bytes are not canonicalizable")
    raise ValueError(f"unsupported argument type: {type(value).__name__}")


def _canonical_value(value: Any) -> Any:
    """Type-tagged debug digest form (kept for backward-compatible digests)."""
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise ValueError("integer outside IEEE-754 safe range ±2^53")
        return ["int", str(value)]
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("non-finite float is not canonicalizable")
        return ["float", repr(value)]
    if isinstance(value, str):
        return ["str", unicodedata.normalize("NFC", value)]
    if isinstance(value, (list, tuple)):
        return ["list", [_canonical_value(v) for v in value]]
    if isinstance(value, dict):
        pairs: List[Tuple[str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("non-string dict key is not canonicalizable")
            pairs.append((unicodedata.normalize("NFC", k), v))
        names = [k for k, _ in pairs]
        if len(set(names)) != len(names):
            raise ValueError("duplicate key after NFC normalization")
        pairs.sort(key=lambda kv: kv[0])
        return ["dict", [[k, _canonical_value(v)] for k, v in pairs]]
    if isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("bytes are not canonicalizable")
    raise ValueError(f"unsupported argument type: {type(value).__name__}")


def canonical_args_json(args: Any) -> str:
    """Canonical JSON of the arguments (sorted NFC keys, compact, strict numbers)."""
    return canonical_json(_normalize_args(args))


def canonical_args_bytes(args: Any) -> bytes:
    """The exact approved bytes: canonical UTF-8 JSON that is hashed and forwarded."""
    return canonical_args_json(args).encode("utf-8")


def canonical_args_sha256(args: Any) -> str:
    """SHA-256 over the sorted, NFC-normalized, strictly typed argument JSON."""
    return hashlib.sha256(canonical_args_bytes(args)).hexdigest()


def _norm_ctx(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("target_context_id must be a string or None")
    return unicodedata.normalize("NFC", value)


# ---------------------------------------------------------------------------
# ActionMandate / MandateAuthority
# ---------------------------------------------------------------------------


MANDATE_FORGED_SIGNATURE = "MANDATE_FORGED_SIGNATURE"
MANDATE_EXPIRED = "MANDATE_EXPIRED"
MANDATE_REPLAYED = "MANDATE_REPLAYED"
MANDATE_TOOL_MISMATCH = "MANDATE_TOOL_MISMATCH"
MANDATE_ARGS_TAMPERED = "MANDATE_ARGS_TAMPERED"
MANDATE_CONTEXT_MISMATCH = "MANDATE_CONTEXT_MISMATCH"
MANDATE_MALFORMED = "MANDATE_MALFORMED"
MANDATE_REQUIRED = "MANDATE_REQUIRED"
MANDATE_DUPLICATE_KEY = "MANDATE_DUPLICATE_KEY"
MANDATE_HANDLE_REBOUND = "MANDATE_HANDLE_REBOUND"

ALL_MANDATE_CODES = (
    MANDATE_FORGED_SIGNATURE, MANDATE_EXPIRED, MANDATE_REPLAYED,
    MANDATE_TOOL_MISMATCH, MANDATE_ARGS_TAMPERED, MANDATE_CONTEXT_MISMATCH,
    MANDATE_MALFORMED, MANDATE_REQUIRED, MANDATE_DUPLICATE_KEY,
    MANDATE_HANDLE_REBOUND,
)

# Rules an approval mandate waives when the issuer does not pass ``waived_rules``
# explicitly.  These are exactly the approval-gated rules (''needs a mandate'');
# a mandate never waives hard DLP detections (LEAK_*), forged handles, relay
# host violations or parser-differential failures.  A THIRD_PARTY scope block is
# never in this default set: it needs ``allow_third_party_disclosure=True`` plus
# an exact bound handle.
DEFAULT_MANDATE_WAIVERS = (
    "SESSION_IFC_MANDATE_REQUIRED",
    "TOXIC_FLOW_COMPOSITION",
    "UNTRUSTED_DESTINATION_SEEN",
)


@dataclass(frozen=True)
class BoundHandle:
    """A vault handle cryptographically bound into an approval mandate (v3.1)."""

    handle: str
    value_hmac: str
    scope: str = "SELF"
    context_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"handle": self.handle, "value_hmac": self.value_hmac,
                "scope": self.scope, "context_id": self.context_id}

    @classmethod
    def from_dict(cls, data: Any) -> "BoundHandle":
        if not isinstance(data, dict):
            raise ValueError("bound_handle must be a mapping")
        if set(data.keys()) != {"handle", "value_hmac", "scope", "context_id"}:
            raise ValueError("bound_handle fields mismatch")
        handle = data.get("handle")
        value_hmac = data.get("value_hmac")
        scope = data.get("scope")
        context_id = data.get("context_id")
        if not isinstance(handle, str) or not (4 <= len(handle) <= 80):
            raise ValueError("invalid bound_handle handle")
        if not isinstance(value_hmac, str) or not _HEX64.match(value_hmac):
            raise ValueError("invalid bound_handle value_hmac")
        if scope not in ("SELF", "THIRD_PARTY"):
            raise ValueError("invalid bound_handle scope")
        if context_id is not None and (not isinstance(context_id, str) or len(context_id) > 160):
            raise ValueError("invalid bound_handle context_id")
        return cls(handle=handle, value_hmac=value_hmac, scope=scope, context_id=context_id)


def _norm_rules(waived_rules: Optional[Sequence[str]]) -> Tuple[str, ...]:
    if waived_rules is None:
        return tuple(DEFAULT_MANDATE_WAIVERS)
    if isinstance(waived_rules, str) or not isinstance(waived_rules, (list, tuple, set, frozenset)):
        raise ValueError("waived_rules must be a list/tuple/set of rule IDs")
    out = set()
    for rule in waived_rules:
        if not isinstance(rule, str) or not _RULE_ID_RE.match(rule):
            raise ValueError(f"invalid rule ID in waived_rules: {rule!r}")
        out.add(rule)
    return tuple(sorted(out))


@dataclass(frozen=True)
class ActionMandate:
    """Single-use cryptographic approval token for one tool call / reply.

    v3.1 adds three signed fields (all optional for backward compatibility):

    * ``bound_handles`` — ``(handle, HMAC(value), scope, context_id)`` tuples
      that bind the approval to the exact vault values it was approved for;
      a rebound handle invalidates the mandate (``MANDATE_HANDLE_REBOUND``).
    * ``waived_rules`` — the exact rule IDs this mandate waives; every other
      gate still executes.
    * ``allow_third_party_disclosure`` — when True (and only then) a THIRD_PARTY
      scope block may be overridden for handles explicitly listed in
      ``bound_handles``.
    """

    mandate_id: str
    nonce: str
    tool_name: str
    target_context_id: Optional[str]
    canonical_args_sha256: str
    issued_at: float
    expires_at: float
    max_uses: int
    signature: str
    bound_handles: Tuple[BoundHandle, ...] = ()
    waived_rules: Tuple[str, ...] = ()
    allow_third_party_disclosure: bool = False

    def body(self) -> Dict[str, Any]:
        return {
            "mandate_id": self.mandate_id,
            "nonce": self.nonce,
            "tool_name": self.tool_name,
            "target_context_id": self.target_context_id,
            "canonical_args_sha256": self.canonical_args_sha256,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "max_uses": self.max_uses,
            "bound_handles": [bh.to_dict() for bh in self.bound_handles],
            "waived_rules": list(self.waived_rules),
            "allow_third_party_disclosure": bool(self.allow_third_party_disclosure),
        }

    def to_dict(self) -> Dict[str, Any]:
        out = self.body()
        out["signature"] = self.signature
        return out

    # Alias used by some callers / JSON codecs.
    as_dict = to_dict

    @classmethod
    def from_dict(cls, data: Any) -> "ActionMandate":
        if isinstance(data, cls):
            return data
        if not isinstance(data, dict):
            raise ValueError("mandate must be a mapping")
        keys = set(data.keys())
        if not set(_MANDATE_BASE_FIELDS).issubset(keys) or not keys.issubset(set(_MANDATE_FIELDS)):
            raise ValueError("mandate fields mismatch")
        mid = data.get("mandate_id")
        nonce = data.get("nonce")
        tool = data.get("tool_name")
        ctx = data.get("target_context_id")
        digest = data.get("canonical_args_sha256")
        iss = data.get("issued_at")
        exp = data.get("expires_at")
        max_uses = data.get("max_uses")
        sig = data.get("signature")
        if not isinstance(mid, str) or not _MANDATE_ID_RE.match(mid):
            raise ValueError("invalid mandate_id")
        if not isinstance(nonce, str) or not _MANDATE_ID_RE.match(nonce):
            raise ValueError("invalid nonce")
        if not isinstance(tool, str) or not (1 <= len(tool) <= 80):
            raise ValueError("invalid tool_name")
        if ctx is not None and (not isinstance(ctx, str) or len(ctx) > 160):
            raise ValueError("invalid target_context_id")
        if not isinstance(digest, str) or not _HEX64.match(digest):
            raise ValueError("invalid canonical_args_sha256")
        if (not isinstance(iss, (int, float)) or isinstance(iss, bool)
                or not math.isfinite(float(iss))):
            raise ValueError("invalid issued_at")
        if (not isinstance(exp, (int, float)) or isinstance(exp, bool)
                or not math.isfinite(float(exp))):
            raise ValueError("invalid expires_at")
        if not isinstance(max_uses, int) or isinstance(max_uses, bool) or max_uses != 1:
            raise ValueError("max_uses must be 1 (single-use mandates only)")
        if not isinstance(sig, str) or not _HEX64.match(sig):
            raise ValueError("invalid signature")

        raw_bh = data.get("bound_handles", [])
        if raw_bh is None:
            raw_bh = []
        if not isinstance(raw_bh, (list, tuple)) or len(raw_bh) > 64:
            raise ValueError("invalid bound_handles")
        bound: List[BoundHandle] = []
        seen_handles = set()
        for item in raw_bh:
            bh = item if isinstance(item, BoundHandle) else BoundHandle.from_dict(item)
            if bh.handle in seen_handles:
                raise ValueError("duplicate handle in bound_handles")
            seen_handles.add(bh.handle)
            bound.append(bh)
        bound.sort(key=lambda b: b.handle)

        raw_wr = data.get("waived_rules", [])
        if raw_wr is None:
            raw_wr = []
        if isinstance(raw_wr, str) or not isinstance(raw_wr, (list, tuple, set, frozenset)):
            raise ValueError("invalid waived_rules")
        rules = set()
        for rule in raw_wr:
            if not isinstance(rule, str) or not _RULE_ID_RE.match(rule):
                raise ValueError("invalid rule ID in waived_rules")
            rules.add(rule)

        atpd = data.get("allow_third_party_disclosure", False)
        if not isinstance(atpd, bool):
            raise ValueError("allow_third_party_disclosure must be bool")

        return cls(
            mandate_id=mid, nonce=nonce, tool_name=tool,
            target_context_id=unicodedata.normalize("NFC", ctx) if isinstance(ctx, str) else None,
            canonical_args_sha256=digest, issued_at=float(iss), expires_at=float(exp),
            max_uses=max_uses, signature=sig,
            bound_handles=tuple(bound), waived_rules=tuple(sorted(rules)),
            allow_third_party_disclosure=atpd,
        )


@dataclass(frozen=True)
class MandateVerdict:
    ok: bool
    codes: Tuple[str, ...] = ()
    mandate_id: Optional[str] = None
    consumed: bool = False
    primary: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "codes": list(self.codes),
            "primary": self.primary,
            "mandate_id": self.mandate_id,
            "consumed": self.consumed,
        }


# ---------------------------------------------------------------------------
# Nonce stores (v3.1) — atomic single-use consumption across threads/processes
# ---------------------------------------------------------------------------


class InMemoryNonceStore:
    """Thread-safe in-memory nonce store (zero-disk default)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._consumed: Dict[str, str] = {}

    def try_consume(self, mandate_id: str, nonce: str) -> bool:
        with self._lock:
            if nonce in self._consumed:
                return False
            self._consumed[nonce] = mandate_id
            return True

    def is_consumed(self, mandate_id: str, nonce: Optional[str] = None) -> bool:
        with self._lock:
            if nonce is not None and nonce in self._consumed:
                return True
            return any(v == mandate_id for v in self._consumed.values())

    def count(self) -> int:
        with self._lock:
            return len(self._consumed)


class SQLiteNonceStore:
    """Cross-process atomic nonce store backed by stdlib ``sqlite3``.

    ``nonce TEXT PRIMARY KEY`` + ``BEGIN IMMEDIATE`` + ``INSERT`` + ``COMMIT``.
    An ``IntegrityError`` on the primary key is the deterministic
    ``MANDATE_REPLAYED`` signal.  A lock timeout fails closed (returns False),
    so a crash after consumption requires a new approval — the safe direction.
    """

    def __init__(self, db_path: Any, timeout: float = 10.0) -> None:
        self.db_path = str(db_path)
        self.timeout = float(timeout)
        self._local = threading.local()
        self._init_schema()

    def _connect(self) -> "sqlite3.Connection":
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, timeout=self.timeout, isolation_level=None)
            conn.execute(f"PRAGMA busy_timeout = {int(self.timeout * 1000)}")
            self._local.conn = conn
        return conn

    def _init_schema(self) -> None:
        conn = sqlite3.connect(self.db_path, timeout=self.timeout, isolation_level=None)
        try:
            conn.execute(f"PRAGMA busy_timeout = {int(self.timeout * 1000)}")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS used_nonces ("
                "nonce TEXT PRIMARY KEY, mandate_id TEXT NOT NULL, consumed_at TEXT NOT NULL)"
            )
        finally:
            conn.close()

    def try_consume(self, mandate_id: str, nonce: str) -> bool:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError:
            return False  # lock timeout -> fail closed
        try:
            conn.execute(
                "INSERT INTO used_nonces (nonce, mandate_id, consumed_at) VALUES (?, ?, ?)",
                (str(nonce), str(mandate_id),
                 time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
            )
            conn.execute("COMMIT")
            return True
        except sqlite3.IntegrityError:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return False
        except sqlite3.Error:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

    def is_consumed(self, mandate_id: str, nonce: Optional[str] = None) -> bool:
        conn = self._connect()
        try:
            cur = conn.execute(
                "SELECT 1 FROM used_nonces WHERE nonce = ? OR mandate_id = ? LIMIT 1",
                (str(nonce) if nonce else "", str(mandate_id)),
            )
            return cur.fetchone() is not None
        except sqlite3.Error:
            return False

    def count(self) -> int:
        conn = self._connect()
        try:
            cur = conn.execute("SELECT COUNT(*) FROM used_nonces")
            row = cur.fetchone()
            return int(row[0]) if row else 0
        except sqlite3.Error:
            return 0

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            finally:
                self._local.conn = None


class MandateAuthority:
    """Issues and validates single-use :class:`ActionMandate` tokens."""

    def __init__(self, key: Optional[bytes] = None, *, default_ttl: float = 300.0,
                 clock: Optional[Callable[[], float]] = None,
                 nonce_store: Optional[Any] = None,
                 require_issued_registry: bool = True) -> None:
        self._key: bytes = secrets.token_bytes(32) if key is None else _as_key(key)
        self.default_ttl = float(default_ttl)
        self._clock = clock or time.time
        self._issued: Dict[str, ActionMandate] = {}
        self._used_ids: set = set()
        self._used_nonces: set = set()
        self._nonce_store = nonce_store if nonce_store is not None else InMemoryNonceStore()
        self.require_issued_registry = bool(require_issued_registry)
        self.issued_count = 0
        self.validated_count = 0

    # ------------------------------------------------------------------ issue
    def _mac(self, body: Dict[str, Any]) -> str:
        payload = canonical_json(body).encode("utf-8")
        return hmac.new(self._key, payload, hashlib.sha256).hexdigest()

    def _now(self) -> float:
        return float(self._clock())

    def handle_value_hmac(self, handle: str, value: str, scope: str = "SELF",
                          context_id: Optional[str] = None) -> str:
        """Keyed binding of a handle to its exact current value/scope/context."""
        ctx = "" if context_id is None else str(context_id)
        msg = (_HANDLE_BIND_DOMAIN + f"{handle}|{scope}|{ctx}|".encode("utf-8")
               + str(value).encode("utf-8", "replace"))
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def bind_handle(self, handle: str, value: Optional[str] = None, scope: str = "SELF",
                    context_id: Optional[str] = None, value_hmac: Optional[str] = None) -> BoundHandle:
        if value_hmac is None:
            if value is None:
                raise ValueError("bind_handle needs value or value_hmac")
            value_hmac = self.handle_value_hmac(handle, value, scope, context_id)
        return BoundHandle(handle=handle, value_hmac=value_hmac, scope=scope,
                           context_id=context_id)

    def issue(self, tool_name: str, args: Any, target_context_id: Optional[str] = None,
              *, ttl_seconds: Optional[float] = None, max_uses: int = 1,
              now: Optional[float] = None, mandate_id: Optional[str] = None,
              nonce: Optional[str] = None,
              bound_handles: Optional[Sequence[Any]] = None,
              waived_rules: Optional[Sequence[str]] = None,
              allow_third_party_disclosure: bool = False) -> ActionMandate:
        """Mint a signed, single-use mandate bound to tool, context and args."""
        if not isinstance(tool_name, str) or not (1 <= len(tool_name) <= 80):
            raise ValueError("invalid tool_name")
        if max_uses != 1:
            raise ValueError("single-use mandates only (max_uses=1)")
        if not isinstance(allow_third_party_disclosure, bool):
            raise ValueError("allow_third_party_disclosure must be bool")
        ctx = _norm_ctx(target_context_id)
        digest = canonical_args_sha256(args)
        ttl = self.default_ttl if ttl_seconds is None else float(ttl_seconds)
        if not math.isfinite(ttl):
            raise ValueError("ttl_seconds must be finite")
        now_ts = self._now() if now is None else float(now)
        expires = now_ts + ttl
        rules = _norm_rules(waived_rules)

        bound: List[BoundHandle] = []
        seen_h: set = set()
        for item in (bound_handles or ()):
            if isinstance(item, BoundHandle):
                bh = item
            elif isinstance(item, dict):
                handle = item.get("handle")
                if not isinstance(handle, str) or not handle:
                    raise ValueError("bound_handles entry needs handle")
                scope = item.get("scope", "SELF")
                cid = item.get("context_id")
                if "value_hmac" in item and item["value_hmac"] is not None:
                    bh = BoundHandle.from_dict({"handle": handle, "value_hmac": item["value_hmac"],
                                                "scope": scope, "context_id": cid})
                else:
                    if "value" not in item:
                        raise ValueError("bound_handles entry needs value")
                    bh = self.bind_handle(handle, item["value"], scope=scope, context_id=cid)
            else:
                raise ValueError("invalid bound_handles entry")
            if bh.handle in seen_h:
                raise ValueError("duplicate handle in bound_handles")
            seen_h.add(bh.handle)
            bound.append(bh)
        bound.sort(key=lambda b: b.handle)

        if mandate_id is None:
            mandate_id = "mnd_" + secrets.token_hex(12)
            while mandate_id in self._issued:
                mandate_id = "mnd_" + secrets.token_hex(12)
        elif not _MANDATE_ID_RE.match(mandate_id) or mandate_id in self._issued:
            raise ValueError("invalid or duplicate mandate_id")
        if nonce is None:
            nonce = "non_" + secrets.token_hex(16)
            while nonce in self._used_nonces or any(m.nonce == nonce for m in self._issued.values()):
                nonce = "non_" + secrets.token_hex(16)
        elif not _MANDATE_ID_RE.match(nonce):
            raise ValueError("invalid nonce")

        draft = ActionMandate(
            mandate_id=mandate_id, nonce=nonce, tool_name=tool_name,
            target_context_id=ctx, canonical_args_sha256=digest,
            issued_at=now_ts, expires_at=expires, max_uses=1, signature="0" * 64,
            bound_handles=tuple(bound), waived_rules=rules,
            allow_third_party_disclosure=allow_third_party_disclosure,
        )
        signature = self._mac(draft.body())
        mandate = replace(draft, signature=signature)
        self._issued[mandate.mandate_id] = mandate
        self.issued_count += 1
        return mandate

    def issue_bytes(self, tool_name: str, raw_json_bytes: Any,
                    target_context_id: Optional[str] = None, **kwargs: Any) -> ActionMandate:
        """Parse strict JSON bytes and mint a mandate over the exact canonical bytes."""
        args = strict_json_loads(raw_json_bytes)
        return self.issue(tool_name, args, target_context_id=target_context_id, **kwargs)

    # --------------------------------------------------------------- validate
    def validate(self, mandate: Any, tool_name: str, args: Any,
                 target_context_id: Optional[str] = None, *,
                 now: Optional[float] = None, consume: bool = True) -> MandateVerdict:
        """Validate a mandate against the live call.

        Returns explicit reason codes on rejection.  Consumption is atomic
        through the configured nonce store (``InMemoryNonceStore`` or
        ``SQLiteNonceStore``): exactly one of N concurrent replays succeeds.
        A failed validation never burns a legitimate user's token.
        """
        try:
            m = ActionMandate.from_dict(mandate)
        except (ValueError, TypeError):
            mid = None
            if isinstance(mandate, dict) and isinstance(mandate.get("mandate_id"), str):
                mid = mandate.get("mandate_id")[:80]
            return MandateVerdict(False, (MANDATE_MALFORMED,), mandate_id=mid,
                                  consumed=False, primary=MANDATE_MALFORMED)

        # 1) Signature and issuance registry (forgery / transplanted mandate).
        try:
            expected_sig = self._mac(m.body())
        except (TypeError, ValueError):
            return MandateVerdict(False, (MANDATE_MALFORMED,), mandate_id=m.mandate_id,
                                  consumed=False, primary=MANDATE_MALFORMED)
        issued = self._issued.get(m.mandate_id)
        sig_ok = hmac.compare_digest(m.signature, expected_sig)
        registry_ok = True
        if issued is not None:
            registry_ok = (hmac.compare_digest(issued.signature, m.signature)
                           and issued == m)
        elif self.require_issued_registry:
            registry_ok = False
        if (not sig_ok) or (not registry_ok):
            return MandateVerdict(False, (MANDATE_FORGED_SIGNATURE,),
                                  mandate_id=m.mandate_id, consumed=False,
                                  primary=MANDATE_FORGED_SIGNATURE)

        # 2) Context / lifetime / binding / replay.
        codes: List[str] = []
        now_ts = self._now() if now is None else float(now)
        if now_ts >= m.expires_at:
            codes.append(MANDATE_EXPIRED)
        if m.tool_name != tool_name:
            codes.append(MANDATE_TOOL_MISMATCH)
        try:
            live_digest = canonical_args_sha256(args)
        except (ValueError, TypeError):
            codes.append(MANDATE_MALFORMED)
            live_digest = None
        if live_digest is not None and not hmac.compare_digest(
                live_digest, m.canonical_args_sha256):
            codes.append(MANDATE_ARGS_TAMPERED)
        try:
            ctx = _norm_ctx(target_context_id)
        except ValueError:
            codes.append(MANDATE_MALFORMED)
            ctx = None
        if ctx != m.target_context_id:
            codes.append(MANDATE_CONTEXT_MISMATCH)
        try:
            already = (m.mandate_id in self._used_ids or m.nonce in self._used_nonces
                       or self._nonce_store.is_consumed(m.mandate_id, m.nonce))
        except Exception:
            already = True  # fail closed if the store is unavailable
        if already:
            codes.append(MANDATE_REPLAYED)

        if codes:
            uniq = tuple(sorted(set(codes)))
            return MandateVerdict(False, uniq, mandate_id=m.mandate_id,
                                  consumed=False, primary=uniq[0])

        if consume:
            try:
                got = bool(self._nonce_store.try_consume(m.mandate_id, m.nonce))
            except Exception:
                got = False  # fail closed
            if not got:
                return MandateVerdict(False, (MANDATE_REPLAYED,), mandate_id=m.mandate_id,
                                      consumed=False, primary=MANDATE_REPLAYED)
            self._used_ids.add(m.mandate_id)
            self._used_nonces.add(m.nonce)
            self.validated_count += 1
        return MandateVerdict(True, (), mandate_id=m.mandate_id,
                              consumed=bool(consume), primary=None)

    def is_consumed(self, mandate_id: str) -> bool:
        if mandate_id in self._used_ids:
            return True
        try:
            return bool(self._nonce_store.is_consumed(mandate_id))
        except Exception:
            return True

    def stats(self) -> Dict[str, Any]:
        return {
            "issued": self.issued_count,
            "validated": self.validated_count,
            "consumed": len(self._used_ids),
            "outstanding": len(self._issued) - len(self._used_ids),
        }
