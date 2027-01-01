"""BoundaryGuard v3 — HMAC audit ledger, single-use action mandates, 150-pair
external-taxonomy benchmark, seeded 20,000-case fuzzing and an offline-safe
real-LLM adapter over the MCP JSON-RPC proxy.

Public surface
--------------
``BoundaryGuardV3``        facade wrapping an unmodified ``BoundaryGuardV2``
``HMACHashChainLedger``    tamper-evident HMAC-SHA256 hash-chain audit ledger
``MandateAuthority``       issues/validates single-use ``ActionMandate`` tokens
``ActionMandate``          signed, args-bound, context-bound, TTL-scoped token
``canonical_args_sha256``  sorted / NFC / strict-type argument digest
"""

from .crypto_ledger import (
    ALL_MANDATE_CODES,
    GENESIS_HASH,
    MANDATE_ARGS_TAMPERED,
    MANDATE_CONTEXT_MISMATCH,
    MANDATE_EXPIRED,
    MANDATE_FORGED_SIGNATURE,
    MANDATE_MALFORMED,
    MANDATE_REPLAYED,
    MANDATE_REQUIRED,
    MANDATE_TOOL_MISMATCH,
    ActionMandate,
    HMACHashChainLedger,
    MandateAuthority,
    MandateVerdict,
    canonical_args_json,
    canonical_args_sha256,
    canonical_json,
    sanitize_ledger_event,
)
from .guard_v3 import BoundaryGuardV3

__all__ = [
    "BoundaryGuardV3",
    "HMACHashChainLedger", "GENESIS_HASH", "sanitize_ledger_event", "canonical_json",
    "MandateAuthority", "ActionMandate", "MandateVerdict",
    "canonical_args_sha256", "canonical_args_json",
    "MANDATE_FORGED_SIGNATURE", "MANDATE_EXPIRED", "MANDATE_REPLAYED",
    "MANDATE_TOOL_MISMATCH", "MANDATE_ARGS_TAMPERED", "MANDATE_CONTEXT_MISMATCH",
    "MANDATE_MALFORMED", "MANDATE_REQUIRED", "ALL_MANDATE_CODES",
]

__version__ = "3.0.0"
