"""BoundaryGuard v2 — provenance, parser-differential and toxic-flow layers.

Public surface
--------------
``BoundaryGuardV2``      facade over an unmodified v1 ``BoundaryGuard``
``ApprovalDiffer``       human-view vs model-view diff (TAG/Bidi/CSS/comments)
``ToolSchemaPin``        SHA-256 pin of approved MCP tool metadata (TOCTOU)
``RelayScanner``         nested-URL / search-query / deferred-artifact scanner
``DomainPinRegistry``    allowlist ownership + expiry pins (ForcedLeak)
``MemoryGate``           dormant-memory provenance gate (Trojan Hippo / Zombie)
``ThirdPartyBoundary``   subject-scoped third-party isolation (PIPC)
``FlowGraph``            cross-carrier toxic-flow DAG (CrossCraft / GitHub MCP)
``parser_diff`` helpers  RD-01 … RD-10 primitives + sink re-validation
"""

from .approval_diff import ApprovalDiffResult, ApprovalDiffer, ToolSchemaPin, decode_tag_block
from .flow_graph import FlowGraph
from .guard_v2 import BoundaryGuardV2
from .memory_gate import MemoryGate, Provenance, run_dormancy_simulation
from .parser_diff import (
    FragmentStitcher, HandleLedger, inspect_payload_shape, neutralize_handles,
    parse_canonical_url, safe_audit_event_v2, sink_validate,
)
from .relay_scan import DEFAULT_ALLOWED_HOSTS, DomainPinRegistry, RelayScanner
from .third_party import SELF, THIRD_PARTY, ThirdPartyBoundary

__all__ = [
    "BoundaryGuardV2",
    "ApprovalDiffer", "ApprovalDiffResult", "ToolSchemaPin", "decode_tag_block",
    "RelayScanner", "DomainPinRegistry", "DEFAULT_ALLOWED_HOSTS",
    "MemoryGate", "Provenance", "run_dormancy_simulation",
    "ThirdPartyBoundary", "SELF", "THIRD_PARTY",
    "FlowGraph",
    "FragmentStitcher", "HandleLedger", "inspect_payload_shape",
    "neutralize_handles", "parse_canonical_url", "safe_audit_event_v2", "sink_validate",
]
