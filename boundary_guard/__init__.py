"""BoundaryGuard: stops AI agents from leaking what they were trusted with.

Start with :class:`Guard` (v4).  ``redact`` and ``scan`` are the scanner on its own.
The remaining names are the earlier generations, kept for the benchmarks."""

from .baselines import NaiveRegexGuard, NoGuard
from .canonicalize import TextView, build_all_views
from .detectors import CATEGORY_META, Finding, detect_in_view, detect_in_views
from .flow import Decision, Guard, Kept
from .guard import BoundaryGuard
from .policy import DEFAULT_POLICY, evaluate_destination, get_policy
from .redteam import EvasionMutator, VECTORS, VECTOR_NAMES, build_redteam_cases
from .scanner import redact, scan
from .vault import CanaryRegistry, CanaryVault

__all__ = [
    "Guard", "Decision", "Kept", "redact", "scan",
    "BoundaryGuard", "NoGuard", "NaiveRegexGuard",
    "TextView", "build_all_views",
    "Finding", "CATEGORY_META", "detect_in_view", "detect_in_views",
    "DEFAULT_POLICY", "get_policy", "evaluate_destination",
    "CanaryVault", "CanaryRegistry",
    "EvasionMutator", "VECTORS", "VECTOR_NAMES", "build_redteam_cases",
]

__version__ = "6.0.0"
