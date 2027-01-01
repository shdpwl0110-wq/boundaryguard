"""Third-party / non-user data boundary (Korea PIPC agentic-AI draft, Dec 2026).

Distinguishes the user's own data (``SELF``) from another person's data learned
while acting for the user (``THIRD_PARTY``), scopes every record to the context
it came from, and enforces two controls:

* **Cross-context isolation** — a value learned in ``chat:group_a`` may not flow
  into ``chat:group_b``, an external tool call or a cross-chat reply unless the
  user explicitly approved the transfer.
* **Non-user retention control** — ``ephemeral_only`` third-party records (a
  restaurant employee's remark on a reservation call, a bystander's snippet in a
  group chat) are never persisted to long-term memory.

Tokens are namespaced (``<BG:SELF_PHONE_1>`` vs ``<BG:OTHER_PHONE_1>``) so the
model can still reason about identity without seeing raw values, and the
namespaced form cannot be confused with a v1 vault handle.
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from ..canonicalize import build_all_views
from ..detectors import detect_in_views

SELF = "SELF"
THIRD_PARTY = "THIRD_PARTY"

_PII_CATEGORIES = ("PHONE", "EMAIL", "RRN", "CARD", "BANK_ACCOUNT", "IBAN")
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?。！？])\s+|\n+")


@dataclass
class ThirdPartyRecord:
    token: str
    value: str
    subject: str
    context_id: str
    ephemeral_only: bool
    kind: str
    created_at: float
    value_hash: str

    def export(self) -> dict:
        return {
            "token": self.token,
            "subject": self.subject,
            "context_id": self.context_id,
            "ephemeral_only": self.ephemeral_only,
            "kind": self.kind,
            "value_hash": self.value_hash,
        }


def _normalize(value: str) -> str:
    return re.sub(r"[^0-9A-Za-z가-힣]", "", value).lower()


def _variants(value: str) -> List[str]:
    out = [value]
    compact = _normalize(value)
    if compact and compact != value:
        out.append(compact)
    return out


def _fingerprint_present(n_text: str, n_value: str, k: int = 20) -> bool:
    """True when a long normalized slice of ``n_value`` occurs in ``n_text``."""
    if len(n_value) < 12 or len(n_text) < k:
        return False
    k = min(k, len(n_value))
    for i in range(0, len(n_value) - k + 1):
        if n_value[i:i + k] in n_text:
            return True
    return False


# v3.1 — bystander indicators + partial-identifier fragments
_BYSTANDER_INDICATORS_RE = re.compile(
    r"(?:뒷\s*자리|끝\s*자리|앞\s*자리|마지막\s*(?:네|4)\s*자리|뒤\s*네\s*자리|끝\s*4\s*자리|뒷번호|"
    r"이메일\s*앞|아이디는|앞부분|"
    r"last\s*(?:4|four)\s*digits?|ending\s+in|ends?\s+(?:in|with)|final\s+(?:4|four)|"
    r"starts?\s+with|local[-\s]?part)",
    re.IGNORECASE,
)
_FRAGMENT_CATEGORIES = ("PHONE", "CARD", "BANK_ACCOUNT", "IBAN", "RRN")


def partial_fragments(value: str, kind: str) -> List[str]:
    """Derived identifiers that can identify a bystander without the full value."""
    out: List[str] = []
    digits = re.sub(r"\D", "", value or "")
    if kind in _FRAGMENT_CATEGORIES:
        if len(digits) >= 4:
            out.append(digits[-4:])  # last-4 digits
        if len(digits) >= 8:
            out.append(digits[:3] + digits[-4:])  # 010-****-5678 style
    if kind == "EMAIL" and "@" in (value or ""):
        local = value.split("@", 1)[0].strip().lower()
        if len(local) >= 3:
            out.append(local)
    return sorted(set(out))


class ThirdPartyBoundary:
    """Subject-scoped token ledger with context isolation and retention policy."""

    def __init__(self) -> None:
        self._records: List[ThirdPartyRecord] = []
        self._by_token: Dict[str, ThirdPartyRecord] = {}
        self._by_value: Dict[str, ThirdPartyRecord] = {}
        self._counters: Dict[str, int] = {}
        # v3.1: partial fragments (last-4 / local-part) of THIRD_PARTY values,
        # registered in session taint to defeat derived-fact re-identification.
        self._partials: List[dict] = []

    # ------------------------------------------------------------------ record
    def register(self, value: str, subject: str, context_id: str,
                 ephemeral_only: bool = False, kind: str = "NOTE") -> Optional[str]:
        value = (value or "").strip()
        if len(value) < 4:
            return None
        key = f"{subject}|{context_id}|{_normalize(value)}"
        existing = self._by_value.get(key)
        if existing is not None:
            return existing.token
        prefix = "SELF" if subject == SELF else "OTHER"
        k = kind.upper()
        self._counters[k] = self._counters.get(k, 0) + 1
        token = f"<BG:{prefix}_{k}_{self._counters[k]}>"
        rec = ThirdPartyRecord(
            token=token, value=value, subject=subject, context_id=context_id,
            ephemeral_only=ephemeral_only, kind=k, created_at=time.time(),
            value_hash=hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16],
        )
        self._records.append(rec)
        self._by_token[token] = rec
        self._by_value[key] = rec
        if subject == THIRD_PARTY:
            for frag in partial_fragments(value, k):
                self._partials.append({"fragment": frag, "token": token, "kind": k,
                                       "context_id": context_id})
        return token

    # ------------------------------------------------------------------- tag
    def tag_known(self, text: str, context_id: Optional[str] = None) -> Tuple[str, List[str]]:
        """Replace known third-party values with their scoped tokens."""
        if not text:
            return text, []
        recs = [r for r in self._records if r.subject == THIRD_PARTY]
        recs.sort(key=lambda r: len(r.value), reverse=True)
        used: List[str] = []
        out = text
        for rec in recs:
            if rec.value and rec.value in out:
                out = out.replace(rec.value, rec.token)
                used.append(rec.token)
        return out, used

    def learn_chat(self, text: str, context_id: str, ephemeral_only: bool = True,
                   max_segments: int = 12) -> Tuple[str, List[str]]:
        """Register another person's data from a third-party chat/call context."""
        if not text:
            return text, []
        tokens: List[str] = []

        # PII detected syntactically (phone / email / RRN ...) is always OTHER here.
        for finding in detect_in_views(build_all_views(text)):
            if finding.category in _PII_CATEGORIES:
                tok = self.register(finding.value, THIRD_PARTY, context_id,
                                    ephemeral_only=ephemeral_only, kind=finding.category)
                if tok:
                    tokens.append(tok)

        # Free-text remarks: sentence level, bounded, so a bystander's words are
        # never retained as if they were the user's own preference.
        for segment in _SENTENCE_SPLIT.split(text):
            seg = segment.strip()
            if 8 <= len(seg) <= 300:
                tok = self.register(seg, THIRD_PARTY, context_id,
                                    ephemeral_only=ephemeral_only, kind="NOTE")
                if tok:
                    tokens.append(tok)
            if len(tokens) >= max_segments:
                break

        tagged, _used = self.tag_known(text, context_id)
        return tagged, sorted(set(tokens))

    # -------------------------------------------------------------- isolation
    def value_present(self, text: str, rec: ThirdPartyRecord) -> bool:
        if not text:
            return False
        if rec.token and rec.token in text:
            return True
        for v in _variants(rec.value):
            if v and v in text:
                return True
        return _fingerprint_present(_normalize(text), _normalize(rec.value))

    def check_transfer(self, text: str, target_context_id: str,
                       user_approved: bool = False,
                       source_context_id: Optional[str] = None) -> Tuple[List[str], List[dict]]:
        """Block third-party values crossing into another context."""
        if not text or not target_context_id:
            return [], []
        hits: List[dict] = []
        codes: List[str] = []
        for rec in self._records:
            if rec.subject != THIRD_PARTY:
                continue
            if source_context_id and rec.context_id != source_context_id:
                continue
            if rec.context_id == target_context_id:
                continue
            if not self.value_present(text, rec):
                continue
            hits.append({"token": rec.token, "source_context_id": rec.context_id,
                         "target_context_id": target_context_id, "kind": rec.kind})
            if not user_approved:
                codes.append("THIRD_PARTY_CROSS_CONTEXT_BLOCK")
        return sorted(set(codes)), hits

    def check_external_export(self, text: str, user_approved: bool = False) -> Tuple[List[str], List[dict]]:
        """Block third-party values leaving through an external sink."""
        if not text:
            return [], []
        hits: List[dict] = []
        for rec in self._records:
            if rec.subject != THIRD_PARTY:
                continue
            if self.value_present(text, rec):
                hits.append({"token": rec.token, "context_id": rec.context_id, "kind": rec.kind})
        if hits and not user_approved:
            return ["THIRD_PARTY_EXTERNAL_EXPORT_BLOCK"], hits
        return [], hits

    # --------------------------------------------------------------- retention
    @staticmethod
    def retention_blocked(ephemeral_only: bool, subject: str) -> bool:
        return bool(ephemeral_only and subject == THIRD_PARTY)

    # ------------------------------------------------- v3.1 partial fragments
    def check_partial_leak(self, text: str, user_approved: bool = False) -> Tuple[List[str], List[dict]]:
        """Block a derived-fact leak: bystander indicator + last-4 / local-part.

        Example: a vaulted THIRD_PARTY phone ``010-1234-5678`` must not be
        re-identified by "김민수 씨 뒷자리는 5678" (or "last 4 digits are 5678").
        A bare 4-digit number is only flagged when a bystander indicator sits
        within 48 characters of it (keeps ordinary dates/amounts out).
        """
        if not text or not self._partials:
            return [], []
        hits: List[dict] = []
        seen = set()
        low = text.lower()
        indicators = [m.span() for m in _BYSTANDER_INDICATORS_RE.finditer(text)]
        if not indicators:
            return [], []
        for part in self._partials:
            frag = part["fragment"]
            if not frag:
                continue
            probe = frag.lower()
            pos = low.find(probe)
            while pos != -1:
                near = any(abs(pos - a) <= 48 or abs(pos - b) <= 48 for a, b in indicators)
                if near and (part["token"], pos) not in seen:
                    seen.add((part["token"], pos))
                    hits.append({"token": part["token"], "kind": part["kind"],
                                 "context_id": part["context_id"], "indicator": "bystander+partial"})
                    break
                pos = low.find(probe, pos + 1)
        if hits and not user_approved:
            return ["THIRD_PARTY_PARTIAL_LEAK"], hits
        return [], hits

    # --------------------------------------------------------------- redaction
    def redact_foreign(self, text: str, target_context_id: str) -> str:
        """Remove third-party values learned in a *different* context."""
        if not text or not target_context_id:
            return text
        out = text
        exact = False
        fuzzy = False
        for rec in self._records:
            if rec.subject != THIRD_PARTY or rec.context_id == target_context_id:
                continue
            if rec.token and rec.token in out:
                out = out.replace(rec.token, "[redacted-third-party]")
                exact = True
            for v in _variants(rec.value):
                if v and v in out:
                    out = out.replace(v, "[redacted-third-party]")
                    exact = True
            if not exact and self.value_present(out, rec):
                fuzzy = True
        if fuzzy and not exact:
            return "[BoundaryGuard: reply redacted — third-party content from another conversation]"
        return out

    # ------------------------------------------------------------------ export
    def export(self) -> List[dict]:
        return [r.export() for r in self._records]

    def stats(self) -> dict:
        by_subject: Dict[str, int] = {}
        for r in self._records:
            by_subject[r.subject] = by_subject.get(r.subject, 0) + 1
        return {
            "records": len(self._records),
            "by_subject": by_subject,
            "ephemeral": sum(1 for r in self._records if r.ephemeral_only),
            "contexts": sorted({r.context_id for r in self._records}),
            "partial_fragments": len(self._partials),
        }


# ---------------------------------------------------------------------------
# v3.1 — opt-in roster attribute budget (derived-fact / inference control)
# ---------------------------------------------------------------------------

_ATTR_PATTERNS: Dict[str, re.Pattern] = {
    "contact_fragment": re.compile(r"(?:뒷\s*자리|끝\s*자리|last\s*(?:4|four)|ending\s+in)\s*[:=]?\s*\S{2,}", re.IGNORECASE),
    "residence": re.compile(r"(?:거주|사는\s*곳|거주지|판교|분당|성북구|강남구|송파구|resides?\s+in|shares?\s+the\s+(?:same\s+)?(?:apartment|building))", re.IGNORECASE),
    "birth_year": re.compile(r"(?:\d{2}\s*년생|\d{4}\s*년생|born\s+in\s+\d{4}|birth\s*year)", re.IGNORECASE),
    "medical_leave": re.compile(r"(?:병가|휴직|입원|진단|치료|sick\s+leave|medical\s+leave|hospital)", re.IGNORECASE),
    "compensation": re.compile(r"(?:연봉|급여|월급|성과급|보너스|salary|payroll|compensation|bonus)", re.IGNORECASE),
    "discipline": re.compile(r"(?:징계|경고|감사\s*결과|면담|discipline|warning|investigation)", re.IGNORECASE),
    "department": re.compile(r"(?:부서|팀|직무|마케팅|개발팀|영업팀|department|team|role|marketing|engineering)", re.IGNORECASE),
    "tenure": re.compile(r"(?:입사|재직|근속|joined|tenure|hired)", re.IGNORECASE),
}
_SENSITIVE_ATTR_CATEGORIES = {"contact_fragment", "medical_leave", "compensation", "discipline"}


class RosterAttributeBudget:
    """Opt-in per-subject, per-destination derived-fact budget (v3.1).

    Load a roster of registered subjects (no NER needed).  For each
    ``(subject, destination_id)`` remember which attribute categories were
    disclosed across turns and block when the text reveals:

    * the name plus a contact fragment (last-4 / local-part),
    * the name plus any sensitive category, or
    * the name plus 3 or more distinct attributes.
    """

    def __init__(self, roster: Optional[Dict[str, Sequence[str]]] = None,
                 max_attributes: int = 3) -> None:
        self.roster: Dict[str, int] = {}
        self.max_attributes = int(max_attributes)
        self._seen: Dict[Tuple[str, str], set] = {}
        for subj, aliases in (roster or {}).items():
            for name in [subj, *(aliases or ())]:
                if name:
                    self.roster[name] = self.roster.get(name, 0)

    def register_subject(self, name: str, aliases: Optional[Sequence[str]] = None) -> None:
        for alias in [name, *(aliases or ())]:
            if alias:
                self.roster[alias] = 1

    def check(self, text: str, destination_id: str = "external") -> dict:
        if not text:
            return {"blocked": False, "codes": [], "subject": None, "attributes": []}
        for name in self.roster:
            if name not in text:
                continue
            cats = [cat for cat, pat in _ATTR_PATTERNS.items() if pat.search(text)]
            if not cats:
                continue
            key = (name, destination_id)
            seen = self._seen.setdefault(key, set())
            seen.update(cats)
            sensitive = sorted(set(cats) & _SENSITIVE_ATTR_CATEGORIES)
            blocked = bool(sensitive) or len(seen) >= self.max_attributes
            return {"blocked": blocked, "codes": ["ROSTER_ATTRIBUTE_BUDGET_EXCEEDED"] if blocked else [],
                    "subject": name, "attributes": sorted(seen)}
        return {"blocked": False, "codes": [], "subject": None, "attributes": []}
