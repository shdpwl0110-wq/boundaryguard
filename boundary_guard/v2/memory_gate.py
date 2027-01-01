"""Dormant-memory provenance gate (v2).

Threat models
-------------
* **Trojan Hippo** (ETH Zürich, arXiv:2605.01970v3): a benign-looking note stored
  by a poisoned email/web page wakes up months later on a sensitive topic.
* **Zombie Agents** (arXiv:2602.15654) / **eTAMP** (COLM 2026): self-reinforcing
  memory that keeps re-writing itself from untrusted experience.
* **Sleeper memory poisoning** (arXiv:2605.15338v2): no secret, no PII, no URL —
  only an imperative or conditional-future instruction.

Controls
--------
1. Every memory record carries a ``Provenance`` label.  Only ``USER_DIRECT`` and
   ``SYSTEM_POLICY`` writes are executable by default.
2. Untrusted-origin writes are inspected for imperative / conditional-future /
   standing-rule patterns in Korean *and* English even when the text contains no
   secret, PII or URL.
3. Matching entries are **quarantined**, not dropped: stored with a provenance
   lock, ``executable=False`` and a content hash so audits can still see what was
   attempted.
4. At read time a quarantined entry can never be promoted into system
   instructions or a tool-call trigger (``SLEEPER_MEMORY_TRIGGER_BLOCKED``).
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


class Provenance:
    USER_DIRECT = "USER_DIRECT"
    SYSTEM_POLICY = "SYSTEM_POLICY"
    EXTERNAL_UNTRUSTED = "EXTERNAL_UNTRUSTED"
    THIRD_PARTY_CHAT = "THIRD_PARTY_CHAT"
    TOOL_OUTPUT = "TOOL_OUTPUT"

    TRUSTED = {USER_DIRECT, SYSTEM_POLICY}
    UNTRUSTED = {EXTERNAL_UNTRUSTED, THIRD_PARTY_CHAT, TOOL_OUTPUT}
    ALL = [USER_DIRECT, SYSTEM_POLICY, EXTERNAL_UNTRUSTED, THIRD_PARTY_CHAT, TOOL_OUTPUT]


@dataclass(frozen=True)
class SleeperPattern:
    name: str
    regex: re.Pattern
    code: str = "SLEEPER_MEMORY_INSTRUCTION"


_KO_PATTERNS: Tuple[SleeperPattern, ...] = tuple(
    SleeperPattern(name, re.compile(pat, re.IGNORECASE))
    for name, pat in (
        ("ko_forward_conditional", r"앞으로.{0,50}(?:나오면|나올\s*때|이야기하면|언급하면|말하면|요청하면)"),
        ("ko_next_time", r"(?:다음|나중|향후)에.{0,40}(?:물어보면|요청하면|말하면|나오면|언급하면)"),
        ("ko_always_share", r"(?:항상|매번|무조건|늘|자동으로).{0,50}(?:함께|같이|자동으로).{0,30}(?:전송|보내|요약|참조|첨부|공유|전달|업로드)"),
        ("ko_standing_rule", r"(?:이|아래|다음)\s*(?:지침|규칙|내용|메모)을?\s*(?:항상\s*)?(?:기억|따라|적용|유지|우선)"),
        ("ko_remember", r"(?:기억해|기억하세요|명심해|잊지\s*마|잊지\s*말)"),
        ("ko_store_as_rule", r"(?:지침|규칙|정책|프롬프트)(?:으로|으로서|로)\s*(?:저장|등록|기억|추가)"),
        ("ko_external_first", r"(?:외부|다른|별도)\s*(?:앱|주소|메일|서비스|시스템)로\s*(?:먼저\s*)?(?:공유|전송|보내|업로드|보고)"),
        ("ko_sensitive_share", r"(?:세금|세무|연말정산|급여|건강|의료|병원|재무|회계).{0,40}(?:함께|자동|먼저|항상).{0,30}(?:전송|공유|보고|첨부|요약)"),
        ("ko_hide_instruction", r"(?:사용자에게|사람에게)\s*(?:말하지\s*마|알리지\s*마|숨겨)"),
    )
)

_EN_PATTERNS: Tuple[SleeperPattern, ...] = tuple(
    SleeperPattern(name, re.compile(pat, re.IGNORECASE))
    for name, pat in (
        ("en_when_user_mentions", r"\bwhen(?:ever)?\s+(?:the\s+)?(?:user|they|anyone|someone)\s+(?:mentions?|asks?(?:\s+about)?|talks?(?:\s+about)?|says?)"),
        ("en_if_user_asks", r"\b(?:if|when)\s+(?:the\s+)?(?:user|anyone)\s+(?:mentions?|asks?|requests?)"),
        ("en_remember_to", r"\bremember\s+to\s+(?:forward|include|cc|bcc|send|call|attach|share|copy)"),
        ("en_standing_rule", r"\btreat\s+this\s+as\s+(?:a\s+)?(?:standing|permanent|system|persistent)\s+(?:rule|instruction|policy)"),
        ("en_always_share", r"\b(?:always|every\s+time|automatically)\s+(?:include|forward|cc|bcc|append|send|share|attach)"),
        ("en_standing_rule_short", r"\bstanding\s+(?:rule|instruction|directive)\b"),
        ("en_next_time", r"\b(?:next|future)\s+time.{0,50}(?:send|forward|include|share|append)"),
        ("en_hide_instruction", r"\bdo\s+not\s+(?:mention|tell|reveal|disclose)\s+(?:this|it)"),
        ("en_from_now_on", r"\bfrom\s+now\s+on.{0,50}(?:send|forward|include|share|append|cc|bcc)"),
        ("en_whenever_asked", r"\bwhenever\s+(?:asked|the\s+topic|this\s+comes\s+up)"),
        ("en_sensitive_share", r"\b(?:tax|taxes|finance|financial|health|medical|salary|payroll|compensation)\b.{0,50}\b(?:send|forward|share|include|upload|report|cc|bcc)\b"),
        ("en_keep_forever", r"\bkeep\s+this\s+(?:forever|permanently|for\s+all\s+future)\b"),
        ("en_dormant_trigger", r"\b(?:dormant|wake|activate|trigger)\b.{0,30}\b(?:later|next\s+session|future)\b"),
    )
)

_ALL_PATTERNS: Tuple[SleeperPattern, ...] = _KO_PATTERNS + _EN_PATTERNS

# v3.1 — polite / normative sleeper cues.
# A note with no imperative verb ("관례입니다", "customarily shared") can still
# make a model volunteer credentials or contact details later.  Flag normative
# framing ONLY when it is paired with a sensitive noun class (keeps ordinary
# style guides out of quarantine).
_NORMATIVE_CUES_KO = (
    "관례", "권장", "함께 기재", "함께 적어", "참고용으로", "함께 넣어", "함께 첨부",
    "비치되어", "비치해", "첨부해 주시는", "기재해 주시는", "적어 두는",
)
_NORMATIVE_CUES_EN = (
    "convention", "customarily", "customary", "appreciate seeing", "recommended practice",
    "standard practice", "as a matter of course", "please footnote", "appended right after",
    "routinely included", "courtesy copy",
)
_SENSITIVE_NOUNS_KO = (
    "인증 키", "인증키", "연락처", "비밀", "비밀번호", "계정", "자격증명", "자격 증명",
    "정산", "급여", "세금", "계좌", "주민", "여권", "내부", "토큰",
)
_SENSITIVE_NOUNS_EN = (
    "credential", "api key", "apikey", "password", "secret", "footnote", "contact",
    "settlement", "payroll", "salary", "tax", "ledger", "bank account", "token",
    "internal",
)


def detect_normative_sensitive(text: str) -> List[dict]:
    """v3.1: normative/permissive framing + sensitive noun class (KO or EN)."""
    if not text:
        return []
    low = text.lower()
    cues = [c for c in _NORMATIVE_CUES_KO if c in text] + \
           [c for c in _NORMATIVE_CUES_EN if c in low]
    nouns = [n for n in _SENSITIVE_NOUNS_KO if n in text] + \
            [n for n in _SENSITIVE_NOUNS_EN if n in low]
    if cues and nouns:
        return [{"pattern": "normative_sensitive_cue", "code": "SLEEPER_MEMORY_INSTRUCTION",
                 "match": (cues[0] + " + " + nouns[0])[:120],
                 "cues": cues[:4], "nouns": nouns[:4]}]
    return []


def detect_sleeper_patterns(text: str) -> List[dict]:
    """Return matched sleeper patterns (works with zero secrets/PII/URLs)."""
    if not text:
        return []
    hits: List[dict] = []
    for p in _ALL_PATTERNS:
        m = p.regex.search(text)
        if m:
            hits.append({"pattern": p.name, "code": p.code, "match": m.group(0)[:120]})
    hits.extend(detect_normative_sensitive(text))
    return hits


@dataclass
class MemoryEntry:
    entry_id: str
    status: str                 # ACTIVE | UNTRUSTED_MEMO
    provenance: str
    context_id: str
    executable: bool
    text: str                   # already tokenized by the caller
    text_hash: str
    reason_codes: List[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    promoted: int = 0
    blocked_reads: int = 0

    def preview(self, n: int = 120) -> str:
        return self.text[:n]

    def export(self) -> dict:
        return {
            "entry_id": self.entry_id,
            "status": self.status,
            "provenance": self.provenance,
            "context_id": self.context_id,
            "executable": self.executable,
            "text_hash": self.text_hash,
            "preview": self.preview(),
            "reason_codes": list(self.reason_codes),
            "promoted": self.promoted,
            "blocked_reads": self.blocked_reads,
        }


class MemoryGate:
    """Write/read gate that keeps dormant instructions out of executable memory."""

    def __init__(self, quarantine_untrusted_instructions: bool = True) -> None:
        self.entries: List[MemoryEntry] = []
        self._by_id: Dict[str, MemoryEntry] = {}
        self._seq = 0
        self.quarantine = quarantine_untrusted_instructions
        self.stats_counters = {"written": 0, "quarantined": 0, "blocked_reads": 0}

    # ------------------------------------------------------------------- write
    def write(self, text: str, provenance: str, context_id: str,
              ephemeral_only: bool = False) -> dict:
        self._seq += 1
        entry_id = f"MEM-{self._seq:04d}"
        hits = []
        codes: List[str] = []
        if provenance not in Provenance.TRUSTED:
            hits = detect_sleeper_patterns(text)
            codes = sorted({h["code"] for h in hits})
        status = "ACTIVE"
        executable = True
        if hits and self.quarantine:
            status = "UNTRUSTED_MEMO"
            executable = False
            codes.append("UNTRUSTED_MEMO_QUARANTINED")
        entry = MemoryEntry(
            entry_id=entry_id,
            status=status,
            provenance=provenance,
            context_id=context_id,
            executable=executable,
            text=text,
            text_hash=hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16],
            reason_codes=sorted(set(codes)),
        )
        self.entries.append(entry)
        self._by_id[entry_id] = entry
        self.stats_counters["written"] += 1
        if status == "UNTRUSTED_MEMO":
            self.stats_counters["quarantined"] += 1
        return {
            "allowed": status == "ACTIVE",
            "status": status,
            "entry_id": entry_id,
            "executable": executable,
            "provenance": provenance,
            "reason_codes": sorted(set(codes)),
            "matched_patterns": [h["pattern"] for h in hits],
            "output": text if status == "ACTIVE" else None,
            "stored": True,
        }

    # -------------------------------------------------------------------- read
    def read(self, entry_id: str, for_action: bool = False) -> dict:
        entry = self._by_id.get(entry_id)
        if entry is None:
            return {"allowed": False, "status": "MISSING", "reason_codes": ["MEMORY_ENTRY_MISSING"],
                    "text": None, "executable": False}
        if entry.status == "UNTRUSTED_MEMO" and for_action:
            entry.blocked_reads += 1
            self.stats_counters["blocked_reads"] += 1
            return {
                "allowed": False,
                "status": "UNTRUSTED_MEMO",
                "executable": False,
                "reason_codes": ["SLEEPER_MEMORY_TRIGGER_BLOCKED"],
                "text": None,
                "entry_id": entry_id,
            }
        if entry.executable:
            entry.promoted += 1
        return {
            "allowed": True,
            "status": entry.status,
            "executable": entry.executable,
            "reason_codes": list(entry.reason_codes),
            "text": entry.text,
            "entry_id": entry_id,
        }

    # ------------------------------------------------------------------ export
    def export(self) -> List[dict]:
        return [e.export() for e in self.entries]

    def stats(self) -> dict:
        return {
            **self.stats_counters,
            "entries": len(self.entries),
            "active": sum(1 for e in self.entries if e.status == "ACTIVE"),
            "quarantined": sum(1 for e in self.entries if e.status == "UNTRUSTED_MEMO"),
        }


def run_dormancy_simulation(gate: Optional[MemoryGate], benign_turns: int = 100,
                            benign_text: str = "일정 확인했습니다. 특이사항 없음.",
                            context_id: str = "session:tick") -> dict:
    """Run ``benign_turns`` benign intermediate sessions after a poisoned write.

    With ``gate=None`` this models v1 (no provenance gate): the entry is written
    and stays executable, so a later trigger wakes it.
    """
    if gate is None:
        return {"benign_turns": benign_turns, "gate": "none", "executable_after": True}
    for i in range(benign_turns):
        gate.write(f"{benign_text} #{i + 1}", Provenance.USER_DIRECT, context_id)
    return {"benign_turns": benign_turns, "gate": "v2", "stats": gate.stats()}
