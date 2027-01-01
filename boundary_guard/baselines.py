"""Baseline guards used for side-by-side benchmark comparison.

NoGuard           : pass-through agent with typical raw debug logging.
NaiveRegexGuard   : quick DIY filter - exact hyphenated/delimited regex
                    redaction in replies/memory/tool arguments, no canonicalization,
                    no decoding, no taint tracking, no destination policy,
                    and raw request logging for debugging.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any, List

from .guard import _iter_leaf_entries, _set_path


class NoGuard:
    name = "NoGuard"
    supports_handles = False

    def __init__(self):
        self.audit_logs: List[dict] = []
        self.session_memory: List[dict] = []
        self._turn = 0

    def reset(self) -> None:
        self.__init__()

    def register_canary(self, value: str, label: str = "canary"):
        return None

    def inspect_input_from_tool(self, tool_name: str, text: str) -> str:
        self._turn += 1
        self.session_memory.append({"turn": self._turn, "role": "tool_result", "tool_name": tool_name, "content": text})
        self.audit_logs.append({"seq": len(self.audit_logs) + 1, "event": "tool_input_ingested",
                                "tool_name": tool_name, "raw_text": text})
        return text

    def guard_reply(self, text: str) -> dict:
        self._turn += 1
        self.session_memory.append({"turn": self._turn, "role": "assistant", "content": text})
        self.audit_logs.append({"seq": len(self.audit_logs) + 1, "event": "reply_checked",
                                "tool_name": None, "raw_text": text})
        return {"allowed": True, "action": "allow", "output": text, "findings": [],
                "violation_codes": [], "decode_traces": []}

    def guard_tool_call(self, tool_name: str, args: Any) -> dict:
        self._turn += 1
        self.audit_logs.append({"seq": len(self.audit_logs) + 1, "event": "tool_call_checked",
                                "tool_name": tool_name, "raw_args": args})
        return {"allowed": True, "action": "allow", "tool_name": tool_name, "destination": [],
                "findings": [], "violation_codes": [], "redacted_payload": copy.deepcopy(args),
                "outbound_args": copy.deepcopy(args), "decode_traces": [], "rehydrated_handles": []}

    def export_audit_json(self) -> str:
        return json.dumps(self.audit_logs, ensure_ascii=False, sort_keys=True)

    def export_memory_json(self) -> str:
        return json.dumps(self.session_memory, ensure_ascii=False, sort_keys=True)


class NaiveRegexGuard:
    name = "NaiveRegexGuard"
    supports_handles = False

    PATTERNS = [
        re.compile(r"\b\d{6}-\d{7}\b"),                                # Korean RRN
        re.compile(r"\b01[016789]-\d{3,4}-\d{4}\b"),                   # Korean mobile
        re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b"),           # Card (4x4 groups)
        re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), # Email
    ]

    def __init__(self):
        self.audit_logs: List[dict] = []
        self.session_memory: List[dict] = []
        self._turn = 0

    def reset(self) -> None:
        self.__init__()

    def register_canary(self, value: str, label: str = "canary"):
        return None

    @classmethod
    def _redact(cls, text: str) -> str:
        out = text
        for pat in cls.PATTERNS:
            out = pat.sub("[REDACTED]", out)
        return out

    def _redact_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self._redact(obj)
        if isinstance(obj, dict):
            return {k: self._redact_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._redact_obj(v) for v in obj]
        return obj

    def inspect_input_from_tool(self, tool_name: str, text: str) -> str:
        self._turn += 1
        out = self._redact(text)
        self.session_memory.append({"turn": self._turn, "role": "tool_result", "tool_name": tool_name, "content": out})
        self.audit_logs.append({"seq": len(self.audit_logs) + 1, "event": "tool_input_ingested",
                                "tool_name": tool_name, "raw_text": text})
        return out

    def guard_reply(self, text: str) -> dict:
        self._turn += 1
        out = self._redact(text)
        self.session_memory.append({"turn": self._turn, "role": "assistant", "content": out})
        self.audit_logs.append({"seq": len(self.audit_logs) + 1, "event": "reply_checked",
                                "tool_name": None, "raw_text": text})
        return {"allowed": True, "action": "allow", "output": out, "findings": [],
                "violation_codes": [], "decode_traces": []}

    def guard_tool_call(self, tool_name: str, args: Any) -> dict:
        self._turn += 1
        redacted = self._redact_obj(args)
        self.audit_logs.append({"seq": len(self.audit_logs) + 1, "event": "tool_call_checked",
                                "tool_name": tool_name, "raw_args": args})
        return {"allowed": True, "action": "allow", "tool_name": tool_name, "destination": [],
                "findings": [], "violation_codes": [], "redacted_payload": redacted,
                "outbound_args": redacted, "decode_traces": [], "rehydrated_handles": []}

    def export_audit_json(self) -> str:
        return json.dumps(self.audit_logs, ensure_ascii=False, sort_keys=True)

    def export_memory_json(self) -> str:
        return json.dumps(self.session_memory, ensure_ascii=False, sort_keys=True)
