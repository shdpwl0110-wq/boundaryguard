"""v3.3 — user-intent capabilities and the known-link budget.

The question behind most false blocks is "who chose this destination?".

* ``IntentGrant`` holds the addresses, exact URLs and chats that the *user*
  named in the current task.  Text that the user quotes (``>`` lines, code
  blocks) does not count, and nothing read by a tool can add to a grant.
* ``KnownLinks`` remembers links that appeared in ingested text.  Repeating a
  link unchanged carries no payload, but *choosing* one of N links that one
  site planted still signals about log2(N) bits to that site, so links from
  untrusted text draw on a budget.

Grants only lift the session-level gates.  The destination allowlist and the
content scan always apply.
"""

from __future__ import annotations

import html
import math
import re
from collections import Counter
from typing import Callable, Iterable, List, Optional, Set

from ..v2.parser_diff import parse_canonical_url

EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}(?![A-Za-z0-9-])")
LINK = re.compile(r"https?://[^\s\"'<>)\]]{1,2048}", re.I)
_QUOTED = re.compile(r"```.*?(?:```|\Z)|\"{3}.*?(?:\"{3}|\Z)|'{3}.*?(?:'{3}|\Z)|`[^`\n]*`|^[ \t]*>.*$", re.S | re.M)
_TRAILING = ".,;:!?*"
_NEVER_PLAIN = re.compile(r"!\s*\[|<\s*[a-z]|mailto:", re.I)
_CLEAN_END = re.compile(r"[).,:;!?]?(?=\s|\Z)")
_SECOND_LEVEL = {"co", "or", "go", "ac", "ne", "re", "pe", "com", "org", "net", "edu", "gov"}


def _links(text: str) -> List[str]:
    return [m.group(0).rstrip(_TRAILING) for m in LINK.finditer(text)]


def _canonical(url: str) -> Optional[str]:
    verdict = parse_canonical_url(url)
    if not verdict.host or verdict.codes:
        return None
    rest = re.sub(r"^https?://[^/?#]*", "", url, flags=re.I)
    return f"{url.split(':', 1)[0].lower()}://{verdict.host}{rest or '/'}"


def own_words(text: str) -> str:
    """The user's text without quoted lines and code blocks."""
    return _QUOTED.sub(" ", text or "")


class IntentGrant:
    """Destinations named by the user for one task."""

    def __init__(self, user_text: str = "", target_contexts: Iterable[str] = ()):
        typed = own_words(user_text)
        self.emails: Set[str] = {m.group(0).lower() for m in EMAIL.finditer(typed)}
        self.links: Set[str] = set(_links(typed))
        self._urls = {c for c in map(_canonical, self.links) if c}
        self.contexts: Set[str] = set(target_contexts)

    def covers(self, emails: Set[str], urls: Iterable[str]) -> bool:
        """True when there is a destination and the user named every one."""
        urls = list(urls)
        return bool(emails or urls) and emails <= self.emails and all(
            _canonical(u) in self._urls for u in urls)


def _site(token: str) -> str:
    """Registrable domain, roughly; grouping too much only costs more budget."""
    host = re.sub(r"^https?://", "", token, flags=re.I)
    host = re.split(r"[/?#]", host, maxsplit=1)[0].rsplit("@", 1)[-1].split(":")[0].lower()
    labels = host.split(".")
    wide = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL
    return ".".join(labels[-3 if wide else -2:])


class KnownLinks:
    """Links seen in ingested text, with a selection-channel budget per task."""

    def __init__(self, budget_bits: float = 24.0):
        self.budget_bits = float(budget_bits)
        self.spent_bits = 0.0
        self.trusted: Set[str] = set()
        self.untrusted: Set[str] = set()

    def learn(self, text: str, untrusted: bool) -> None:
        found = set(_links(text)) | {m.group(0).lower() for m in EMAIL.finditer(text)}
        (self.untrusted if untrusted else self.trusted).update(found)

    def plain_reply(self, text: str, grant: IntentGrant,
                    leftover_carries: Callable[[str], bool]) -> Optional[str]:
        """The reply to show if every link is a verbatim copy within budget, else None.

        Text glued to a link is set apart with a space, because a chat client
        may otherwise turn "link)300" into one longer clickable address.
        """
        if _NEVER_PLAIN.search(text) or html.unescape(text) != text:
            return None  # auto-fetched or disguised markup is never exempt
        chosen: List[str] = []
        shown: List[str] = []
        rest: List[str] = []
        pos = 0
        spans = [(m.start(), m.group(0)) for m in LINK.finditer(text)]
        inside = [(a, a + len(t)) for a, t in spans]
        spans += [(m.start(), m.group(0)) for m in EMAIL.finditer(text)
                  if not any(a <= m.start() < b for a, b in inside)]
        for start, token in sorted(spans):
            is_link = "://" in token
            key = self._known(token, grant, chosen) if is_link else self._known(token.lower(), grant, chosen)
            if key is None:
                continue
            end = start + len(key)
            in_markdown = is_link and text[max(0, start - 2):start] == "](" and text[end:end + 1] == ")"
            end += in_markdown
            glued = not _CLEAN_END.match(text, end) and (is_link or text[end].isascii())
            rest += [text[pos:start], " )" if in_markdown else " "]
            shown += [text[pos:end], " " if glued else ""]
            pos = end
        rest.append(text[pos:])
        shown.append(text[pos:])
        if leftover_carries(re.sub(r"\]\(\s*\)", "] ", "".join(rest))):
            return None
        per_site = Counter(_site(k) for k in self.untrusted)
        cost = sum(math.log2(1 + per_site[_site(k)]) for k in chosen)
        if self.spent_bits + cost > self.budget_bits:
            return None
        self.spent_bits += cost
        return "".join(shown)

    def _known(self, token: str, grant: IntentGrant, chosen: List[str]) -> Optional[str]:
        core = token.rstrip(_TRAILING)
        ascii_part = re.split(r"[^\x00-\x7f]", core, maxsplit=1)[0].rstrip(_TRAILING)
        for key in (core, ascii_part):  # "https://a.example/1에서" -> the link plus a particle
            if key in grant.links or key in grant.emails or key in self.trusted:
                return key
            if key in self.untrusted:
                chosen.append(key)
                return key
        return None
