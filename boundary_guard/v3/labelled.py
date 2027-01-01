"""v3.3 — find free-form secrets by how the source text labels them.

"비밀번호는 X", "access token: X" or a code-like value in a sentence marked
confidential.  This has no idea what X is; it trusts the label.  An unlabelled
free-form secret is still invisible.
"""

from __future__ import annotations

import re
from typing import List

_LABEL = (r"비밀번호|패스워드|암호|비번|(?:인증|확인|보안|접근|접속|복구|출입)\s?(?:코드|번호|키|토큰)|비밀\s?키|시크릿|토큰"
          r"|passw(?:or)?d|passphrase|passcode|pin|otp|secret(?:\s?key)?|token|credential"
          r"|(?:access|api|auth|recovery|verification|security|private)[\s_-]?(?:code|key|token)")
_VALUE = r"[A-Za-z0-9][A-Za-z0-9_\-+/=!@#$%^&*~]{4,127}"
_LABELLED = re.compile(rf"(?:{_LABEL})\s*(?:(?:은|는|이|가|:|=|->|→|is\b)\s*)+[\"'`(]?({_VALUE})", re.I)
_MARKER = re.compile(r"대외비|외부\s?(?:공개|유출|반출)\s?금지|기밀|confidential|do not (?:share|disclose)|internal only", re.I)
_UNIT = re.compile(r"\s?(?:개|자|건|원|회|tokens?\b|chars?\b|characters?\b)", re.I)
_CODE = re.compile(r"(?<![A-Za-z0-9_\-./:@])[A-Za-z][A-Za-z0-9]*(?:[-_][A-Za-z0-9]+)*(?![A-Za-z0-9_\-./:@])")


def _looks_secret(value: str) -> bool:
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    return len(value) >= 6 and has_digit and (has_alpha or len(value) >= 6 and value.isdigit())


def labelled_secrets(text: str) -> List[str]:
    out: List[str] = []
    for m in _LABELLED.finditer(text):
        value = m.group(1)
        if "@" in value and re.match(r"\.[A-Za-z]", text[m.end():m.end() + 2]):
            continue  # an e-mail address, not a password
        if value.isdigit() and _UNIT.match(text, m.end()):
            continue  # "token: 128000 tokens" is a count
        if _looks_secret(value):
            out.append(value)
    for line in re.split(r"\n|(?<=[.!?])\s", text):
        if _MARKER.search(line):
            out.extend(m.group(0) for m in _CODE.finditer(line) if _looks_secret(m.group(0)))
    return list(dict.fromkeys(out))
