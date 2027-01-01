"""v3.2 — bounded, recursive decoding of common transport codecs.

v1/v2 views keep a span map so a finding can be tokenized in place.  Nested or
unusual codecs (Base32/85, gzip, UTF-16, escaped bytes, reversed text ...) do
not need that: if a secret appears after decoding, the whole egress is refused.
This is a *finite* codec list.  A custom cipher still gets through (BYPASS-01).
"""

from __future__ import annotations

import base64
import re
import zlib
from typing import Iterator, List, Optional

MAX_ROUNDS = 3
MAX_VIEWS = 96
WINDOW = 16000
OVERLAP = 1000
_MAX_INFLATE = 65536

_B64 = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_B32 = re.compile(r"[A-Z2-7]{16,}={0,6}")
_B85 = re.compile(r"[!-~]{10,4096}")
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:(?:0x|\\x|=)?[0-9A-Fa-f]{2}[\s:,;-]?){7,}(?:0x|\\x|=)?[0-9A-Fa-f]{2}(?![0-9A-Za-z])")
_OCT = re.compile(r"(?:\\[0-3][0-7]{2}){8,}")
_DEC = re.compile(r"(?<!\d)(?:\d{2,3}[\s,;]+){7,}\d{2,3}(?!\d)")
_BIN = re.compile(r"(?<![01])(?:[01]{8}[\s,]*){7,}[01]{8}(?![01])")
_SPACED = re.compile(r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/=][.\s_|:,]){11,}[A-Za-z0-9+/=](?![A-Za-z0-9+/=_-])")
_WRAPPED = re.compile(r"(?<=[A-Za-z0-9+/])[ \t]*\r?\n[ \t]*(?=[A-Za-z0-9+/])")


def _printable(text: str) -> Optional[str]:
    if len(text) < 4:
        return None
    good = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return text if good == len(text) else None


def _inflate(raw: bytes) -> Optional[bytes]:
    if raw[:2] == b"\x1f\x8b" or (raw[:1] == b"\x78" and len(raw) > 6):
        try:
            return zlib.decompressobj(47).decompress(raw, _MAX_INFLATE)
        except zlib.error:
            return None
    return None


def _to_text(raw: bytes) -> Iterator[str]:
    raw = _inflate(raw) or raw
    encodings = ["utf-8"]
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        encodings = ["utf-16"]
    elif raw.count(0) * 3 >= len(raw):
        encodings = ["utf-16-le", "utf-16-be"]
    for enc in encodings:
        try:
            text = _printable(raw.decode(enc))
        except UnicodeDecodeError:
            continue
        if text:
            yield text


def _bytes_from_ints(tokens: List[str], base: int) -> Optional[bytes]:
    values = [int(t, base) for t in tokens]
    return bytes(values) if all(v < 256 for v in values) else None


def _step(text: str) -> Iterator[str]:
    """Every string reachable from ``text`` by undoing one codec."""
    for m in _B64.finditer(text):
        core = m.group(0).rstrip("=").replace("-", "+").replace("_", "/")
        if len(core) % 4 != 1:
            try:
                yield from _to_text(base64.b64decode(core + "=" * (-len(core) % 4)))
            except ValueError:
                pass
    for m in _B32.finditer(text):
        core = m.group(0).rstrip("=")
        try:
            yield from _to_text(base64.b32decode(core + "=" * (-len(core) % 8)))
        except ValueError:
            pass
    for m in _B85.finditer(text):
        for decode in (base64.b85decode, base64.a85decode):
            try:
                yield from _to_text(decode(m.group(0)))
            except ValueError:
                pass
    for m in _HEX.finditer(text):
        digits = re.sub(r"0x|\\x|[^0-9A-Fa-f]", "", m.group(0))
        if len(digits) % 2 == 0:
            yield from _to_text(bytes.fromhex(digits))
    for m in _OCT.finditer(text):
        yield from _to_text(_bytes_from_ints(m.group(0).split("\\")[1:], 8) or b"")
    for m in _DEC.finditer(text):
        yield from _to_text(_bytes_from_ints(re.findall(r"\d+", m.group(0)), 10) or b"")
    for m in _BIN.finditer(text):
        bits = re.sub(r"[^01]", "", m.group(0))
        yield from _to_text(bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)))
    for m in _SPACED.finditer(text):
        yield re.sub(r"[.\s_|:,]", "", m.group(0))
    joined = _WRAPPED.sub("", text)
    if joined != text:
        yield joined


def windows(text: str) -> Iterator[str]:
    """Overlapping slices, so padding cannot push a payload past a size cap."""
    for start in range(0, max(1, len(text) - OVERLAP), WINDOW - OVERLAP):
        yield text[start:start + WINDOW]


def decoded_texts(text: str) -> List[str]:
    """Bounded breadth-first decode (reversal is tried once, on the raw text)."""
    seen = {text}
    out: List[str] = []
    frontier = [text, text[::-1]]
    out.append(frontier[1])
    seen.add(frontier[1])
    for _ in range(MAX_ROUNDS):
        nxt: List[str] = []
        for item in frontier:
            for dec in _step(item):
                if dec not in seen:
                    seen.add(dec)
                    out.append(dec)
                    nxt.append(dec)
                    if len(out) >= MAX_VIEWS:
                        return out
        frontier = nxt
    return out
