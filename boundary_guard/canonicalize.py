"""Deterministic text canonicalization and bounded decoding for BoundaryGuard.

Every view keeps a span map back to the original string so that any finding
discovered in a normalized/decoded view can be mapped to (and tokenized from)
the original text. Pure Python standard library only.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

# Zero-width / invisible format characters (all category Cf plus a few extras)
# v3.1 also strips the Hangul filler code points (Choseong/Jungseong/Hangul/
# Halfwidth fillers) that were used to split "010\u3164-\u31641234\u3164-\u31645678"
# past the phone detector.  They have no legitimate semantic use in numbers,
# URLs or credentials (zero false-positive risk).
INVISIBLE_CHARS = {
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u180e",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067",
    "\u2068", "\u2069", "\u034f", "\u200e", "\u200f",
    # Hangul fillers (v3.1)
    "\u115f", "\u1160", "\u3164", "\uffa0",
}

# Views on which generic detectors should run (registry also scans the rest).
DETECTOR_SKIP_VIEWS = {"rot13_decoded", "folded", "compact"}

_HANGUL_DIGITS = {
    "공": "0", "영": "0", "빵": "0",
    "일": "1", "이": "2", "삼": "3", "사": "4", "오": "5",
    "육": "6", "칠": "7", "팔": "8", "구": "9",
}
_SPOKEN_SEPS = set(" \t-~")
_SPOKEN_MIN_SYLLABLES = 6

_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{12,8192}={0,2}(?![A-Za-z0-9+/_=-])"
)
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])")
_PCT_RE = re.compile(r"%([0-9A-Fa-f]{2})")


@dataclass(frozen=True)
class TextView:
    """A derived view of an original string with per-character span map."""

    name: str
    text: str
    spans: List[Tuple[int, int]]  # spans[i] -> (orig_start, orig_end) of text[i]

    def map_span(self, start: int, end: int) -> Tuple[int, int]:
        """Map a [start, end) range in this view to the original string."""
        if start >= end or not self.spans:
            return (0, 0)
        chunk = self.spans[max(0, start):min(len(self.spans), end)]
        if not chunk:
            return (0, 0)
        return (min(s[0] for s in chunk), max(s[1] for s in chunk))


def _is_invisible(ch: str) -> bool:
    return ch in INVISIBLE_CHARS or unicodedata.category(ch) == "Cf"


def build_normalized_view(original: str) -> TextView:
    """NFKC-normalize each character and drop invisible format characters."""
    if original.isascii():
        # ASCII has no invisible Cf characters and NFKC is the identity.
        return TextView("normalized", original, [(i, i + 1) for i in range(len(original))])
    out: List[str] = []
    spans: List[Tuple[int, int]] = []
    for i, ch in enumerate(original):
        if _is_invisible(ch):
            continue
        nk = unicodedata.normalize("NFKC", ch)
        for c in nk:
            out.append(c)
            spans.append((i, i + 1))
    return TextView("normalized", "".join(out), spans)


def build_folded_view(base: TextView) -> TextView:
    if base.text.isascii():
        low = base.text.lower()
        if len(low) == len(base.text):
            return TextView("folded", low, base.spans)
    out: List[str] = []
    spans: List[Tuple[int, int]] = []
    for ch, sp in zip(base.text, base.spans):
        low = ch.lower()
        if len(low) == 1:
            out.append(low)
            spans.append(sp)
        else:
            for c in low:
                out.append(c)
                spans.append(sp)
    return TextView("folded", "".join(out), spans)


def build_compact_view(base: TextView) -> TextView:
    """Strip all non-alphanumeric characters; used for registry matching only."""
    out: List[str] = []
    spans: List[Tuple[int, int]] = []
    for ch, sp in zip(base.text, base.spans):
        if ch.isalnum():
            out.append(ch)
            spans.append(sp)
    return TextView("compact", "".join(out), spans)


def _url_decode_once(base: TextView) -> Optional[TextView]:
    text = base.text
    n = len(text)
    out: List[str] = []
    spans: List[Tuple[int, int]] = []
    changed = False
    i = 0
    while i < n:
        if text[i] == "%" and i + 2 < n and re.fullmatch(r"[0-9A-Fa-f]{2}", text[i + 1:i + 3]):
            j = i
            raw = bytearray()
            start_span = base.spans[i]
            while j + 2 < n and text[j] == "%" and re.fullmatch(r"[0-9A-Fa-f]{2}", text[j + 1:j + 3]):
                raw.append(int(text[j + 1:j + 3], 16))
                j += 3
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                out.append(text[i])
                spans.append(base.spans[i])
                i += 1
                continue
            end_span = base.spans[j - 1]
            for c in decoded:
                out.append(c)
                spans.append((min(start_span[0], end_span[0]), max(start_span[1], end_span[1])))
            changed = True
            i = j
        else:
            out.append(text[i])
            spans.append(base.spans[i])
            i += 1
    if not changed:
        return None
    return TextView(base.name + "_url", "".join(out), spans)


def build_url_views(base: TextView, max_rounds: int = 2) -> List[TextView]:
    views: List[TextView] = []
    cur = base
    for r in range(1, max_rounds + 1):
        nxt = _url_decode_once(cur)
        if nxt is None:
            break
        nxt = TextView(f"url_decoded_{r}", nxt.text, nxt.spans)
        views.append(nxt)
        cur = nxt
    return views


def _printable_text(s: str) -> bool:
    if len(s) < 3:
        return False
    good = sum(1 for c in s if c.isprintable() or c in "\r\n\t")
    return good / len(s) >= 0.9


def _decoded_child_view(base: TextView, name: str, start: int, end: int, decoded: str) -> TextView:
    orig = base.map_span(start, end)
    spans = [orig] * len(decoded)
    return TextView(name, decoded, spans)


def build_b64_views(base: TextView) -> List[TextView]:
    """Detect bounded, printable Base64 blobs and expose decoded views."""
    views: List[TextView] = []
    for m in _B64_RE.finditer(base.text):
        token = m.group(0)
        if not any(c.isupper() for c in token) or not any(c.islower() for c in token):
            continue
        core = token.rstrip("=")
        if len(core) % 4 == 1:
            continue
        std = core.replace("-", "+").replace("_", "/")
        padded = std + "=" * ((4 - len(std) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            reencoded = base64.b64encode(raw).decode().rstrip("=")
        except Exception:
            continue
        if reencoded != std.rstrip("="):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not _printable_text(decoded):
            continue
        views.append(_decoded_child_view(base, "b64_decoded", m.start(), m.end(), decoded))
    return views


def build_hex_views(base: TextView) -> List[TextView]:
    """Detect bounded printable hexadecimal-encoded blobs."""
    views: List[TextView] = []
    for m in _HEX_RE.finditer(base.text):
        token = m.group(0)
        if len(token) % 2 != 0 or not any(ch.isdigit() for ch in token):
            continue
        try:
            raw = bytes.fromhex(token)
        except ValueError:
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not _printable_text(decoded):
            continue
        views.append(_decoded_child_view(base, "hex_decoded", m.start(), m.end(), decoded))
    return views


def build_rot13_view(base: TextView) -> TextView:
    # The stdlib rot13 codec maps ASCII letters only and preserves string length,
    # so the span map is the identity (one call instead of a per-char loop).
    try:
        rotated = codecs.encode(base.text, "rot_13")
        if isinstance(rotated, str) and len(rotated) == len(base.text):
            return TextView("rot13_decoded", rotated, base.spans)
    except Exception:
        pass
    out_chars: List[str] = []
    spans: List[Tuple[int, int]] = []
    for ch, sp in zip(base.text, base.spans):
        if ch.isascii() and ch.isalpha():
            out_chars.append(codecs.encode(ch, "rot_13"))
            spans.append(sp)
        else:
            out_chars.append(ch)
            spans.append(sp)
    return TextView("rot13_decoded", "".join(out_chars), spans)


def build_hangul_spoken_view(base: TextView) -> Optional[TextView]:
    """Translate runs of Korean spoken digit syllables (공일공...) to digits.

    Only runs of at least 6 consecutive digit syllables joined by spaces or
    hyphens are translated, which keeps ordinary Korean prose (이, 오, 구...)
    untouched.
    """
    text = base.text
    n = len(text)
    out_chars: List[str] = []
    spans: List[Tuple[int, int]] = []
    changed = False
    i = 0
    while i < n:
        if text[i] in _HANGUL_DIGITS:
            # Collect a run of syllables separated only by _SPOKEN_SEPS.
            syl_idx: List[int] = []
            last_syl = i
            j = i
            while j < n:
                if text[j] in _HANGUL_DIGITS:
                    syl_idx.append(j)
                    last_syl = j
                    j += 1
                elif text[j] in _SPOKEN_SEPS:
                    k = j
                    while k < n and text[k] in _SPOKEN_SEPS:
                        k += 1
                    if k < n and text[k] in _HANGUL_DIGITS:
                        j = k
                    else:
                        break
                else:
                    break
            if len(syl_idx) >= _SPOKEN_MIN_SYLLABLES:
                for idx in syl_idx:
                    out_chars.append(_HANGUL_DIGITS[text[idx]])
                    spans.append(base.spans[idx])
                changed = True
                i = last_syl + 1
                continue
        out_chars.append(text[i])
        spans.append(base.spans[i])
        i += 1
    if not changed:
        return None
    return TextView("hangul_spoken", "".join(out_chars), spans)


def build_all_views(original: str, enable_decoding: bool = True,
                    include_registry_views: bool = True) -> List[TextView]:
    """Build the full set of inspection views for a string.

    ``include_registry_views=False`` skips folded/compact/rot13 views (which
    detectors already skip) when the taint registry is empty — identical
    verdicts, less work on the hot path.
    """
    norm = build_normalized_view(original)
    views: List[TextView] = [norm]

    if include_registry_views:
        folded = build_folded_view(norm)
        compact = build_compact_view(norm)
        rot13 = build_rot13_view(norm)
    spoken = build_hangul_spoken_view(norm)

    if enable_decoding:
        url_views = build_url_views(norm, max_rounds=2)
        views.extend(url_views)
        decode_bases: List[TextView] = [norm] + url_views[:1]
        for idx, base in enumerate(decode_bases):
            for child in build_b64_views(base):
                views.append(TextView(f"b64_decoded_{idx}", child.text, child.spans))
            for child in build_hex_views(base):
                views.append(TextView(f"hex_decoded_{idx}", child.text, child.spans))

    if spoken is not None:
        views.append(spoken)
    if include_registry_views:
        views.append(folded)
        views.append(compact)
        views.append(rot13)
    return views


def merge_covering_span(spans: Sequence[Tuple[int, int]], start: int, end: int) -> Tuple[int, int]:
    """Original span covering the inclusive range of view chars [start, end]."""
    if not spans:
        return (0, 0)
    chunk = spans[start:end + 1]
    return (min(s[0] for s in chunk), max(s[1] for s in chunk))
