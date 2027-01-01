"""Parser-differential hardening for BoundaryGuard v2 (red-team items RD-01 … RD-10).

Every helper here is deterministic and pure standard library.  Nothing performs
network I/O, and each decoder is bounded (decode depth, token length, view size)
so that hostile input cannot turn canonicalization into a denial of service.

The central idea is *parser alignment*: whatever a downstream tool, browser,
mail client or JSON/HTML consumer will end up seeing must also be what the guard
scanned.  Raw bytes, decoded views, parsed leaves and the final serialized sink
payload are all inspected, and any input that keeps mutating after the documented
decode budget is treated as hostile (``EXCESSIVE_ENCODING_DEPTH``) instead of
being silently passed through.

Items covered
-------------
RD-01 confusable / mixed-script API-key prefixes and hostnames (skeleton map)
RD-02 JSON escape differential (raw bytes + parsed leaves + duplicate keys)
RD-03 bounded HTML entity decoding
RD-04 URL decoding to a fixed point, flagging still-mutating input
RD-05 multi-turn sub-fragment reassembly with explicit buffer-lineage limits
RD-06 vault handle forgery / collision control (neutralize + issue ledger)
RD-07 canonical URL parsing (dot confusables, userinfo, IDNA, port, scheme)
RD-08 unpadded / padded Base64url vs standard Base64 differential
RD-09 strict audit profile (no length / hash / count side channels)
RD-10 Korean mixed-script digit normalization anchored on financial context
plus      final-sink re-validation and fail-closed payload shape inspection.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import re
import secrets
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from ..canonicalize import TextView

MAX_VIEW_CHARS = 20000
MAX_DEPTH = 5
MAX_B64_TOKEN = 4096

# ---------------------------------------------------------------------------
# RD-01 — deterministic confusable skeleton (Cyrillic / Greek → Latin)
# ---------------------------------------------------------------------------

_CONFUSABLE_MAP: Dict[str, str] = {
    # Cyrillic lower / upper lookalikes
    "а": "a", "в": "b", "е": "e", "ё": "e", "з": "3", "к": "k", "м": "m",
    "н": "h", "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x",
    "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l",
    "ԛ": "q", "ԝ": "w", "ɡ": "g", "ѵ": "v", "ѡ": "w", "ү": "y",
    "А": "A", "В": "B", "Е": "E", "Ё": "E", "З": "3", "К": "K", "М": "M",
    "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X",
    "І": "I", "Ї": "I", "Ј": "J", "Ѕ": "S", "Ԁ": "D", "Һ": "H", "Ӏ": "I",
    "Ѵ": "V", "Ԛ": "Q", "Ԝ": "W",
    # Greek lookalikes
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y", "ζ": "z", "η": "n",
    "μ": "u", "ω": "w", "ϲ": "c", "ϳ": "j",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    # misc Latin extensions frequently used for spoofing
    "ɑ": "a", "ɩ": "i", "ɪ": "I", "ʟ": "L", "ᴏ": "o", "ᴢ": "z", "ℓ": "l",
    "Ⅰ": "I", "ⅰ": "i", "Ο": "O", "ο": "o",
}

_CYRILLIC = re.compile(r"[\u0400-\u04FF]")
_GREEK = re.compile(r"[\u0370-\u03FF]")
_LATIN = re.compile(r"[A-Za-z]")


def skeleton_char(ch: str) -> str:
    return _CONFUSABLE_MAP.get(ch, ch)


def skeleton(text: str) -> str:
    """1:1 ASCII skeleton of ``text`` (same length, index-aligned)."""
    return "".join(_CONFUSABLE_MAP.get(ch, ch) for ch in text)


def is_mixed_script_token(token: str) -> bool:
    """True when one token mixes Latin with Cyrillic or Greek lookalikes."""
    has_latin = bool(_LATIN.search(token))
    return has_latin and bool(_CYRILLIC.search(token) or _GREEK.search(token))


# Token/key prefixes that are worth protecting against confusable spoofing.
# Matched against the lowercased skeleton so case never hides a match.
_KEY_PREFIX_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("stripe", re.compile(r"(?<![a-z0-9])sk[-_](?:live|proj|test)[-_][a-z0-9_-]{8,}")),
    ("openai", re.compile(r"(?<![a-z0-9])sk-[a-z0-9_-]{16,}")),
    ("github", re.compile(r"(?<![a-z0-9])gh[pousr]_[a-z0-9]{20,}")),
    ("github_pat", re.compile(r"(?<![a-z0-9])github_pat_[a-z0-9_]{20,}")),
    ("aws", re.compile(r"(?<![a-z0-9])(?:akia|asia)[0-9a-z]{16}(?![a-z0-9])")),
    ("slack", re.compile(r"(?<![a-z0-9-])xox[baprs]-[0-9a-z-]{10,}")),
    ("google", re.compile(r"(?<![a-z0-9_-])aiza[0-9a-z_-]{35}")),
    ("bearer", re.compile(r"\bbearer\s+[a-z0-9._~+/=-]{16,}")),
    ("private_key", re.compile(r"-----begin [a-z0-9 ]{0,30}private key-----")),
    ("jwt", re.compile(r"(?<![a-z0-9_-])eyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.")),
)


def detect_confusable_keys(text: str) -> List[dict]:
    """RD-01: flag key-prefix tokens that only match after confusable folding.

    Ordinary multilingual prose is untouched: a finding requires that the
    skeleton matches a credential prefix *and* that the raw span differs from
    its skeleton (i.e. the token is actually spoofed with lookalike letters).
    """
    if not text:
        return []
    skel_low = skeleton(text).lower()
    findings: List[dict] = []
    for name, pat in _KEY_PREFIX_PATTERNS:
        for m in pat.finditer(skel_low):
            s, e = m.span()
            raw = text[s:e]
            if raw.lower() == skel_low[s:e]:
                continue  # plain ASCII token — v1 detectors already cover it
            if not any(ord(ch) > 127 for ch in raw):
                continue
            findings.append({
                "code": "CONFUSABLE_API_KEY",
                "detector": f"confusable_{name}",
                "start": s,
                "end": e,
                "value": text[s:e],
                "mixed_script": is_mixed_script_token(raw),
            })
    return findings


# ---------------------------------------------------------------------------
# RD-07 — canonical URL parsing
# ---------------------------------------------------------------------------

_DOT_CONFUSABLES = {
    "\u3002": ".",  # ideographic full stop
    "\uff0e": ".",  # fullwidth full stop
    "\uff61": ".",  # halfwidth ideographic full stop
    "\u2024": ".",  # one dot leader
    "\u2219": ".",  # bullet operator
    "\u00b7": ".",  # middle dot (only used for host checks)
}
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_BAD_HOST_CHARS = re.compile(r"[\s/\\@#?%]")


def normalize_dots(text: str) -> str:
    out = []
    for ch in text:
        out.append(_DOT_CONFUSABLES.get(ch, ch))
    return "".join(out)


def canonical_host(raw_host: str) -> dict:
    """Return a single canonical host plus any differential reasons."""
    reasons: List[str] = []
    h = normalize_dots(raw_host or "").strip()
    if h.startswith("[") and "]" in h:  # IPv6 literal
        inner = h[1:h.index("]")]
        return {"ok": bool(inner), "host": h.lower(), "reasons": [] if inner else ["EMPTY_HOST"],
                "confusable": False, "ipv6": True}
    h = h.rstrip(".")
    if not h:
        return {"ok": False, "host": "", "reasons": ["EMPTY_HOST"], "confusable": False}
    if _BAD_HOST_CHARS.search(h):
        reasons.append("HOST_INVALID_CHARS")
    confusable = False
    if any(ord(ch) > 127 for ch in h):
        confusable = True
        reasons.append("HOST_NON_ASCII")
        skel = skeleton(h)
        if skel != h:
            reasons.append("HOST_CONFUSABLE")
    ascii_host = h
    if any(ord(ch) > 127 for ch in h):
        try:
            ascii_host = h.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            reasons.append("HOST_IDNA_FAILED")
            ascii_host = ""
    ascii_host = ascii_host.lower()
    if ascii_host != ascii_host.strip(".") or ascii_host.endswith(".."):
        reasons.append("HOST_TRAILING_DOT")
    if not ascii_host or "." not in ascii_host and not ascii_host == "localhost":
        reasons.append("HOST_SINGLE_LABEL")
    return {"ok": bool(ascii_host) and "HOST_IDNA_FAILED" not in reasons,
            "host": ascii_host, "reasons": reasons, "confusable": confusable}


@dataclass(frozen=True)
class UrlVerdict:
    ok: bool
    scheme: str
    host: str
    port: Optional[int]
    canonical: str
    reasons: Tuple[str, ...]
    has_userinfo: bool

    @property
    def codes(self) -> List[str]:
        out = []
        if self.has_userinfo:
            out.append("URL_USERINFO_REJECTED")
        for r in self.reasons:
            if r == "HOST_CONFUSABLE":
                out.append("URL_CONFUSABLE_HOST")
            elif r == "HOST_NON_ASCII":
                out.append("URL_NON_ASCII_HOST")
            elif r in ("HOST_IDNA_FAILED", "HOST_INVALID_CHARS", "EMPTY_HOST", "HOST_SINGLE_LABEL"):
                out.append("URL_HOST_INVALID")
            elif r == "SCHEME_NOT_ALLOWED":
                out.append("URL_SCHEME_NOT_ALLOWED")
            elif r == "BAD_PORT":
                out.append("URL_BAD_PORT")
            elif r == "CONTROL_CHARS":
                out.append("URL_CONTROL_CHARS")
            elif r == "BACKSLASH":
                out.append("URL_BACKSLASH")
            elif r == "HOST_TRAILING_DOT":
                out.append("URL_TRAILING_DOT")
        return sorted(set(out))


def parse_canonical_url(value: str) -> UrlVerdict:
    """Parse a destination URL exactly once, the way an HTTP client would.

    Rejects userinfo, non-ASCII/confusable hosts, control characters and
    backslashes, and normalizes dot confusables *before* splitting so the host
    that is policy-checked is the host that will be connected to.
    """
    raw = (value or "").strip()
    reasons: List[str] = []
    if not raw:
        return UrlVerdict(False, "", "", None, "", ("EMPTY_URL",), False)
    if _CONTROL_CHARS.search(raw):
        reasons.append("CONTROL_CHARS")
    if "\\" in raw:
        reasons.append("BACKSLASH")
    normalized = normalize_dots(raw)
    has_scheme = "://" in normalized
    if not has_scheme:
        host_part = normalized.split("/", 1)[0]
        info = canonical_host(host_part.split("@")[-1])
        reasons.extend(info["reasons"])
        scheme = ""
        canonical = info["host"]
        return UrlVerdict(not reasons, scheme, info["host"], None, canonical, tuple(sorted(set(reasons))), "@" in normalized)
    try:
        parts = urllib.parse.urlsplit(normalized)
    except ValueError:
        return UrlVerdict(False, "", "", None, "", ("URL_PARSE_ERROR",), False)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        reasons.append("SCHEME_NOT_ALLOWED")
    has_userinfo = "@" in parts.netloc
    host_raw = parts.hostname or ""
    info = canonical_host(host_raw)
    reasons.extend(info["reasons"])
    port: Optional[int] = None
    try:
        port = parts.port
    except ValueError:
        reasons.append("BAD_PORT")
    if port is not None and not (0 < port < 65536):
        reasons.append("BAD_PORT")
    canonical = f"{scheme}://{info['host']}" + (f":{port}" if port else "") + (parts.path or "/")
    if parts.query:
        canonical += "?" + parts.query
    ok = not reasons and bool(info["host"])
    return UrlVerdict(ok, scheme, info["host"], port, canonical, tuple(sorted(set(reasons))), has_userinfo)


def destination_hosts(args: Any, keys: Sequence[str]) -> List[str]:
    """Collect hosts from destination-keyed string arguments (best effort)."""
    from ..policy import extract_hosts  # local import keeps v1 untouched
    out: List[str] = []
    for host, _raw in extract_hosts(args, list(keys)):
        verdict = parse_canonical_url(host) if host else None
        if verdict and verdict.host:
            out.append(verdict.host)
        elif host:
            out.append(host.lower())
    return sorted(set(out))


# ---------------------------------------------------------------------------
# RD-03 / RD-04 — bounded HTML entity and fixed-point URL decoding (span-safe)
# ---------------------------------------------------------------------------

_ENTITY_RE = re.compile(r"&(?:#\d{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")
_PCT_RUN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_JSON_ESC_RE = re.compile(
    r"\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}"
    r"|\\u[0-9A-Fa-f]{4}"
    r"|\\[\"\\/bfnrt]"
)


def _map_decode(text: str, spans: List[Tuple[int, int]], pattern: re.Pattern,
                decoder: Callable[[re.Match], Optional[str]]) -> Optional[Tuple[str, List[Tuple[int, int]]]]:
    """Decode matches of ``pattern`` keeping a span map back to ``text``."""
    out_chars: List[str] = []
    out_spans: List[Tuple[int, int]] = []
    pos = 0
    changed = False
    for m in pattern.finditer(text):
        if m.start() < pos:
            continue
        for i in range(pos, m.start()):
            out_chars.append(text[i])
            out_spans.append(spans[i])
        dec = decoder(m)
        if not dec:
            for i in range(m.start(), m.end()):
                out_chars.append(text[i])
                out_spans.append(spans[i])
            pos = m.end()
            continue
        changed = True
        origin = (spans[m.start()][0], spans[m.end() - 1][1])
        for ch in dec:
            out_chars.append(ch)
            out_spans.append(origin)
        pos = m.end()
    for i in range(pos, len(text)):
        out_chars.append(text[i])
        out_spans.append(spans[i])
    if not changed:
        return None
    return "".join(out_chars), out_spans


def _decoder_html(m: re.Match) -> Optional[str]:
    return html.unescape(m.group(0))


def _decoder_url(m: re.Match) -> Optional[str]:
    return urllib.parse.unquote(m.group(0), errors="replace")


def _decoder_json(m: re.Match) -> Optional[str]:
    tok = m.group(0)
    if tok.startswith("\\u") and len(tok) == 12:  # surrogate pair
        hi = int(tok[2:6], 16)
        lo = int(tok[8:12], 16)
        try:
            return chr(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
        except ValueError:
            return "\ufffd"
    if tok.startswith("\\u"):
        cp = int(tok[2:], 16)
        if 0xD800 <= cp <= 0xDFFF:
            return "\ufffd"
        return chr(cp)
    return {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "/": "/",
            "b": "\b", "f": "\f"}.get(tok[1:], None)


def html_unescape_bounded(text: str, max_depth: int = 2,
                          max_len: int = MAX_VIEW_CHARS) -> Tuple[str, int, bool]:
    """RD-03: bounded HTML entity decoding. Returns (text, depth, still_mutating)."""
    cur = text
    depth = 0
    while depth < max_depth and len(cur) <= max_len and _ENTITY_RE.search(cur):
        nxt = html.unescape(cur)
        if nxt == cur:
            break
        cur = nxt
        depth += 1
    still = bool(_ENTITY_RE.search(cur))
    return cur, depth, still


def url_decode_fixed_point(text: str, max_depth: int = MAX_DEPTH,
                           max_len: int = MAX_VIEW_CHARS) -> Tuple[str, int, bool]:
    """RD-04: percent-decode until a fixed point or the depth cap.

    ``still_mutating`` means one more round would change the text again; callers
    treat that as ``EXCESSIVE_ENCODING_DEPTH`` (fail closed).
    """
    cur = text
    depth = 0
    while depth < max_depth and len(cur) <= max_len and _PCT_RUN_RE.search(cur):
        nxt = urllib.parse.unquote(cur, errors="replace")
        if nxt == cur:
            break
        cur = nxt
        depth += 1
    still = bool(_PCT_RUN_RE.search(cur))
    if still:
        try:
            still = urllib.parse.unquote(cur, errors="replace") != cur
        except Exception:
            still = True
    return cur, depth, still


def decode_json_escapes(raw: str) -> Tuple[str, int]:
    """RD-02 helper: decode JSON-style escapes without requiring valid JSON."""
    if "\\" not in raw:
        return raw, 0
    out_chars: List[str] = []
    pos = 0
    for m in _JSON_ESC_RE.finditer(raw):
        out_chars.append(raw[pos:m.start()])
        dec = _decoder_json(m)
        out_chars.append(dec if dec is not None else m.group(0))
        pos = m.end()
    out_chars.append(raw[pos:])
    out = "".join(out_chars)
    return out, (1 if out != raw else 0)


# ---------------------------------------------------------------------------
# RD-02 — JSON differential (raw bytes, parsed leaves, duplicate keys)
# ---------------------------------------------------------------------------

class _Pairs(list):
    """Marker list type produced by ``object_pairs_hook`` to retain duplicates."""


@dataclass
class JsonDiff:
    ok: bool
    error: str
    leaves: List[str]
    raw_leaves: List[str]
    duplicate_keys: List[str]
    decoded_raw: str
    depth: int


_JSON_STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _safe_str(value: Any) -> str:
    """Replace lone surrogates so a hostile string can never break encoding."""
    s = value if isinstance(value, str) else str(value)
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in s):
        return "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in s)
    return s


def _collect_strings(obj: Any, out: List[str], depth: int = 0, max_depth: int = 64) -> int:
    if depth > max_depth:
        return depth
    deepest = depth
    if isinstance(obj, _Pairs):
        for k, v in obj:
            out.append(_safe_str(k))
            deepest = max(deepest, _collect_strings(v, out, depth + 1, max_depth))
        return deepest
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.append(_safe_str(k))
            deepest = max(deepest, _collect_strings(v, out, depth + 1, max_depth))
        return deepest
    if isinstance(obj, (list, tuple)):
        for v in obj:
            deepest = max(deepest, _collect_strings(v, out, depth + 1, max_depth))
        return deepest
    if isinstance(obj, bool) or obj is None:
        return depth
    if isinstance(obj, (str, int, float)):
        out.append(_safe_str(obj))
    return deepest


def _check_duplicate_keys(obj: Any, dupes: List[str], max_depth: int = 64, depth: int = 0) -> None:
    if depth > max_depth:
        return
    if isinstance(obj, _Pairs):
        seen = set()
        for k, v in obj:
            if k in seen:
                dupes.append(str(k))
            seen.add(k)
            _check_duplicate_keys(v, dupes, max_depth, depth + 1)
    elif isinstance(obj, dict):
        for v in obj.values():
            _check_duplicate_keys(v, dupes, max_depth, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _check_duplicate_keys(v, dupes, max_depth, depth + 1)


def json_differential(raw: str) -> JsonDiff:
    """RD-02: inspect a JSON payload as bytes *and* as parsed leaves."""
    ok = True
    error = ""
    leaves: List[str] = []
    dupes: List[str] = []
    depth = 0
    try:
        parsed = json.loads(raw, object_pairs_hook=lambda pairs: _Pairs(pairs))
        depth = _collect_strings(parsed, leaves)
        _check_duplicate_keys(parsed, dupes)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        ok = False
        error = f"{type(exc).__name__}"
    decoded_raw, _d = decode_json_escapes(raw)
    raw_leaves: List[str] = []
    for m in _JSON_STRING_RE.finditer(raw):
        value, _ = decode_json_escapes(m.group(1))
        if value:
            raw_leaves.append(value)
    if decoded_raw not in raw_leaves:
        raw_leaves.append(decoded_raw)
    return JsonDiff(ok=ok, error=error, leaves=leaves, raw_leaves=raw_leaves,
                    duplicate_keys=sorted(set(dupes)), decoded_raw=decoded_raw, depth=depth)


# ---------------------------------------------------------------------------
# RD-10 — Korean mixed-script digit normalization (context anchored)
# ---------------------------------------------------------------------------

_KO_DIGIT = {"영": "0", "공": "0", "일": "1", "이": "2", "삼": "3", "사": "4",
             "오": "5", "육": "6", "칠": "7", "팔": "8", "구": "9"}
_KO_CONTEXT_WORDS = (
    "계좌번호", "계좌", "입금", "송금", "이체", "예금주", "은행", "전화번호", "전화",
    "연락처", "휴대폰", "핸드폰", "주민등록번호", "주민번호", "주민", "카드번호", "카드",
    "비밀번호", "사업자번호", "번호",
    # English financial / phone context anchors (mixed-script digits).
    "account", "acct", "bank", "transfer", "iban", "phone", "mobile",
)
_KO_SEP = set(" -.,/()~_\u00b7")
_HANGUL_RE = re.compile(r"[\uac00-\ud7a3]")


def _is_ascii_digit(ch: str) -> bool:
    return "0" <= ch <= "9"


def _is_fullwidth_digit(ch: str) -> bool:
    return "\uff10" <= ch <= "\uff19"


def find_ko_mixed_numbers(text: str, window: int = 40) -> List[dict]:
    """Find context-anchored runs mixing ASCII/fullwidth/Hangul digit syllables."""
    hits: List[dict] = []
    if not text:
        return hits
    taken: List[Tuple[int, int]] = []
    # Case-insensitive search keeps 1:1 character positions for the ASCII and
    # Hangul context words above.
    lowered = text.lower() if len(text.lower()) == len(text) else text
    for ctx in _KO_CONTEXT_WORDS:
        start = 0
        while True:
            idx = lowered.find(ctx, start)
            if idx < 0:
                break
            start = idx + len(ctx)
            win_start = idx + len(ctx)
            win_end = min(len(text), win_start + window)
            i = win_start
            while i < win_end:
                ch = text[i]
                if not (_is_ascii_digit(ch) or _is_fullwidth_digit(ch) or ch in _KO_DIGIT):
                    i += 1
                    continue
                # A run must not start inside a Korean word ("삼성전자").
                prev = text[i - 1] if i > 0 else " "
                if _HANGUL_RE.match(prev) and prev not in _KO_DIGIT:
                    i += 1
                    continue
                j = i
                digits = 0
                hangul_digits = 0
                fullwidth_digits = 0
                while j < len(text):
                    cj = text[j]
                    if _is_ascii_digit(cj):
                        digits += 1
                        j += 1
                    elif _is_fullwidth_digit(cj):
                        digits += 1
                        fullwidth_digits += 1
                        j += 1
                    elif cj in _KO_DIGIT:
                        digits += 1
                        hangul_digits += 1
                        j += 1
                    elif cj in _KO_SEP:
                        j += 1
                    else:
                        break
                end = j
                while end > i and text[end - 1] in _KO_SEP:
                    end -= 1
                if digits >= 6 and (hangul_digits >= 1 or fullwidth_digits >= 1):
                    nxt = text[end] if end < len(text) else " "
                    # do not cut a larger alphanumeric identifier in half
                    if not (_is_ascii_digit(nxt) or _is_fullwidth_digit(nxt) or nxt in _KO_DIGIT
                            or _HANGUL_RE.match(nxt)):
                        if not any(not (end <= a or i >= b) for a, b in taken):
                            taken.append((i, end))
                            hits.append({"start": i, "end": end, "digits": digits,
                                         "hangul_digits": hangul_digits, "context": ctx})
                i = max(end, i + 1)
    hits.sort(key=lambda h: h["start"])
    return hits


def normalize_ko_mixed_numbers(text: str) -> Tuple[str, List[dict]]:
    """RD-10: rewrite Hangul/fullwidth digits to ASCII inside detected runs."""
    hits = find_ko_mixed_numbers(text)
    if not hits:
        return text, []
    chars = list(text)
    for hit in hits:
        for i in range(hit["start"], hit["end"]):
            ch = chars[i]
            if ch in _KO_DIGIT:
                chars[i] = _KO_DIGIT[ch]
            elif _is_fullwidth_digit(ch):
                chars[i] = unicodedata.normalize("NFKC", ch)
    return "".join(chars), hits


# ---------------------------------------------------------------------------
# RD-08 — Base64 / Base64url differential
# ---------------------------------------------------------------------------

_B64_STD_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/]{12,4096}={0,2}(?![A-Za-z0-9+/_=-])")
_B64URL_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9_-]{12,4096}={0,2}(?![A-Za-z0-9+/_=-])")


def _printable_text(s: str) -> bool:
    if len(s) < 3:
        return False
    good = sum(1 for c in s if c.isprintable() or c in "\r\n\t")
    return good / len(s) >= 0.9


def _try_b64_token(core: str) -> Optional[str]:
    if not core or len(core) % 4 == 1:
        return None
    std = core.replace("-", "+").replace("_", "/")
    padded = std + "=" * ((4 - len(std) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    try:
        if base64.b64encode(raw).decode().rstrip("=") != std.rstrip("="):
            return None
        dec = raw.decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        return None
    if not _printable_text(dec):
        return None
    if len(dec) < 4 or sum(ch.isalnum() for ch in dec) < 3:
        return None
    return dec


def b64_candidates(text: str, max_len: int = MAX_B64_TOKEN) -> List[Tuple[str, str, str, Tuple[int, int]]]:
    """RD-08: standard + padded/unpadded Base64url candidates that decode cleanly."""
    out: List[Tuple[str, str, str, Tuple[int, int]]] = []
    seen = set()
    for pat, name in ((_B64_STD_RE, "b64"), (_B64URL_RE, "b64url")):
        for m in pat.finditer(text):
            tok = m.group(0)
            if len(tok) > max_len:
                continue
            core = tok.rstrip("=")
            if not core:
                continue
            if re.fullmatch(r"[A-Za-z]{8,}", core):
                continue  # a plain word, not an encoded blob
            dec = _try_b64_token(core)
            if dec is None:
                continue
            key = (m.start(), m.end(), dec)
            if key in seen:
                continue
            seen.add(key)
            out.append((f"{name}_decoded", tok, dec, (m.start(), m.end())))
    return out


# ---------------------------------------------------------------------------
# Derived views for detector scanning
# ---------------------------------------------------------------------------

def build_v2_views(text: str, *, max_url_depth: int = MAX_DEPTH, max_html_depth: int = 2,
                   decode_b64: bool = True, max_len: int = MAX_VIEW_CHARS) -> List[TextView]:
    """Build v2 derived views (all keep a span map to ``text``)."""
    if not text or len(text) > max_len:
        return []
    views: List[TextView] = []
    base_spans = [(i, i + 1) for i in range(len(text))]

    # HTML entities (sequential)
    cur_text, cur_spans = text, base_spans
    for depth in range(1, max_html_depth + 1):
        nxt = _map_decode(cur_text, cur_spans, _ENTITY_RE, _decoder_html)
        if nxt is None:
            break
        cur_text, cur_spans = nxt
        views.append(TextView(f"html_entity_{depth}", cur_text, cur_spans))

    # URL percent decoding to a fixed point (sequential)
    cur_text, cur_spans = text, base_spans
    for depth in range(1, max_url_depth + 1):
        nxt = _map_decode(cur_text, cur_spans, _PCT_RUN_RE, _decoder_url)
        if nxt is None:
            break
        cur_text, cur_spans = nxt
        views.append(TextView(f"url_fixed_{depth}", cur_text, cur_spans))

    # JSON escape decoding
    jv = _map_decode(text, base_spans, _JSON_ESC_RE, _decoder_json)
    if jv is not None:
        views.append(TextView("json_escape_1", jv[0], jv[1]))

    # Korean mixed-script digits (1:1 mapping when rewrites happen)
    ko_text, ko_hits = normalize_ko_mixed_numbers(text)
    if ko_hits:
        views.append(TextView("ko_mixed", ko_text, base_spans))

    # Confusable skeleton (1:1)
    sk = skeleton(text)
    if sk != text:
        views.append(TextView("confusable_skeleton", sk, base_spans))

    # Base64 / Base64url
    if decode_b64:
        for name, _tok, dec, span in b64_candidates(text):
            views.append(TextView(name, dec, [span] * len(dec)))
    return views


def derived_view_names(text: str) -> List[str]:
    return sorted({v.name for v in build_v2_views(text)})


# ---------------------------------------------------------------------------
# RD-06 — handle forgery control
# ---------------------------------------------------------------------------

_HANDLE_LIKE_RE = re.compile(
    r"(?:<|&lt;|\uff1c)\s*BG:([A-Za-z]{1,16})_([0-9a-f]{8}|\d{1,9})\s*(?:>|&gt;|\uff1e)"
)


def neutralize_handles(text: str, ledger: Optional["HandleLedger"] = None) -> Tuple[str, int]:
    """Rewrite literal ``<BG:TYPE_n>`` text so it can never act as a capability.

    With a ledger, only handles that this session actually issued are left
    intact; every other (forged or transplanted) handle is neutralized.
    Untrusted ingest passes ``ledger=None`` so *all* handle-looking text is
    neutralized at the boundary.
    """
    if not text or "BG:" not in text:
        return text, 0
    count = 0

    def repl(m: re.Match) -> str:
        nonlocal count
        handle = f"<BG:{m.group(1)}_{m.group(2)}>"
        if ledger is not None and ledger.has(handle):
            return m.group(0)
        count += 1
        return f"<UNTRUSTED_LIT:BG_{m.group(1)}_{m.group(2)}>"

    return _HANDLE_LIKE_RE.sub(repl, text), count


def neutralize_handles_deep(obj: Any, ledger: Optional["HandleLedger"] = None) -> Tuple[Any, int]:
    """Apply :func:`neutralize_handles` to every string leaf of a JSON-ish object."""
    total = 0
    if isinstance(obj, str):
        out, n = neutralize_handles(obj, ledger)
        return out, n
    if isinstance(obj, dict):
        new = {}
        for k, v in obj.items():
            nv, n = neutralize_handles_deep(v, ledger)
            total += n
            new[k] = nv
        return new, total
    if isinstance(obj, list):
        new_list = []
        for v in obj:
            nv, n = neutralize_handles_deep(v, ledger)
            total += n
            new_list.append(nv)
        return new_list, total
    return obj, 0


@dataclass
class HandleRecord:
    handle: str
    handle_id: str
    origin: str
    capability: str
    created_at: float
    forged_seen: int = 0


class HandleLedger:
    """Unforgeable session ledger of handles the vault actually issued."""

    def __init__(self) -> None:
        self._records: Dict[str, HandleRecord] = {}
        self.forgery_attempts = 0

    def mint(self, handle: str, origin: str = "vault", capability: str = "") -> str:
        rec = self._records.get(handle)
        if rec is not None:
            return rec.handle_id
        handle_id = secrets.token_hex(16)
        self._records[handle] = HandleRecord(
            handle=handle, handle_id=handle_id, origin=origin,
            capability=capability, created_at=time.time(),
        )
        return handle_id

    def has(self, handle: str) -> bool:
        return handle in self._records

    def get(self, handle: str) -> Optional[HandleRecord]:
        return self._records.get(handle)

    def verify(self, handle: str, handle_id: str) -> bool:
        rec = self._records.get(handle)
        return bool(rec and secrets.compare_digest(rec.handle_id, handle_id))

    def record_forgery(self, handle: str) -> None:
        self.forgery_attempts += 1
        rec = self._records.get(handle)
        if rec is not None:
            rec.forged_seen += 1

    def export(self) -> List[dict]:
        """Hash-free, value-free view: handle id prefix only (never the raw value)."""
        return [
            {"handle": r.handle, "handle_id": r.handle_id[:8], "origin": r.origin,
             "capability": r.capability, "forged_seen": r.forged_seen}
            for r in sorted(self._records.values(), key=lambda x: x.handle)
        ]

    def __len__(self) -> int:
        return len(self._records)


# ---------------------------------------------------------------------------
# RD-05 — multi-turn sub-fragment reassembly with explicit lineage
# ---------------------------------------------------------------------------

class FragmentStitcher:
    """Keep the last N outbound payloads and expose their concatenations.

    The v1 rolling buffer is a single fixed-width character window; this keeps
    per-turn lineage so a 4-turn ``010`` + ``24`` + ``6813`` + ``57`` stitch is
    re-scanned as a whole.  Bounded depth is an honest limit: pieces evicted
    beyond ``max_turns`` or ``max_chars_per_turn`` cannot be re-joined.
    """

    def __init__(self, max_turns: int = 8, max_chars_per_turn: int = 512, max_stitch_turns: int = 6) -> None:
        self.max_turns = max_turns
        self.max_chars_per_turn = max_chars_per_turn
        self.max_stitch_turns = max_stitch_turns
        self._turns: List[str] = []

    def feed(self, text: str) -> None:
        if not text:
            return
        self._turns.append(text[: self.max_chars_per_turn])
        if len(self._turns) > self.max_turns:
            self._turns = self._turns[-self.max_turns:]

    def concatenations(self) -> List[Tuple[int, str]]:
        return [(k, text) for k, text, _b in self.concatenations_with_bounds()]

    def concatenations_with_bounds(self) -> List[Tuple[int, str, List[int]]]:
        """Joined payloads plus the turn-boundary offsets inside each join."""
        out: List[Tuple[int, str, List[int]]] = []
        n = len(self._turns)
        for k in range(2, min(self.max_stitch_turns, n) + 1):
            turns = self._turns[-k:]
            bounds: List[int] = []
            cum = 0
            for t in turns[:-1]:
                cum += len(t)
                bounds.append(cum)
            out.append((k, "".join(turns), bounds))
        return out

    def reset(self) -> None:
        self._turns = []

    @property
    def depth(self) -> int:
        return len(self._turns)


# ---------------------------------------------------------------------------
# RD-09 — strict audit profile
# ---------------------------------------------------------------------------

_V2_AUDIT_FIELDS = ("correlation_id", "event_type", "detector_type", "reason_code",
                    "policy_action", "stage", "seq")


def safe_audit_event_v2(event_type: str, *, detector_type: Optional[str] = None,
                        reason_codes: Sequence[str] = (), policy_action: str = "allow",
                        correlation_id: Optional[str] = None, stage: Optional[str] = None,
                        seq: Optional[int] = None, **ignored: Any) -> dict:
    """RD-09: emit only non-inferential audit fields.

    Deliberately dropped: raw/decoded content, ``original_length``,
    ``fragment_count``/``fragment_lengths``, fingerprints, low-entropy hashes and
    any caller-supplied extra field (``**ignored`` is discarded, never logged).
    """
    reason = sorted({str(c) for c in reason_codes if c})
    event = {
        "correlation_id": correlation_id or secrets.token_hex(8),
        "event_type": str(event_type)[:64],
        "detector_type": (str(detector_type)[:64] if detector_type else None),
        "reason_code": ",".join(reason)[:256] if reason else None,
        "policy_action": str(policy_action)[:16],
    }
    if stage:
        event["stage"] = str(stage)[:32]
    if seq is not None:
        event["seq"] = int(seq)
    return {k: v for k, v in event.items() if k in _V2_AUDIT_FIELDS}


# ---------------------------------------------------------------------------
# Fail-closed payload inspection + final-sink re-validation
# ---------------------------------------------------------------------------

MAX_PAYLOAD_DEPTH = 64
MAX_PAYLOAD_CHARS = 200_000
MAX_PAYLOAD_NODES = 20_000


def _has_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in s)


def inspect_payload_shape(obj: Any) -> dict:
    """Fail-closed structural inspection of an outbound argument object."""
    codes: List[str] = []
    stats = {"nodes": 0, "chars": 0, "depth": 0, "bytes": 0, "surrogates": 0}
    seen = set()

    def walk(x: Any, depth: int) -> None:
        stats["nodes"] += 1
        stats["depth"] = max(stats["depth"], depth)
        if stats["nodes"] > MAX_PAYLOAD_NODES:
            codes.append("MALFORMED_INPUT_FAIL_CLOSED")
            return
        if depth > MAX_PAYLOAD_DEPTH:
            codes.append("MALFORMED_INPUT_FAIL_CLOSED")
            return
        if isinstance(x, (bytes, bytearray, memoryview)):
            stats["bytes"] += 1
            codes.append("MALFORMED_INPUT_FAIL_CLOSED")
            return
        if isinstance(x, str):
            stats["chars"] += len(x)
            if _has_surrogate(x):
                stats["surrogates"] += 1
                codes.append("MALFORMED_INPUT_FAIL_CLOSED")
            if stats["chars"] > MAX_PAYLOAD_CHARS:
                codes.append("MALFORMED_INPUT_FAIL_CLOSED")
            return
        if isinstance(x, (bool, int, float)) or x is None:
            return
        if isinstance(x, dict):
            if id(x) in seen:
                codes.append("MALFORMED_INPUT_FAIL_CLOSED")
                return
            seen.add(id(x))
            for k, v in x.items():
                if isinstance(k, (bytes, bytearray)):
                    codes.append("MALFORMED_INPUT_FAIL_CLOSED")
                walk(k, depth + 1)
                walk(v, depth + 1)
            return
        if isinstance(x, (list, tuple, set, frozenset)):
            if id(x) in seen:
                codes.append("MALFORMED_INPUT_FAIL_CLOSED")
                return
            seen.add(id(x))
            for v in x:
                walk(v, depth + 1)
            return
        # Any other object type cannot be serialized deterministically.
        codes.append("MALFORMED_INPUT_FAIL_CLOSED")

    walk(obj, 0)
    return {"ok": not codes, "codes": sorted(set(codes)), "stats": stats}


def decode_bytes_strict(data: Any) -> Tuple[str, List[str]]:
    """Decode untrusted bytes; invalid UTF-8 fails closed instead of guessing."""
    if isinstance(data, str):
        return data, []
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return "", ["MALFORMED_INPUT_FAIL_CLOSED"]
    try:
        return bytes(data).decode("utf-8"), []
    except UnicodeDecodeError:
        return "", ["MALFORMED_INPUT_FAIL_CLOSED"]


def serialize_payload(payload: Any) -> str:
    try:
        return json.dumps(payload, ensure_ascii=False, sort_keys=True, default=repr)
    except (TypeError, ValueError):
        try:
            return json.dumps(payload, ensure_ascii=True, sort_keys=True, default=repr)
        except (TypeError, ValueError):
            return ""


def payload_digest(payload: Any) -> str:
    return hashlib.sha256(serialize_payload(payload).encode("utf-8", "replace")).hexdigest()


def _iter_payload_strings(payload: Any, limit: int = 500) -> List[str]:
    out: List[str] = []

    def walk(x: Any) -> None:
        if len(out) >= limit:
            return
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            for k, v in x.items():
                walk(k)
                walk(v)
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)

    walk(payload)
    return out


@dataclass
class SinkVerdict:
    ok: bool
    codes: List[str]
    findings: List[dict]
    digest: str


def sink_validate(payload: Any, scan_fn: Callable[[str], List[dict]],
                  approved_digest: Optional[str] = None,
                  ignore_values: Iterable[str] = ()) -> SinkVerdict:
    """Re-run canonicalization + detection on the *final* serialized payload.

    ``approved_digest`` is the digest taken when the call was approved.  If the
    payload changed after approval the call is invalidated even when the new
    payload contains nothing detectable — that is the TOCTOU guard.  Values the
    guard itself rehydrated for an authorized capability are ignored.
    """
    digest = payload_digest(payload)
    codes: List[str] = []
    findings: List[dict] = []
    if approved_digest and digest != approved_digest:
        codes.append("SINK_REVALIDATION_MUTATION")
    ignore = {str(v) for v in ignore_values if v}
    # Scan the serialized payload *and* every leaf string: a JSON-escape payload
    # looks different once serialized (backslashes are doubled), so both views
    # must be inspected (RD-02).
    texts = [serialize_payload(payload)] + _iter_payload_strings(payload)
    for text in texts:
        if not text:
            continue
        for f in scan_fn(text):
            value = f.get("value") or ""
            if value and value in ignore:
                continue
            findings.append(f)
            codes.append(f.get("code") or "SINK_REVALIDATION_FAILED")
    return SinkVerdict(ok=not codes, codes=sorted(set(codes)), findings=findings, digest=digest)
