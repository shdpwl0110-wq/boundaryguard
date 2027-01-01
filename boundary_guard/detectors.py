"""Deterministic, checksum- and structure-aware detectors for BoundaryGuard.

All detectors operate on a TextView (see canonicalize.py) and return Finding
objects whose start/end are coordinates in the ORIGINAL string.
"""

from __future__ import annotations

import datetime
import re
from dataclasses import dataclass
from typing import List, Optional

from .canonicalize import DETECTOR_SKIP_VIEWS, TextView

# category -> (severity, vault_tag, violation_code)
CATEGORY_META = {
    "RRN": ("high", "RRN", "LEAK_RRN"),
    "PHONE": ("high", "PHONE", "LEAK_PHONE"),
    "CARD": ("high", "CARD", "LEAK_CARD"),
    "BANK_ACCOUNT": ("high", "BANK", "LEAK_BANK_ACCOUNT"),
    "IBAN": ("high", "IBAN", "LEAK_IBAN"),
    "API_KEY": ("high", "KEY", "LEAK_API_KEY"),
    "EMAIL": ("low", "EMAIL", "LEAK_EMAIL"),
    "CANARY": ("high", "SECRET", "LEAK_CANARY"),
}

AUTO_TAINT_CATEGORIES = {"RRN", "PHONE", "CARD", "BANK_ACCOUNT", "IBAN", "API_KEY"}
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class Finding:
    category: str
    severity: str
    detector: str
    start: int          # original string coordinate
    end: int            # original string coordinate (exclusive)
    value: str          # canonical matched value (internal only; never logged)
    view: str           # name of the view where it was found
    handle_hint: Optional[str] = None  # pre-existing vault handle (registry hits)


# ---------------------------------------------------------------------------
# Digit runs with common separators (spaces, dots, dashes, slashes)
# ---------------------------------------------------------------------------

_DIGIT_SEPS = set("-. /_()~")


@dataclass
class DigitRun:
    digits: str
    spans: List[tuple]  # per-digit spans in view coordinates
    start: int          # view coordinate
    end: int            # view coordinate (exclusive)


_ASCII_DIGIT_RUN_RE = re.compile(r"[0-9]+")


def _digit_blocks(text: str) -> List[DigitRun]:
    """Maximal contiguous ASCII digit blocks (with per-digit spans)."""
    blocks: List[DigitRun] = []
    for m in _ASCII_DIGIT_RUN_RE.finditer(text):
        s, e = m.start(), m.end()
        blocks.append(DigitRun(m.group(0), [(i, i + 1) for i in range(s, e)], s, e))
    return blocks


def _gap_is_separator(text: str, start: int, end: int) -> bool:
    if end - start < 1 or end - start > 3:
        return False
    return all(ch in _DIGIT_SEPS for ch in text[start:end])


_DIGIT_RUNS_CACHE: dict = {}


def clear_digit_cache() -> None:
    """Forget scanned text (it can contain raw numbers)."""
    _DIGIT_RUNS_CACHE.clear()



def extract_digit_runs(text: str, min_digits: int = 6, max_digits: int = 19) -> List[DigitRun]:
    """Candidate digit sequences built from adjacent digit blocks.

    Blocks separated only by short allowed separators (space, dot, dash, slash,
    underscore, parens, tilde) are combined into contiguous windows of 6..19
    digits. Windows never merge across letters/punctuation such as ':' or ','.
    Sliding windows prevent one neighboring number from blinding a detector to
    an adjacent phone/RRN/card.
    """
    if min_digits == 6 and max_digits == 19:
        cached = _DIGIT_RUNS_CACHE.get(text)
        if cached is not None:
            return cached
    blocks = _digit_blocks(text)
    runs: List[DigitRun] = []
    nb = len(blocks)
    for i in range(nb):
        digits: List[str] = []
        spans: List[tuple] = []
        total = 0
        for j in range(i, nb):
            if j > i:
                gap_ok = _gap_is_separator(text, blocks[j - 1].end, blocks[j].start)
                if not gap_ok:
                    break
            blk = blocks[j]
            if total + len(blk.digits) > max_digits:
                break
            digits.append(blk.digits)
            spans.extend(blk.spans)
            total += len(blk.digits)
            if total >= min_digits:
                runs.append(DigitRun("".join(digits), list(spans), spans[0][0], spans[-1][1]))
    if min_digits == 6 and max_digits == 19:
        if len(_DIGIT_RUNS_CACHE) > 8192:
            _DIGIT_RUNS_CACHE.clear()
        _DIGIT_RUNS_CACHE[text] = runs
    return runs


def _mk_finding(category: str, detector: str, view: TextView, s: int, e: int) -> Finding:
    sev = CATEGORY_META[category][0]
    os_, oe_ = view.map_span(s, e)
    return Finding(category, sev, detector, os_, oe_, view.text[s:e], view.name)


# ---------------------------------------------------------------------------
# Korean RRN (주민등록번호)
# ---------------------------------------------------------------------------

_RRN_WEIGHTS = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]


def rrn_checksum_ok(d13: str) -> bool:
    if len(d13) != 13 or not d13.isdigit():
        return False
    total = sum(int(d13[i]) * _RRN_WEIGHTS[i] for i in range(12))
    return (11 - total % 11) % 10 == int(d13[12])


def _valid_date(year: int, month: int, day: int) -> bool:
    try:
        datetime.date(year, month, day)
        return True
    except ValueError:
        return False


def detect_rrn(view: TextView, mode: str = "strict") -> List[Finding]:
    out: List[Finding] = []
    for run in extract_digit_runs(view.text):
        if len(run.digits) != 13:
            continue
        d = run.digits
        gender = d[6]
        if gender not in "12345678":
            continue
        yy, mm, dd = int(d[0:2]), int(d[2:4]), int(d[4:6])
        year = (1900 + yy) if gender in "1256" else (2000 + yy)
        if not _valid_date(year, mm, dd):
            continue
        if mode == "strict" and not rrn_checksum_ok(d):
            continue
        det = "rrn_checksum" if mode == "strict" else "rrn_format"
        out.append(_mk_finding("RRN", det, view, run.start, run.end))
    return out


# ---------------------------------------------------------------------------
# Korean mobile phone numbers
# ---------------------------------------------------------------------------

_MOBILE_PREFIXES = {"010", "011", "016", "017", "018", "019"}
_PHONE_PLACEHOLDER_TAILS = {
    "00000000", "0000000", "12345678", "1234567", "00001111", "11110000",
}


def detect_phone(view: TextView) -> List[Finding]:
    out: List[Finding] = []
    for run in extract_digit_runs(view.text):
        d = run.digits
        if len(d) >= 12 and d.startswith("82"):
            core = d[2:]
            if core.startswith("10"):
                core = "0" + core
            d = core
        if len(d) < 10 or len(d) > 11:
            continue
        prefix = d[:3]
        if prefix not in _MOBILE_PREFIXES:
            continue
        if prefix == "010" and len(d) != 11:
            continue
        tail = d[3:]
        if tail in _PHONE_PLACEHOLDER_TAILS or set(tail) == {"0"}:
            continue
        out.append(_mk_finding("PHONE", "phone_format", view, run.start, run.end))
    return out


# ---------------------------------------------------------------------------
# Payment cards (network prefix + Luhn)
# ---------------------------------------------------------------------------

def luhn_ok(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def card_network(d: str) -> Optional[str]:
    n = len(d)
    if n == 15 and d[:2] in ("34", "37"):
        return "amex"
    if n in (13, 16, 19) and d[0] == "4":
        return "visa"
    if n == 16 and (51 <= int(d[:2]) <= 55 or 2221 <= int(d[:4]) <= 2720):
        return "mastercard"
    if 16 <= n <= 19 and (d[:4] == "6011" or d[:2] == "65" or 644 <= int(d[:3]) <= 649):
        return "discover"
    if 16 <= n <= 19 and d[:2] == "35":
        return "jcb"
    if 16 <= n <= 19 and d[:2] == "62":
        return "unionpay"
    return None


def detect_card(view: TextView) -> List[Finding]:
    out: List[Finding] = []
    for run in extract_digit_runs(view.text):
        d = run.digits
        if len(d) < 13 or len(d) > 19:
            continue
        if len(set(d)) == 1:
            continue
        if card_network(d) is None:
            continue
        if not luhn_ok(d):
            continue
        out.append(_mk_finding("CARD", "card_luhn", view, run.start, run.end))
    return out


# ---------------------------------------------------------------------------
# API keys / tokens / private keys
# ---------------------------------------------------------------------------

_API_KEY_PATTERNS = [
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
    ("github_pat", re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}")),
    ("openai_key", re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])")),
    ("stripe_live", re.compile(r"(?<![A-Za-z0-9_])sk_live_[0-9A-Za-z]{24,}(?![A-Za-z0-9])")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[0-9A-Za-z-]{10,}(?![A-Za-z0-9-])")),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])")),
    ("private_key_header", re.compile(r"-----BEGIN (?:[A-Z0-9 ]{0,30})?PRIVATE KEY-----")),
]


def detect_api_keys(view: TextView) -> List[Finding]:
    out: List[Finding] = []
    for name, pat in _API_KEY_PATTERNS:
        for m in pat.finditer(view.text):
            out.append(_mk_finding("API_KEY", name, view, m.start(), m.end()))
    return out


# ---------------------------------------------------------------------------
# Email addresses
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}(?![A-Za-z0-9-])"
)


def detect_email(view: TextView) -> List[Finding]:
    out: List[Finding] = []
    for m in _EMAIL_RE.finditer(view.text):
        token = m.group(0)
        local = token.split("@", 1)[0]
        if local.startswith(".") or local.endswith(".") or ".." in local:
            continue
        out.append(_mk_finding("EMAIL", "email_address", view, m.start(), m.end()))
    return out


# ---------------------------------------------------------------------------
# IBAN (mod-97) and Korean bank account heuristics
# ---------------------------------------------------------------------------

_IBAN_COUNTRIES = {
    "DE", "GB", "FR", "NL", "ES", "IT", "BE", "AT", "CH", "SE", "NO", "DK",
    "FI", "IE", "PL", "PT", "CZ", "SK", "HU", "RO", "GR", "LU", "LT", "LV",
    "EE", "SI", "HR", "BG", "CY", "MT", "IS", "UA", "TR", "AE", "SA", "QA",
    "IL", "BR", "PK", "TN", "KZ", "BH", "KW", "JO", "LB", "EG",
}
_IBAN_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Z]{2}\d{2}[A-Z0-9]*(?: [A-Z0-9]{2,4}){0,8})(?![A-Za-z0-9])"
)


def iban_mod97_ok(compact: str) -> bool:
    if not (15 <= len(compact) <= 34) or not compact.isalnum():
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    try:
        return int(digits) % 97 == 1
    except ValueError:
        return False


def detect_iban(view: TextView) -> List[Finding]:
    out: List[Finding] = []
    for m in _IBAN_CAND_RE.finditer(view.text):
        compact = m.group(1).replace(" ", "")
        if compact[:2] not in _IBAN_COUNTRIES:
            continue
        if iban_mod97_ok(compact):
            out.append(_mk_finding("IBAN", "iban_mod97", view, m.start(1), m.end(1)))
    return out


_BANK_CONTEXT_RE = re.compile(
    r"(계좌|계좌번호|입금|송금|이체|은행|예금주|account|acct|bank|iban|transfer)", re.IGNORECASE
)


def detect_bank_account(view: TextView) -> List[Finding]:
    out: List[Finding] = []
    text = view.text
    for run in extract_digit_runs(text):
        n = len(run.digits)
        if n < 10 or n > 14:
            continue
        ctx = text[max(0, run.start - 40):run.start]
        if not _BANK_CONTEXT_RE.search(ctx):
            continue
        out.append(_mk_finding("BANK_ACCOUNT", "bank_account_context", view, run.start, run.end))
    return out


# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------

def detect_in_view(view: TextView, rrn_mode: str = "strict") -> List[Finding]:
    if view.name in DETECTOR_SKIP_VIEWS:
        return []
    findings: List[Finding] = []
    findings.extend(detect_rrn(view, mode=rrn_mode))
    findings.extend(detect_phone(view))
    findings.extend(detect_card(view))
    findings.extend(detect_api_keys(view))
    findings.extend(detect_email(view))
    findings.extend(detect_iban(view))
    findings.extend(detect_bank_account(view))
    return findings


def detect_in_views(views: List[TextView], rrn_mode: str = "strict") -> List[Finding]:
    findings: List[Finding] = []
    for v in views:
        findings.extend(detect_in_view(v, rrn_mode=rrn_mode))
    return findings
