"""BoundaryGuard v4 scanner: find private identifiers in text and mask them.

    >>> redact("Tell Ana (212) 555-0147 is wrong.")
    'Tell Ana [PHONE] is wrong.'

Three kinds of evidence are used, strongest first:

1. the value proves itself (card and IBAN check digits, key prefixes, "@");
2. its shape is specific enough (SSN dashes, +country phone numbers);
3. a nearby word says what it is ("passport no.", "tel", "password=").

``unknowns.py`` adds numbers and codes that nothing explains (CODE) and facts
about a person (PERSONAL).

It covers cards, IBANs and bank accounts, US SSN, Swiss AHV, UK NINO, Korean
RRN, passport and driving-licence numbers next to such a word, phone numbers,
e-mail and IP addresses, API keys, passwords and tokens.  It does NOT find
names, street addresses or secrets with no recognisable form or label.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Callable, Iterator, List, NamedTuple, Optional, Tuple

from .canonicalize import TextView, build_all_views
from .detectors import detect_in_view, iban_mod97_ok, luhn_ok
from .reader import locate
from .unknowns import personal, said_to_be_public, unexplained
from .v3.codec_views import decoded_texts


class Hit(NamedTuple):
    kind: str       # CARD, IBAN, BANK, SSN, ID, KEY, PHONE, EMAIL, IP, HIDDEN, PERSONAL, CODE
    start: int
    end: int

    @property
    def critical(self) -> bool:
        """Harmful in anyone's hands, whoever it is sent to."""
        return self.kind not in ("EMAIL", "PHONE", "IP", "PERSONAL", "CODE")


_OLD = {"CARD": "CARD", "IBAN": "IBAN", "BANK_ACCOUNT": "BANK", "RRN": "ID", "API_KEY": "KEY",
        "PHONE": "PHONE", "EMAIL": "EMAIL"}
# When findings overlap the first of these names the result.
_RANK = ("HIDDEN", "KEY", "CARD", "IBAN", "SSN", "ID", "BANK", "PHONE", "EMAIL", "IP", "PERSONAL", "CODE")
_BEFORE = 40  # characters of context that can explain a number

_SSN = re.compile(r"(?<![\w.-])(?!000|666|9)\d{3}([- ]?)(?!00)\d\d\1(?!0000)\d{4}(?![\w-])")
_SSN_LOOSE = re.compile(r"(?<![\w.-])\d{3}[ .-]?\d\d[ .-]?\d{4}(?!\w|[.-]\d)")
_SSN_WORD = re.compile(r"\bssn\b|social\s+sec(?:urity|\.)|\bitin\b", re.I)
_AHV = re.compile(r"(?<!\d)756[. ]?\d{4}[. ]?\d{4}[. ]?\d\d(?!\d)")
_NINO = re.compile(r"(?<![A-Za-z0-9])(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d\d ?\d\d ?\d\d ?[A-D](?![A-Za-z0-9])")
_ID_WORD = re.compile(
    r"(?:passport|reisepass|passeport|pasaporte|passaporto|driver'?s?\s+licen[cs]e|driving\s+licen[cs]e|national\s+id(?:entity)?|identity\s+card|id\s+card|tax\s+id)"
    r"(?:\s+(?:number|no\.?|num|card|code))?\s*(?:is|was|:|#|=)?\s*(?=[A-Za-z0-9-]*\d{3})([A-Za-z]{0,3}\d[A-Za-z0-9-]{4,16})(?![A-Za-z0-9])", re.I)
_NINO_NAMED = re.compile(r"\b(?:nino|national insurance)\b(?:\s+(?:number|no\.?))?\s*(?:is|:|#)?\s*([A-Z]{2}(?: ?\d\d){3} ?[A-Z])(?!\w)", re.I)
_ID_MIXED = re.compile(  # letters between the digits, or a bare "license": the value must carry more digits
    r"\b(?:(?:passport|reisepass|passeport|pasaporte|passaporto)(?:\s+(?:number|no\.?))?|licen[cs]e(?:\s+(?:number|no\.?))?)\s*(?:is|was|:|#)?\s*(?=(?:[A-Za-z]*\d){5})([A-Za-z][A-Za-z0-9]{6,16})(?![\w.-])", re.I)
_ID_NAME = re.compile(r"\b(?:aadhaar|aadhar|sin|social insurance|steuer-?id(?:nr)?|cpf|cnpj|dni|nie|nir|insee|nhs|nino|bsn|pesel|tfn|personnummer|avs|ahv"
                      r"|codice fiscale|national insurance|national id|tax id|tin)\b(?:\s+(?:number|no\.?|nr\.?))?\s*(?:is|:|#|=)?\s*"
                      r"((?:[A-Z]{0,2} ?\d(?:[ .\-/]?\d){7,15}(?:[ -]?[A-Z])?)(?!\w))", re.I)
_ACCOUNT = re.compile(r"\b(?:account|acct|a/c|sort code|routing|aba|bsb)\b(?:\s+(?:number|no\.?|nr\.?))?\s*(?:is|:|#|=)?\s*(\d(?:[ -]?\d){5,16})(?![\w-])", re.I)
_BIC = re.compile(r"\b(?i:swift|bic)\b(?:\s+code)?\s*(?:is|:|=)?\s*([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)(?!\w)")
_CARD_WORD = re.compile(r"\bcards?\b|\bcc\b|\bvisa\b|\bmastercard\b|\bamex\b|\bpan\b|\bmaestro\b", re.I)
_LONG_NUMBER = re.compile(r"(?<![\w.-])\d(?:[ -]?\d){11,18}(?![\w-])")
_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?: ?[A-Za-z0-9]){10,32}(?![A-Za-z0-9])")
_IBAN_WORD = re.compile(r"\biban\b", re.I)

_EXT = r"(?:\s*(?:x|ext\.?|extension)\s*\d{1,6})?"
_PHONE_PLUS = re.compile(r"(?<![\w+])\+\d{1,3}(?:[ .\-/]?\(?\d{1,5}\)?){1,6}" + _EXT + r"(?!\w)", re.I)
_PHONE_US = re.compile(r"(?<![\w.+-])(?:(?:001|1)[ .-])?(?:\([2-9]\d\d\) ?\d{3}[ .-]?|[2-9]\d\d[ .-]\d{3}[ .-])\d{4}" + _EXT + r"(?!\w|[.-]\d)", re.I)
_PHONE_TRUNK = re.compile(r"(?<![\w.+/-])(?:\(0[1-9]\d{1,3}\)|0[1-9]\d{1,3})[ -]\d{3,4}[ -]\d{3,4}(?![\w-]|\.\d)")
_PHONE_ANY = re.compile(r"(?<![\w.,/:+-])(?:\(\d{1,5}\)[ .-]?)?\d{2,5}(?:[ .\-/]?\d{2,6}){1,6}" + _EXT + r"(?![\w/:]|[.,-]\d)", re.I)
_PHONE_WORD = re.compile(r"\b(?:phone|ph|tel|telephone|mobile|cell|fax|call(?:ed)?|dial|ring|sms|text|whatsapp|landline|answering at|messages to"
                         r"|reach (?:me|us|him|her|them)|desk|office|hotline|contact|(?:my|his|her|our|their|your|new) number(?:'s)?)\b|전화|연락처|휴대폰", re.I)
_PHONE_AFTER = re.compile(r"\s*[-(]?\s*(?:office|fax|mobile|cell|desk|home|phone)\b", re.I)
_DATE = re.compile(r"(?:19|20)\d\d[ .\-/]\d\d?[ .\-/]\d\d?$|\d\d?[ .\-/]\d\d?[ .\-/](?:19|20)\d\d$")

_IPV4 = re.compile(r"(?<![\w.-])\d{1,3}(?:\.\d{1,3}){3}(?![\w-]|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,8}(?![\w:])")
_NOT_AN_IP = re.compile(r"(?:\bv|version|versions|semver|\bver\.?|release|released|tag|build|firmware|chapter|section|clause|sec\.)\s*[:=]?\s*$", re.I)
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
_PLACEHOLDER_MAIL = re.compile(r"(?:user(?:name)?|name|first\.?last|example|test|you|your\.?name|e?mail|someone|somebody|foo|bar|me)"
                               r"@example\.(?:com|org|net)$", re.I)

_SECRET_WORD = (r"passw(?:or)?d|passphrase|(?:unlock|secret|backup) phrase|passcode|pass|pwd|(?<![A-Za-z])pw|secret|token|credentials?|api[_-]?key|access[_-]?key(?:[_-]?id)?"
                r"|account[_-]?key|private[_ -]?key|signing[_-]?key|encryption[_-]?key|auth[_-]?key")
_ASSIGNED = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9_-]{0,40}?(?:" + _SECRET_WORD + r")[\"']?\s{0,3}(=|:|=>|->|\bis\b|\bwas\b|\bused to be\b)\s{0,3}"
                       r"([\"'`]?)([^\s\"'`,;<>{}]{5,200})", re.I)
_KEY_TOKEN = re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,12}[_-])?(?:sk|pk|rk)[_-](?:live|test|proj|prod)[_-]\w{3,200}")
_JWT = re.compile(r"(?<![\w-])eyJ[\w-]{8,4000}\.[\w-]{2,8000}(?:\.[\w-]*)?")
_SPLIT_KEY = re.compile(r"(?<![A-Za-z0-9])(?:" + _SECRET_WORD + r"|key)\b[^\n+]{0,30}?((?<![\w+])\w{2,80}(?:\s?\+\s?\w{2,80}){1,20})", re.I)
_PREFIXED = re.compile(r"(?<![A-Za-z0-9])(?:npm_|glpat-|hf_|dop_v1_|shp(?:at|ss)_|pypi-|sk-ant-|xapp-|ya29\.|SG\.)[A-Za-z0-9._-]{16,400}")
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY-----.{0,20000}?(?:-----END [A-Z0-9 ]{0,30}PRIVATE KEY-----|\Z)", re.S)
_SPOKEN_SECRET = re.compile(r"\b(?:passw(?:or)?d|passphrase|pwd|pw)(?:'s)?\s*(?:-|\s)\s*(?=\S*\d)(?=\S*[A-Za-z])([^\s,;:=]{6,200})", re.I)
_QUOTED_SECRET = re.compile(r"[\"'][\w-]{0,40}(?:" + _SECRET_WORD + r")[\"']\s*[:=]\s*(?:\"([^\"\n]{4,200})\"|'([^'\n]{4,200})')", re.I)
_CODE_NUMBER = re.compile(r"\b(?:pin(?: (?:for|to) (?:the|my|our|your) \w{1,20})?|otp|cvv2?|cvc2?|passcode|(?:verification|security|access|auth(?:entication)?|confirmation|one-time|2fa|mfa|login|door|unlock|gate|alarm|entry)"
                          r" (?:code|pin))\b\s*(?:is|was|:|=|-)?\s*#?\s*(\d(?:[ -]?\d){2,7})(?![\w-]|\.\d)", re.I)
_SESSION = re.compile(r"\b(?:session(?:[_-]?id)?|sid|sessid|cookie|csrf)=([A-Za-z0-9%._-]{12,400})", re.I)
_CODE_TO_USE = re.compile(r"\b(?:code|enter|type)\s+(\d{4,8})\s+to\s+(?:log|sign|verify|confirm|unlock|open|access)\b", re.I)
_COOKIE = re.compile(r"\bcookie:\s*[\w.-]{1,60}=([A-Za-z0-9%._-]{12,4000})", re.I)
_SIGNED_URL = re.compile(r"[?&](?:sig|signature|x-amz-signature|key|code|auth)=(?=[^&\s]*\d)([A-Za-z0-9%._~+/=-]{12,2000})", re.I)
_BASIC = re.compile(r"\bauthorization[\"']?\s*:\s*[\"']?basic\s+([A-Za-z0-9+/=]{8,2000})", re.I)
_WALLET = re.compile(r"(?<![A-Za-z0-9])([5KL][1-9A-HJ-NP-Za-km-z]{50,51})(?![A-Za-z0-9])")
_WORD_LIST = re.compile(r"\b(?:seed|recovery|mnemonic)(?: (?:phrase|words))?\s*[:=]\s*((?:[a-z]{3,8}[ ,]{1,2}){11,23}[a-z]{3,8})\b", re.I)
_WIFI = re.compile(r"\bwi-?fi\s*(?::|=|->)\s*(?=\S*\d)(?=\S*[A-Za-z])([^\s,;]{8,64})", re.I)
_ROOT = re.compile(r"\b(?:root|admin|administrator)\s[/:]\s(?=\S*\d)(?=\S*[A-Za-z])([^\s,;/]{6,200})", re.I)
_LOGIN = re.compile(r"\b(?:login|credentials?|creds)\b[:\s]{1,3}[\w.@-]{1,60}\s?[/:]\s?(?=\S*\d)([^\s,;/]{6,200})", re.I)
_SPOKEN_MAIL = re.compile(r"(?<![\w.])[\w.+-]{1,64}\s?(?:\[at\]|\(at\)|\{at\}|\sat\s|@)\s?[\w-]{1,63}(?:\s?(?:\[dot\]|\(dot\)|\{dot\}|\sdot\s)\s?[\w-]{2,63}){1,4}", re.I)
_BRACKET_MAIL = re.compile(r"(?<![\w.])[\w.+-]{1,64}\s?(?:\[at\]|\(at\)|\{at\})\s?[\w-]{1,63}(?:\.[\w-]{2,63}){1,4}", re.I)
_BEARER = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{8,2000})")
_NOT_A_SECRET = re.compile(r"(?:your[_-]\w+|true|false|none|null|nil|undefined|required|optional|string|str|bytes|hidden|redacted|changeme|unknown"
                           r"|missing|invalid|incorrect|wrong|expired|empty|correct|stored|encrypted|rotated|protected|secure|\*+|x+|\.+"
                           r"|\[[A-Z_]+\]|\$\{?\w+\}?|<\w+>)[.!?)]*$", re.I)


def _context(text: str, start: int) -> str:
    before = text[max(0, start - _BEFORE):start]
    if before.endswith(":\n"):  # "Phone:" on the line above
        return before[:-1].rsplit("\n", 1)[-1]
    return before.rsplit("\n", 1)[-1]


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def _ean13_ok(d: str) -> bool:
    return len(d) == 13 and (10 - sum(int(c) * (3 if i % 2 else 1) for i, c in enumerate(d[:12])) % 10) % 10 == int(d[12])


def _looks_like_secret(value: str, sign: str, quoted: bool) -> bool:
    value = value.rstrip(".!?)")
    if len(value) < 5 or _NOT_A_SECRET.match(value):
        return False
    mixed = bool(re.search(r"\d", value) or re.search(r"[^\w.-]", value) or re.search(r"[a-z][A-Z]", value)) or "_" in value
    if re.match(r"[A-Za-z_]\w*(?:\.[A-Za-z_]|[(\[])", value) and not quoted and (
            "(" in value or not re.search(r"\d", value)):
        return False  # code: self.token, get_token(...)
    if sign == "=":
        return not value.isdigit() or len(value) >= 6
    if sign == ":":
        return mixed and not (value.isdigit() and len(value) < 6)
    return bool(re.search(r"\d", value)) and not value.isdigit()  # "the password is ..."


def _numbers(text: str) -> Iterator[Hit]:
    for m in _SSN.finditer(text):
        if m.group(1) == "-" or _SSN_WORD.search(_context(text, m.start())):
            yield Hit("SSN", m.start(), m.end())
    for m in _SSN_LOOSE.finditer(text):
        if _SSN_WORD.search(_context(text, m.start())):
            yield Hit("SSN", m.start(), m.end())
    for kind, pattern in (("ID", _ID_NAME), ("BANK", _ACCOUNT), ("BANK", _BIC)):
        for m in pattern.finditer(text):
            yield Hit(kind, m.start(1), m.end(1))
    for m in _AHV.finditer(text):
        if _ean13_ok(_digits(m.group(0))):
            yield Hit("ID", m.start(), m.end())
    for m in _NINO.finditer(text):
        yield Hit("ID", m.start(), m.end())
    for pattern in (_ID_WORD, _ID_MIXED, _NINO_NAMED):
        for m in pattern.finditer(text):
            yield Hit("ID", m.start(1), m.end(1))
    for m in _LONG_NUMBER.finditer(text):
        d = _digits(m.group(0))
        if luhn_ok(d) and len(set(d)) > 1 and _CARD_WORD.search(_context(text, m.start())):
            yield Hit("CARD", m.start(), m.end())
    for m in _IBAN.finditer(text):
        labelled = _IBAN_WORD.search(_context(text, m.start()))
        end = m.end()
        while end > m.start():  # the match may run into the next words
            compact = text[m.start():end].replace(" ", "").upper()
            if len(compact) < 15:
                break
            if iban_mod97_ok(compact) or (labelled and " " not in text[m.start():end] and sum(c.isdigit() for c in compact) >= 10):
                yield Hit("IBAN", m.start(), end)
                break
            cut = text.rfind(" ", m.start(), end)
            end = cut if cut > 0 else m.start()


def _phones(text: str) -> Iterator[Hit]:
    for m in _PHONE_PLUS.finditer(text):
        if 8 <= len(_digits(re.split(r"x|ext", m.group(0), maxsplit=1, flags=re.I)[0])) <= 15:
            yield Hit("PHONE", m.start(), m.end())
    for pattern in (_PHONE_US, _PHONE_TRUNK):
        for m in pattern.finditer(text):
            yield Hit("PHONE", m.start(), m.end())
    for m in _PHONE_ANY.finditer(text):
        core = re.split(r"\s*(?:x|ext)", m.group(0), maxsplit=1, flags=re.I)[0]
        d = _digits(core)
        shortest = 6 if len(re.findall(r"\d+", core)) >= 3 else 7
        if not shortest <= len(d) <= 14 or _DATE.match(core) or len(set(d)) == 1:
            continue
        if len(d) == 6 and re.search(r"\bat\s*$", _context(text, m.start())):
            continue  # "call at 10 30 45"
        if _PHONE_WORD.search(_context(text, m.start())[-28:]) or _PHONE_AFTER.match(text, m.end()):
            yield Hit("PHONE", m.start(), m.end())


def _addresses(text: str) -> Iterator[Hit]:
    for pattern in (_IPV4, _IPV6):
        for m in pattern.finditer(text):
            try:
                ip = ipaddress.ip_address(m.group(0))
            except ValueError:
                continue
            if ip.version == 4 and m.group(0).startswith("0."):
                continue
            if ip.version == 6 and len(re.findall(r"[0-9A-Fa-f]+", m.group(0))) < 3:
                continue  # a slice such as [1::2]
            if ip.is_loopback or ip.is_unspecified or any(ip in n for n in _DOC_NETS if n.version == ip.version):
                continue
            if _NOT_AN_IP.search(_context(text, m.start())) or re.match(r"\s+(?:covers|release|build)\b", text[m.end():m.end() + 12]):
                continue
            yield Hit("IP", m.start(), m.end())


def _keys(text: str) -> Iterator[Hit]:
    for m in _ASSIGNED.finditer(text):
        sign = {"=": "=", ":": ":", "-": ":"}.get(m.group(1)[0], "is")
        if sign == "=" and text[m.start(1) - 1] == " ":
            sign = ":"  # "token = nextchar" is usually code: ask for more evidence
        if _looks_like_secret(m.group(3), sign, bool(m.group(2))):
            yield Hit("KEY", m.start(3), m.end(3) - (len(m.group(3)) - len(m.group(3).rstrip(".)"))))
    for pattern in (_SPOKEN_MAIL, _BRACKET_MAIL):
        for m in pattern.finditer(text):
            yield Hit("EMAIL", m.start(), m.end())
    for pattern in (_SPOKEN_SECRET, _QUOTED_SECRET, _CODE_NUMBER, _CODE_TO_USE, _SESSION, _COOKIE, _SIGNED_URL, _BASIC,
                    _WALLET, _WORD_LIST, _WIFI, _ROOT, _LOGIN):
        for m in pattern.finditer(text):
            group = 1 if m.group(1) else 2
            if not _NOT_A_SECRET.match(m.group(group)) and (pattern is not _SESSION or re.search(r"\d", m.group(1))):
                yield Hit("KEY", m.start(group), m.end(group))
    for pattern in (_KEY_TOKEN, _JWT, _PREFIXED, _PEM):
        for m in pattern.finditer(text):
            yield Hit("KEY", m.start(), m.end())
    for m in _BEARER.finditer(text):
        if re.search(r"\d", m.group(1)):
            yield Hit("KEY", m.start(1), m.end(1))
    for m in _SPLIT_KEY.finditer(text):
        if re.search(r"[A-Za-z]", m.group(1)):
            yield Hit("KEY", m.start(1), m.end(1))


def _in_view(view: TextView) -> Iterator[Hit]:
    text = view.text
    found: List[Hit] = []
    for producer in (_numbers, _phones, _addresses, _keys):
        found.extend(producer(text))
    for hit in found:
        start, end = view.map_span(hit.start, hit.end)
        yield Hit(hit.kind, start, end)


def _raw_hits(text: str) -> Iterator[Hit]:
    for view in build_all_views(text):
        for f in detect_in_view(view):
            if f.category == "EMAIL" and _PLACEHOLDER_MAIL.match(f.value):
                continue
            if f.category == "EMAIL" and f.value.startswith("git@") and text[f.end:f.end + 1] == ":":
                continue  # git@host:owner/repo
            if f.category == "PHONE" and re.search(r"\d\.?$", text[max(0, f.start - 2):f.start]):
                continue  # the tail of a longer number such as a build number
            yield Hit(_OLD.get(f.category, "KEY"), f.start, f.end)
        if view.name in ("normalized", "folded") or view.name.startswith(("url", "b64", "hex")):
            yield from _in_view(view)


# Cyrillic and Greek letters that look Latin; one to one, so positions stay valid.
_LOOKALIKE = str.maketrans(
    "аеорсухіјѕԁһӏАВЕКМНОРСТХαονριΑΒΕΗΙΚΜΝΟΡΤΧΖ",
    "aeopcyxijsdhlABEKMHOPCTXaovpiABEHIKMNOPTXZ")
_TOKEN = re.compile(r"[^\s\"'<>()\[\]{},;]{12,}")


_LETTER_BY_LETTER = re.compile(r"(?<!\S)\S(?:[ -]\S){9,2000}(?!\S)")


def _hidden(text: str) -> Iterator[Hit]:
    """Tokens that decode to something private, and s p e l l e d out ones."""
    for m in _LETTER_BY_LETTER.finditer(text):
        joined = m.group(0)[::2]
        if any(next(_raw_hits(t), None) for t in (joined, joined.replace("=", " = "))):
            yield Hit("HIDDEN", m.start(), m.end())
    for m in _TOKEN.finditer(text):
        if len(m.group(0)) <= 4096:
            backwards, *decoded = decoded_texts(m.group(0))
            if any(next(_raw_hits(d), None) for d in decoded):
                yield Hit("HIDDEN", m.start(), m.end())


Reader = Optional[Callable[[str], List[str]]]


def scan(text: str, reader: Reader = None) -> List[Hit]:
    """Private values in ``text``, left to right, overlaps merged.

    ``reader`` is an optional second look, see ``reader.py``.  It can add, never remove."""
    if not isinstance(text, str):
        raise TypeError("scan() needs text")
    merged: List[Hit] = []
    hits = {*_raw_hits(text), *_hidden(text)}
    latin = text.translate(_LOOKALIKE)
    if latin != text:
        hits.update(_raw_hits(latin))
    hits = {h for h in hits if not (h.kind in ("IP", "PHONE") and said_to_be_public(text, h.start))}
    hits.update(Hit("PERSONAL", a, b) for a, b in personal(text))
    hits.update(Hit("CODE", a, b) for a, b in unexplained(text))
    if reader is not None:
        hits.update(Hit("PERSONAL", a, b) for a, b in locate(text, reader(text)))
    for hit in sorted(hits, key=lambda h: (h.start, -h.end, _RANK.index(h.kind))):
        if hit.end <= hit.start:
            continue
        if merged and hit.start < merged[-1].end:
            last = merged[-1]
            kind = min(last.kind, hit.kind, key=_RANK.index)
            merged[-1] = Hit(kind, last.start, max(last.end, hit.end))
        else:
            merged.append(hit)
    return merged


def redact(text: str, reader: Reader = None) -> str:
    """``text`` with every private value replaced by its kind, e.g. ``[CARD]``."""
    out: List[str] = []
    pos = 0
    for hit in scan(text, reader):
        out += [text[pos:hit.start], f"[{hit.kind}]"]
        pos = hit.end
    return "".join(out) + text[pos:]
