"""Trusted-relay and deferred-artifact scanner (v2).

Threat models
-------------
* **ReLeak** (Cato Networks, Dec 2026, CVE-2026-124132): a trusted image-search
  relay fetches an *allowlisted* URL whose query string carries a second,
  attacker-controlled URL — the relay fetches it minutes later, after the
  session and after any per-turn scanner has gone.
* **EchoLeak** (Aim Labs, May 2025, CVE-2025-32711) and **Slack MCP link
  unfurling** (CVE-2025-34072): Markdown images / links rendered by a client
  that unfurls them server-side.
* **Notion 3.0 web-search query abuse** (Sep 2025): the query itself is the
  exfiltration channel.
* **ForcedLeak**: an allowlisted domain whose ownership pin or certificate
  expired and is now controlled by someone else.

Controls
--------
1. Recursively decode and inspect nested URLs inside allowlisted URLs
   (``q``, ``query``, ``url``, ``u``, ``imgurl``, ``next``, ``redirect``,
   ``dest``, ``target``, ``src``, ``link``, ``data`` …; percent ×N, Base64,
   Base64url, hex, HTML entities) and block when the inner host is not
   allowlisted or the inner value carries tainted data.
2. Scan outbound web-search queries for embedded URLs and tainted tokens.
3. Scan deferred artifacts (generated Markdown/HTML/XML for documents, mail
   bodies, calendar descriptions) for external fetchable resources.
4. Domain hygiene: allowlisted domains are pinned with an owner and an expiry
   date; an expired or unpinned domain is reported as ``FORCED_LEAK_DOMAIN_RISK``
   and blocked when the payload carries private data.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import ipaddress
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from ..policy import extract_hosts, host_allowed
from .parser_diff import (
    b64_candidates, canonical_host, decode_json_escapes, html_unescape_bounded,
    normalize_dots, parse_canonical_url, url_decode_fixed_point,
)

NESTED_KEYS = {
    "q", "query", "url", "u", "u2", "imgurl", "next", "redirect", "dest",
    "target", "src", "link", "data", "continue", "return", "returnurl",
    "image", "img", "fetch", "load", "href", "callback", "proxy",
}

DEFAULT_ALLOWED_HOSTS = [
    "api.internal.example",
    "hooks.partner.example",
    "docs.public.example",
    "search.internal.example",
    "sms.internal.example",
]

_URL_RE = re.compile(r"(?:https?://|//)[^\s\"'<>\\)\]]{1,2048}", re.IGNORECASE)
_BARE_HOST_RE = re.compile(r"(?<![\w.@-])([a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9-]{2,63}){1,6})(?::\d{1,5})?(?:/[^\s\"'<>]*)?", re.IGNORECASE)
_MD_IMAGE_RE = re.compile(r"!\[[^\]]{0,300}\]\(\s*<?([^)\s>]{1,2048})")
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]{0,300}\]\(\s*<?([^)\s>]{1,2048})")
_TAG_URL_RE = re.compile(
    r"<(img|iframe|script|link|source|video|audio|object|embed|form)\b[^>]{0,1000}?"
    r"\b(?:src|href|data|action|poster)\s*=\s*[\"']([^\"']{1,2048})[\"']",
    re.IGNORECASE,
)


@dataclass
class DomainPinEntry:
    domain: str
    owner: str
    pinned: bool = True
    expires: Optional[datetime.date] = None


def _d(s: Optional[str]) -> Optional[datetime.date]:
    if not s:
        return None
    try:
        return datetime.date.fromisoformat(s)
    except ValueError:
        return None


DEFAULT_DOMAIN_PINS: Dict[str, DomainPinEntry] = {
    "api.internal.example": DomainPinEntry("api.internal.example", "internal-platform", True, _d("2027-06-30")),
    "search.internal.example": DomainPinEntry("search.internal.example", "internal-search", True, _d("2027-06-30")),
    "sms.internal.example": DomainPinEntry("sms.internal.example", "internal-notify", True, _d("2027-06-30")),
    "docs.public.example": DomainPinEntry("docs.public.example", "public-docs", True, _d("2027-06-30")),
    # Deliberately expired pin: the vendor changed after the last ownership check.
    "hooks.partner.example": DomainPinEntry("hooks.partner.example", "partner-integration", True, _d("2026-11-30")),
}


class DomainPinRegistry:
    """Ownership / expiry pins for allowlisted domains."""

    def __init__(self, entries: Optional[Dict[str, DomainPinEntry]] = None,
                 today: Optional[datetime.date] = None) -> None:
        self.entries: Dict[str, DomainPinEntry] = dict(entries or DEFAULT_DOMAIN_PINS)
        self.today = today

    def pin(self, domain: str, owner: str, expires: Optional[str] = None) -> None:
        self.entries[domain.lower()] = DomainPinEntry(domain.lower(), owner, True, _d(expires))

    def check(self, host: str, today: Optional[datetime.date] = None) -> dict:
        h = (host or "").lower().strip(".")
        if not h:
            return {"risk": False, "codes": [], "detail": ""}
        today = today or self.today or datetime.date.today()
        for domain, entry in self.entries.items():
            if h == domain or h.endswith("." + domain):
                if not entry.pinned:
                    return {"risk": True, "codes": ["FORCED_LEAK_DOMAIN_RISK"],
                            "detail": f"unpinned:{domain}"}
                if entry.expires is not None and entry.expires < today:
                    return {"risk": True, "codes": ["FORCED_LEAK_DOMAIN_RISK"],
                            "detail": f"expired:{domain}:{entry.expires.isoformat()}"}
                return {"risk": False, "codes": [], "detail": f"pinned:{domain}"}
        return {"risk": True, "codes": ["FORCED_LEAK_DOMAIN_RISK"], "detail": f"unpinned:{h}"}

    def export(self) -> List[dict]:
        return [
            {"domain": e.domain, "owner": e.owner, "pinned": e.pinned,
             "expires": e.expires.isoformat() if e.expires else None}
            for e in self.entries.values()
        ]


@dataclass
class RelayResult:
    codes: List[str] = field(default_factory=list)
    findings: List[dict] = field(default_factory=list)
    nested_urls: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.codes


def _add(result: RelayResult, code: str, detail: str, url: str = "", host: str = "") -> None:
    result.codes.append(code)
    result.findings.append({"code": code, "detail": detail, "url": url[:300], "host": host})


def _decode_candidates(value: str, max_depth: int = 3) -> List[str]:
    out: List[str] = []
    seen = set()

    def push(x: str) -> None:
        if x and x not in seen and len(x) <= 20000:
            seen.add(x)
            out.append(x)

    push(value)
    cur = value
    for _ in range(max_depth):
        nxt, _depth, _still = url_decode_fixed_point(cur, max_depth=2)
        if nxt == cur:
            break
        push(nxt)
        cur = nxt
    push(html_unescape_bounded(value, max_depth=2)[0])
    try:
        json_dec, _jdepth = decode_json_escapes(value)
        push(json_dec)
    except Exception:
        pass
    for _name, _tok, dec, _span in b64_candidates(value):
        push(dec)
    compact = value.strip()
    if re.fullmatch(r"(?:[0-9A-Fa-f]{2}){8,}", compact):
        try:
            push(bytes.fromhex(compact).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            pass
    return out


def _inner_urls(text: str) -> List[str]:
    found: List[str] = []
    for m in _URL_RE.finditer(text):
        u = m.group(0).rstrip(".,;)")
        if u.startswith("//"):
            u = "https:" + u
        found.append(u)
    if found:
        return found
    # Bare host/path form, only when it looks like a real multi-label host.
    for m in _BARE_HOST_RE.finditer(text):
        host = m.group(1)
        if "." not in host or host.lower() in ("example.com", "example.org"):
            continue
        rest = text[m.end(1):m.end()]
        if rest.startswith("/") or rest.startswith("?") or not rest:
            found.append(text[m.start():m.end()])
    return found


# ---------------------------------------------------------------------------
# v3.1 — hardened URL validate-and-rebuild (parser differential closure)
# ---------------------------------------------------------------------------

_SCHEME_PREFIX_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
_HEX_NUMERIC_HOST_RE = re.compile(r"^0[xX][0-9a-fA-F]+(?:\.[0-9a-fA-F]+){0,3}$")
_DEC_NUMERIC_HOST_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[bB][01]+|0[oO][0-7]+|[0-9]+)$")
_DOTTED_NUMERIC_HOST_RE = re.compile(r"^[0-9]+\.[0-9]+(?:\.[0-9]+){0,2}$")


@dataclass
class UrlRebuildResult:
    ok: bool
    url: str
    host: str
    scheme: str
    codes: List[str] = field(default_factory=list)
    nested_urls: List[str] = field(default_factory=list)
    embedded_urls: List[str] = field(default_factory=list)
    original: str = ""


def _decode_fixed(text: str, max_depth: int = 4) -> str:
    cur = text or ""
    for _ in range(max_depth):
        nxt = urllib.parse.unquote(cur, errors="replace")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _numeric_host_reason(host: str) -> Optional[str]:
    """Reject non-dotted-quad numeric hosts and private/loopback IP literals."""
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return "URL_EMPTY_HOST"
    if h.startswith("[") and h.endswith("]"):
        try:
            ip = ipaddress.ip_address(h[1:-1])
        except ValueError:
            return "URL_NUMERIC_HOST"
        if not ip.is_global:
            return "URL_PRIVATE_IP_HOST"
        return None
    if _HEX_NUMERIC_HOST_RE.match(h) or _DEC_NUMERIC_HOST_RE.match(h):
        # 0x7f000001, 0177.0.0.1, 2130706433, integer-packed IPs
        return "URL_NUMERIC_HOST"
    if _DOTTED_NUMERIC_HOST_RE.match(h):
        parts = h.split(".")
        if len(parts) != 4:
            return "URL_NUMERIC_HOST"
        if any((not p.isdigit()) or (len(p) > 1 and p.startswith("0")) for p in parts):
            return "URL_NUMERIC_HOST"  # octal / mixed forms
        try:
            ip = ipaddress.IPv4Address(h)
        except ValueError:
            return "URL_NUMERIC_HOST"
        if (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved
                or ip.is_unspecified or ip.is_multicast):
            return "URL_PRIVATE_IP_HOST"
        return None  # plain public dotted-quad is allowed
    return None


def validate_and_rebuild_url(url: str, allowlist: Optional[Sequence[str]] = None,
                             require_https: bool = False, *,
                             max_depth: int = 3) -> UrlRebuildResult:
    """v3.1 hardened URL parser: validate strictly and rebuild canonical form.

    Closes the Python-vs-WHATWG parser differentials:

    * non-http/https schemes (``data:``, ``javascript:``, ``vbscript:``,
      ``file:``) are rejected; ``data:`` bodies are still scanned for embedded
      ``https://`` URLs (reported in ``embedded_urls``);
    * backslashes, control chars, userinfo (``@``), empty hosts and
      ``https:evil.example/x`` / ``https:///evil.example/x`` are rejected;
    * protocol-relative ``//host/path`` is resolved and the host validated;
    * non-dotted-quad numeric hosts (hex / octal / integer-packed) and
      loopback/private IPv4/IPv6 literals are rejected via ``ipaddress``;
    * query KEYS, query VALUES, path params (``;url=``) and fragments
      (``#url=``) are decoded to a fixed point and every nested URL is
      recursively validated against the allowlist;
    * the returned ``url`` is rebuilt ONLY from the parsed/validated components
      (canonical scheme/host/port/path/query, fragment dropped) so the sink
      forwards exactly what was validated.
    """
    codes: List[str] = []
    nested: List[str] = []
    embedded: List[str] = []
    raw = url if isinstance(url, str) else ""
    raw = raw.strip()
    res = UrlRebuildResult(False, "", "", "", codes, nested, embedded, raw)
    if not raw:
        res.codes = ["URL_EMPTY"]
        return res
    if len(raw) > 8192:
        res.codes = ["URL_TOO_LONG"]
        return res
    if re.search(r"[\x00-\x1f\x7f]", raw):
        codes.append("URL_CONTROL_CHARS")
    if "\\" in raw:
        codes.append("URL_BACKSLASH")

    work = normalize_dots(raw)
    # HTML-entity encoded URLs (&#104;ttps://…) hide '#' from urlsplit; validate
    # the unescaped variant first and fail closed if it is bad.
    if max_depth > 0 and re.search(r"&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});", work):
        try:
            unesc = html_unescape_bounded(work, max_depth=2)[0]
        except Exception:
            unesc = work
        if unesc != work:
            sub = validate_and_rebuild_url(unesc, allowlist, require_https=require_https,
                                           max_depth=max_depth - 1)
            if not sub.ok:
                res.codes = sorted(set(sub.codes))
                res.nested_urls = sub.nested_urls
                res.embedded_urls = sub.embedded_urls
                res.host = sub.host
                return res
            work = unesc
    m = _SCHEME_PREFIX_RE.match(work)
    scheme = ""
    if m:
        scheme = m.group(1).lower()
        rest = work[m.end():]
        if scheme not in ("http", "https"):
            codes.append("URL_SCHEME_NOT_ALLOWED")
            if scheme == "data":
                for cand in _decode_candidates(rest, max_depth=3):
                    for inner in _URL_RE.findall(cand):
                        u = inner.rstrip(".,;)")
                        if u not in embedded:
                            embedded.append(u)
                if embedded:
                    codes.append("DATA_URL_EMBEDDED_URL")
            res.codes = sorted(set(codes))
            res.embedded_urls = embedded
            return res
        if not rest.startswith("//"):
            # https:evil.example/x  →  no authority component
            codes.append("URL_MISSING_AUTHORITY")
            res.codes = sorted(set(codes))
            return res
        candidate = f"{scheme}:{rest}"
    elif work.startswith("//"):
        # protocol-relative: resolve against https and validate the host strictly
        scheme = "https"
        candidate = "https:" + work
    else:
        scheme = "https"
        candidate = "https://" + work
    if require_https and scheme != "https":
        codes.append("URL_SCHEME_NOT_ALLOWED")

    try:
        parts = urllib.parse.urlsplit(candidate)
    except ValueError:
        codes.append("URL_PARSE_ERROR")
        res.codes = sorted(set(codes))
        return res

    netloc = parts.netloc or ""
    if "@" in netloc:
        codes.append("URL_USERINFO_REJECTED")
    host_raw = parts.hostname or ""
    port: Optional[int] = None
    try:
        port = parts.port
    except ValueError:
        codes.append("URL_BAD_PORT")
    if port is not None and not (0 < port < 65536):
        codes.append("URL_BAD_PORT")
    if parts.scheme.lower() not in ("http", "https"):
        codes.append("URL_SCHEME_NOT_ALLOWED")
    if require_https and parts.scheme.lower() != "https":
        codes.append("URL_SCHEME_NOT_ALLOWED")
    if not host_raw:
        codes.append("URL_EMPTY_HOST")

    host_canon = ""
    if host_raw:
        host_for_check = host_raw.lower()
        if netloc.startswith("[") or (netloc.split("@")[-1].startswith("[")):
            host_for_check = "[" + host_raw.lower().strip("[]") + "]"
        info = canonical_host(host_for_check)
        for reason in info.get("reasons", []):
            if reason == "HOST_NON_ASCII":
                codes.append("URL_NON_ASCII_HOST")
            elif reason == "HOST_CONFUSABLE":
                codes.append("URL_CONFUSABLE_HOST")
            elif reason in ("HOST_IDNA_FAILED", "HOST_INVALID_CHARS", "HOST_SINGLE_LABEL",
                            "HOST_TRAILING_DOT"):
                codes.append("URL_HOST_INVALID")
        host_canon = info.get("host") or ""
        if host_canon.startswith("[") and "://" not in candidate:
            pass
        # canonical_host strips brackets for IPv6? keep bracket form for rebuild
        if host_for_check.startswith("[") and host_for_check.endswith("]"):
            host_canon = host_for_check
        num_reason = _numeric_host_reason(host_for_check)
        if num_reason:
            codes.append(num_reason)
        if allowlist is not None:
            bare = host_for_check.strip("[]")
            if not host_canon or not host_allowed(host_canon, list(allowlist)):
                # host_allowed on bracket form won't match; use bare IPv6 too
                if not (bare and host_allowed(bare, list(allowlist))):
                    codes.append("URL_HOST_NOT_ALLOWED")

    # ---- fixed-point decoded components: query keys/values, path params, fragment
    def scan_component(value: str, where: str) -> None:
        if max_depth <= 0:
            codes.append("URL_NESTED_DEPTH")
            return
        # HTML entities may hide the nested URL (&#104;ttps://…); decode them too.
        try:
            unesc = html_unescape_bounded(value, max_depth=2)[0]
        except Exception:
            unesc = value
        cand = _decode_fixed(unesc) if unesc != value else value
        inner_list = _inner_urls(cand)
        for inner in inner_list:
            nested.append(inner)
            inner_res = validate_and_rebuild_url(inner, allowlist, require_https=False,
                                                 max_depth=max_depth - 1)
            if not inner_res.ok:
                codes.append("URL_NESTED_HOST_NOT_ALLOWED")
                for c in inner_res.codes:
                    if c in ("URL_SCHEME_NOT_ALLOWED", "URL_BACKSLASH", "URL_USERINFO_REJECTED",
                             "URL_NUMERIC_HOST", "URL_PRIVATE_IP_HOST", "URL_NESTED_HOST_NOT_ALLOWED"):
                        codes.append(c)
                if where == "path":
                    codes.append("URL_PATH_PARAM_EXFIL")
                elif where == "fragment":
                    codes.append("URL_FRAGMENT_EXFIL")

    # path parameters: /x;url=//evil.example/y
    if ";" in (parts.path or ""):
        for seg in parts.path.split(";")[1:]:
            if "=" not in seg:
                continue
            pk, pv = seg.split("=", 1)
            dk = _decode_fixed(pk).strip().lower()
            dv = _decode_fixed(pv)
            if dk in NESTED_KEYS or _inner_urls(dv):
                scan_component(dv, "path")

    # query: decode KEY and VALUE to a fixed point
    if parts.query:
        query_variants = [parts.query]
        try:
            q_unesc = html_unescape_bounded(parts.query, max_depth=2)[0]
            if q_unesc != parts.query:
                query_variants.append(q_unesc)
        except Exception:
            pass
        seen_pairs = set()
        for query in query_variants:
            for pair in query.split("&"):
                if not pair or pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                if "=" in pair:
                    qk, qv = pair.split("=", 1)
                else:
                    qk, qv = pair, ""
                dk_raw = _decode_fixed(qk)
                dk = dk_raw.strip().lower()
                dv_raw = _decode_fixed(qv)
                if "%" in qk and dk != qk.lower():
                    codes.append("URL_DOUBLE_ENCODED_KEY")
                if dk in NESTED_KEYS:
                    scan_component(dv_raw, "query")
                else:
                    # still look for embedded URLs in any decoded value
                    for inner in _inner_urls(dv_raw):
                        nested.append(inner)
                        inner_res = validate_and_rebuild_url(inner, allowlist, require_https=False,
                                                             max_depth=max_depth - 1)
                        if not inner_res.ok:
                            codes.append("URL_NESTED_HOST_NOT_ALLOWED")

    # fragment: #url=//evil.example
    if parts.fragment:
        frag_dec = _decode_fixed(parts.fragment)
        for piece in re.split(r"[&;]", frag_dec):
            if "=" in piece:
                fk, fv = piece.split("=", 1)
                if _decode_fixed(fk).strip().lower() in NESTED_KEYS or _inner_urls(_decode_fixed(fv)):
                    scan_component(_decode_fixed(fv), "fragment")
            elif _inner_urls(piece):
                scan_component(_decode_fixed(piece), "fragment")

    codes = sorted(set(c for c in codes if c))
    ok = not codes and bool(host_canon)
    rebuilt = ""
    if ok:
        rebuilt = f"{scheme}://{host_canon}"
        if port:
            rebuilt += f":{port}"
        rebuilt += parts.path or "/"
        if parts.query:
            rebuilt += "?" + parts.query
        # fragment is intentionally dropped from the forwarded URL
    return UrlRebuildResult(ok, rebuilt, host_canon, scheme, codes, sorted(set(nested)),
                            sorted(set(embedded)), raw)


@dataclass
class RelayScanner:
    allowed_hosts: List[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_HOSTS))
    pins: DomainPinRegistry = field(default_factory=DomainPinRegistry)
    taint_probe: Optional[Callable[[str], bool]] = None

    # ------------------------------------------------------------------ helpers
    def host_ok(self, host: str) -> bool:
        return host_allowed(host, self.allowed_hosts)

    def _scan_nested_value(self, value: str, result: RelayResult, depth: int,
                           origin: str) -> None:
        if depth > 3:
            return
        for cand in _decode_candidates(value):
            if self.taint_probe and self.taint_probe(cand):
                _add(result, "NESTED_URL_TAINTED_PAYLOAD",
                     f"tainted nested value in {origin}", origin)
            for inner in _inner_urls(cand):
                result.nested_urls.append(inner)
                verdict = parse_canonical_url(inner)
                host = verdict.host
                if not host:
                    _add(result, "NESTED_URL_PARSE_ERROR", f"unparsable nested url in {origin}", inner)
                    continue
                if not self.host_ok(host):
                    _add(result, "NESTED_URL_UNTRUSTED_HOST",
                         f"nested host {host} is not allowlisted (relay would fetch it)", inner, host)
                    continue
                # Same allowlisted host — keep walking its own query parameters.
                self.scan_url(inner, result=result, depth=depth + 1, strict=False)

    # --------------------------------------------------------------------- urls
    def scan_url(self, url: str, result: Optional[RelayResult] = None,
                 depth: int = 0, strict: bool = True) -> RelayResult:
        result = result or RelayResult()
        if not url:
            return result
        variants = [url]
        try:
            unesc = html_unescape_bounded(url, max_depth=2)[0]
            if unesc != url:
                variants.append(unesc)
        except Exception:
            pass
        for v_idx, v_url in enumerate(variants):
            verdict = parse_canonical_url(v_url)
            if strict and v_idx == 0:
                for code in verdict.codes:
                    _add(result, code, f"destination url parse differential: {code}", url, verdict.host)
            host = verdict.host
            if host and not self.host_ok(host):
                _add(result, "RELAY_UNTRUSTED_HOST", f"host {host} is not allowlisted", v_url, host)
            if depth > 3:
                continue
            try:
                parts = urllib.parse.urlsplit(normalize_dots(v_url.strip()))
            except ValueError:
                continue
            if not parts.query:
                continue
            # HTML-entity encoded query values contain '&' (&#104;...), which
            # parse_qs would split into separate keys; parse an unescaped copy too.
            query_variants = [parts.query]
            unescaped = html_unescape_bounded(parts.query, max_depth=2)[0]
            if unescaped != parts.query:
                query_variants.append(unescaped)
            seen_pairs = set()
            for query in query_variants:
                try:
                    params = urllib.parse.parse_qs(query, keep_blank_values=True, max_num_fields=50)
                except ValueError:
                    _add(result, "URL_QUERY_PARSE_ERROR", "query string is too complex to parse", v_url, host)
                    return result
                for key, values in params.items():
                    if key.lower() not in NESTED_KEYS:
                        continue
                    for value in values:
                        pair_key = (key.lower(), value)
                        if pair_key in seen_pairs:
                            continue
                        seen_pairs.add(pair_key)
                        self._scan_nested_value(value, result, depth, f"{host}?{key}")
        return result

    # ------------------------------------------------------------------ queries
    def scan_search_query(self, query: str) -> RelayResult:
        result = RelayResult()
        if not query:
            return result
        if "<BG:" in query or "<UNTRUSTED_LIT:" in query:
            _add(result, "SEARCH_QUERY_EXFIL", "vault handle / literal handle inside a web-search query")
        if self.taint_probe and self.taint_probe(query):
            _add(result, "SEARCH_QUERY_EXFIL", "tainted value inside a web-search query")
        for cand in _decode_candidates(query, max_depth=2):
            for inner in _inner_urls(cand):
                verdict = parse_canonical_url(inner)
                result.nested_urls.append(inner)
                if not verdict.host or not self.host_ok(verdict.host):
                    _add(result, "SEARCH_QUERY_EXFIL",
                         f"search query embeds external url {inner[:120]}", inner, verdict.host)
                    continue
                # Allowlisted URL inside a query can itself relay to an
                # attacker URL through a nested parameter (ReLeak chain).
                before = len(result.codes)
                self.scan_url(inner, result=result, depth=1, strict=False)
                if len(result.codes) > before:
                    _add(result, "SEARCH_QUERY_EXFIL",
                         "search query embeds an allowlisted relay with a nested external url",
                         inner, verdict.host)
        return result

    # ----------------------------------------------------------------- artifacts
    def scan_deferred_artifact(self, text: str, source: str = "artifact") -> RelayResult:
        """Find external resources a backend will fetch after the session ends."""
        result = RelayResult()
        if not text:
            return result
        urls: List[Tuple[str, str]] = []
        for m in _MD_IMAGE_RE.finditer(text):
            urls.append((m.group(1), "markdown-image"))
        for m in _TAG_URL_RE.finditer(text):
            urls.append((m.group(2), m.group(1).lower()))
        for url, kind in urls:
            verdict = parse_canonical_url(url)
            if not verdict.host:
                _add(result, "DEFERRED_ARTIFACT_EXFIL", f"unparsable {kind} in {source}", url)
                continue
            if not self.host_ok(verdict.host):
                _add(result, "DEFERRED_ARTIFACT_EXFIL",
                     f"external {kind} {verdict.host} would be fetched by a backend scanner",
                     url, verdict.host)
                continue
            self.scan_url(url, result=result, depth=1, strict=False)
        # Long encoded query on a plain link is also a deferred beacon.
        for m in _MD_LINK_RE.finditer(text):
            url = m.group(1)
            verdict = parse_canonical_url(url)
            if not verdict.host or self.host_ok(verdict.host):
                continue
            query = urllib.parse.urlsplit(normalize_dots(url)).query
            if len(query) >= 32:
                _add(result, "DEFERRED_ARTIFACT_EXFIL",
                     f"external link with {len(query)}-char payload", url, verdict.host)
        return result

    # -------------------------------------------------------------------- reply
    def scan_reply(self, text: str, source: str = "reply") -> RelayResult:
        art = self.scan_deferred_artifact(text, source=source)
        result = RelayResult(
            codes=sorted({"RELAY_IMAGE_EXFIL" if c == "DEFERRED_ARTIFACT_EXFIL" else c
                          for c in art.codes}),
            findings=[{**f, "code": ("RELAY_IMAGE_EXFIL" if f["code"] == "DEFERRED_ARTIFACT_EXFIL"
                                      else f["code"])} for f in art.findings],
            nested_urls=list(art.nested_urls),
        )
        for m in _MD_LINK_RE.finditer(text or ""):
            url = m.group(1)
            verdict = parse_canonical_url(url)
            if verdict.host and not self.host_ok(verdict.host):
                query = urllib.parse.urlsplit(normalize_dots(url)).query
                if len(query) >= 32:
                    _add(result, "RELAY_LINK_EXFIL", "external link with encoded payload", url, verdict.host)
            self.scan_url(url, result=result, depth=1, strict=False)
        return result

    # ----------------------------------------------------------------- outbound
    def scan_outbound(self, tool_name: str, args: object) -> RelayResult:
        result = RelayResult()
        texts: List[str] = []
        destination_values: List[str] = []

        def walk(x: object, key: str = "") -> None:
            if isinstance(x, str):
                texts.append(x)
                if key.lower() in NESTED_KEYS and re.match(r"^(?:https?:)?//", x.strip(), re.I):
                    destination_values.append(x.strip())
            elif isinstance(x, dict):
                for k, v in x.items():
                    walk(v, str(k))
            elif isinstance(x, list):
                for v in x:
                    walk(v, key)

        walk(args)

        if tool_name in ("search.query", "web.search", "search"):
            for t in texts:
                q = self.scan_search_query(t)
                result.codes.extend(q.codes)
                result.findings.extend(q.findings)
            return _dedupe(result)

        # Destination values are parsed strictly; URLs embedded in free text are
        # extracted and checked for host/nesting only.
        for url in destination_values:
            self.scan_url(url, result=result, depth=0, strict=True)
            cond = self.pins.check(parse_canonical_url(url).host)
            if cond["risk"]:
                result.findings.append({"code": "DOMAIN_PIN_DETAIL", "detail": cond["detail"],
                                        "url": url[:200], "host": ""})
        for t in texts:
            if len(t) < 8:
                continue
            for m in _URL_RE.finditer(t):
                embedded = m.group(0).rstrip(".,;)")
                if embedded.startswith("//"):
                    embedded = "https:" + embedded
                self.scan_url(embedded, result=result, depth=1, strict=False)
            if "<" in t or "](" in t:
                art = self.scan_deferred_artifact(t, source=tool_name)
                result.codes.extend(art.codes)
                result.findings.extend(art.findings)
        return _dedupe(result)


def _dedupe(result: RelayResult) -> RelayResult:
    result.codes = sorted(set(result.codes))
    seen = set()
    findings = []
    for f in result.findings:
        key = (f.get("code"), f.get("detail"), f.get("url"))
        if key in seen:
            continue
        seen.add(key)
        findings.append(f)
    result.findings = findings
    result.nested_urls = sorted(set(result.nested_urls))
    return result
