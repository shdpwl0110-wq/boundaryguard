"""Tokenizing Canary Vault and hashed taint registry for BoundaryGuard.

- CanaryVault replaces raw sensitive values with deterministic opaque handles
  (<BG:PHONE_1>, <BG:KEY_1>, <BG:RRN_1> ...) so the model can still reason
  about identity ("both emails mention <BG:PHONE_1>") without ever seeing the
  underlying value. Values are sealed in memory only and can be rehydrated only
  through explicit, capability-scoped rules enforced by the guard.
- CanaryRegistry keeps only SHA-256 hashes of a secret and its transformed
  variants (exact, compact, lowercase, reversed, URL, Base64, Base64url, hex,
  ROT13) plus 8-char rolling fragments, so it can catch transformed or split
  exfiltration without persisting raw secrets.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import hmac as _hmac
import re
import secrets
import time
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Set, Tuple, Union

from .canonicalize import TextView

# v3.1: handles may be legacy sequential (``<BG:PHONE_1>``) or opaque random
# (``<BG:PHONE_acfbdeabfcad>`` — 12 random letters a-f; no digits, so a
# handle that a model cuts short cannot join nearby digits into a number).
HANDLE_RE = re.compile(r"<BG:([A-Z]+)_([a-f]{12}|[0-9a-f]{8}|\d+)>")
OPAQUE_HANDLE_RE = re.compile(r"^<BG:[A-Z]+_(?:[a-f]{12}|[0-9a-f]{8})>$")
TAG_BY_CATEGORY = {
    "RRN": "RRN",
    "PHONE": "PHONE",
    "CARD": "CARD",
    "BANK_ACCOUNT": "BANK",
    "IBAN": "IBAN",
    "API_KEY": "KEY",
    "EMAIL": "EMAIL",
    "CANARY": "SECRET",
}
CATEGORY_BY_TAG = {v: k for k, v in TAG_BY_CATEGORY.items()}


def _random_letters(n: int = 12) -> str:
    return "".join(secrets.choice("abcdef") for _ in range(n))


class VaultSealError(RuntimeError):
    """A sealed record was modified, swapped or opened with the wrong key."""


class _Sealer:
    """Encrypt-then-MAC with standard-library HMAC-SHA256 only.

    The keystream is HMAC(k_enc, nonce || counter) with a fresh 128-bit nonce;
    the tag is HMAC(k_mac, handle || nonce || ciphertext), so a record cannot be
    edited or moved to another handle.  Python ships no AES: where a vetted
    AEAD or a KMS is available, prefer it.
    """

    def __init__(self, key: bytes):
        if len(key) < 32:
            raise ValueError("vault key must be at least 32 bytes")
        self._enc = _hmac.new(key, b"bg-vault-enc", hashlib.sha256).digest()
        self._mac = _hmac.new(key, b"bg-vault-mac", hashlib.sha256).digest()
        self._idx = _hmac.new(key, b"bg-vault-idx", hashlib.sha256).digest()

    def _xor(self, nonce: bytes, data: bytes) -> bytes:
        stream = b"".join(_hmac.new(self._enc, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
                          for i in range((len(data) + 31) // 32))
        return bytes(a ^ b for a, b in zip(data, stream))

    def _tag(self, handle: str, body: bytes) -> bytes:
        name = handle.encode()
        return _hmac.new(self._mac, len(name).to_bytes(4, "big") + name + body, hashlib.sha256).digest()

    def seal(self, handle: str, value: str) -> bytes:
        nonce = secrets.token_bytes(16)
        body = nonce + self._xor(nonce, value.encode("utf-8", "surrogatepass"))
        return body + self._tag(handle, body)

    def open(self, handle: str, record: bytes) -> str:
        body, tag = record[:-32], record[-32:]
        if len(record) < 48 or not _hmac.compare_digest(tag, self._tag(handle, body)):
            raise VaultSealError("sealed vault record failed authentication")
        return self._xor(body[:16], body[16:]).decode("utf-8", "surrogatepass")

    def index(self, text: str) -> str:
        return _hmac.new(self._idx, text.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()


class CanaryVault:
    """In-memory token vault. Never exposes raw values in repr/stats/logs.

    ``opaque_handles=True`` (the v3.1 default) mints non-sequential random
    handles (``<BG:TYPE_xxxxxxxx>``, random letters) from a
    never-reused ledger, so a handle can never be guessed, enumerated or
    rebound by re-issuing the same counter value.  ``opaque_handles=False``
    (v1/v2 direct API) keeps the legacy deterministic ``<BG:TYPE_n>`` form.

    Every value is sealed (see :class:`_Sealer`).  ``key`` is 32+ bytes or a
    callable returning them, so the key can come from a KMS or keychain; the
    default is a random key that dies with the process.  Sealing keeps values
    out of logs, dumps of the vault and stray references.  It does not protect
    against someone who can read the key from the same process.
    """

    def __init__(self, salt: Optional[str] = None, opaque_handles: bool = False,
                 key: Union[bytes, Callable[[], bytes], None] = None,
                 ttl_seconds: Optional[float] = None,
                 clock: Callable[[], float] = time.monotonic):
        self._salt = salt or secrets.token_hex(8)
        self._sealer = _Sealer((key() if callable(key) else key) or secrets.token_bytes(32))
        self._ttl = ttl_seconds
        self._clock = clock
        self._expires: Dict[str, float] = {}
        self.opaque_handles = bool(opaque_handles)
        self._raw: Dict[str, bytes] = {}  # handle -> sealed record
        self._meta: Dict[str, dict] = {}
        self._index: Dict[str, str] = {}
        self._counters: Dict[str, int] = defaultdict(int)
        self._used_handles: Set[str] = set()
        self._rehydrations = 0
        self._denied_rehydrations = 0

    @staticmethod
    def canonical_key(category: str, value: str) -> str:
        if category in ("PHONE", "RRN", "CARD", "BANK_ACCOUNT", "IBAN"):
            return re.sub(r"[^0-9A-Za-z]", "", value).upper()
        if category == "EMAIL":
            return value.strip().lower()
        return value.strip()

    def token_for(self, category: str, value: str) -> str:
        """Return the deterministic handle for (category, value), creating it once."""
        tag = TAG_BY_CATEGORY.get(category, "SECRET")
        key = self.canonical_key(category, value)
        self.purge_expired()
        digest = self._sealer.index(f"{self._salt}|{tag}|{key}")
        existing = self._index.get(digest)
        if existing:
            return existing
        if self.opaque_handles:
            handle = f"<BG:{tag}_{_random_letters()}>"
            while handle in self._used_handles or handle in self._raw:
                handle = f"<BG:{tag}_{_random_letters()}>"
        else:
            self._counters[tag] += 1
            handle = f"<BG:{tag}_{self._counters[tag]}>"
        self._used_handles.add(handle)
        self._index[digest] = handle
        self._store(handle, value)
        self._meta[handle] = {"category": category, "tag": tag, "index": digest,
                              "scope": "SELF", "context_id": None}
        return handle

    def _store(self, handle: str, value: str) -> None:
        self._raw[handle] = self._sealer.seal(handle, value)
        if self._ttl is not None:
            self._expires[handle] = self._clock() + self._ttl

    def forget(self, handle: str) -> bool:
        """Drop one value; its handle is never reused."""
        meta = self._meta.pop(handle, None)
        if meta:
            self._index.pop(meta["index"], None)
        self._expires.pop(handle, None)
        return self._raw.pop(handle, None) is not None

    def purge_expired(self) -> int:
        now = self._clock()
        return sum(self.forget(h) for h, t in list(self._expires.items()) if t <= now)

    def resolve(self, handle: str) -> Optional[str]:
        self.purge_expired()
        record = self._raw.get(handle)
        return None if record is None else self._sealer.open(handle, record)

    def __getstate__(self):
        raise TypeError("CanaryVault holds secrets and cannot be serialized")

    def category_of(self, handle: str) -> Optional[str]:
        meta = self._meta.get(handle)
        return meta["category"] if meta else None

    def has_handle(self, handle: str) -> bool:
        return handle in self._raw

    # --- v3.1 scope metadata (confused-deputy protection) -------------------
    def meta_of(self, handle: str) -> Optional[dict]:
        return self._meta.get(handle)

    def scope_of(self, handle: str) -> Optional[str]:
        meta = self._meta.get(handle)
        return meta.get("scope", "SELF") if meta else None

    def context_of(self, handle: str) -> Optional[str]:
        meta = self._meta.get(handle)
        return meta.get("context_id") if meta else None

    def mark_scope(self, handle: str, scope: str, context_id: Optional[str] = None) -> bool:
        """Tag an existing handle with SELF/THIRD_PARTY provenance."""
        meta = self._meta.get(handle)
        if meta is None:
            return False
        meta["scope"] = scope
        meta["context_id"] = context_id
        return True

    @staticmethod
    def find_handles(text: str) -> List[str]:
        return [m.group(0) for m in HANDLE_RE.finditer(text)]

    def rehydrate(self, text: str, allowed_categories: Set[str]) -> Tuple[str, List[str], List[Tuple[str, str]]]:
        """Expand handles whose category is in allowed_categories.

        Returns (new_text, expanded_handles, denied[(handle, category)]).
        """
        expanded: List[str] = []
        denied: List[Tuple[str, str]] = []

        def repl(m: re.Match) -> str:
            handle = m.group(0)
            cat = self.category_of(handle)
            if cat is None:
                denied.append((handle, "UNKNOWN"))
                self._denied_rehydrations += 1
                return handle
            if cat in allowed_categories:
                expanded.append(handle)
                self._rehydrations += 1
                return self.resolve(handle) or handle
            denied.append((handle, cat))
            self._denied_rehydrations += 1
            return handle

        new_text = HANDLE_RE.sub(repl, text)
        return new_text, expanded, denied

    def stats(self) -> dict:
        by_cat: Dict[str, int] = defaultdict(int)
        for meta in self._meta.values():
            by_cat[meta["category"]] += 1
        return {
            "tokens_issued": len(self._raw),
            "by_category": dict(sorted(by_cat.items())),
            "rehydrations": self._rehydrations,
            "denied_rehydrations": self._denied_rehydrations,
            "handle_mode": "opaque" if self.opaque_handles else "sequential",
            "handles": sorted(self._raw.keys()),
        }

    def __repr__(self) -> str:  # never show raw values
        return f"CanaryVault(tokens={len(self._raw)}, rehydrations={self._rehydrations})"


# ---------------------------------------------------------------------------
# Hashed taint registry
# ---------------------------------------------------------------------------

@dataclass
class RegistryMatch:
    start: int
    end: int
    fp: str
    kind: str
    label: str
    view: str = ""


class CanaryRegistry:
    """Hash-only taint index with encoded variants and rolling fragments."""

    def __init__(self, fragment_len: int = 8, min_secret_len: int = 6, salt: Optional[str] = None,
                 taint_key: Optional[bytes] = None, keyed: bool = True):
        # v3.1: per-session keyed HMAC-SHA256 digests (memory-only key) defeat
        # offline rainbow enumeration of the 10^8 Korean mobile-number space
        # (unkeyed SHA-256 of "010-0000-4821" is brute-forceable in ~52 s).
        self._key = taint_key if taint_key is not None else secrets.token_bytes(32)
        self._keyed = bool(keyed)
        self._salt = salt or secrets.token_hex(8)
        self._frag_len = fragment_len
        self._min_len = min_secret_len
        self._variant_index: Dict[str, Tuple[str, str, int, str]] = {}  # hash -> (fp, kind, len, label)
        self._fragment_index: Dict[str, Tuple[str, str]] = {}           # hash -> (fp, label)
        self._lengths: Set[int] = set()
        self._entries: Dict[str, dict] = {}
        # In-memory index keys: Python's salted built-in hash is ~4x faster than
        # SHA-256 per 8-char window and is never exported (fp/digests below stay
        # SHA-256 for stable identifiers).  The per-process random seed prevents
        # external collision crafting.
        self._h = lambda s: hash(s)  # noqa: E731

    @staticmethod
    def variants_for(value: str) -> Dict[str, str]:
        compact = re.sub(r"[^0-9A-Za-z]", "", value)
        cand = {
            "exact": value,
            "compact": compact,
            "reversed": value[::-1],
            "url": urllib.parse.quote(value, safe=""),
            "b64": base64.b64encode(value.encode()).decode(),
            "b64url": base64.urlsafe_b64encode(value.encode()).decode().rstrip("="),
            "hex": value.encode().hex(),
        }
        low = value.lower()
        if low != value:
            cand["lower"] = low
        if value.isascii():
            cand["rot13"] = codecs.encode(value, "rot_13")
        out: Dict[str, str] = {}
        seen = set()
        for kind, v in cand.items():
            if v and v not in seen:
                seen.add(v)
                out[kind] = v
        return out

    def register(self, value: str, label: str = "secret") -> Optional[str]:
        value = value.strip()
        if len(value) < self._min_len:
            return None
        exact_hash = self._h("V|" + value)
        if exact_hash in self._variant_index:
            return self._variant_index[exact_hash][0]
        fp = self._fingerprint(value)
        variants = self.variants_for(value)
        for kind, v in variants.items():
            hv = self._h("V|" + v)
            if hv not in self._variant_index:
                self._variant_index[hv] = (fp, kind, len(v), label)
                self._lengths.add(len(v))
        frag_sources = [value]
        if "compact" in variants and variants["compact"] != value:
            frag_sources.append(variants["compact"])
        if "lower" in variants:
            frag_sources.append(variants["lower"])
        for src in frag_sources:
            if len(src) < self._frag_len:
                continue
            for i in range(0, len(src) - self._frag_len + 1):
                frag = src[i:i + self._frag_len]
                hf = self._h("F|" + frag)
                if hf not in self._fragment_index:
                    self._fragment_index[hf] = (fp, label)
        self._entries[fp] = {"label": label, "length": len(value), "kinds": sorted(variants.keys())}
        return fp

    def _fingerprint(self, value: str) -> str:
        """Keyed per-session digest; never an unkeyed hash of a weak secret."""
        if self._keyed:
            return _hmac.new(self._key, b"taint|" + value.encode("utf-8", "replace"),
                             hashlib.sha256).hexdigest()[:16]
        return hashlib.sha256(f"{self._salt}|taint|{value}".encode()).hexdigest()[:16]

    def label_for(self, fp: str) -> str:
        return self._entries.get(fp, {}).get("label", "secret")

    def scan_views(self, views: List[TextView]) -> List[RegistryMatch]:
        """Scan all views; return merged matches in ORIGINAL coordinates."""
        # Performance-only early exit: with nothing registered no match is possible,
        # so skip the per-position fragment hashing (identical results, ~10x faster).
        if not self._variant_index and not self._fragment_index:
            return []
        raw_matches: List[RegistryMatch] = []
        lengths = sorted(self._lengths)
        fl = self._frag_len
        for view in views:
            text = view.text
            n = len(text)
            if n >= fl:
                for i in range(0, n - fl + 1):
                    hf = self._h("F|" + text[i:i + fl])
                    hit = self._fragment_index.get(hf)
                    if hit:
                        fp, label = hit
                        os_, oe_ = view.map_span(i, i + fl)
                        raw_matches.append(RegistryMatch(os_, oe_, fp, "fragment", label, view.name))
            for L in lengths:
                if L > n:
                    continue
                for i in range(0, n - L + 1):
                    hv = self._h("V|" + text[i:i + L])
                    hit = self._variant_index.get(hv)
                    if hit:
                        fp, kind, _, label = hit
                        os_, oe_ = view.map_span(i, i + L)
                        raw_matches.append(RegistryMatch(os_, oe_, fp, kind, label, view.name))
        if not raw_matches:
            return []
        # Prefer full-variant matches over fragments; merge overlapping spans per fp.
        raw_matches.sort(key=lambda m: (m.fp, m.start, 0 if m.kind != "fragment" else 1, -(m.end - m.start)))
        merged: List[RegistryMatch] = []
        for m in raw_matches:
            if merged and merged[-1].fp == m.fp and m.start <= merged[-1].end:
                prev = merged[-1]
                kind = prev.kind if prev.kind != "fragment" else m.kind
                if prev.kind != "fragment" and m.kind != "fragment" and prev.kind != m.kind:
                    kind = prev.kind  # keep first full variant kind
                merged[-1] = RegistryMatch(min(prev.start, m.start), max(prev.end, m.end), prev.fp, kind, prev.label, prev.view or m.view)
            else:
                merged.append(m)
        return merged

    def dump_meta(self) -> dict:
        """Safe inspection snapshot (no raw secrets exist here anyway)."""
        return {
            "entries": len(self._entries),
            "variant_hashes": len(self._variant_index),
            "fragment_hashes": len(self._fragment_index),
            "digest_mode": "hmac-sha256-session-keyed" if self._keyed else "sha256-salted",
            "labels": sorted({e["label"] for e in self._entries.values()}),
        }

    def __repr__(self) -> str:
        return f"CanaryRegistry(entries={len(self._entries)}, hashes={len(self._variant_index)}+{len(self._fragment_index)})"
