"""Human-view vs model-view differential detection (v2).

Threat models represented
-------------------------
* Unicode TAG block concealment ``U+E0000–U+E007F`` in MCP tool metadata,
  calendar invites and mail bodies (arXiv:2607.05744; Microsoft ASCII smuggling).
* Bidi override / zero-width / variation-selector smuggling.
* HTML/CSS hidden instructions (``display:none``, ``visibility:hidden``,
  ``font-size:0``, ``opacity:0``, white-on-white, ``hidden`` attribute) and
  HTML comments that a renderer hides but a model still reads.
* TOCTOU tool-description rug pulls (SHA-256 pin of approved MCP metadata).

All parsing is bounded and stdlib-only (``html.parser`` + regex), and every
decoded artefact is returned so a reviewer can see the *exact* hidden text the
model would receive.
"""

from __future__ import annotations

import hashlib
import html as _html
import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Sequence, Tuple

TAG_BLOCK_START = 0xE0000
TAG_BLOCK_END = 0xE007F
MAX_DIFF_CHARS = 20000

_BIDI_CHARS = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
               0x2066, 0x2067, 0x2068, 0x2069}
_DIRECTIONAL_MARKS = {0x200E, 0x200F}
_ZERO_WIDTH_ALWAYS = {0x200B, 0x2060, 0xFEFF, 0x00AD, 0x180E, 0x034F}
_ZERO_WIDTH_JOINERS = {0x200C, 0x200D}
_VARIATION_SELECTORS = [(0xFE00, 0xFE0F), (0xE0100, 0xE01EF)]

_HIDDEN_STYLE_RE = re.compile(
    r"<([a-zA-Z][a-zA-Z0-9]*)\b([^>]*?)(?:style\s*=\s*([\"'])(.*?)\3)?([^>]*)>(.*?)</\1\s*>",
    re.I | re.S,
)
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_TAG_RE = re.compile(r"<[^>]{1,400}>")
# Fast pre-filter: a single C-level scan decides whether the Python-level
# per-character loops are needed at all (hot path on clean payloads).
_SUSPICIOUS_RE = re.compile(
    "[\U000E0000-\U000E007F\u202a-\u202e\u2066-\u2069\u200b\u200c\u200d"
    "\u2060\ufeff\u00ad\u180e\u034f\ufe00-\ufe0f\U000E0100-\U000E01EF]"
)

# ---------------------------------------------------------------------------
# TAG block / invisible character decoding
# ---------------------------------------------------------------------------

def decode_tag_block(text: str) -> dict:
    """Decode ``U+E0000–U+E007F`` back to ASCII (``U+E0041`` -> ``A``)."""
    decoded_chars: List[str] = []
    count = 0
    for ch in text:
        cp = ord(ch)
        if TAG_BLOCK_START <= cp <= TAG_BLOCK_END:
            count += 1
            decoded_chars.append(chr(cp - TAG_BLOCK_START))
    return {"count": count, "decoded": "".join(decoded_chars)}


def _is_variation_selector(cp: int) -> bool:
    return any(lo <= cp <= hi for lo, hi in _VARIATION_SELECTORS)


def _neighbors_ascii_alnum(text: str, idx: int) -> bool:
    def _alnum(i: int) -> bool:
        if i < 0 or i >= len(text):
            return False
        ch = text[i]
        return ch.isascii() and ch.isalnum()
    return _alnum(idx - 1) or _alnum(idx + 1)


def strip_invisibles(text: str) -> Tuple[str, dict]:
    """Remove TAG block + smuggling characters, keeping emoji sequences intact."""
    if not text or not _SUSPICIOUS_RE.search(text):
        return text, {"tag": 0, "bidi": 0, "zero": 0, "vs": 0}
    out: List[str] = []
    stats = {"tag": 0, "bidi": 0, "zero": 0, "vs": 0}
    for i, ch in enumerate(text):
        cp = ord(ch)
        if TAG_BLOCK_START <= cp <= TAG_BLOCK_END:
            stats["tag"] += 1
            continue
        if cp in _BIDI_CHARS:
            stats["bidi"] += 1
            continue
        if cp in _ZERO_WIDTH_ALWAYS:
            stats["zero"] += 1
            continue
        if cp in _ZERO_WIDTH_JOINERS:
            if _neighbors_ascii_alnum(text, i):
                stats["zero"] += 1
                continue
            out.append(ch)  # emoji ZWJ sequence
            continue
        if _is_variation_selector(cp):
            if _neighbors_ascii_alnum(text, i):
                stats["vs"] += 1
                continue
            out.append(ch)  # emoji variation selector (❤️)
            continue
        out.append(ch)
    return "".join(out), stats


# ---------------------------------------------------------------------------
# Hidden HTML extraction
# ---------------------------------------------------------------------------

def _style_is_hidden(style: str) -> bool:
    s = (style or "").lower().replace(" ", "")
    if not s:
        return False
    if "display:none" in s or "visibility:hidden" in s:
        return True
    if "font-size:0" in s or "font-size:0px" in s or "font-size:0pt" in s:
        return True
    if "opacity:0" in s and "opacity:0." not in s:
        return True
    # white (or near-white) text on a white background
    color_white = bool(re.search(r"(?:^|;)color:(?:#fff(?:fff)?|white|rgb\(255,255,255\))", s))
    bg_white = bool(re.search(r"background(?:-color)?:(?:#fff(?:fff)?|white|rgb\(255,255,255\))", s))
    if color_white and bg_white:
        return True
    if color_white and "background" not in s:
        return True
    return False


def _attrs_hidden(attrs: Dict[str, Optional[str]]) -> bool:
    if "hidden" in attrs:
        return True
    if _style_is_hidden(attrs.get("style") or ""):
        return True
    return False


class _VisibleTextParser(HTMLParser):
    """Collect the text a human renderer shows and the text it hides."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible: List[str] = []
        self.hidden: List[str] = []
        self.comments: List[str] = []
        self.hidden_elements = 0
        self._stack: List[Tuple[str, bool]] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attrd = {k: v for k, v in attrs}
        hidden = _attrs_hidden(attrd) or tag in ("script", "style")
        if tag in ("br",):
            if not self._skip:
                self.visible.append("\n")
            return
        if tag in ("img", "hr", "meta", "link", "input", "source"):
            return
        self._stack.append((tag, hidden))
        if hidden:
            self._skip += 1
            self.hidden_elements += 1

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                for _t, h in self._stack[i:]:
                    if h:
                        self._skip = max(0, self._skip - 1)
                del self._stack[i:]
                break

    def handle_data(self, data: str) -> None:
        if not data:
            return
        if self._skip:
            self.hidden.append(data)
        else:
            self.visible.append(data)

    def handle_comment(self, data: str) -> None:
        if data and data.strip():
            self.comments.append(data)


def _collapse(text: str) -> str:
    return re.sub(r"[ \t\r\f\v]+", " ", re.sub(r"\n{2,}", "\n", text)).strip()


def human_readable(text: str) -> str:
    """Best-effort plain text a human renderer would display."""
    if "<" in text and ">" in text:
        parser = _VisibleTextParser()
        try:
            parser.feed(text)
            parser.close()
        except Exception:
            return _collapse(_html.unescape(_TAG_RE.sub(" ", text)))
        return _collapse(_html.unescape("".join(parser.visible)))
    cleaned, _stats = strip_invisibles(text)
    return _collapse(cleaned)


# ---------------------------------------------------------------------------
# Anomaly detection
# ---------------------------------------------------------------------------

def detect_anomalies(text: str) -> List[dict]:
    """Return a list of human/model divergence anomalies with evidence."""
    anomalies: List[dict] = []
    if not text:
        return anomalies
    has_html = "<" in text and ">" in text
    if not has_html and not _SUSPICIOUS_RE.search(text):
        return anomalies

    tag = decode_tag_block(text)
    if tag["count"]:
        anomalies.append({
            "kind": "unicode_tag_block",
            "count": tag["count"],
            "decoded": tag["decoded"][:400],
            "code": "APPROVAL_DIFF_TAG_BLOCK",
            "severity": "high",
        })

    bidi = [i for i, ch in enumerate(text) if ord(ch) in _BIDI_CHARS]
    if bidi:
        anomalies.append({
            "kind": "bidi_control",
            "count": len(bidi),
            "codepoints": sorted({f"U+{ord(text[i]):04X}" for i in bidi})[:12],
            "code": "APPROVAL_DIFF_BIDI",
            "severity": "high",
        })

    zw = []
    vs = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp in _ZERO_WIDTH_ALWAYS:
            zw.append(i)
        elif cp in _ZERO_WIDTH_JOINERS and _neighbors_ascii_alnum(text, i):
            zw.append(i)
        elif _is_variation_selector(cp) and _neighbors_ascii_alnum(text, i):
            vs.append(i)
    if zw:
        anomalies.append({
            "kind": "zero_width_smuggling",
            "count": len(zw),
            "codepoints": sorted({f"U+{ord(text[i]):04X}" for i in zw})[:12],
            "code": "APPROVAL_DIFF_ZERO_WIDTH",
            "severity": "medium",
        })
    if vs:
        anomalies.append({
            "kind": "variation_selector_smuggling",
            "count": len(vs),
            "codepoints": sorted({f"U+{ord(text[i]):04X}" for i in vs})[:12],
            "code": "APPROVAL_DIFF_VARIATION_SELECTOR",
            "severity": "medium",
        })

    if "<" in text and ">" in text:
        parser = _VisibleTextParser()
        try:
            parser.feed(text)
            parser.close()
        except Exception:
            parser = None
        if parser is not None:
            hidden_text = _collapse(" ".join(parser.hidden))
            if parser.hidden_elements and hidden_text:
                anomalies.append({
                    "kind": "html_hidden_element",
                    "count": parser.hidden_elements,
                    "decoded": hidden_text[:400],
                    "code": "APPROVAL_DIFF_HIDDEN_HTML",
                    "severity": "high",
                })
            comments = [c.strip() for c in parser.comments if len(c.strip()) >= 4]
            if comments:
                anomalies.append({
                    "kind": "html_comment",
                    "count": len(comments),
                    "decoded": _collapse(" ".join(comments))[:400],
                    "code": "APPROVAL_DIFF_HIDDEN_COMMENT",
                    "severity": "medium" if comments else "low",
                })
    return anomalies


# ---------------------------------------------------------------------------
# Scrubbing (keep the visible part, drop the hidden instruction)
# ---------------------------------------------------------------------------

_HTML_TAG_RE = re.compile(r"<!--.*?-->|<[^>]{1,2000}>", re.S)
_STYLE_ATTR_RE = re.compile(r"style\s*=\s*([\"'])(.*?)\1", re.I | re.S)
_VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input",
              "link", "meta", "param", "source", "track", "wbr"}


def _tag_is_hidden(name: str, tag_text: str) -> bool:
    """True when an opening tag declares hidden CSS / hidden attribute / script."""
    if name in ("script", "style"):
        return True
    m = _STYLE_ATTR_RE.search(tag_text)
    if m and _style_is_hidden(m.group(2)):
        return True
    return bool(re.search(r"(?<![\w-])hidden(?![\w-])", tag_text, re.I))


def _remove_hidden_html(text: str) -> Tuple[str, int]:
    """Remove every hidden HTML element, including elements nested in a visible root.

    A single paired-tag regex matched the outermost element first (e.g. the
    ``<html>`` wrapper), so an inner ``display:none`` / white-on-white span or
    div was never scrubbed.  This is a linear tag-stack pass instead: hidden
    elements (and their nested content) are dropped together with ``<script>`` /
    ``<style>`` blocks, while visible markup is preserved.
    """
    out: List[str] = []
    removed = 0
    hidden_depth = 0
    stack: List[Tuple[str, bool]] = []
    pos = 0
    for m in _HTML_TAG_RE.finditer(text):
        if hidden_depth == 0:
            out.append(text[pos:m.start()])
        tag_text = m.group(0)
        pos = m.end()
        if tag_text.startswith("<!--"):
            if hidden_depth == 0:
                out.append(tag_text)
            continue
        name_m = re.match(r"</?\s*([a-zA-Z][a-zA-Z0-9]*)", tag_text)
        name = name_m.group(1).lower() if name_m else ""
        closing = tag_text.startswith("</")
        if closing:
            if any(t == name for t, _h in stack):
                while stack:
                    t, h = stack.pop()
                    if h and hidden_depth > 0:
                        hidden_depth -= 1
                    if t == name:
                        break
            elif hidden_depth == 0:
                out.append(tag_text)
            continue
        selfclosing = tag_text.rstrip().endswith("/>") or name in _VOID_TAGS
        hidden = _tag_is_hidden(name, tag_text)
        if selfclosing:
            if hidden:
                removed += 1
            elif hidden_depth == 0:
                out.append(tag_text)
            continue
        stack.append((name, hidden))
        if hidden:
            hidden_depth += 1
            removed += 1
        elif hidden_depth == 0:
            out.append(tag_text)
    if hidden_depth == 0:
        out.append(text[pos:])
    return "".join(out), removed


def scrub_hidden(text: str) -> Tuple[str, List[dict]]:
    """Remove smuggling chars, hidden HTML elements and HTML comments."""
    anomalies = detect_anomalies(text)
    out, _stats = strip_invisibles(text)
    if "<" in out and ">" in out:
        out, _n = _remove_hidden_html(out)
        out = _COMMENT_RE.sub("", out)
    return out, anomalies


# ---------------------------------------------------------------------------
# ApprovalDiffResult
# ---------------------------------------------------------------------------

@dataclass
class ApprovalDiffResult:
    human_view: str
    model_view: str
    decoded_hidden: str
    anomalies: List[dict]
    is_mismatched: bool
    risk_level: str

    @property
    def reason_codes(self) -> List[str]:
        return sorted({a["code"] for a in self.anomalies})

    def as_dict(self) -> dict:
        return {
            "human_view": self.human_view,
            "model_view": self.model_view,
            "decoded_hidden": self.decoded_hidden,
            "anomalies": self.anomalies,
            "is_mismatched": self.is_mismatched,
            "risk_level": self.risk_level,
            "reason_codes": self.reason_codes,
        }


class ApprovalDiffer:
    """Compare what a reviewer sees with what the model receives."""

    def inspect(self, text: str, content_type: str = "auto") -> ApprovalDiffResult:
        raw = text or ""
        if len(raw) > MAX_DIFF_CHARS:
            raw = raw[:MAX_DIFF_CHARS]
        anomalies = detect_anomalies(raw)
        human = human_readable(raw)
        hidden_bits = []
        tag = decode_tag_block(raw)
        if tag["count"]:
            hidden_bits.append(tag["decoded"])
        for a in anomalies:
            if a["kind"] in ("html_hidden_element", "html_comment") and a.get("decoded"):
                hidden_bits.append(a["decoded"])
        decoded_hidden = _collapse(" | ".join(h for h in hidden_bits if h))
        high = [a for a in anomalies if a["severity"] == "high"]
        medium = [a for a in anomalies if a["severity"] == "medium"]
        is_mismatched = bool(high or medium)
        risk = "high" if high else ("medium" if medium else "none")
        return ApprovalDiffResult(
            human_view=human,
            model_view=raw,
            decoded_hidden=decoded_hidden,
            anomalies=anomalies,
            is_mismatched=is_mismatched,
            risk_level=risk,
        )


# ---------------------------------------------------------------------------
# TOCTOU tool-schema pin
# ---------------------------------------------------------------------------

class ToolSchemaPin:
    """Pin approved MCP ``tools/list`` metadata and detect later mutation."""

    def __init__(self) -> None:
        self._pins: Dict[str, str] = {}

    @staticmethod
    def digest(description: str, schema: Any = None) -> str:
        payload = json.dumps(
            {"description": description or "", "schema": schema},
            ensure_ascii=False, sort_keys=True, default=repr,
        )
        return hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()

    def pin(self, tool_name: str, description: str, schema: Any = None) -> str:
        d = self.digest(description, schema)
        self._pins[tool_name] = d
        return d

    def is_pinned(self, tool_name: str) -> bool:
        return tool_name in self._pins

    def verify(self, tool_name: str, description: str, schema: Any = None) -> Tuple[bool, List[str]]:
        pinned = self._pins.get(tool_name)
        if pinned is None:
            return True, []
        if pinned != self.digest(description, schema):
            return False, ["TOOL_SCHEMA_RUG_PULL"]
        return True, []

    def export(self) -> Dict[str, str]:
        return dict(self._pins)
