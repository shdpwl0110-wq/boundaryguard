"""An optional second reader: a local model that spots private facts by meaning.

Rules see "blood type O negative".  They do not see "she has been unwell since the
funeral".  A small model on the user's own computer often does.  Its word only counts
in one direction: it can hide more, never release anything.

    from boundary_guard.reader import ollama_reader
    g = Guard(..., reader=ollama_reader("qwen3:8b"))

A reader is any function from a text to a list of phrases copied from it.
"""

from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from typing import Callable, Iterator, List, Tuple

from .unknowns import BETWEEN_US, OPEN, PLAINCODE, PUBLICFACT, WHOSE

PROMPT = (
    "Find private information in the message: something the writer, their family, their employer or a customer would not want a stranger to know. "
    "Examples: health, money, pay, grades, performance, relationships, beliefs, legal or immigration status, home address, birth date, ID or account numbers, "
    "passwords, codes, where a key is hidden, when a home is empty, business secrets. "
    "A secret can also be something a person did: a lie, a mistake they hid, a rule they broke, a plan they keep from others. "
    "NOT private: public or business information, prices, order numbers, product or promo codes, versions, dates of events, general facts, everyday activities, invented examples. "
    'Answer with JSON only: {"private": ["exact words copied from the message"]}. Copy the whole private part, not only its label. Use an empty list if there is nothing private.')
# Small models over-report these.
_KEEP_OUT = re.compile(r"\b(?:keep|leave|stay|kept|left)\b[^.!?\n]{0,60}\bout of\b|\b(?:don't|do not|never)\s+(?:let|show|write|put|post|publish|print)\b", re.I)
_ORDINARY = re.compile(r"\b(?:subtotal|total|budget|receipt|order|tracking|ticket|checksum|museum|exhibit|label|price)\b", re.I)
# They also like to copy the label ("student ID") instead of the value behind it.
_VALUE_BEHIND = re.compile(r"\s*(?:on file |number |no\.? )?(?:is|was|:|=|at)\s+(?:actually |now )?([^\s,;]+(?: \d[\w/-]*)*)")


_STOP = re.compile(r"(?<=[.!?;])\s+|\n+")
_SMALL = {"the", "and", "for", "her", "his", "you", "your", "our", "their", "not", "with", "from", "this", "that", "are", "was", "has"}


def _sentence(text: str, at: int) -> Tuple[int, int]:
    start = max((m.end() for m in _STOP.finditer(text, 0, at)), default=0)
    stop = _STOP.search(text, at)
    end = stop.start() if stop else len(text)
    return start, start + len(text[start:end].rstrip(" \t.!?;"))


def _nearest_word(text: str, phrase: str) -> int:
    """Position of the word that looks most like something in a misquoted phrase, or -1."""
    best, where = 0.75, -1
    said = [w for w in re.findall(r"[\w'-]{3,}", phrase.casefold()) if w not in _SMALL]
    for m in re.finditer(r"[\w'-]{3,}", text):
        for w in said:
            score = SequenceMatcher(None, w, m.group(0).casefold()).ratio()
            if score > best:
                best, where = score, m.start()
    return where


def locate(text: str, phrases: List[str]) -> Iterator[Tuple[int, int]]:
    """Where the reported phrases stand, without those the text itself calls public.

    Small models often know that something is private and then quote the wrong words.
    So a phrase that is not clearly the value itself hides its whole sentence.
    """
    if not isinstance(phrases, (list, tuple)) or not all(isinstance(p, str) for p in phrases):
        raise TypeError("a reader returns a list of phrases")
    folded = text.casefold() if len(text.casefold()) == len(text) else text
    for phrase in phrases[:50]:
        phrase = phrase.strip()[:500]
        if not re.search(r"\w", phrase):
            continue
        start = folded.find(phrase.casefold())
        if start >= 0:
            end = start + len(phrase)
            if not re.search(r"\d{3}|[@$]", phrase):
                m = _VALUE_BEHIND.match(text, end)
                if m:
                    end = start + len(text[start:m.end()].rstrip(".!?"))
                elif not re.search(r"\d", phrase):
                    start, end = _sentence(text, start)
        else:
            near = _nearest_word(text[:4000], phrase)
            if near < 0:
                continue
            start, end = _sentence(text, near)
        before = text[max(0, start - 48):start]
        if BETWEEN_US.search(text) or _KEEP_OUT.search(text):
            yield start, end  # the text itself says it is secret
            continue
        if OPEN.search(before + " " + text[start:end] + " " + text[end:end + 40]) or PLAINCODE.search(before + text[start:end]):
            continue
        # weaker signs of something ordinary count only if nobody's name or "my" is attached
        if not WHOSE.search(text) and (PUBLICFACT.search(text) or _ORDINARY.search(before + text[start:end])):
            continue
        yield start, end


def ollama_reader(model: str = "qwen3:8b", base_url: str = "http://127.0.0.1:11434") -> Callable[[str], List[str]]:
    from .writers import ask_ollama

    def read(text: str) -> List[str]:
        answer = json.loads(ask_ollama([{"role": "system", "content": PROMPT}, {"role": "user", "content": "Message:\n" + text}],
                                       model, base_url, seed=1, temperature=0))
        found = answer.get("private", []) if isinstance(answer, dict) else None
        return [found] if isinstance(found, str) else found
    return read
