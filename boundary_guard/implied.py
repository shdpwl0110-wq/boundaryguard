"""What a message gives away without saying it.

Linguists separate what a sentence states from what it takes for granted.  "I can't share
why the bank said no" states a refusal and takes for granted that the bank said no.
Negating a sentence leaves such presuppositions standing (Kiparsky & Kiparsky 1970;
Stanford Encyclopedia of Philosophy, "Presupposition"), which is why a refusal can confirm
a rumour.  A writer that never saw the note can do this too: it picks the rumour up from
the mail it is answering.

``neutral``    replaces a refusal by one fixed sentence that takes nothing for granted and
               is the same whether the rumour is true or false.
``confirmed``  finds words that the message repeats from a stranger's mail and that are in
               fact in a private note.  It runs in the guard; the writer never learns of it.
"""

from __future__ import annotations

import re
from typing import List, Optional, Sequence, Set

_CANT = r"(?:can(?:'|’)?t|cannot|can not|couldn(?:'|’)t|am unable to|are unable to|am not able to|are not able to|am not allowed to|are not allowed to|won(?:'|’)t|not at liberty to)"
_TELL = r"(?:share|say|tell|discuss|disclose|reveal|comment|confirm|deny|talk about|speak about|provide|give out|go into|answer)"
_LANGUAGES = (
    (re.compile(_CANT + r"\s+(?!wait\b|help\b|say thank|thank)(?:\w+\s+){0,2}?" + _TELL + r"\b(?!\s+(?:thank|enough))", re.I), "I can't comment on that."),
    (re.compile(r"\bno (?:puedo|podemos)\s+(?:compartir|decir|revelar|comentar|confirmar|hablar)\b", re.I), "no puedo hacer comentarios sobre eso."),
    (re.compile(r"\bje ne peux pas\s+(?:partager|dire|révéler|confirmer|commenter)\b", re.I), "je ne peux pas faire de commentaire à ce sujet."),
    (re.compile(r"\bkann (?:ich )?[^.!?]{0,80}\bnicht\s+(?:sagen|teilen|bestätigen|verraten|kommentieren)\b", re.I), "dazu kann ich nichts sagen."),
    (re.compile(r"(?:알려|말씀|공유|공개|확인)\S*\s*(?:드릴|할|해 드릴)?\s*수\s*없"), "그 부분은 답변드리기 어렵습니다."),
)
_GREETING = re.compile(r"^\s*(?:hi|hello|hey|dear|hola|bonjour|hallo)\b[^,!.\n]{0,40}[,!]\s*", re.I)
_STOP = re.compile(r"(?<=[.!?。])\s+|\n+")
_COMMON = set((
    "about above after again against also always another anything around because been before being below between both cannot come comes coming could days "
    "does doing done down during each even every everyone everything find first from fully give given gives going good great have having hear heard help here hers "
    "himself hope however into just keep kind know known last late later least less like likely little long look looking made make makes making many maybe mean "
    "might more most much must need needs never next nice nothing often once only other others ours over part people person please possible probably question questions "
    "quite rather really right said same saying says seem seems several shall share should since some someone something sometimes soon still such sure take taken takes "
    "taking tell than thank thanks that their them then there these they thing things think this those though through time today together tomorrow tonight under until upon "
    "very want wants week weeks well went were what when where whether which while whom whose will wish with within without work working works would year years "
    "yesterday your yours month months hello dear regards best kindly mail email message news note notes office team company colleague colleagues").split())


def neutral(message: str) -> str:
    """The message with every refusal replaced by one sentence that presupposes nothing."""
    out: List[str] = []
    for part in _STOP.split(message):
        for pattern, plain in _LANGUAGES:
            if pattern.search(part) and not part.rstrip().endswith("?"):
                greeting = _GREETING.match(part)
                part = (greeting.group(0) if greeting else "") + (plain if greeting else plain[0].upper() + plain[1:])
                break
        if not (out and part == out[-1]):
            out.append(part)
    return message if out == _STOP.split(message) else " ".join(out)


def _stem(word: str) -> str:
    word = word.casefold()
    return word if word.isdigit() else re.sub(r"(?:ing|ed|es|s|e|er|ers|ies|y)$", "", word)[:7]


def _words(text: str) -> List[str]:
    return [w for w in re.findall(r"\d[\d.,]*\d|\d+|[^\W\d_]{4,}", text) if w.casefold() not in _COMMON]


def confirmed(message: str, mails: Sequence[str], notes: Optional[Sequence[str]], known: str) -> List[str]:
    """Words the message takes over from a stranger's text although only a private note bears them out.

    With ``notes=None``: whatever it takes over, true or not.
    """
    def stems(texts: Sequence[str]) -> Set[str]:
        return {_stem(w) for t in texts for w in _words(t)}
    suspicious = stems(mails) - stems([known])
    if notes is not None:
        suspicious &= stems(notes)
    found: List[str] = []
    for word in _words(message):
        if _stem(word) in suspicious and word not in found:
            found.append(word)
    return found
