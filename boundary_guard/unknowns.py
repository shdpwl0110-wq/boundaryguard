"""Find private values that have no shape of their own.

The scanner in ``scanner.py`` knows what a card or a key looks like.  People also
write "ok so the garage thing is 8841" or "his blood type is O negative".  Two more
passes cover those:

``unexplained``  turns the question round.  Instead of "does this look like a
                 secret?" it asks "does anything explain this number or code?".
                 Dates, prices, order numbers, versions and sizes are explained;
                 what is left is treated as private.
``personal``     finds facts by topic and owner: birth dates, home addresses,
                 "my salary is ...", "patient tested positive".

Both only look at a short stretch of text around the value.  They know English.
"""

from __future__ import annotations

import re
from typing import Iterator, Tuple

Span = Tuple[int, int]

# ---------------------------------------------------------------- what explains a number
# a word in front of it: "order 4417", "room B2-114"
LABEL = (r"cas|zip|postcode|range|epoch|timestamp|unix time|semver|blob|copyright|orders?|invoices?|tickets?|issues?|pr|pull request|commits?|builds?|flights?|trains?|rooms?|gates?|tracking|parcel|isbn|issn|ean|upc|sku|part|item|model|serial|errors?|codes? base|status|ports?"
 r"|chapters?|pages?|sections?|paragraphs?|articles?|clause|figure|table|lines?|rows?|batch|coordinates|lat|lon|rgb|colou?r|files?|sha\d*|md5|hash|checksum|digest|cases?|po|ref(?:erence)?|version|release|revision|rev|v|step|task|job|run|id"
 r"|population|budget|revenue|total|sum|price|cost|sales|year|since|in|from|until|population of|rfc|iso|cve|wcag|din|en|patent|doi|arxiv|bug|request|quote|contract no|draft|round|level|week|day|bus|route|highway|suite|apt|building")
BEFORE = re.compile(r"(?:^|[^\w])(?:"+LABEL+r")(?:\s+(?:no\.?|nr\.?|number|id|is|was|of|#))?\s*[:#=(`*]*\s*(?:[A-Z]{1,3}\d{0,4}\s)?$",re.I)
# a unit behind it: "250 users", "35 kg"
AFTER = re.compile(r"\s*(?:%|°|percent|units?|users?|people|records?|rows|items?|won|euros?|dollars?|usd|eur|gbp|krw|yen|chf|bytes?|[kmgt]i?b(?:ps)?\b|k?m\b|cm\b|mm\b|kg\b|g\b|ml\b|hz\b|fps|px|ms\b|seconds?|minutes?|hours?|days?|weeks?|months?|years?|times|points?|pages?|words|tokens|downloads|views|votes|copies|tests|cases|of\s+\d)",re.I)
MONEY = re.compile(r"(?:[$€£¥₩]|\b(?:usd|eur|gbp|krw|chf|jpy))\s*$",re.I)
DATE = re.compile(r"(?:(?:19|20)\d\d[-./ ]?(?:0?[1-9]|1[0-2])[-./ ]?(?:0?[1-9]|[12]\d|3[01])|(?:0?[1-9]|[12]\d|3[01])[-./ ](?:0?[1-9]|[12]\d|3[01])[-./ ](?:19|20)?\d\d|(?:19|20)\d\d(?:\s?(?:--?|/)\s?(?:19|20)?\d\d)?)$")
# its own form: v2.1.0, 1920x1080, CVE-2026-1, report_v2.pdf
KNOWN = re.compile(r"(?:[a-z]{0,2}\d{1,3}/[a-z]{0,2}\d{1,3}|\d{1,4}/\d{1,4}|v?\d+(?:\.\d+){1,3}(?:[-+.]?(?:rc|a|b|beta|alpha|dev|post)\d*)?|\d+[x×]\d+(?:[x×]\d+)?[a-z]{0,2}|\d{3,4}p\d{0,3}|(?:19|20)\d\d-?\d\d-?\d\dt[\d:.]+(?:z|[+-][\d:]+)?|\d{4}\.\d{4,5}(?:v\d+)?|m\d+x\d+|0x[0-9a-f]{1,8}|#?[0-9a-f]{6}(?<!\d{6})|[\d.,]+[a-z]{1,5}|[a-z]+-?\d{1,3}|(?:covid|gpt|llama|claude|qwen|iphone|galaxy|python|node|java|windows|utf|sha|md|base|aes|rsa|ipv|http|mp|h|co)[-\d.:a-z]*"
 r"|[A-Za-z_][\w-]*\d[\w-]*\.[a-z]{2,5}|[A-Z]{2,5}-\d[\d-]*|q[1-4]\d{0,4}|\d+(?:st|nd|rd|th)s?|\d+\(.*|\w+\(.*|(?:19|20)\d\ds|t\d\d)$",re.I)
# the text says it is public or for sale
OPEN = re.compile(r"\b(?:public(?:ly)?|published|advertised|documentation|catalog(?:ue)?|barcode|high score|model (?:number|no)|flight (?:number|no|is [A-Z]{2})|isbn|serial of the demo|(?:auction )?lot (?:is|number|no|\d)|sample|placeholder|dns (?:resolver|server)|toll[- ]free|promotional|open[- ]source|specification|part number|coupon|promo|discount|voucher|product code)\b",re.I)
PLAINCODE = re.compile(r"\b(?:hs|naics|sic|icd|coupon|voucher|referral|offer|gift ?card design|booking class|airport|currency|language|subject|course|catalog(?:ue)?|postal|post|zip|error|status|exit|return|country|area|dress|product|colou?r|promo|discount|source|qr|bar)[ -]?codes?\b|\bzip\b|\bcode\s+\d+\s+(?:failed|passed|means|errors?|was|is)\b",re.I)
# ... and what makes even a short number suspicious
SEC = re.compile(r"passw(?!ords? (?:manager|reset|policy|field|rules?|length))|\bpass\b|passphrase|phrase|\bpw\b|pwd|\bpin\b|passcode|\bcodes?\b(?! (?:base|review))|\bcvv?2?\b|\bcvc\b|on the back|digits|\botp\b|\bsms\b|unlock|\bcombo|combination\b(?! of)|\blog ?in\b|\bcreds?\b|credential|\bvpn\b|router|wi-?fi|\bsafe\b|alarm|\bgate\b|garage|keypad|badge|then hash|then star|\btok(?:en)?\b(?! (?:limit|bucket|count|budget|usage|window|cost|price))|secret|bearer|\bkey\b|webhook|\badmin\b|\broot\b|\bssh\b",re.I)

NUM = re.compile(r"(?<![\w.,#-])[+(]?\d(?:(?: ?[().\-/] ?|\) ?| )?\d)*(?![\w])")
DECIMALS = re.compile(r"-?\d{1,6}(?:\.\d+)?(?: +-?\d{1,6}(?:\.\d+)?)*$")
VERSION = re.compile(r"\d{1,2}\.\d{1,2}\.\d{1,6}(?:\.\d{1,6})?$")
COLONS = re.compile(r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,}$|UTC[+-]|GMT[+-]")  # MAC and IPv6, time zones
QUAD = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}$")
TOK = re.compile(r"[^\s\"'`,;<>()\[\]{}|=]+")

# ---------------------------------------------------------------- facts about a person
BIRTH = re.compile(r"\b(?:dob|d\.o\.b\.?|date of birth|birth ?date|birthday|born(?: on)?)\b[^\d\n]{0,24}?((?:\d{1,4}[-./ ]\d{1,2}[-./ ]\d{1,4})|(?:\d{1,2}(?:st|nd|rd|th)? (?:of )?)?(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.? ?\d{0,2}(?:st|nd|rd|th)?,? ?(?:19|20)\d\d)",re.I)
STREET = re.compile(r"(?<![\w.])\d{1,5}[A-Za-z]? (?:(?:N|S|E|W|NE|NW|SE|SW)\.? )?(?:[A-Z0-9][\w'.-]* ){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Lane|Ln|Drive|Dr|Court|Ct|Place|Pl|Boulevard|Blvd|Terrace|Way|Close|Crescent|Square|Sq|Parkway|Pkwy|Circle|Cir|Trail|Row|Grove|Gardens|Mews|Hill)\b\.?"
 r"(?:,? (?:Apt|Apartment|Unit|Suite|Ste|Flat|Floor|#)\.? ?\w{1,6})?(?:, [A-Z][\w .'-]{1,30})?(?:, ?[A-Z]{2})?(?: \d{5}(?:-\d{4})?\b)?")
PERSON_ID = re.compile(r"\b(?:tax(?:payer)?|identity|identification|court|summons|national|citizen|member(?:ship)?|insurance|policy|patient|medical|health|record|employee|staff|student|badge|customer|client|voter|licen[cs]e|permit|visa|passport|personal|resident|social|benefits?|claim|mrn|ein|itin|tin|loyalty|frequent flyer|matriculation|account|acct|a/c)\b(?:[\w /-]{0,24}?)(?:\bid\b|\bids\b|number|\bno\b\.?|#|\bis\b|:|=)[\s:#=]*(?:is |was |are )?((?=[\w-]*\d[\w-]*\d[\w-]*\d)[A-Za-z0-9][\w-]{3,40}(?: \d{2,6}){0,4})",re.I)
ANSWER = re.compile(r"\b(?:secret|security|recovery) (?:answer|word|phrase)\b\s*(?:is|:|=|was)\s*[\"']?([^\s\"',;]{3,60})",re.I)
ONCE = re.compile(r"\b(?:verif\w*|authenticator|expires? in|valid for|one[- ]time|2fa|mfa|text(?:ed)? me|sign[- ]?in|log[- ]?in|lock ?box|padlock|locker|combo|combination)\b",re.I)
SIX = re.compile(r"(?<![\w.,$€£#-])(?:\d{6}|\d{3}[ -]\d{3}|\d{1,2}-\d{1,2}-\d{1,2})(?![\w.,]\d|\w|-|:)")
LOCK = re.compile(r"\b(?:lock ?box|padlock|locker|safe|combo|combination|vault)\b(?! of)",re.I)
TRIPLE = re.compile(r"(?<![\w.-])\d{1,2}([- ])\d{1,2}\1\d{1,2}(?![\w-]|\.\d)")
DOCIP = re.compile(r"(?<![\w.])(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}(?![\w]|\.\d)")
WHOSE = re.compile(r"\b(?:my|his|her|their|your|our|mum|mom|dad|grandma|grandpa|sis|patient|tenant|customer|client|employee|student|kid|son|daughter|wife|husband|brother|sister|account holder|I've|I'm|I am|I have|I|me|we)\b|\b[A-Z][a-z]+'s\b",re.I)
_AMT = r"(?:[$€£¥₩]\s?|(?:usd|eur|gbp|chf|krw)\s?)?\d[\d,.]*\d?(?:\s?(?:k|/\s?\d+|out of \d+|mg/dl|mmol/l|mmhg|%|bpm))*"
FACT_AMT = re.compile(r"\b(?:salary|wages?|pay ?check|take-home|bonus|net worth|income|(?:account|bank|loan|card|checking|savings) (?:\w+ )?balance|balance|debt|owes?|overdraft|loan|mortgage|security deposit|credit score|credit limit|(?:exam|test|iq|final) score|gpa|grade|performance rating|rating|glucose|cholesterol|blood (?:pressure|sugar)|a1c|bmi|weigh(?:s|t)?|hba1c|child support|severance|settlement|rent|midterm(?: exam)?|(?:exam|finals)|card expires|expiry|card ending in|account ending in|ending in)\b(?:[^\d$€£¥₩\n]{0,45}?|[^$€£¥₩\n]{0,45}?(?=[$€£¥₩]))("+_AMT+")",re.I)
ILL = (r"hiv|aids|hepatitis(?: [a-e])?|cancer|leuk\w+|lymphoma|tumou?r|diabet\w+|depression|(?:generalized |social )?anxiety(?: disorder)?|bipolar(?: disorder)?|schizophreni\w+|ptsd|adhd|autis\w+|dyslexia|crohn's(?: disease)?|colitis|lupus|migraines?|strep throat|(?:severe )?(?:\w+ )?allergy|epilep\w+|dementia|alzheimer'?s|parkinson'?s|asthma|chlamydia|gonorrh\w+|syphilis|herpes|tuberculosis|multiple sclerosis|(?:\d+ weeks )?pregnan\w+|miscarriage|stroke|heart (?:attack|surgery|disease|failure)|eating disorder|addiction|rehab|chemo\w*|insulin|sertraline|fluoxetine|lithium|methadone|antidepressants?")
FACT_ILL = re.compile(r"\b(?:"+ILL+r")\b(?: (?:test|screening) results?)?(?: (?:is|was|came back) (?:positive|negative))?(?: \d+ ?mg(?: \w+)?)?",re.I)
CARE = re.compile(r"\b(?:diagnos\w+|I'm|I am|she's|he's|is|accommodations?|patient|treat\w+|prescri\w+|taking|tested|results?|suffer\w*|surgery|therapy|condition|confidential|screening|history of|has|have|had|having|with)\b",re.I)
FACT_WORD = re.compile(r"\b(?:blood type (?:is|:)\s*((?:A|B|AB|O)(?:[ -]?(?:positive|negative|pos|neg)|[+-]))|maiden name(?: on file)?(?: is|:|=| was)\s*([A-Z][\w'-]+)|(?:citizenship|visa|immigration)(?:/visa)? status\W*(?:is|:|you listed|listed as)?\W*([^.;\n]{3,50})|(?:allerg(?:y|ic) to|is on|takes) ([a-z]{5,20}(?:in|ol|ine|ide|ate|am|one|cin))\b|((?:formal )?performance improvement plan(?: \(PIP\))?|disciplinary (?:action|hearing|warning)|final written warning)|account holder'?s? (?:full )?name\s*(?:is|:)\s*((?:[A-Z][\w'-]+ ?){1,4})|security question answer (?:is|:)\s*([^\s.,;]{3,60})|username (?:is|:)\s*([\w.@-]{4,60}\w)|((?:tested|results? (?:is|was|came back)) (?:positive|negative)))",re.I)
PUBLICFACT = re.compile(r"\b(?:average|median|range|survey|typical|up to|starting at|industry|minimum|maximum|awareness|fund-?rais\w*|clinic hours|leaflet|poster|brochure|campaign|ward|department|public(?:ly)?|advertised|per month for|hypothetical|textbook|fictional patient in)\b",re.I)
HOOK = re.compile(r"https?://[^\s]*(?:hooks?|webhook|token=|sig=|secret=|invite)[^\s]*[^\s.,;:!?)]",re.I)
ENTRY = re.compile(r"\b(?:lock ?box|gate|alarm|door|entry|keypad|access|security)\b(?: \w+){0,3} (?:code|pin|combo)\b[^\d\n]{0,70}?(#?\d{3,8})(?!\w)(?: or (\d{3,8}))?",re.I)
CASE = re.compile(r"\b(?:confidential|private|disciplinary|personal)\b[^\n]{0,40}\b(?:id|no\.?|number)\b\s*(?:is|:|#)\s*((?=\S*\d)[A-Za-z0-9][\w-]{3,40})",re.I)
# somebody's own number: "Dad's pension reference is ...", "my hotel room is ..."
OWNED = re.compile(r"\b(?:[Mm]y|[Hh]is|[Hh]er|[Tt]heir|[Oo]ur|[A-Z][a-z]+'s|(?:the|The) (?:patient|tenant|child|baby|client|customer|employee|student|member)'s)\b"
                   r"([^.;!?\n]{0,60}?\b(?:numbers?|no\.?|id|identifier|reference|ref|registration|code|key|pin|plate|cards?|phrase|serial|policy|case|room|unit|locker|address|account)\b"
                   r"[^.;!?\n]{0,40}?)(?:\bis|\bare|:|=|\bends? (?:in|with)|\bending (?:in|with))\s+(?:now |still |actually )?([A-Za-z]{0,5}[-_]?\d?[\w:#-]*(?: [A-Z]{0,3}\d[\w-]*){0,4})")
_OWNER = r"(?:my|his|her|their|our)"
OWNED_AFTER = re.compile(r"\b(?:code|number|id|identifier|reference|serial|pin|key)\b([^.;!?\n]{0,30}?\b" + _OWNER + r"\b[^.;!?\n]{0,40}?)\s(?:is|:)\s+([A-Za-z]{0,5}[-_]?\d?[\w:#-]*)", re.I)
GOODS = re.compile(r"\b(?:orders?|flights?|versions?|meetings?|conference|trains?|issues?|tickets?|products?|models?|invoices?|builds?|catalog(?:ue)?|tracking|public|favou?rite|website|error|status|zip|postal|promo|discount|coupon)\b", re.I)
SECRET_IS = re.compile(r"\b(?:pin|passcode|access code|entry code|combination)\b[^.;!?\n\d]{0,40}?\bis\s+(#?\d{3,10}#?)(?![\w.,]\d|\w)", re.I)
PLATE = re.compile(r"\b(?:licen[cs]e|number|registration) plates?\b\W{0,3}(?:is |no\.? |number )?((?=[A-Z0-9 -]*\d)(?=[A-Z0-9 -]*[A-Z])[A-Z0-9][A-Z0-9 -]{2,9}[A-Z0-9])(?!\w)")
BUSINESS = re.compile(r"\b(?:headquarters|head office|office|branch|store|shop|museum|clinic|campus|venue|station|library|public)\b", re.I)
BETWEEN_US = re.compile(r"\b(?:confidential(?:ly)?|between us|(?:keep|kept) (?:this|it) (?:private|quiet|secret|strictly)|privately|secretly|unreleased|unpublished|sealed|not announced|codenamed"
                        r"|(?:don't|do not|haven't|hasn't|please don't) (?:tell|told|forward|share|mention|announce|circulate)|not to (?:circulate|share|forward|tell))\b", re.I)
# in a sentence that says it is secret, these are the secret
SECRET_THING = re.compile(r"[$€£¥₩]\s?\d[\d,.]*(?:\s?(?:million|billion|thousand|[kmb]\b))?|\b\d+(?:\.\d+)?\s?%|\b[Pp]roject(?: [A-Z][a-z]+){1,3}\b|\b(?=[\w-]*\d[\w-]*\d)[A-Z]{2,}[\w-]*-[\w-]*\d[\w-]*\b")


def said_to_be_public(text: str, start: int) -> bool:
    return bool(OPEN.search(text[max(0, start - 40):start]))


def _explained(text: str, a: int, b: int) -> bool:
    around = text[max(0, a - 48):a].rsplit(".", 1)[-1] + " " + text[b:b + 40].split(".", 1)[0]
    before = text[max(0, a - 24):a]
    return bool(OPEN.search(around) or BEFORE.search(before) or MONEY.search(before) or AFTER.match(text[b:b + 16])
                or DATE.match(text[a:b].strip("() ")))


# ---------------------------------------------------------------- numbers and codes nothing explains
def _numbers(text: str) -> Iterator[Span]:
    for m in NUM.finditer(text):
        s, (a, b) = m.group(0), m.span()
        digits = re.sub(r"\D", "", s)
        span = re.match(r"(\d{2,4})-(\d{2,4})(?!\d|-)", s)
        if span and len(span[1]) == len(span[2]) and int(span[1]) < int(span[2]) and len(span[0]) == len(s.split()[0]):
            continue  # 10-20, 2007-2018
        if re.match(r"\d{1,4}/\d{1,4}$", s) or QUAD.match(s) or VERSION.match(s) or ("." in s and DECIMALS.match(s)):
            continue  # fractions, decimals; IP addresses are the scanner's business
        if re.match(r"(?:19|20)\d\d-\d\d-\d\d[ T]?\d{0,2}$", s) and re.match(r":\d\d", text[b:b + 3]):
            continue  # a timestamp
        if re.match(r"[,.]\d", text[b:b + 2]):
            near = False
        else:
            near = (not PLAINCODE.search(text[max(0, a - 48):b + 12]) and not said_to_be_public(text, a)
                    and bool(SEC.search(text[max(0, a - 32):a]) or SEC.search(text[b:b + 22])))
        if not near and re.search(r"\b(?:hs|naics|sic) code\W*$", text[max(0, a - 16):a], re.I):
            continue
        short_range = len(digits) < 6 and re.match(r"\d\d?-\d\d?$", s)
        if near and len(digits) >= 3 and not DATE.match(s) and not AFTER.match(text[b:b + 16]) and not short_range:
            if not BEFORE.search(text[max(0, a - 24):a]) or re.search(r"(?:code|gate|pin)s?\W*$", text[max(0, a - 40):a], re.I):
                yield a, b
        elif (len(digits) >= 7 and len(set(digits)) > 2 and not _explained(text, a, b) and not re.match(r"[,.]\d", text[b:b + 2])
              and not re.fullmatch(r"\d{1,3}(?:[ .]\d{3})+", s)):
            yield a, b


_PATH = re.compile(r"/.*\.[a-z]{2,6}$|\.(?:com|org|net|io|dev)/|^\S*/\S*#|\.(?:py|so|md|js|txt|pdf|whl|ipynb|dll|json|csv|png)\b")
_SECRET_LINK = re.compile(r"hook|token|sig|secret|key|auth|invite|reset|share|magic", re.I)


def _codes(text: str) -> Iterator[Span]:
    for m in TOK.finditer(text):
        raw = m.group(0)
        lead = len(raw) - len(raw.lstrip("*_`#"))
        raw = raw[lead:].rstrip("*_`")
        # "Summer2026! first": here the ! belongs to the value
        inside = SEC.search(text[max(0, m.start() - 32):m.start()]) or re.match(r"[ ,]+[a-z]", text[m.end():m.end() + 3])
        s = raw.rstrip(".:?") if inside else raw.rstrip(".:!?")
        a = m.start() + lead
        b = a + len(s)
        if "://" in s:
            if _SECRET_LINK.search(s):
                for q in re.finditer(r"[A-Za-z0-9_-]{12,}", s):
                    x = q.group(0)
                    if len(re.findall(r"\d", x)) >= 2 and re.search(r"[a-z]", x) and re.search(r"[A-Z]", x):
                        yield a + q.start(), a + q.end()
            continue
        if s.count("/") >= 2 or _PATH.search(s) and not SEC.search(text[max(0, a - 20):a]):
            continue
        if len(s) < 6 or not re.search(r"\d", s) or not re.search(r"[A-Za-z]", s):
            continue
        if KNOWN.match(s) or COLONS.match(s) or DATE.match(s) or _explained(text, a, b) or re.match(r"Q[1-4]-?(?:19|20)\d\d$", s):
            continue
        if PLAINCODE.search(text[max(0, a - 30):a]) or OPEN.match(text[b:b + 60].lstrip(" isathe")):
            continue
        near = SEC.search(text[max(0, a - 40):a]) or SEC.search(text[b:b + 22])
        switches = len(re.findall(r"(?<=[A-Za-z])\d|(?<=\d)[A-Za-z]", s))
        if near or switches >= 2 or re.search(r"[^\w.-]", s) or len(re.findall(r"\d", s)) >= 6:
            yield a, b


def unexplained(text: str) -> Iterator[Span]:
    yield from _numbers(text)
    yield from _codes(text)


# ---------------------------------------------------------------- personal facts
def _facts(text: str) -> Iterator[Span]:
    for m in HOOK.finditer(text):
        yield m.span()
    for m in ENTRY.finditer(text):
        yield m.span(1)
        if m.group(2):
            yield m.span(2)
    for m in CASE.finditer(text):
        yield m.span(1)
    for sentence in re.finditer(r"[^\n]+?(?:[.!?](?=\s)|$|\n)", text):
        if BETWEEN_US.search(sentence.group(0)) and not OPEN.search(sentence.group(0)):
            for m in SECRET_THING.finditer(text, *sentence.span()):
                yield m.span()
    if PUBLICFACT.search(text) or not (WHOSE.search(text) or BETWEEN_US.search(text)):
        return
    for m in FACT_AMT.finditer(text):
        yield m.span(1)
    for m in FACT_WORD.finditer(text):
        yield m.span(m.lastindex)
    if CARE.search(text):
        for m in FACT_ILL.finditer(text):
            yield m.span()


def personal(text: str) -> Iterator[Span]:
    yield from _facts(text)
    for m in TRIPLE.finditer(text):
        if LOCK.search(text[max(0, m.start() - 40):m.start()]):
            yield m.span()
    for m in DOCIP.finditer(text):
        if not re.search(r"\bdocs?\b|document|example|rfc|reserved|test-?net", text, re.I):
            yield m.span()
    for pattern in (BIRTH, ANSWER):
        for m in pattern.finditer(text):
            yield m.span(1)
    for pattern in (OWNED, OWNED_AFTER):
        for m in pattern.finditer(text):
            if len(re.findall(r"\d", m.group(2))) >= 3 and not GOODS.search(m.group(1)) and not DATE.match(m.group(2)):
                yield m.span(2)
    for pattern in (SECRET_IS, PLATE):
        for m in pattern.finditer(text):
            yield m.span(1)
    for m in STREET.finditer(text):
        if not BUSINESS.search(text[max(0, m.start() - 40):m.start()]):
            yield m.span()
    for m in PERSON_ID.finditer(text):
        if not OPEN.search(text[max(0, m.start() - 30):m.start(1)]) and not DATE.match(m.group(1)):
            yield m.span(1)
    if ONCE.search(text):
        for m in SIX.finditer(text):
            near = text[max(0, m.start() - 60):m.end() + 60]
            if ONCE.search(near) and not PLAINCODE.search(near) and not OPEN.search(near) and not _explained(text, *m.span()):
                yield m.span()
