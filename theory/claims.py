"""Keep only the AI statements that their source backs up.

The model must give, for every statement, the exact words of the source it
rests on. This module looks those words up itself and removes the statement
if they are not there, or if the statement says more than they do.

What this cannot do: understand meaning. It compares words, so a statement
can still misread a real quote. That is why reports show the quote as well.
It also says nothing about whether the source is right.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field

MAX_CLAIMS = 12
MAX_TEXT = 500
MAX_QUOTE = 700

FORMAT = """Answer with one JSON object and nothing else:
{"claims": [{"text": "one sentence", "quotes": ["exact words copied from the source"]}]}

Rules for every claim:
- "text" is one plain sentence, close to the wording of the source. No markdown.
- "quotes" holds one to three passages copied from the source character for \
character. Together they must support the whole sentence, including every \
number, date and identifier in it.
- Keep the source's doubt and its negatives. If it says "suspected", "likely", \
"may" or "not", so must you.
- A program checks each quote and deletes any claim that fails. Leave out \
what you cannot quote.
- With nothing to report, answer {"claims": []}."""


@dataclass
class Checked:
    """The statements that passed, and why the others did not."""

    claims: list[dict] = field(default_factory=list)
    dropped: list[dict] = field(default_factory=list)

    @property
    def text(self) -> str:
        return " ".join(claim["text"] for claim in self.claims)


# --- reading the model's answer --------------------------------------------

def read_answer(raw: str) -> dict | None:
    """The JSON object in a model's answer, or None. Allows text around it."""
    raw = raw or ""
    start = raw.find("{")
    while start != -1:
        try:
            value, _ = json.JSONDecoder().raw_decode(raw, start)
        except (ValueError, RecursionError):
            value = None
        if isinstance(value, dict):
            return value
        start = raw.find("{", start + 1)
        if start > 2000:
            break
    return None


# --- comparing text --------------------------------------------------------

_PUNCTUATION = str.maketrans({
    "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-",
})
_IDENTIFIER = re.compile(
    r"CVE-\d{4}-\d{4,}"
    r"|\bT\d{4}(?:\.\d{3})?\b"
    r"|\b[0-9a-f]{32,64}\b"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}\b"
    r"|\b(?:[a-z0-9-]+(?:\.|\[\.\]))+[a-z]{2,}\b",
    re.IGNORECASE,
)
_FILE_NAME = re.compile(
    r"\.(?:exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|hta|lnk|msi|log|evtx|txt|csv|json|xml|ya?ml"
    r"|docx?|xlsx?|rtf|pdf|zip|rar|py|sh|conf|dit)$", re.IGNORECASE)
_WORD = re.compile(r"[^\W_]+(?:[-'.&/][^\W_]+)*")
_NUMBER = re.compile(r"\d+(?:[.,]\d+)*")
_NUMBER_WORDS = {
    word: str(value) for value, word in enumerate(
        "two three four five six seven eight nine ten eleven twelve thirteen fourteen "
        "fifteen sixteen seventeen eighteen nineteen".split(), start=2)
} | {
    word: str(value * 10) for value, word in enumerate(
        "twenty thirty forty fifty sixty seventy eighty ninety".split(), start=2)
}
_SCALES = {"dozen", "dozens", "hundred", "hundreds", "thousand", "thousands",
           "million", "millions", "billion", "billions"}
_NEGATIVE = {"no", "not", "never", "neither", "nor", "none", "cannot", "false",
             "denied", "denies", "deny"}
_DOUBT = {"suspected", "likely", "possibly", "possible", "probably", "may", "might",
          "alleged", "allegedly", "believed", "reportedly", "unconfirmed", "purported",
          "unlikely", "suspects", "believes", "unclear", "unknown"}
_COMMON = {"the", "and", "that", "this", "these", "those", "with", "from", "into", "have",
           "has", "had", "was", "were", "been", "being", "are", "for", "its", "their",
           "they", "which", "while", "also", "group", "actor", "threat", "about", "than"}


def _plain(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(_PUNCTUATION)
    return " ".join(text.split())


def _numbers(text: str) -> set[str]:
    """Numbers in the text. "1,200" equals "1200" and "three" equals "3"."""
    found = {n.replace(",", "") for n in _NUMBER.findall(text)}
    for word in re.findall(r"[a-z]+", text.lower()):
        if word in _NUMBER_WORDS:
            found.add(_NUMBER_WORDS[word])
        elif word in _SCALES:
            found.add(word.rstrip("s"))
    return found


def _identifiers(text: str) -> set[str]:
    return {i.lower().replace("[.]", ".") for i in _IDENTIFIER.findall(text)}


def _shared_start(a: str, b: str) -> int:
    count = 0
    for x, y in zip(a, b):
        if x != y:
            break
        count += 1
    return count


def _same_name(a: str, b: str) -> bool:
    """Equal, or one is a form of the other (Russia, Russian). Never for names
    with digits: APT28 is not APT29."""
    if a == b:
        return True
    if any(c.isdigit() for c in a + b):
        return False
    return _shared_start(a, b) >= max(4, min(len(a), len(b)) - 1)


def _names(text: str) -> list[str]:
    """Words that look like names: capitals inside a sentence, or mixed with digits."""
    names = []
    for sentence in re.split(r"(?<=[.!?:])\s+", text):
        for position, word in enumerate(_WORD.findall(sentence)):
            inner = any(c.isupper() for c in word[1:]) or (
                any(c.isdigit() for c in word) and any(c.isalpha() for c in word))
            if inner or (position and word[0].isupper()):
                names.append(re.sub(r"'s$", "", word).lower())
    return names


def _has(words: set[str], text: str) -> bool:
    # "May 2024" is a month, "may have" is doubt.
    text = re.sub(r"\bMay\b|\bmay(?=\s+\d)", " ", re.sub(r"\bMAY(?=\s+\d)", " ", text))
    found = [w.lower() for w in re.findall(r"[A-Za-z']+", text)]
    return any(w in words or ("not" in words and w.endswith("n't")) for w in found)


def _content_words(text: str) -> set[str]:
    return {w.lower() for w in _WORD.findall(text)
            if (len(w) > 3 or any(c.isdigit() for c in w)) and w.lower() not in _COMMON}


def _problem(text: str, quotes: list[str], source: str, known: set[str],
             others: Iterable[str], min_words: int) -> str | None:
    """Why this statement cannot be kept, or None."""
    if not quotes:
        return "no quote given"
    lowered = source.lower()
    for quote in quotes:
        if len(quote.split()) < min_words or len(quote) < 4:
            return "quote too short to prove anything"
        if quote.lower() not in lowered:
            return "quote is not in the source"
    evidence = " \n ".join(quotes)

    if missing := _identifiers(text) - _identifiers(evidence) - known:
        return f"not in the quote: {sorted(missing)[0]}"
    unnamed = _IDENTIFIER.sub(" ", text)
    for name in known:
        unnamed = re.sub(rf"(?<!\w){re.escape(name)}(?!\w)", " ", unnamed, flags=re.IGNORECASE)
    if missing := _numbers(unnamed) - _numbers(evidence):
        return f"not in the quote: {sorted(missing)[0]}"

    source_words = {w.lower() for w in _WORD.findall(source)}
    source_words |= {part for w in source_words for part in re.split(r"[-/&.]", w)}
    for name in _names(unnamed):
        parts = [name] if name in source_words else re.split(r"[-/&]", name)
        if not all(any(_same_name(p, w) for w in source_words) for p in parts if p):
            return f"not in the source: {name}"

    for other in others:
        if other not in evidence:
            continue
        pattern = rf"(?<!\w){re.escape(other)}(?!\w)"
        if re.search(pattern, evidence) and not re.search(pattern, text, re.IGNORECASE):
            return f"the quote is about {other}"

    if _has(_NEGATIVE, evidence) != _has(_NEGATIVE, text):
        return "the statement and the quote disagree on a negative"
    if _has(_DOUBT, evidence) and not _has(_DOUBT, text):
        return "the source is less certain than the statement"

    wanted = _content_words(unnamed) | _identifiers(text)
    have = _content_words(evidence) | _identifiers(evidence)
    shared = [w for w in wanted if w in have or any(_shared_start(w, h) >= 5 for h in have)]
    if wanted and len(shared) * 3 < len(wanted):
        return "the quote is about something else"
    return None


# --- the checks themselves -------------------------------------------------

def check(answer: dict | None, source: str, *, known_names: Iterable[str] = (),
          other_names: Iterable[str] = (), min_words: int = 4) -> Checked:
    """Test each claim in the model's answer against `source`.

    `source` must be the text the model was shown. `known_names` may appear in
    a statement without being quoted: the actor and its aliases. A quote that
    names one of `other_names` must not be used for a statement that does not.
    `min_words` is the shortest quote accepted.
    """
    result = Checked()
    claims = (answer or {}).get("claims")
    if not isinstance(claims, list):
        return result
    source = _plain(source)
    known = {_plain(n).lower() for n in known_names if n}

    for claim in claims[:MAX_CLAIMS]:
        if not isinstance(claim, dict) or not isinstance(claim.get("text"), str):
            result.dropped.append({"text": "", "reason": "not in the agreed format"})
            continue
        text = _plain(claim["text"])
        quotes = claim.get("quotes") or claim.get("quote") or []
        if isinstance(quotes, str):
            quotes = [quotes]
        if not isinstance(quotes, list) or not all(isinstance(q, str) for q in quotes):
            quotes = []
        quotes = [_plain(q) for q in quotes[:3] if q.strip()]
        if not text:
            continue
        if len(text) > MAX_TEXT or any(len(q) > MAX_QUOTE for q in quotes):
            problem = "too long"
        else:
            problem = _problem(text, quotes, source, known, other_names, min_words)
        if problem:
            result.dropped.append({"text": text[:MAX_TEXT], "reason": problem})
        else:
            result.claims.append({"text": text, "quotes": quotes})
    return result


def check_suggestions(lines: Iterable[str], source: str) -> tuple[list[str], int]:
    """Advice has no source to quote. Still remove any line that brings in a
    CVE, technique, address, domain or hash that the data does not contain.

    Returns the lines kept and how many were removed.
    """
    allowed = _identifiers(source)
    kept, removed = [], 0
    for line in lines:
        if any(not _FILE_NAME.search(i) for i in _identifiers(line) - allowed):
            removed += 1
        else:
            kept.append(line)
    return kept, removed
