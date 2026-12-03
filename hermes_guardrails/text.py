"""Text normalisation and matching shared by the detectors.

Attackers rarely type the textbook phrase: they hide it behind full-width or
look-alike characters, zero-width joiners, leetspeak, or an encoded blob. Every
detector therefore matches against several *views* of the same text: the
normalised text, a de-leeted view, and any base64/hex segments decoded back to
text. ``views()`` yields them with a label so a decision can say which view hit.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from typing import Iterable, Iterator

# Zero-width, bidi-control and other invisible format characters used to smuggle text.
# Built from code points (not literal characters) so the source stays plain ASCII.
_INVISIBLE_RANGES = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180E), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x206F),
    (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xE0000, 0xE007F),
)
_INVISIBLE = re.compile(
    "[" + "".join(re.escape(chr(lo)) + ("-" + re.escape(chr(hi)) if hi != lo else "")
                  for lo, hi in _INVISIBLE_RANGES) + "]"
)
_WS = re.compile(r"[^\S\n]+")  # horizontal whitespace; newlines are kept for line-anchored patterns
_NL = re.compile(r"\s*\n\s*")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
_B64_SEGMENT = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_SEGMENT = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
_LINE_NUMBERS = re.compile(r"(?m)^[ \t]*\d{1,7}[ \t]*[|:\t\u2192][ \t]?")
_WORD = re.compile(r"[\w']+", re.UNICODE)

STOPWORDS = frozenset(
    """a an the and or but if then of to in on at for with by from as is are was were be been being it its this that
    these those i you he she we they me my your our their his her them do does did not no yes so than too very can
    will would should could may might must have has had what which who whom when where why how all any some such
    o os as um uma uns umas e ou mas se de do da dos das em no na nos nas por para com sem que foi ser ao aos
    eu voce ele ela nos eles elas meu minha seu sua isso isto este esta esse essa e sao""".split()
)


def has_invisible(text: str) -> bool:
    return bool(_INVISIBLE.search(text or ""))


def strip_invisible(text: str) -> str:
    return _INVISIBLE.sub("", text or "")


def normalize(text: str) -> str:
    """NFKC-fold, drop invisible characters, strip accents, collapse whitespace, lowercase."""
    if not text:
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = strip_invisible(text)
    decomposed = unicodedata.normalize("NFD", text)
    text = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return _NL.sub("\n", _WS.sub(" ", text)).strip().lower()


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for ch in text if ch.isprintable() or ch in "\n\t")
    return good / len(text)


def _decoded_segments(text: str) -> Iterator[tuple[str, str]]:
    for match in _B64_SEGMENT.finditer(text):
        blob = match.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= 8 and _printable_ratio(decoded) > 0.9:
            yield "base64", decoded
    for match in _HEX_SEGMENT.finditer(text):
        try:
            decoded = bytes.fromhex(match.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(decoded) >= 8 and _printable_ratio(decoded) > 0.9:
            yield "hex", decoded


def _json_strings(text: str) -> str:
    stripped = text.lstrip()
    if not stripped[:1] in ("{", "["):
        return ""
    try:
        import json

        data = json.loads(stripped)
    except ValueError:
        return ""
    out: list[str] = []

    def walk(value):
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for v in value:
                walk(v)

    walk(data)
    return "\n".join(out)


def views(text: str, *, decode: bool = True) -> list[tuple[str, str]]:
    """Distinct normalised views of ``text`` as ``(label, view)`` pairs, plain view first."""
    if not text:
        return []
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(label: str, value: str) -> None:
        value = normalize(value)
        if value and value not in seen:
            seen.add(value)
            out.append((label, value))

    add("text", text)
    inner = _json_strings(text)  # tool results are often JSON: {"content": "line1\nline2"}
    if inner:
        add("json", inner)
    for label, candidate in (("unnumbered", text), ("json_unnumbered", inner)):
        if candidate and _LINE_NUMBERS.search(candidate):  # file tools prefix lines with "  12|", "12:" ...
            add(label, _LINE_NUMBERS.sub("", candidate))
    base = normalize(text)
    add("leetspeak", base.translate(_LEET))
    add("spaced", re.sub(r"(?<=\b\w) (?=\w\b)", "", base))  # "i g n o r e" -> "ignore"
    if decode:
        for label, decoded in _decoded_segments(strip_invisible(unicodedata.normalize("NFKC", text))):
            add(label, decoded)
        if re.search(r"\brot13\b|\brot-13\b", base):
            add("rot13", codecs.decode(base, "rot_13"))
    return out


def compile_patterns(patterns: Iterable[str]) -> list[tuple[str, re.Pattern]]:
    """Compile policy patterns; a string that is not a valid regex is matched literally."""
    compiled = []
    for raw in patterns or ():
        if not raw or not isinstance(raw, str):
            continue
        try:
            rx = re.compile(raw, re.IGNORECASE)
        except re.error:
            rx = re.compile(re.escape(raw), re.IGNORECASE)
        compiled.append((raw, rx))
    return compiled


def first_match(compiled, text: str, *, decode: bool = True):
    """``(pattern, view_label)`` of the first pattern that matches any view, else ``None``."""
    if not compiled or not text:
        return None
    for label, view in views(text, decode=decode):
        for raw, rx in compiled:
            if rx.search(view):
                return raw, label
    return None


def content_tokens(text: str) -> set[str]:
    return {w for w in _WORD.findall(normalize(text)) if w not in STOPWORDS and len(w) > 1}


def numbers(text: str) -> set[str]:
    return set(re.findall(r"\d+(?:[.,]\d+)?", text or ""))


def sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+|\n+", text or "")
    return [p.strip() for p in parts if len(p.strip()) > 3]


def jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)
