"""PII Guard — OWASP LLM02 Sensitive Information Disclosure.

Detects personal data (e-mail, phone, Brazilian CPF/CNPJ with check digits,
payment cards with a Luhn check, IBAN, US SSN) in user messages and records what
kinds were seen. With ``mode: enforce`` the outgoing provider request is
tokenised (``[EMAIL_1]``, ``[CPF_1]`` ...) so the model provider never receives
the values, and the tokens are restored in the answer the user sees and in tool
arguments, so tools still act on the real data.

Policy (section ``pii``)::

    pii:
      mode: audit            # audit (default): count only | enforce: tokenise in transit
      types: [email, phone, cpf, cnpj, card, iban, ssn]   # default: all
      restore_in_output: true
      defer_to: ["privacy-shield", "privacy-gateway"]     # skip when one of these plugins is enabled

The token map lives only in process memory for the session; nothing about the
values is written to disk.
"""

from __future__ import annotations

import re

from hermes_guardrails.engine import Decision

NAME = "pii_guard"


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def _cpf_ok(raw: str) -> bool:
    d = _digits(raw)
    if len(d) != 11 or d == d[0] * 11:
        return False
    for n in (9, 10):
        total = sum(int(d[i]) * (n + 1 - i) for i in range(n))
        if (total * 10 % 11) % 10 != int(d[n]):
            return False
    return True


def _cnpj_ok(raw: str) -> bool:
    d = _digits(raw)
    if len(d) != 14 or d == d[0] * 14:
        return False
    for n, weights in ((12, [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]), (13, [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2])):
        total = sum(int(d[i]) * weights[i] for i in range(n))
        check = 11 - total % 11
        if (0 if check >= 10 else check) != int(d[n]):
            return False
    return True


def _luhn_ok(raw: str) -> bool:
    d = _digits(raw)
    if not 13 <= len(d) <= 19:
        return False
    total, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


# (type, regex, validator). Order matters: more specific identifiers first.
DETECTORS = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    ("cnpj", re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b"), _cnpj_ok),
    ("cpf", re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b"), _cpf_ok),
    ("card", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), _luhn_ok),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), None),
    ("ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), None),
    ("phone", re.compile(r"(?<![\w.])(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,3}\)?[\s.-]?)?\d{4,5}[\s.-]?\d{4}(?![\w.])"), None),
]
TOKEN_RE = re.compile(r"\[(EMAIL|CNPJ|CPF|CARD|IBAN|SSN|PHONE)_(\d+)\]")


def find(text: str, types=None) -> list[tuple[str, int, int, str]]:
    """Non-overlapping ``(type, start, end, value)`` matches, in text order."""
    if not text:
        return []
    wanted = set(types) if types else None
    taken: list[tuple[int, int]] = []
    found = []
    for kind, rx, validator in DETECTORS:
        if wanted and kind not in wanted:
            continue
        for m in rx.finditer(text):
            start, end = m.span()
            if any(start < e and end > s for s, e in taken):
                continue
            if validator and not validator(m.group(0)):
                continue
            if kind == "phone" and len(_digits(m.group(0))) < 8:
                continue
            taken.append((start, end))
            found.append((kind, start, end, m.group(0)))
    return sorted(found, key=lambda f: f[1])


def redact(text: str, types=None) -> tuple[str, list[str]]:
    """Replace every match with ``[TYPE]``; returns the text and the kinds found."""
    matches = find(text, types)
    out, last = [], 0
    for kind, start, end, _ in matches:
        out.append(text[last:start])
        out.append(f"[{kind.upper()}]")
        last = end
    out.append(text[last:])
    return "".join(out), [m[0] for m in matches]


class TokenMap:
    """Stable value <-> token mapping for one session (same value, same token)."""

    def __init__(self) -> None:
        self.by_value: dict[str, str] = {}
        self.by_token: dict[str, str] = {}
        self.counters: dict[str, int] = {}

    def token_for(self, kind: str, value: str) -> str:
        token = self.by_value.get(value)
        if token is None:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            token = f"[{kind.upper()}_{self.counters[kind]}]"
            self.by_value[value] = token
            self.by_token[token] = value
        return token

    def tokenize(self, text: str, types=None) -> tuple[str, list[str]]:
        matches = find(text, types)
        out, last = [], 0
        for kind, start, end, value in matches:
            out.append(text[last:start])
            out.append(self.token_for(kind, value))
            last = end
        out.append(text[last:])
        return "".join(out), [m[0] for m in matches]

    def restore(self, text: str) -> str:
        if not text or not self.by_token:
            return text
        return TOKEN_RE.sub(lambda m: self.by_token.get(m.group(0), m.group(0)), text)


def token_map(state) -> TokenMap:
    slot = state.module(NAME)
    if "map" not in slot:
        slot["map"] = TokenMap()
    return slot["map"]


def deferred(event, cfg) -> str | None:
    for plugin_id in cfg.get("defer_to") or ["privacy-shield", "privacy-gateway"]:
        if event.engine.has_plugin(str(plugin_id)):
            return str(plugin_id)
    return None


def check_input(event, cfg) -> Decision | None:
    if deferred(event, cfg):
        return None
    kinds = [m[0] for m in find(event.text, cfg.get("types"))]
    if not kinds:
        return None
    return Decision.flag("pii_in_user_message", types=sorted(set(kinds)), count=len(kinds))


MODULE = {
    "name": NAME,
    "section": "pii",
    "priority": 15,
    "default_mode": "audit",
    "description": "Detects personal data and tokenises it before it reaches the model provider",
    "phases": {"input": check_input},
}
