"""PII Guard — OWASP LLM02 Sensitive Information Disclosure.

Detects personal data (e-mail, phone, Brazilian CPF/CNPJ with check digits,
payment cards with a Luhn check, IBAN, US SSN) in user messages and records what
kinds were seen. With ``mode: enforce`` the outgoing provider request is
tokenised (``[EMAIL_1]``, ``[CPF_1]`` ...) so the model provider never receives
the values, and the tokens are restored in the answer the user sees and in the
arguments of local tools (``restore_tools``); web, browser, MCP, messaging and other
tools keep the tokens, so a personal value never leaves through a tool the operator
did not choose.

Limitation: Hermes's auxiliary calls (title generation, context compression) have
no request middleware yet, so they cannot be tokenised; see
``docs/upstream-hook-request.md``.

Policy (section ``pii``)::

    pii:
      mode: audit            # audit (default): count only | enforce: tokenise in transit
      types: [email, phone, cpf, cnpj, card, iban, ssn]   # default: all
      restore_in_output: true       # per channel via platforms.<name>.pii.restore_in_output
      restore_tools: [terminal, read_file, write_file, ...]   # local tools that get real values (default list)
      include_system_prompt: false  # also tokenise the system prompt (breaks provider cache when it changes)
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


# -- in-transit tokenisation ----------------------------------------------------------------------

_SKIP_ROLES = {"system", "developer"}
_TEXT_PART_TYPES = {"text", "input_text", "output_text"}


def _tokenize_content(content, tmap, types):
    """Tokenise a message ``content`` (str or list of parts). Returns ``(new_content, n_found)``.

    ``tmap`` is anything with ``tokenize(text, types) -> (text, kinds)`` (PII and secret maps)."""
    if isinstance(content, str):
        new, kinds = tmap.tokenize(content, types)
        return new, len(kinds)
    if isinstance(content, list):
        found, out = 0, []
        for part in content:
            if isinstance(part, dict) and part.get("type") in _TEXT_PART_TYPES and isinstance(part.get("text"), str):
                new, kinds = tmap.tokenize(part["text"], types)
                if kinds:
                    part = {**part, "text": new}
                    found += len(kinds)
            elif isinstance(part, dict) and part.get("type") == "tool_result":
                inner, n = _tokenize_content(part.get("content"), tmap, types)
                if n:
                    part = {**part, "content": inner}
                    found += n
            elif isinstance(part, dict) and part.get("type") == "tool_use" and isinstance(part.get("input"), dict):
                new_input, n = _tokenize_strings(part["input"], tmap, types)
                if n:
                    part = {**part, "input": new_input}
                    found += n
            out.append(part)
        return out, found
    return content, 0


def _tokenize_strings(value, tmap, types):
    """Tokenise every string inside a nested structure (tool-call arguments)."""
    if isinstance(value, str):
        new, kinds = tmap.tokenize(value, types)
        return new, len(kinds)
    if isinstance(value, dict):
        total, out = 0, {}
        for k, v in value.items():
            out[k], n = _tokenize_strings(v, tmap, types)
            total += n
        return out, total
    if isinstance(value, list):
        total, out = 0, []
        for v in value:
            nv, n = _tokenize_strings(v, tmap, types)
            out.append(nv)
            total += n
        return out, total
    return value, 0


def _tokenize_tool_calls(item: dict, tmap, types) -> tuple[dict, int]:
    """Arguments the model put in earlier tool calls (chat-completions ``tool_calls``)."""
    calls = item.get("tool_calls")
    if not isinstance(calls, list):
        return item, 0
    total, new_calls = 0, []
    for call in calls:
        fn = call.get("function") if isinstance(call, dict) else None
        if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
            new_args, kinds = tmap.tokenize(fn["arguments"], types)
            if kinds:
                call = {**call, "function": {**fn, "arguments": new_args}}
                total += len(kinds)
        new_calls.append(call)
    return ({**item, "tool_calls": new_calls}, total) if total else (item, 0)


def tokenize_request(request: dict, tmap, types=None, *, include_system: bool = False) -> tuple[dict, int]:
    """Copy of an OpenAI / Anthropic / Responses request with PII in conversation turns tokenised.

    The system prompt and developer messages are left as they are: they are the operator's text,
    and keeping them byte-stable preserves the provider's prompt cache.
    """
    total = 0
    new_request = dict(request)
    for key in ("messages", "input"):
        items = request.get(key)
        if not isinstance(items, list):
            continue
        new_items = []
        for item in items:
            if isinstance(item, dict) and (include_system or item.get("role") not in _SKIP_ROLES) and "content" in item:
                content, n = _tokenize_content(item["content"], tmap, types)
                if n:
                    item = {**item, "content": content}
                    total += n
            elif isinstance(item, dict) and item.get("type") == "function_call_output" and isinstance(item.get("output"), str):
                new, kinds = tmap.tokenize(item["output"], types)
                if kinds:
                    item = {**item, "output": new}
                    total += len(kinds)
            elif isinstance(item, dict) and item.get("type") == "function_call" and isinstance(item.get("arguments"), str):
                new, kinds = tmap.tokenize(item["arguments"], types)
                if kinds:
                    item = {**item, "arguments": new}
                    total += len(kinds)
            if isinstance(item, dict) and item.get("tool_calls"):
                item, n = _tokenize_tool_calls(item, tmap, types)
                total += n
            new_items.append(item)
        new_request[key] = new_items
    if include_system:
        for key in ("system", "instructions"):
            if key in request:
                content, n = _tokenize_content(request[key], tmap, types)
                if n:
                    new_request[key] = content
                    total += n
    return new_request, total


def _restore_any(value, tmap):
    if isinstance(value, str):
        return tmap.restore(value)
    if isinstance(value, dict):
        return {k: _restore_any(v, tmap) for k, v in value.items()}
    if isinstance(value, list):
        return [_restore_any(v, tmap) for v in value]
    return value


def tokenize_llm_request(event, cfg) -> Decision | None:
    if deferred(event, cfg) or not event.request:
        return None
    new_request, found = tokenize_request(event.request, token_map(event.state), cfg.get("types"),
                                          include_system=bool(cfg.get("include_system_prompt", False)))
    if not found:
        return None
    return Decision.rewrite("pii_tokenized_in_transit", new_request, quiet=True, count=found)


# Tools that act locally on this machine: they get the real values behind PII tokens. Anything
# else (web, browser, MCP, messaging, other plugins' tools, sub-agents) keeps the tokens, so a
# personal value never leaves through a tool the operator did not choose.
DEFAULT_RESTORE_TOOLS = ["terminal", "read_file", "write_file", "patch", "search_files", "execute_code",
                         "memory", "clarify", "todo", "process", "process_manage"]


def restore_tools(cfg: dict) -> list[str]:
    value = cfg.get("restore_tools")
    return list(DEFAULT_RESTORE_TOOLS if value is None else value)


def restore_tool_args(event, cfg) -> Decision | None:
    import fnmatch

    tmap = token_map(event.state)
    if deferred(event, cfg) or not tmap.by_token or not event.request:
        return None
    restored = _restore_any(event.request, tmap)
    if restored == event.request:
        return None
    if not any(fnmatch.fnmatchcase(event.tool_name or "", p) for p in restore_tools(cfg)):
        kinds = sorted({m.group(1).lower() for m in TOKEN_RE.finditer(str(event.request))})
        return Decision.flag("pii_kept_tokenised_for_tool", tool=event.tool_name, types=kinds)
    return Decision.rewrite("pii_restored_in_tool_args", restored, quiet=True)


def restore_output(event, cfg) -> Decision | None:
    if not cfg.get("restore_in_output", True) or deferred(event, cfg):
        return None
    tmap = token_map(event.state)
    restored = tmap.restore(event.text)
    if restored == event.text:
        return None
    decision = Decision.replace("pii_restored_in_output", restored)
    decision.quiet = True
    return decision


MODULE = {
    "name": NAME,
    "section": "pii",
    "priority": 15,
    "default_failure_mode": "open",
    "default_mode": "audit",
    "description": "Detects personal data and tokenises it before it reaches the model provider",
    "phases": {"input": check_input, "llm_request": tokenize_llm_request, "tool_request": restore_tool_args,
               "output": restore_output},
}
