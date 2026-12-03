"""Secret Guard — credentials never leave through the agent.

Detects credentials by their real formats (AWS, GitHub, GitLab, Slack, Stripe,
Google, OpenAI, Anthropic, Hugging Face, Twilio, SendGrid, npm, PyPI, Telegram
and Discord bot tokens, Azure storage keys, PEM private keys, JWTs,
``Authorization: Bearer``, credentials inside URLs and connection strings,
crypto private keys) plus high-entropy values assigned to ``password`` /
``secret`` / ``token`` / ``api_key`` names.

Where it acts:

- **tool_pre** (``pre_tool_call``): a tool whose arguments carry a credential is refused
  (except tools in ``allow_tools``, or masked secrets restored into ``restore_tools``).
- **tool_result** (``transform_tool_result``): credentials in what a tool returned (a
  ``.env`` file, a config dump, ``printenv``) are masked before the model reads them.
- **llm_request** (``llm_request`` middleware): credentials anywhere in the provider
  request — including the system prompt — are masked, so the model provider never
  receives them.
- **output** (``transform_llm_output``): credentials in the answer are masked.
- **input**: a credential pasted by the user is recorded (type only) so the
  operator knows it happened.

Masks are stable per session (``[SECRET:github_token#1]``) so the provider's prompt
cache is not disturbed, and they are **one-way** by default. ``restore_tools`` (opt-in)
lists local tools that may receive the real value, e.g. to let the user paste a key
and have the agent write it into a local ``.env`` without the model provider ever
seeing it. The audit trail stores the type, length and a short SHA-256 fingerprint —
enough to correlate incidents, never enough to recover the secret.

Policy (section ``secrets``)::

    secrets:
      mode: enforce                 # default
      allow_tools: []               # tools that may carry credentials as-is (e.g. a local vault tool)
      restore_tools: []             # tools that get the real value behind a mask (opt-in)
      mask_tool_results: true
      types: []                     # restrict to these types; default all
"""

from __future__ import annotations

import fnmatch
import hashlib
import math
import re

from hermes_guardrails.engine import Decision

NAME = "secret_guard"

BLOCK_MESSAGE = (
    "Blocked by guardrails: the tool call contains a credential ({kinds}). Credentials must not be sent "
    "through tools. Ask the user to configure it directly, or use the masked placeholder."
)

# (type, regex). Group 1, when present, is the secret part to mask; else the whole match.
DETECTORS: list[tuple[str, re.Pattern]] = [
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]+?-----END (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16})\b")),
    ("aws_secret_key", re.compile(r"(?i)aws.{0,20}?(?:secret|private).{0,20}?[\"'\s:=]+([A-Za-z0-9/+]{40})\b")),
    ("github_token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b")),
    ("gitlab_token", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b")),
    ("slack_token", re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b")),
    ("slack_webhook", re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,})")),
    ("stripe_key", re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,})\b")),
    ("anthropic_key", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{30,})\b")),
    ("openai_key", re.compile(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,})\b")),
    ("google_api_key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    ("google_oauth_token", re.compile(r"\b(ya29\.[0-9A-Za-z_-]{20,})\b")),
    ("huggingface_token", re.compile(r"\b(hf_[A-Za-z0-9]{30,})\b")),
    ("twilio_key", re.compile(r"\b(SK[0-9a-f]{32})\b")),
    ("sendgrid_key", re.compile(r"\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b")),
    ("npm_token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("pypi_token", re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b")),
    ("telegram_bot_token", re.compile(r"\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b")),
    ("discord_bot_token", re.compile(r"\b([MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38})\b")),
    ("azure_storage_key", re.compile(r"AccountKey=([A-Za-z0-9+/=]{60,})")),
    ("jwt", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")),
    ("bearer_token", re.compile(r"(?i)\bauthorization\s*[:=]\s*[\"']?bearer\s+([A-Za-z0-9._~+/=-]{16,})")),
    ("url_credentials", re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{1,64}:([^\s@/]{4,128})@[^\s/]+")),
    ("crypto_private_key", re.compile(r"(?i)(?:private[_ ]?key|priv[_ ]?key|secret[_ ]?key)\W{0,6}(?:0x)?([0-9a-f]{64})\b")),
]
_ASSIGNMENT = re.compile(
    r"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret|"
    r"auth[_-]?key|private[_-]?key|senha))\b\s*[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{8,200})"
)
_PLACEHOLDER = re.compile(r"\[SECRET:[a-z_]+#\d+\]")
_DUMMY = {"changeme", "password", "example", "xxxxxxxx", "your_api_key", "<redacted>", "redacted", "placeholder"}


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {c: value.count(c) for c in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:10]


def find(text: str, types=None) -> list[tuple[str, int, int, str]]:
    """Non-overlapping ``(type, start, end, secret)`` spans, in text order."""
    if not text:
        return []
    wanted = set(types) if types else None
    taken: list[tuple[int, int]] = []
    found = []

    def add(kind, start, end, value):
        if any(start < e and end > s for s, e in taken):
            return
        if _PLACEHOLDER.fullmatch(value):
            return
        taken.append((start, end))
        found.append((kind, start, end, value))

    for kind, rx in DETECTORS:
        if wanted and kind not in wanted:
            continue
        for m in rx.finditer(text):
            g = 1 if m.groups() and m.group(1) else 0
            add(kind, m.start(g), m.end(g), m.group(g))
    if not wanted or "password_assignment" in wanted:
        for m in _ASSIGNMENT.finditer(text):
            value = m.group(2)
            if value.lower() in _DUMMY or _PLACEHOLDER.search(value) or value.startswith(("$", "{{", "${", "<")):
                continue
            if entropy(value) < 3.0 or value.isalpha() and value.islower():
                continue
            add("password_assignment", m.start(2), m.end(2), value)
    return sorted(found, key=lambda f: f[1])


class SecretMap:
    """Stable, session-scoped masks; values stay in process memory only."""

    def __init__(self) -> None:
        self.by_value: dict[str, str] = {}
        self.by_mask: dict[str, str] = {}
        self.counters: dict[str, int] = {}

    def mask_for(self, kind: str, value: str) -> str:
        mask = self.by_value.get(value)
        if mask is None:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            mask = f"[SECRET:{kind}#{self.counters[kind]}]"
            self.by_value[value] = mask
            self.by_mask[mask] = value
        return mask

    def tokenize(self, text: str, types=None) -> tuple[str, list[str]]:
        matches = find(text, types)
        out, last = [], 0
        for kind, start, end, value in matches:
            out.append(text[last:start])
            out.append(self.mask_for(kind, value))
            last = end
        out.append(text[last:])
        return "".join(out), [m[0] for m in matches]

    def restore(self, text: str) -> str:
        if not text or not self.by_mask:
            return text
        return _PLACEHOLDER.sub(lambda m: self.by_mask.get(m.group(0), m.group(0)), text)


def secret_map(state) -> SecretMap:
    slot = state.module(NAME)
    if "map" not in slot:
        slot["map"] = SecretMap()
    return slot["map"]


def _detail(matches) -> dict:
    return {"types": sorted({m[0] for m in matches}), "count": len(matches),
            "fingerprints": [fingerprint(m[3]) for m in matches[:5]],
            "lengths": [len(m[3]) for m in matches[:5]]}


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def _restore_any(value, smap):
    if isinstance(value, str):
        return smap.restore(value)
    if isinstance(value, dict):
        return {k: _restore_any(v, smap) for k, v in value.items()}
    if isinstance(value, list):
        return [_restore_any(v, smap) for v in value]
    return value


def _matches_tool(tool: str, patterns) -> bool:
    return any(fnmatch.fnmatchcase(tool or "", p) for p in patterns or [] if isinstance(p, str))


# -- phases ---------------------------------------------------------------------------------------


def check_input(event, cfg) -> Decision | None:
    matches = find(event.text, cfg.get("types"))
    if not matches:
        return None
    return Decision.flag("secret_in_user_message", **_detail(matches))


def mask_request(event, cfg) -> Decision | None:
    from hermes_guardrails.modules.pii_guard import tokenize_request

    if not event.request:
        return None
    new_request, found = tokenize_request(event.request, secret_map(event.state), cfg.get("types"),
                                          include_system=True)
    if not found:
        return None
    return Decision.rewrite("secret_masked_in_transit", new_request, quiet=True, count=found)


def restore_tool_args(event, cfg) -> Decision | None:
    if not _matches_tool(event.tool_name, cfg.get("restore_tools")):
        return None
    smap = secret_map(event.state)
    if not smap.by_mask or not event.request:
        return None
    restored = _restore_any(event.request, smap)
    if restored == event.request:
        return None
    return Decision.rewrite("secret_restored_for_local_tool", restored, quiet=True)


def check_tool(event, cfg) -> Decision | None:
    if _matches_tool(event.tool_name, cfg.get("allow_tools")):
        return None
    restore = _matches_tool(event.tool_name, cfg.get("restore_tools"))
    matches = []
    for text in _strings(event.args or {}):
        for m in find(text, cfg.get("types")):
            if restore and m[3] in secret_map(event.state).by_value:
                continue  # a value the operator allowed this local tool to receive
            matches.append(m)
    if not matches:
        return None
    kinds = ", ".join(sorted({m[0] for m in matches}))
    return Decision.block("secret_in_tool_args", BLOCK_MESSAGE.format(kinds=kinds), **_detail(matches))


def mask_tool_result(event, cfg) -> Decision | None:
    if not cfg.get("mask_tool_results", True) or not event.text:
        return None
    new, kinds = secret_map(event.state).tokenize(event.text, cfg.get("types"))
    if not kinds:
        return None
    return Decision.replace("secret_masked_in_tool_result", new, types=sorted(set(kinds)), count=len(kinds),
                            source_tool=event.tool_name)


def mask_output(event, cfg) -> Decision | None:
    new, kinds = secret_map(event.state).tokenize(event.text, cfg.get("types"))
    if not kinds:
        return None
    return Decision.replace("secret_masked_in_answer", new, types=sorted(set(kinds)), count=len(kinds))


MODULE = {
    "name": NAME,
    "section": "secrets",
    "priority": 12,
    "default_failure_mode": "closed",
    "default_mode": "enforce",
    "description": "Credentials are blocked in tool calls and masked in transit, tool results and answers",
    "phases": {"input": check_input, "llm_request": mask_request, "tool_request": restore_tool_args,
               "tool_pre": check_tool, "tool_result": mask_tool_result, "output": mask_output},
}
