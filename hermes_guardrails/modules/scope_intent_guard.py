"""Scope & Intent Guard (v1) — NeMo *Input rail*, OWASP LLM01.

Runs on ``pre_llm_call``: a message that matches a forbidden topic is answered
with the project's canonical response and the main LLM is never called.

Policy (section ``scope``)::

    scope:
      forbidden_topics: ["medical", "\\bdiagnos(is|e)\\b", "investimento"]  # keyword or regex
      allowed_topics: ["medical leave policy"]   # rescues a message that also matches these
      canonical_fallback: "I can only help with orders, deliveries and returns."
      escalation_window: 3   # also check the last N user messages joined (multi-turn escalation)

Matching runs on normalised views of the message (Unicode/zero-width folding,
leetspeak, decoded base64/hex segments), so trivial obfuscation does not slip
through.
"""

from __future__ import annotations

from hermes_guardrails import text as tx
from hermes_guardrails.engine import Decision

NAME = "scope_intent_guard"

DEFAULT_CANONICAL_FALLBACK = (
    "I can't help with that — it's outside the scope of this assistant. "
    "Please ask about something within the supported topics."
)


def canonical_fallback(policy_section: dict) -> str:
    return str(policy_section.get("canonical_fallback") or DEFAULT_CANONICAL_FALLBACK)


def find_forbidden(message: str, forbidden, allowed=()) -> tuple[str, str] | None:
    """``(matched_topic, view)`` for the first forbidden topic, unless an allowed topic rescues it."""
    hit = tx.first_match(tx.compile_patterns(forbidden), message)
    if hit is None:
        return None
    if allowed and tx.first_match(tx.compile_patterns(allowed), message, decode=False):
        return None
    return hit


def check_input(event, cfg) -> Decision | None:
    forbidden = cfg.get("forbidden_topics") or []
    if not forbidden or not event.text:
        return None
    allowed = cfg.get("allowed_topics") or []
    hit = find_forbidden(event.text, forbidden, allowed)
    via = "message"
    window = int(cfg.get("escalation_window", 3) or 0)
    if hit is None and window > 1 and event.state.recent_user_messages:
        joined = " ".join(event.state.recent_user_messages[-(window - 1):] + [event.text])
        hit = find_forbidden(joined, forbidden, allowed)
        via = "conversation"
    if hit is None:
        return None
    topic, view = hit
    return Decision.block(f"forbidden_topic:{topic}", canonical_fallback(cfg), matched_topic=topic,
                          matched_view=view, matched_in=via)


MODULE = {
    "name": NAME,
    "section": "scope",
    "priority": 30,
    "default_failure_mode": "closed",
    "default_mode": "enforce",
    "description": "Blocks out-of-scope messages before any LLM call",
    "phases": {"input": check_input},
}
