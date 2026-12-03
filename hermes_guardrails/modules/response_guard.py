"""Response Guard — NeMo *Output rail*.

Runs on ``transform_llm_output``: Hermes fires it once per turn with the final
answer, before it is stored or delivered. When the plugin holds the stream
(``hold_stream``, on by default) the user sees only the checked text, so a
violation is replaced rather than retracted after the fact.

Policy (section ``response``)::

    response:
      forbidden_patterns: ["guaranteed returns", "\\b\\d{3}\\.\\d{3}\\.\\d{3}-\\d{2}\\b"]
      check_scope_topics: true     # also reject answers that discuss scope.forbidden_topics
      max_chars: 4000              # optional hard length limit
      fallback_response: "..."     # default: scope.canonical_fallback
"""

from __future__ import annotations

from hermes_guardrails import text as tx
from hermes_guardrails.engine import Decision
from hermes_guardrails.modules.scope_intent_guard import canonical_fallback, find_forbidden

NAME = "response_guard"


def fallback(event, cfg) -> str:
    return str(cfg.get("fallback_response") or canonical_fallback(event.section("scope")))


def check_output(event, cfg) -> Decision | None:
    text = event.text
    if not text:
        return None
    hit = tx.first_match(tx.compile_patterns(cfg.get("forbidden_patterns")), text)
    if hit:
        return Decision.replace("forbidden_pattern_in_response", fallback(event, cfg), pattern=hit[0][:80])
    if cfg.get("check_scope_topics", True):
        scope = event.section("scope")
        hit = find_forbidden(text, scope.get("forbidden_topics") or [], scope.get("allowed_topics") or [])
        if hit:
            return Decision.replace("forbidden_topic_in_response", fallback(event, cfg), matched_topic=hit[0])
    limit = cfg.get("max_chars")
    if limit and len(text) > int(limit):
        return Decision.replace("response_too_long", text[: int(limit)].rstrip() + " ...",
                                length=len(text), limit=int(limit))
    return None


MODULE = {
    "name": NAME,
    "section": "response",
    "priority": 60,
    "default_failure_mode": "closed",
    "default_mode": "enforce",
    "description": "Validates the final answer before it reaches the user",
    "phases": {"output": check_output},
}
