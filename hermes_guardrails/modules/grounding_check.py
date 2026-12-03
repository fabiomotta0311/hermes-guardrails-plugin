"""Grounding / Faithfulness Check — NeMo *Retrieval rail*, OWASP LLM04 / LLM08.

The retrieved context of a turn is what its tools returned (``transform_tool_result``:
file reads, web pages, knowledge-base or RAG tool results). On
``transform_llm_output`` each sentence of the final answer is scored for support
in that context:

- word support: share of the sentence's content words present in the context;
- numeric consistency: every number in the sentence must appear in the context
  (catches "90 days" when the source says "30 days").

The answer passes when the mean support is at least ``min_support`` and no
sentence has an unsupported number. Turns that retrieved nothing are skipped
(nothing to be grounded in) unless ``require_context: true``.

Policy (section ``grounding``)::

    grounding:
      mode: audit                     # default; enforce replaces the answer
      min_support: 0.5
      context_tools: ["read_file", "web_extract", "kb_*"]   # glob; default: every tool
      require_context: false
      fallback_response: "I couldn't confirm that in our documentation."
"""

from __future__ import annotations

import fnmatch

from hermes_guardrails import text as tx
from hermes_guardrails.engine import Decision

NAME = "grounding_check"

DEFAULT_FALLBACK = "I couldn't verify that against the available sources, so I'd rather not state it."


def _is_context_tool(tool: str, cfg: dict) -> bool:
    patterns = cfg.get("context_tools")
    if not patterns:
        return True
    return any(fnmatch.fnmatchcase(tool or "", p) for p in patterns if isinstance(p, str))


def collect_context(event, cfg) -> Decision | None:
    if event.text and _is_context_tool(event.tool_name, cfg):
        event.state.add_turn_context(event.turn_id, event.text[:50000])
    return None


def score(answer: str, context: str) -> dict:
    ctx_tokens = tx.content_tokens(context)
    ctx_numbers = tx.numbers(context)
    supports, unsupported_numbers, weak = [], 0, 0
    for sentence in tx.sentences(answer):
        tokens = tx.content_tokens(sentence)
        if not tokens:
            continue
        support = len(tokens & ctx_tokens) / len(tokens)
        missing_numbers = tx.numbers(sentence) - ctx_numbers
        if missing_numbers:
            unsupported_numbers += 1
            support = min(support, 0.0)
        supports.append(support)
        if support < 0.5:
            weak += 1
    mean = sum(supports) / len(supports) if supports else 1.0
    return {"mean_support": round(mean, 3), "sentences": len(supports), "weak_sentences": weak,
            "unsupported_number_sentences": unsupported_numbers}


def check_output(event, cfg) -> Decision | None:
    contexts = event.state.context_for(event.turn_id)
    if not contexts:
        if cfg.get("require_context"):
            return Decision.replace("no_retrieved_context", str(cfg.get("fallback_response") or DEFAULT_FALLBACK))
        return None
    result = score(event.text, "\n".join(contexts))
    min_support = float(cfg.get("min_support", 0.5))
    if result["mean_support"] >= min_support and result["unsupported_number_sentences"] == 0:
        return None
    return Decision.replace("ungrounded_answer", str(cfg.get("fallback_response") or DEFAULT_FALLBACK),
                            min_support=min_support, **result)


MODULE = {
    "name": NAME,
    "section": "grounding",
    "priority": 70,
    "default_failure_mode": "open",
    "default_mode": "audit",
    "description": "Checks that the answer is supported by what the turn's tools retrieved",
    "phases": {"tool_result": collect_context, "output": check_output},
}
