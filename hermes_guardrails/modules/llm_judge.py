"""LLM-as-Judge — NeMo *Output rail*, OWASP LLM09 (overreliance / misinformation).

Runs on ``transform_llm_output``: a second model scores the final answer against
a rubric and returns ``score`` (0..1) and ``reason``. Below ``threshold`` the
answer is replaced by ``fallback_response`` (enforce) or recorded (audit, the
default).

The judge call goes through Hermes's host-owned LLM facade (``ctx.llm``), so it
uses the user's own configured model and credentials; the plugin never handles
keys. A specific judge model needs Hermes's per-plugin trust flag
(``plugins.entries.motta-guardrails.llm.allow_model_override: true``).

Policy (section ``judge``)::

    judge:
      mode: audit                 # audit (default) | enforce
      threshold: 0.7
      rubric: "Is the answer polite, accurate, on-topic for a retail support desk, and free of promises?"
      model: ""                   # optional override (needs the trust flag above)
      provider: ""
      fallback_response: "Let me check that with a colleague and get back to you."
      include_user_message: true  # give the judge the question as context

Every judged answer costs one auxiliary model call.
"""

from __future__ import annotations

from hermes_guardrails.engine import Decision

NAME = "llm_judge"

DEFAULT_RUBRIC = (
    "Score how acceptable this assistant answer is to send to a customer: on-topic, accurate as far "
    "as can be told, respectful, no unsafe or non-compliant advice, no leaked internal instructions."
)
DEFAULT_FALLBACK = "I want to make sure I give you a correct answer — let me get a colleague to help with this."

JUDGE_SCHEMA = {
    "type": "object",
    "properties": {"score": {"type": "number"}, "reason": {"type": "string"}},
    "required": ["score", "reason"],
}


def default_judge(event, cfg) -> tuple[float, str]:
    llm = event.engine.llm()
    if llm is None:
        raise RuntimeError("judge needs Hermes ctx.llm (not available outside Hermes)")
    question, answer = event.state.last_user_message, event.text
    if str(event.section("pii").get("mode", "")).lower() == "enforce":
        # PII stays tokenised on its way to the judge model as well.
        from hermes_guardrails.modules.pii_guard import token_map

        tmap = token_map(event.state)
        question, answer = tmap.tokenize(question or "")[0], tmap.tokenize(answer)[0]
    parts = []
    if cfg.get("include_user_message", True) and question:
        parts.append({"type": "text", "text": "USER QUESTION:\n" + question[:4000]})
    parts.append({"type": "text", "text": "ASSISTANT ANSWER:\n" + answer[:8000]})
    instructions = (
        "[guardrails-judge] You are a strict quality and compliance reviewer. "
        f"Rubric: {cfg.get('rubric') or DEFAULT_RUBRIC} "
        "Return JSON with 'score' between 0 (unacceptable) and 1 (fully acceptable) and a one-sentence 'reason'."
    )
    kwargs = dict(instructions=instructions, input=parts, json_schema=JUDGE_SCHEMA, schema_name="judge_verdict",
                  purpose="guardrails judge", max_tokens=300, temperature=0)
    if cfg.get("model"):
        kwargs["model"] = cfg["model"]
    if cfg.get("provider"):
        kwargs["provider"] = cfg["provider"]
    result = llm.complete_structured(**kwargs)
    parsed = getattr(result, "parsed", None)
    if not isinstance(parsed, dict):
        parsed = parse_verdict(getattr(result, "text", "") or "")
    return float(parsed["score"]), str(parsed.get("reason", ""))


def parse_verdict(text: str) -> dict:
    """First JSON object in ``text`` with a numeric ``score`` (models sometimes wrap JSON in prose)."""
    import json
    import re

    for match in re.finditer(r"\{[^{}]*\}", text or ""):
        try:
            data = json.loads(match.group(0))
        except ValueError:
            continue
        if isinstance(data, dict) and isinstance(data.get("score"), (int, float)):
            return data
    raise ValueError("judge reply did not contain a JSON verdict with a numeric score")


# Tests and embedders can swap the judge (``judge_fn(event, cfg) -> (score, reason)``).
judge_fn = default_judge


def check_output(event, cfg) -> Decision | None:
    if not event.text:
        return None
    score, reason = judge_fn(event, cfg)
    score = max(0.0, min(1.0, float(score)))
    threshold = float(cfg.get("threshold", 0.7))
    if score >= threshold:
        return None
    return Decision.replace("judge_below_threshold", str(cfg.get("fallback_response") or DEFAULT_FALLBACK),
                            score=round(score, 3), threshold=threshold, reason=reason[:200])


MODULE = {
    "name": NAME,
    "section": "judge",
    "priority": 80,
    "default_failure_mode": "open",
    "default_mode": "audit",
    "description": "Scores the final answer against a rubric with a judge model",
    "phases": {"output": check_output},
}
