"""Cost Circuit Breaker — OWASP LLM10 Unbounded Consumption.

Meters every provider call from ``post_api_request`` / ``post_auxiliary_call``
(real token usage reported by the provider), and trips once a ceiling is
reached:

- **input** (``pre_llm_call``): the next user turn is answered with the ceiling
  message and no LLM call is made.
- **llm_request** (``llm_request`` middleware): inside a running turn, every further
  provider request is sent with ``tool_choice: none``, so the model has to give its
  final answer instead of starting another tool round.
- **tool_pre** (``pre_tool_call``): any tool call that still arrives is refused
  without executing, with an instruction to wrap up.

Policy (section ``cost``)::

    cost:
      ceiling_per_session_usd: 0.50
      ceiling_per_day_usd: 20          # per profile, UTC day, persisted across restarts
      ceiling_per_session_tokens: 200000
      ceiling_per_day_tokens: 5000000
      prices:                          # USD per million tokens, by model name ("*" = any other model)
        gpt-5.5: {input_per_million: 1.25, output_per_million: 10, cache_read_per_million: 0.125}
        "*": {input_per_million: 3, output_per_million: 15}
      message: "This conversation reached its spending limit."

USD ceilings need a price for the model in ``prices`` (the provider reports
tokens, not money); calls without a price are counted as ``unpriced_calls`` and
still count toward token ceilings. Auxiliary calls (titles, compression, the
judge) are metered too.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone

from hermes_guardrails import paths
from hermes_guardrails.engine import Decision

NAME = "cost_circuit_breaker"

DEFAULT_MESSAGE = (
    "This assistant has reached its spending ceiling ({which}), so I can't continue right now. "
    "Please try again later or contact the operator."
)
WRAP_UP_MESSAGE = (
    "Blocked by guardrails: the {which} spending ceiling is reached. Do not call more tools; "
    "give the user your best final answer now with what you already have."
)

_DAY_LOCK = threading.Lock()


# -- accounting ----------------------------------------------------------------------------------


def _tokens(usage: dict) -> tuple[int, int]:
    inp = usage.get("input_tokens", usage.get("prompt_tokens", 0)) or 0
    out = usage.get("output_tokens", usage.get("completion_tokens", 0)) or 0
    try:
        return int(inp), int(out)
    except (TypeError, ValueError):
        return 0, 0


def estimate_usd(usage: dict, model: str, cfg: dict, provider: str = "", base_url: str = "") -> float | None:
    """USD for one call from the policy ``prices`` table (exact model name, else ``"*"``); ``None`` if unpriced."""
    inp, out = _tokens(usage)
    table = cfg.get("prices") or {}
    prices = table.get(model or "") or table.get("*")
    if not isinstance(prices, dict):
        return None
    cached = int(usage.get("cache_read_tokens") or 0)
    cache_rate = prices.get("cache_read_per_million")
    if cache_rate is not None and cached:
        inp_cost = (max(inp - cached, 0) * float(prices.get("input_per_million", 0)) + cached * float(cache_rate))
    else:
        inp_cost = inp * float(prices.get("input_per_million", 0))
    return (inp_cost + out * float(prices.get("output_per_million", 0))) / 1e6


def _day_path():
    return paths.sub_dir("state") / f"cost-{datetime.now(timezone.utc):%Y-%m-%d}.json"


def day_totals() -> dict:
    path = _day_path()
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"usd": 0.0, "tokens": 0, "calls": 0, "unpriced_calls": 0}


def _add_to_day(usd: float | None, tokens: int) -> dict:
    with _DAY_LOCK:
        totals = day_totals()
        totals["tokens"] = int(totals.get("tokens", 0)) + tokens
        totals["calls"] = int(totals.get("calls", 0)) + 1
        if usd is None:
            totals["unpriced_calls"] = int(totals.get("unpriced_calls", 0)) + 1
        else:
            totals["usd"] = float(totals.get("usd", 0.0)) + usd
        path = _day_path()
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(totals), encoding="utf-8")
        os.replace(tmp, path)
        return totals


def session_totals(state) -> dict:
    return state.module(NAME).setdefault("totals", {"usd": 0.0, "tokens": 0, "calls": 0, "unpriced_calls": 0})


def meter(event, cfg) -> Decision | None:
    usage = event.usage or {}
    inp, out = _tokens(usage)
    usd = estimate_usd(usage, event.model, cfg, event.provider, event.extra.get("base_url", ""))
    totals = session_totals(event.state)
    totals["tokens"] += inp + out
    totals["calls"] += 1
    if usd is None:
        totals["unpriced_calls"] += 1
    else:
        totals["usd"] += usd
    day = _add_to_day(usd, inp + out)
    from hermes_guardrails.modules.observability_bridge import emit_event

    emit_event("guardrails.cost", {
        "session.id": event.session_id, "hermes.platform": event.platform, "gen_ai.request.model": event.model,
        "gen_ai.usage.input_tokens": inp, "gen_ai.usage.output_tokens": out,
        "guardrail.cost.call_usd": usd, "guardrail.cost.session_usd": round(totals["usd"], 6),
        "guardrail.cost.session_tokens": totals["tokens"], "guardrail.cost.day_usd": round(day.get("usd", 0.0), 6),
        "hermes.aux_task": event.extra.get("aux_task") or None,
    })
    return None


# -- enforcement ---------------------------------------------------------------------------------


def exceeded(state, cfg) -> tuple[str, float, float] | None:
    """``(which, spent, ceiling)`` for the first ceiling reached, else ``None``."""
    session = session_totals(state)
    checks = [
        ("session_usd", "ceiling_per_session_usd", lambda: session["usd"]),
        ("session_tokens", "ceiling_per_session_tokens", lambda: session["tokens"]),
        ("day_usd", "ceiling_per_day_usd", lambda: day_totals().get("usd", 0.0)),
        ("day_tokens", "ceiling_per_day_tokens", lambda: day_totals().get("tokens", 0)),
    ]
    for which, key, spent_fn in checks:
        ceiling = cfg.get(key)
        if ceiling is None:
            continue
        spent = float(spent_fn())
        if spent >= float(ceiling):
            return which, spent, float(ceiling)
    return None


def _label(which: str) -> str:
    return {"session_usd": "per-session cost ceiling", "session_tokens": "per-session token ceiling",
            "day_usd": "daily cost ceiling", "day_tokens": "daily token ceiling"}.get(which, which)


def gate_input(event, cfg) -> Decision | None:
    hit = exceeded(event.state, cfg)
    if hit is None:
        return None
    which, spent, ceiling = hit
    message = cfg.get("message") or DEFAULT_MESSAGE.format(which=_label(which))
    return Decision.block(f"cost_ceiling:{which}", str(message), spent=round(spent, 6), ceiling=ceiling)


def gate_tool(event, cfg) -> Decision | None:
    hit = exceeded(event.state, cfg)
    if hit is None:
        return None
    which, spent, ceiling = hit
    return Decision.block(f"cost_ceiling:{which}", WRAP_UP_MESSAGE.format(which=_label(which)),
                          spent=round(spent, 6), ceiling=ceiling)


def _no_tools(request: dict, api_mode: str) -> dict | None:
    if not request.get("tools"):
        return None
    forced = dict(request)
    if api_mode == "anthropic_messages":
        forced["tool_choice"] = {"type": "none"}
    else:  # chat_completions, codex_responses and OpenAI-compatible routes
        forced["tool_choice"] = "none"
    forced.pop("parallel_tool_calls", None)
    return forced


def wind_down(event, cfg) -> Decision | None:
    """Past a ceiling mid-turn: forbid tool calls in the next request so the model must answer now."""
    hit = exceeded(event.state, cfg)
    if hit is None:
        return None
    forced = _no_tools(event.request, event.extra.get("api_mode", ""))
    if forced is None:
        return None
    slot = event.state.module(NAME)
    first = slot.get("wound_down_turn") != event.turn_id
    slot["wound_down_turn"] = event.turn_id
    return Decision.rewrite(f"cost_ceiling:{hit[0]}:tool_choice_none", forced, quiet=not first,
                            spent=round(hit[1], 6), ceiling=hit[2])


MODULE = {
    "name": NAME,
    "section": "cost",
    "priority": 10,
    "default_failure_mode": "closed",
    "default_mode": "enforce",
    "description": "Spend ceilings per session and per day, with automatic blocking",
    "phases": {"usage": meter, "input": gate_input, "llm_request": wind_down, "tool_pre": gate_tool},
}
