"""Cost Circuit Breaker — OWASP LLM10 Unbounded Consumption.

Meters every provider call — main loop and auxiliary (titles, compression, the
judge) — from ``post_api_request`` / ``post_auxiliary_call``, and acts on ceilings
per **session**, **day**, **month** and **fleet** (all profiles of this Hermes
install), in USD and/or tokens:

- **warn** (``pre_llm_call``): crossing a ``warn_at`` threshold (default 80%) adds a
  short note to the agent's context ("budget at 82% — be concise, avoid extra
  tool calls"), once per threshold per session, and is audited/alerted;
- **block new turns** (``pre_llm_call``): past a ceiling, the turn is answered with
  the ceiling message and no LLM call is made;
- **end a running turn** (``llm_request``): the next provider request goes out with
  ``tool_choice: none`` so the model must answer now;
- **refuse tools** (``pre_tool_call``) that still arrive after the ceiling.

When a provider reports no usage (some streaming OpenAI-compatible endpoints),
tokens are estimated from the request and reply sizes (~4 characters per
token) and the call is counted as **estimated** in every total.

USD comes from ``prices`` in the policy (exact model name, else ``"*"``) or, opt-in,
from the public OpenRouter model list (``pricing_source: openrouter``, fetched at
most once a day and cached; the plugin's only network call besides alerts).

Policy (section ``cost``)::

    cost:
      ceiling_per_session_usd: 0.50
      ceiling_per_day_usd: 20            # this profile, UTC day, persisted
      ceiling_per_month_usd: 300
      ceiling_per_day_usd_fleet: 100     # every profile of this install together
      ceiling_per_session_tokens: 300000 # *_tokens variants exist for every ceiling
      warn_at: [0.5, 0.8, 0.95]          # or a single number
      prices:
        "*": {input_per_million: 3, output_per_million: 15, cache_read_per_million: 0.3}
      pricing_source: policy             # policy (default) | openrouter
      message: "This conversation reached its spending limit."

``/guardrails cost`` shows spend per session, day, month and fleet, per model,
and a projection of when the daily ceiling will be reached.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from hermes_guardrails import paths
from hermes_guardrails.engine import Decision

NAME = "cost_circuit_breaker"
logger = logging.getLogger("motta_guardrails.cost")

DEFAULT_MESSAGE = (
    "This assistant has reached its spending ceiling ({which}), so I can't continue right now. "
    "Please try again later or contact the operator."
)
WRAP_UP_MESSAGE = (
    "Blocked by guardrails: the {which} spending ceiling is reached. Do not call more tools; "
    "give the user your best final answer now with what you already have."
)
WARN_NOTE = (
    "[guardrails budget notice] {pct:.0%} of the {which} is used. Be concise, avoid unnecessary tool calls "
    "and long outputs, and finish the task efficiently."
)
CHARS_PER_TOKEN = 4
_LOCK = threading.Lock()
_PRICE_CACHE: dict = {"loaded": 0.0, "models": {}}

SCOPES = ("session", "day", "month", "day_fleet")
LABELS = {"session": "per-session", "day": "daily", "month": "monthly", "day_fleet": "fleet-wide daily"}


# -- persistence ----------------------------------------------------------------------------------


def fleet_root() -> Path:
    home = paths.hermes_home()
    return home.parent.parent if home.parent.name == "profiles" else home


def _state_file(scope: str) -> Path:
    now = datetime.now(timezone.utc)
    if scope == "month":
        return paths.sub_dir("state") / f"cost-{now:%Y-%m}.json"
    if scope == "day_fleet":
        d = fleet_root() / "plugin-data" / f"{paths.PLUGIN_NAME}-fleet"
        d.mkdir(parents=True, exist_ok=True)
        return d / f"cost-{now:%Y-%m-%d}.json"
    return paths.sub_dir("state") / f"cost-{now:%Y-%m-%d}.json"


def _empty() -> dict:
    return {"usd": 0.0, "tokens": 0, "calls": 0, "unpriced_calls": 0, "estimated_calls": 0, "models": {}}


def read_totals(scope: str) -> dict:
    try:
        data = json.loads(_state_file(scope).read_text(encoding="utf-8"))
        return {**_empty(), **data}
    except (OSError, ValueError):
        return _empty()


def day_totals() -> dict:
    return read_totals("day")


def _add(totals: dict, model: str, usd, tokens: int, estimated: bool) -> dict:
    totals["tokens"] = int(totals.get("tokens", 0)) + tokens
    totals["calls"] = int(totals.get("calls", 0)) + 1
    if estimated:
        totals["estimated_calls"] = int(totals.get("estimated_calls", 0)) + 1
    if usd is None:
        totals["unpriced_calls"] = int(totals.get("unpriced_calls", 0)) + 1
    else:
        totals["usd"] = float(totals.get("usd", 0.0)) + usd
    m = totals.setdefault("models", {}).setdefault(model or "?", {"usd": 0.0, "tokens": 0, "calls": 0})
    m["tokens"] += tokens
    m["calls"] += 1
    m["usd"] += usd or 0.0
    return totals


def _persist_add(scope: str, model: str, usd, tokens: int, estimated: bool) -> dict:
    path = _state_file(scope)
    lock_path = path.with_suffix(".lock")
    with _LOCK, open(lock_path, "a+") as lock:
        try:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_EX)
        except ImportError:  # pragma: no cover
            pass
        totals = _add(read_totals(scope), model, usd, tokens, estimated)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(totals), encoding="utf-8")
        os.replace(tmp, path)
        return totals


def session_totals(state) -> dict:
    slot = state.module(NAME)
    if "totals" not in slot:
        slot["totals"] = _empty()
    return slot["totals"]


# -- pricing --------------------------------------------------------------------------------------


def _tokens(usage: dict) -> tuple[int, int]:
    inp = usage.get("input_tokens", usage.get("prompt_tokens", 0)) or 0
    out = usage.get("output_tokens", usage.get("completion_tokens", 0)) or 0
    try:
        return int(inp), int(out)
    except (TypeError, ValueError):
        return 0, 0


def _openrouter_prices() -> dict:
    """Public model list, cached for a day under plugin-data (opt-in network call)."""
    now = time.time()
    if _PRICE_CACHE["models"] and now - _PRICE_CACHE["loaded"] < 86400:
        return _PRICE_CACHE["models"]
    cache = paths.sub_dir("state") / "openrouter-prices.json"
    try:
        if now - cache.stat().st_mtime < 86400:
            _PRICE_CACHE.update(loaded=now, models=json.loads(cache.read_text(encoding="utf-8")))
            return _PRICE_CACHE["models"]
    except (OSError, ValueError):
        pass
    if now - _PRICE_CACHE["loaded"] < 3600:  # a failed fetch is not retried on every call
        return _PRICE_CACHE["models"]
    try:
        import urllib.request

        req = urllib.request.Request("https://openrouter.ai/api/v1/models", headers={"User-Agent": "motta-guardrails"})
        with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 - fixed public URL, opt-in
            data = json.loads(resp.read().decode("utf-8"))
        models = {}
        for item in data.get("data", []):
            pricing = item.get("pricing") or {}
            try:
                entry = {"input_per_million": float(pricing.get("prompt", 0)) * 1e6,
                         "output_per_million": float(pricing.get("completion", 0)) * 1e6}
            except (TypeError, ValueError):
                continue
            models[item.get("id", "")] = entry
            models.setdefault(str(item.get("id", "")).split("/")[-1], entry)
        cache.write_text(json.dumps(models), encoding="utf-8")
        _PRICE_CACHE.update(loaded=now, models=models)
    except Exception as exc:
        logger.warning("motta-guardrails: could not fetch OpenRouter prices: %s", exc)
        _PRICE_CACHE["loaded"] = now
    return _PRICE_CACHE["models"]


def price_for(model: str, cfg: dict) -> dict | None:
    table = cfg.get("prices") or {}
    entry = table.get(model or "")
    if entry is None and cfg.get("pricing_source") == "openrouter":
        remote = _openrouter_prices()
        entry = remote.get(model or "") or remote.get((model or "").split("/")[-1])
    if entry is None:
        entry = table.get("*")
    return entry if isinstance(entry, dict) else None


def estimate_usd(usage: dict, model: str, cfg: dict, provider: str = "", base_url: str = "") -> float | None:
    """USD for one call; ``None`` when the model has no price."""
    prices = price_for(model, cfg)
    if prices is None:
        return None
    inp, out = _tokens(usage)
    cached = int(usage.get("cache_read_tokens") or 0)
    cache_rate = prices.get("cache_read_per_million")
    if cache_rate is not None and cached:
        inp_cost = max(inp - cached, 0) * float(prices.get("input_per_million", 0)) + cached * float(cache_rate)
    else:
        inp_cost = inp * float(prices.get("input_per_million", 0))
    return (inp_cost + out * float(prices.get("output_per_million", 0))) / 1e6


# -- phases ---------------------------------------------------------------------------------------


def remember_request_size(event, cfg) -> Decision | None:
    """llm_request: keep the request size to estimate usage the provider may not report."""
    try:
        size = len(json.dumps(event.request.get("messages") or event.request.get("input") or [], default=str))
    except Exception:
        size = 0
    event.state.module(NAME)["last_request_chars"] = size
    return wind_down(event, cfg)


def meter(event, cfg) -> Decision | None:
    usage = dict(event.usage or {})
    inp, out = _tokens(usage)
    estimated = False
    if inp + out == 0:
        slot = event.state.module(NAME)
        inp = int(slot.get("last_request_chars", 0)) // CHARS_PER_TOKEN
        out = int(event.extra.get("assistant_content_chars") or 0) // CHARS_PER_TOKEN
        usage.update(input_tokens=inp, output_tokens=out)
        estimated = inp + out > 0
    usd = estimate_usd(usage, event.model, cfg)
    _add(session_totals(event.state), event.model, usd, inp + out, estimated)
    day = _persist_add("day", event.model, usd, inp + out, estimated)
    _persist_add("month", event.model, usd, inp + out, estimated)
    if any(k.endswith("_fleet") for k in cfg):
        _persist_add("day_fleet", event.model, usd, inp + out, estimated)
    from hermes_guardrails.modules.observability_bridge import emit_event

    totals = session_totals(event.state)
    emit_event("guardrails.cost", {
        "session.id": event.session_id, "hermes.platform": event.platform, "gen_ai.request.model": event.model,
        "gen_ai.usage.input_tokens": inp, "gen_ai.usage.output_tokens": out, "guardrail.cost.estimated": estimated,
        "guardrail.cost.call_usd": usd, "guardrail.cost.session_usd": round(totals["usd"], 6),
        "guardrail.cost.session_tokens": totals["tokens"], "guardrail.cost.day_usd": round(day.get("usd", 0.0), 6),
        "hermes.aux_task": event.extra.get("aux_task") or None,
    })
    return None


def usage_fractions(state, cfg) -> list[tuple[str, str, float, float, float]]:
    """``(scope, unit, spent, ceiling, fraction)`` for every configured ceiling."""
    out = []
    for scope in SCOPES:
        totals = session_totals(state) if scope == "session" else read_totals(scope)
        for unit in ("usd", "tokens"):
            suffix = "_fleet" if scope == "day_fleet" else ""
            base = "day" if scope == "day_fleet" else scope
            ceiling = cfg.get(f"ceiling_per_{base}_{unit}{suffix}")
            if ceiling is None or float(ceiling) <= 0:
                continue
            spent = float(totals.get(unit, 0))
            out.append((scope, unit, spent, float(ceiling), spent / float(ceiling)))
    return out


def exceeded(state, cfg) -> tuple[str, float, float] | None:
    for scope, unit, spent, ceiling, frac in usage_fractions(state, cfg):
        if frac >= 1:
            return f"{scope}_{unit}", spent, ceiling
    return None


def _label(which: str) -> str:
    scope, _, unit = which.rpartition("_")
    return f"{LABELS.get(scope, scope)} {'cost' if unit == 'usd' else 'token'} ceiling"


def gate_input(event, cfg) -> Decision | None:
    hit = exceeded(event.state, cfg)
    if hit is not None:
        which, spent, ceiling = hit
        message = cfg.get("message") or DEFAULT_MESSAGE.format(which=_label(which))
        return Decision.block(f"cost_ceiling:{which}", str(message), spent=round(spent, 6), ceiling=ceiling)
    warn_at = cfg.get("warn_at", 0.8)
    thresholds = sorted(float(t) for t in (warn_at if isinstance(warn_at, list) else [warn_at]) if t)
    warned = event.state.module(NAME).setdefault("warned", [])
    best = None
    for scope, unit, spent, ceiling, frac in usage_fractions(event.state, cfg):
        crossed = [t for t in thresholds if frac >= t]
        if not crossed:
            continue
        key = f"{scope}_{unit}:{crossed[-1]}"
        if key in warned:
            continue
        if best is None or frac > best[4]:
            best = (scope, unit, spent, ceiling, frac, key)
    if best is None:
        return None
    scope, unit, spent, ceiling, frac, key = best
    warned.append(key)
    which = f"{scope}_{unit}"
    return Decision.note(f"cost_warning:{which}", WARN_NOTE.format(pct=frac, which=_label(which)),
                         spent=round(spent, 6), ceiling=ceiling, fraction=round(frac, 3))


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


# -- report ---------------------------------------------------------------------------------------


def report_text(state, cfg) -> str:
    now = datetime.now(timezone.utc)
    lines = ["Motta Guardrails - spend"]
    for scope in SCOPES:
        totals = session_totals(state) if scope == "session" else read_totals(scope)
        if scope == "day_fleet" and not totals["calls"]:
            continue
        extra = []
        if totals.get("estimated_calls"):
            extra.append(f"{totals['estimated_calls']} estimated")
        if totals.get("unpriced_calls"):
            extra.append(f"{totals['unpriced_calls']} unpriced")
        lines.append(f"  {LABELS[scope]:<18} ${totals['usd']:.4f}  {totals['tokens']:,} tokens  {totals['calls']} calls"
                     + (f"  ({', '.join(extra)})" if extra else ""))
    for scope, unit, spent, ceiling, frac in usage_fractions(state, cfg):
        lines.append(f"  ceiling {LABELS[scope]} {unit}: {frac:.0%} used ({spent:,.4g} of {ceiling:,.4g})")
    day = read_totals("day")
    hours = now.hour + now.minute / 60
    ceiling = cfg.get("ceiling_per_day_usd")
    if ceiling and day["usd"] and hours > 0.25:
        rate = day["usd"] / hours
        remaining = (float(ceiling) - day["usd"]) / rate if rate else None
        if remaining is not None and remaining > 0:
            eta = "today" if remaining < 24 - hours else "not today"
            lines.append(f"  projection: at ${rate:.4f}/h the daily ceiling is reached in {remaining:.1f} h ({eta})")
    models = sorted(day.get("models", {}).items(), key=lambda kv: -kv[1]["usd"])
    if models:
        lines.append("  today by model:")
        lines += [f"    {name:<32} ${m['usd']:.4f}  {m['tokens']:,} tokens  {m['calls']} calls" for name, m in models[:8]]
    return "\n".join(lines)


MODULE = {
    "name": NAME,
    "section": "cost",
    "priority": 10,
    "default_failure_mode": "closed",
    "default_mode": "enforce",
    "description": "Spend ceilings per session, day, month and fleet, with warnings and automatic blocking",
    "phases": {"usage": meter, "input": gate_input, "llm_request": remember_request_size, "tool_pre": gate_tool},
}
