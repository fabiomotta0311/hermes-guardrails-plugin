"""Motta Guardrails — Hermes plugin entry point.

``register(ctx)`` builds one :class:`~hermes_guardrails.engine.Engine` for the
profile and binds each engine phase to the native Hermes hook that owns that
moment of the agent loop (see ``engine.py`` for the table). Modules live one per
file under ``hermes_guardrails/modules`` and never import Hermes.
"""

from __future__ import annotations

import logging

from hermes_guardrails.engine import Engine
from hermes_guardrails.modules import load_modules

logger = logging.getLogger("motta_guardrails")

_ENGINE: Engine | None = None


def get_engine() -> Engine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = Engine(load_modules())
    return _ENGINE


# -- hook callbacks ------------------------------------------------------------------------------


def _pre_llm_call(session_id="", turn_id="", task_id="", user_message="", conversation_history=None,
                  platform="", sender_id="", parent_session_id="", model="", **_):
    engine = get_engine()
    event = engine.new_event(
        "input", session_id=session_id, platform=platform, turn_id=turn_id or "", task_id=task_id or "",
        text=user_message if isinstance(user_message, str) else str(user_message or ""),
        sender_id=sender_id or "", parent_session_id=parent_session_id or "", model=model or "",
        history=list(conversation_history or []),
    )
    state = event.state
    outcome = engine.run(event)
    state.remember_user_message(event.text)
    if outcome.blocked is not None:
        return {"action": "block", "message": outcome.blocked.message or "Blocked by guardrails policy."}
    if outcome.notes:
        return {"context": "\n".join(outcome.notes)}
    return None


def _pre_tool_call(tool_name="", args=None, session_id="", turn_id="", task_id="", tool_call_id="", **_):
    engine = get_engine()
    event = engine.new_event(
        "tool_pre", session_id=session_id, turn_id=turn_id or "", task_id=task_id or "",
        tool_name=tool_name or "", args=dict(args or {}) if isinstance(args, dict) else {},
    )
    outcome = engine.run(event)
    if outcome.blocked is not None:
        return {"action": "block", "message": outcome.blocked.message or "Blocked by guardrails policy."}
    if outcome.approval is not None:
        from hermes_guardrails.modules import taint_guard

        taint_guard.approval_requested(event, outcome.approval, tool_call_id)
        return {"action": "approve", "message": outcome.approval.message or "Guardrails policy asks for approval.",
                "rule_key": f"motta-guardrails:{outcome.approval.module}:{outcome.approval.rule}"}
    return None


def _transform_tool_result(tool_name="", args=None, result=None, session_id="", turn_id="", tool_call_id="", **_):
    engine = get_engine()
    from hermes_guardrails.modules import taint_guard

    taint_guard.tool_ran(engine, session_id, tool_call_id, tool_name)
    if not isinstance(result, str):
        return None
    event = engine.new_event(
        "tool_result", session_id=session_id, turn_id=turn_id or "", tool_name=tool_name or "",
        args=dict(args or {}) if isinstance(args, dict) else {}, text=result,
    )
    outcome = engine.run(event)
    return outcome.text if outcome.replaced else None


def _transform_llm_output(response_text="", session_id="", turn_id="", platform="", model="", **_):
    if not isinstance(response_text, str) or not response_text:
        return None
    engine = get_engine()
    from hermes_guardrails.modules import taint_guard

    taint_guard.close_turn(engine, session_id, turn_id)
    state = engine.sessions.peek(session_id)
    if state is not None and (turn_id or "_") in state.blocked_turns:
        state.blocked_turns.discard(turn_id or "_")
        return None  # our own canonical answer: nothing to check
    event = engine.new_event(
        "output", session_id=session_id, platform=platform, turn_id=turn_id or "", model=model or "",
        text=response_text,
    )
    outcome = engine.run(event)
    return outcome.text if outcome.replaced else None


def _post_api_request(session_id="", task_id="", platform="", model="", provider="", base_url="",
                      usage=None, **extra):
    engine = get_engine()
    event = engine.new_event(
        "usage", session_id=session_id, platform=platform, task_id=task_id or "", model=model or "",
        provider=provider or "", usage=dict(usage or {}),
        extra={"base_url": base_url or "", "aux_task": extra.get("aux_task") or "",
               "assistant_content_chars": extra.get("assistant_content_chars") or 0},
    )
    engine.run(event)
    return None


def _llm_request(request=None, session_id="", turn_id="", task_id="", platform="", model="", provider="",
                 api_mode="", api_call_count=0, **_):
    if not isinstance(request, dict):
        return None
    engine = get_engine()
    event = engine.new_event(
        "llm_request", session_id=session_id, turn_id=turn_id or "", task_id=task_id or "", model=model or "",
        provider=provider or "", request=request,
        extra={"api_mode": api_mode or "", "api_call_count": api_call_count or 0},
    )
    outcome = engine.run(event)
    if outcome.request is None:
        return None
    return {"request": outcome.request, "source": "motta-guardrails", "reason": "guardrails policy"}


def _tool_request(tool_name="", args=None, session_id="", turn_id="", task_id="", **_):
    if not isinstance(args, dict):
        return None
    engine = get_engine()
    event = engine.new_event("tool_request", session_id=session_id, turn_id=turn_id or "", task_id=task_id or "",
                             tool_name=tool_name or "", args=args, request=args)
    outcome = engine.run(event)
    if outcome.request is None:
        return None
    return {"args": outcome.request, "source": "motta-guardrails", "reason": "guardrails policy"}


MIDDLEWARE = {
    "llm_request": _llm_request,
    "tool_request": _tool_request,
}

HOOKS = {
    "pre_llm_call": _pre_llm_call,
    "pre_tool_call": _pre_tool_call,
    "transform_tool_result": _transform_tool_result,
    "transform_llm_output": _transform_llm_output,
    "post_api_request": _post_api_request,
    "post_auxiliary_call": _post_api_request,
}


def _desktop_sink(record: dict) -> None:
    """Live refresh of the Desktop cockpit (``plugin.motta-guardrails.decision``); metadata only."""
    if record.get("evaluation"):
        return
    try:
        from hermes_cli.plugin_events import broadcast_plugin_event  # documented Desktop SDK seam
    except Exception:
        return
    try:
        broadcast_plugin_event("motta-guardrails", "decision", {
            k: record.get(k) for k in ("module", "rule", "action", "enforced", "platform", "seq")})
    except Exception:
        logger.debug("motta-guardrails: desktop broadcast failed", exc_info=True)


def _setting(ctx, key, default):
    try:
        value = ctx.get_config(key, default)
    except Exception:
        return default
    return default if value is None else value


def register(ctx):
    """Entry point called by Hermes when the plugin is enabled."""
    engine = get_engine()
    engine.ctx = ctx
    engine.policies.settings_fn = lambda: {
        key: value for key in ("preset", "policy_file", "policy")
        if (value := _setting(ctx, key, None)) is not None
    }
    # hold_stream: the user sees only the checked final answer (Response Guard, Judge, Prompt Leak,
    # Grounding, PII restore), never streamed tokens that a later check would have replaced.
    hold = bool(_setting(ctx, "hold_stream", True))
    for name, callback in HOOKS.items():
        if name == "transform_llm_output" and hold:
            ctx.register_hook(name, callback, hold_stream=True)
        else:
            ctx.register_hook(name, callback)
    for kind, callback in MIDDLEWARE.items():
        ctx.register_middleware(kind, callback)
    from hermes_guardrails import alerts, commands
    from hermes_guardrails.modules import observability_bridge

    observability_bridge.attach(engine)
    sink = alerts.make_sink(engine.policy_for)
    engine.sinks.append(sink)
    engine.sinks.append(_desktop_sink)
    commands.register(ctx)
    logger.info("motta-guardrails: registered, %d module(s)", len(engine.modules))
