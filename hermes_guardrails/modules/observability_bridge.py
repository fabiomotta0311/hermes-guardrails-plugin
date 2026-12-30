"""Observability Bridge — guardrail events in OpenTelemetry format.

Every decision the engine records (block, replace, flag, error — enforced or
audit-only) and every metered provider call (tokens and USD per step) is
emitted:

- as an **OpenTelemetry span** (``guardrails.decision`` / ``guardrails.cost``)
  with ``guardrail.*`` attributes. It nests under the active span when another
  plugin or the host has one open (an OTel-instrumented Hermes), otherwise it is
  a root span. Whatever ``TracerProvider`` the process configured (OTLP,
  console, Langfuse, Jaeger, ...) exports it; with no provider configured the
  OTel API is a no-op.
- as a Hermes plugin event ``motta-guardrails:decision`` / ``motta-guardrails:cost``
  (``ctx.emit``) that other plugins can ``ctx.subscribe`` to.

``opentelemetry-api`` is optional: without it only the Hermes event and the
audit log are produced. This module makes no network calls itself.
"""

from __future__ import annotations

import logging

try:
    from opentelemetry import trace  # type: ignore
except ImportError:  # pragma: no cover - optional dependency
    trace = None

logger = logging.getLogger("motta_guardrails.observability")

NAME = "observability_bridge"
TRACER_NAME = "motta-guardrails"

_ENGINE = None


def _otel_attrs(attributes: dict) -> dict:
    out = {}
    for key, value in attributes.items():
        if value is None:
            continue
        if isinstance(value, (bool, int, float, str)):
            out[key] = value
        elif isinstance(value, (list, tuple)) and all(isinstance(v, (bool, int, float, str)) for v in value):
            out[key] = list(value)
        else:
            out[key] = str(value)
    return out


def emit_event(event_name: str, attributes: dict) -> str:
    """Emit one event to OTel (if installed) and to Hermes plugin subscribers.

    Returns ``"otel"`` when an OTel span was produced, else ``"local"``. Never raises.
    """
    result = "local"
    if trace is not None:
        try:
            tracer = trace.get_tracer(TRACER_NAME)
            with tracer.start_as_current_span(event_name, attributes=_otel_attrs(attributes)):
                pass
            result = "otel"
        except Exception:
            logger.debug("motta-guardrails: OTel emit failed", exc_info=True)
    ctx = getattr(_ENGINE, "ctx", None)
    if ctx is not None:
        try:
            ctx.emit(event_name.split(".", 1)[-1], dict(attributes))
        except Exception:
            logger.debug("motta-guardrails: ctx.emit failed", exc_info=True)
    return result


def decision_attributes(record: dict) -> dict:
    detail = record.get("detail") or {}
    attrs = {
        "guardrail.module": record.get("module"),
        "guardrail.phase": record.get("phase"),
        "guardrail.rule": record.get("rule"),
        "guardrail.action": record.get("action"),
        "guardrail.enforced": bool(record.get("enforced")),
        "guardrail.mode": record.get("mode"),
        "guardrail.policy.version": record.get("policy_version"),
        "guardrail.policy.hash": record.get("policy_hash"),
        "session.id": record.get("session_id"),
        "hermes.turn.id": record.get("turn_id"),
        "hermes.platform": record.get("platform"),
        "gen_ai.tool.name": record.get("tool_name"),
    }
    for key, value in detail.items():
        if key != "excerpt" and isinstance(value, (bool, int, float, str)):
            attrs[f"guardrail.detail.{key}"] = value
    return attrs


def _decision_sink(record: dict) -> None:
    name = "guardrails.module.error" if record.get("action") == "error" else "guardrails.decision"
    emit_event(name, decision_attributes(record))


def attach(engine) -> None:
    """Called once from ``register()``: route every recorded decision through this bridge."""
    global _ENGINE
    _ENGINE = engine
    if _decision_sink not in engine.sinks:
        engine.sinks.append(_decision_sink)


MODULE = {
    "name": NAME,
    "description": "Emits guardrail decisions and per-call cost as OpenTelemetry spans and Hermes events",
    "phases": {},
}
