"""Observability bridge: every decision and every metered call becomes an event."""

from __future__ import annotations

import yaml

from hermes_guardrails import paths, policy as pm
from hermes_guardrails.engine import Engine
from hermes_guardrails.modules import load_modules, observability_bridge


class Ctx:
    def __init__(self):
        self.events = []

    def emit(self, name, payload):
        self.events.append((name, payload))


def test_decisions_and_per_call_cost_are_emitted(monkeypatch):
    paths.policy_path().parent.mkdir(parents=True, exist_ok=True)
    paths.policy_path().write_text(yaml.safe_dump({
        "scope": {"forbidden_topics": ["crypto"]},
        "cost": {"prices": {"*": {"input_per_million": 10, "output_per_million": 10}}},
    }))
    engine = Engine(load_modules(), policy_store=pm.PolicyStore())
    engine.ctx = Ctx()
    observability_bridge.attach(engine)

    engine.run(engine.new_event("input", session_id="s", platform="telegram", text="crypto?"))
    engine.run(engine.new_event("usage", session_id="s", model="m", usage={"input_tokens": 1000, "output_tokens": 500}))

    names = [n for n, _ in engine.ctx.events]
    assert names == ["decision", "cost"]
    decision = engine.ctx.events[0][1]
    assert decision["guardrail.module"] == "scope_intent_guard" and decision["guardrail.enforced"] is True
    assert decision["hermes.platform"] == "telegram"
    cost = engine.ctx.events[1][1]
    assert cost["gen_ai.usage.input_tokens"] == 1000
    assert abs(cost["guardrail.cost.call_usd"] - 0.015) < 1e-9


def test_emit_never_raises_without_otel_or_ctx():
    observability_bridge._ENGINE = None
    assert observability_bridge.emit_event("guardrails.decision", {"a": object()}) in ("otel", "local")


def test_local_excerpt_does_not_enter_remote_metadata():
    from hermes_guardrails.alerts import format_payload

    record = {"module": "test", "rule": "test_record", "enforced": True,
              "detail": {"excerpt": "synthetic local excerpt", "count": 2}}
    attrs = observability_bridge.decision_attributes(record)
    payload = format_payload(record, {"format": "json"})
    assert attrs["guardrail.detail.count"] == 2
    assert "guardrail.detail.excerpt" not in attrs
    assert payload["detail"] == {"count": 2}
    assert "excerpt" in record["detail"]  # no mutation of the audit chain record
