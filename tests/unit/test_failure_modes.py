"""#22: configurable failure mode, policy validation at load, health, report availability."""

from __future__ import annotations

import pytest
import yaml

from hermes_guardrails import audit, paths, policy as pm
from hermes_guardrails.engine import DEFAULT_FAILURE_MESSAGE, Engine
from hermes_guardrails.modules import compliance_report_exporter, load_modules

# (module, policy enabling it, phase that runs it, default failure mode)
CASES = [
    ("scope_intent_guard", {"scope": {"forbidden_topics": ["x"]}}, "input", "closed"),
    ("prompt_leak_guard", {"prompt_leak": {}}, "input", "closed"),
    ("injection_guard", {"injection": {"mode": "enforce"}}, "tool_result", "closed"),
    ("tool_call_guard", {"tools": {"denied_names": ["x"]}}, "tool_pre", "closed"),
    ("cost_circuit_breaker", {"cost": {"ceiling_per_session_tokens": 10}}, "input", "closed"),
    ("response_guard", {"response": {}}, "output", "closed"),
    ("pii_guard", {"pii": {"mode": "enforce"}}, "input", "open"),
    ("grounding_check", {"grounding": {"mode": "enforce"}}, "output", "open"),
    ("llm_judge", {"judge": {"mode": "enforce"}}, "output", "open"),
]


def _engine_with_broken(module_name, monkeypatch):
    engine = Engine(load_modules(), policy_store=pm.PolicyStore())
    spec = engine.module(module_name)

    def boom(event, cfg):
        raise RuntimeError("injected failure")

    monkeypatch.setattr(spec, "phases", {p: boom for p in spec.phases})
    return engine


def _write(policy):
    path = paths.policy_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(policy))


def _run(engine, phase):
    event = engine.new_event(phase, session_id="s", turn_id="t", text="hello there", tool_name="read_file")
    return engine.run(event)


@pytest.mark.parametrize("name,policy,phase,default", CASES, ids=[c[0] for c in CASES])
def test_default_failure_mode_per_module(name, policy, phase, default, monkeypatch):
    _write(policy)
    outcome = _run(_engine_with_broken(name, monkeypatch), phase)
    failed_closed = outcome.blocked is not None or outcome.replaced
    assert failed_closed is (default == "closed")
    [entry] = [e for e in audit.read() if e["module"] == name]
    assert entry["action"] == "error"
    assert entry["detail"]["handled"] == ("blocked" if default == "closed" else "bypassed")


@pytest.mark.parametrize("name,policy,phase,default", CASES, ids=[c[0] for c in CASES])
def test_failure_mode_override_per_module(name, policy, phase, default, monkeypatch):
    flipped = "open" if default == "closed" else "closed"
    _write({**policy, "modules": {name: {"failure_mode": flipped}}})
    outcome = _run(_engine_with_broken(name, monkeypatch), phase)
    assert (outcome.blocked is not None or outcome.replaced) is (flipped == "closed")


def test_global_failure_mode_and_custom_message(monkeypatch):
    _write({"pii": {"mode": "enforce"}, "failure_mode": "closed", "failure_message": "Back soon."})
    outcome = _run(_engine_with_broken("pii_guard", monkeypatch), "input")
    assert outcome.blocked.message == "Back soon."


def test_request_rewrite_phases_cannot_block_but_are_recorded(monkeypatch):
    _write({"pii": {"mode": "enforce", "failure_mode": "closed"}})
    engine = _engine_with_broken("pii_guard", monkeypatch)
    event = engine.new_event("llm_request", session_id="s", request={"messages": []})
    outcome = engine.run(event)
    assert outcome.blocked is None
    assert audit.read()[-1]["detail"]["handled"] == "bypassed"


def test_invalid_policy_fails_closed_with_a_clear_status(monkeypatch):
    paths.policy_path().parent.mkdir(parents=True, exist_ok=True)
    paths.policy_path().write_text("preset: paranoid\n")
    engine = Engine(load_modules(), policy_store=pm.PolicyStore())
    outcome = _run(engine, "input")
    assert outcome.blocked and outcome.blocked.message == DEFAULT_FAILURE_MESSAGE
    assert audit.read()[-1]["rule"] == "policy_invalid"
    assert "unknown preset" in engine.policies.error
    # tool calls are refused too; answers are replaced
    assert _run(engine, "tool_pre").blocked is not None
    assert _run(engine, "output").text == DEFAULT_FAILURE_MESSAGE


def test_invalid_policy_can_be_configured_to_fail_open():
    paths.policy_path().parent.mkdir(parents=True, exist_ok=True)
    paths.policy_path().write_text("scope: [broken]\n")
    engine = Engine(load_modules(), policy_store=pm.PolicyStore(settings_fn=lambda: {"failure_mode": "open"}))
    assert _run(engine, "input").blocked is None
    assert audit.read()[-1]["detail"]["handled"] == "bypassed"


def test_status_shows_health_and_report_shows_availability(monkeypatch):
    _write({"scope": {"forbidden_topics": ["x"]}})
    engine = _engine_with_broken("scope_intent_guard", monkeypatch)
    import hermes_guardrails

    monkeypatch.setattr(hermes_guardrails, "_ENGINE", engine)
    _run(engine, "input")
    from hermes_guardrails.commands import status_text

    status = status_text()
    assert "scope_intent_guard" in status and "closed" in status and "injected failure" in status
    report = compliance_report_exporter.build(days=1)
    [row] = report["availability"]
    assert row == {**row, "module": "scope_intent_guard", "errors": 1, "blocked": 1, "bypassed": 0}
    md = compliance_report_exporter.render_markdown(report)
    assert "Safeguard availability" in md and "Failed safe" in md


def test_every_error_path_leaves_an_audit_record(monkeypatch):
    for name, policy, phase, _ in CASES:
        _write(policy)
        before = len(audit.read())
        _run(_engine_with_broken(name, monkeypatch), phase)
        assert len(audit.read()) == before + 1, name
