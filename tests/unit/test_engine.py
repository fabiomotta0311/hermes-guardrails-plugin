"""Engine contract: phase dispatch, priority, modes, audit content, policy resolution."""

from __future__ import annotations

import json

import pytest
import yaml

from hermes_guardrails import audit, paths, policy as policy_mod
from hermes_guardrails.engine import Decision, Engine


def _engine(*modules, policy=None, tmp_path=None):
    store = policy_mod.PolicyStore()
    if policy is not None:
        path = paths.policy_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    return Engine(list(modules), policy_store=store)


def _mod(name, section, priority, phase, fn, default_mode="enforce"):
    return {"name": name, "section": section, "priority": priority, "default_mode": default_mode,
            "phases": {phase: fn}}


def test_modules_run_in_priority_order_and_block_stops_the_chain():
    calls = []

    def first(event, cfg):
        calls.append("first")
        return Decision.block("r1", "stop")

    def second(event, cfg):
        calls.append("second")

    engine = _engine(_mod("b", "b", 20, "input", second), _mod("a", "a", 10, "input", first),
                     policy={"a": {}, "b": {}})
    outcome = engine.evaluate("hello")
    assert calls == ["first"]
    assert outcome.blocked.rule == "r1"


def test_replacements_chain_through_later_modules():
    engine = _engine(
        _mod("up", "up", 10, "output", lambda e, c: Decision.replace("up", e.text.upper())),
        _mod("ex", "ex", 20, "output", lambda e, c: Decision.replace("ex", e.text + "!")),
        policy={"up": {}, "ex": {}},
    )
    outcome = engine.evaluate("hi", phase="output")
    assert outcome.text == "HI!"


def test_module_without_policy_section_is_off():
    engine = _engine(_mod("a", "a", 10, "input", lambda e, c: Decision.block("x", "no")), policy={})
    assert engine.evaluate("hello").blocked is None


def test_audit_mode_records_but_does_not_enforce():
    engine = _engine(_mod("a", "a", 10, "input", lambda e, c: Decision.block("x", "no")),
                     policy={"a": {"mode": "audit"}})
    assert engine.evaluate("hello").blocked is None
    [entry] = audit.read()
    assert entry["enforced"] is False and entry["mode"] == "audit" and entry["action"] == "block"


def test_mode_off_and_enabled_false_skip_the_module():
    for section in ({"mode": "off"}, {"enabled": False}):
        engine = _engine(_mod("a", "a", 10, "input", lambda e, c: Decision.block("x", "no")),
                         policy={"a": section})
        assert engine.evaluate("hello").blocked is None


def test_module_exception_is_recorded_and_never_silent():
    def boom(event, cfg):
        raise RuntimeError("kaput")

    engine = _engine(_mod("a", "a", 10, "input", boom), policy={"a": {}})
    engine.evaluate("hello")
    [entry] = audit.read()
    assert entry["action"] == "error" and entry["module"] == "a"
    assert engine.health["a"]["errors"] == 1


def test_audit_entries_never_carry_the_message_text():
    secret = "secret-phrase-31415926"
    engine = _engine(_mod("a", "a", 10, "input", lambda e, c: Decision.block("x", "no", note="meta")),
                     policy={"a": {}, "policy_version": "v7"})
    engine.evaluate(f"please {secret}")
    raw = "".join(p.read_text() for p in audit.audit_dir().glob("*.jsonl"))
    assert secret not in raw
    entry = json.loads(raw.splitlines()[0])
    assert entry["policy_version"] == "v7" and len(entry["policy_hash"]) == 12
    assert entry["evaluation"] is True


def test_include_excerpts_adds_a_pii_redacted_excerpt():
    engine = _engine(_mod("a", "a", 10, "input", lambda e, c: Decision.block("x", "no")),
                     policy={"a": {}, "audit": {"include_excerpts": True}})
    engine.evaluate("mail me at ana@example.com")
    [entry] = audit.read()
    assert "ana@example.com" not in entry["detail"]["excerpt"]
    assert "[EMAIL]" in entry["detail"]["excerpt"]


def test_platform_overrides_merge_section_by_section():
    raw = {"cost": {"ceiling_per_day_usd": 10, "ceiling_per_session_usd": 2},
           "platforms": {"telegram": {"cost": {"ceiling_per_day_usd": 1}}}}
    assert policy_mod.resolve(raw, "telegram")["cost"] == {"ceiling_per_day_usd": 1, "ceiling_per_session_usd": 2}
    assert policy_mod.resolve(raw, "cli")["cost"]["ceiling_per_day_usd"] == 10


def test_policy_store_hot_reloads_and_reports_invalid_files(tmp_path):
    store = policy_mod.PolicyStore()
    path = paths.policy_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("scope: {forbidden_topics: [a]}\n")
    assert store.resolve()["scope"]["forbidden_topics"] == ["a"]
    import os
    import time

    path.write_text("scope: {forbidden_topics: [b]}\n")
    os.utime(path, (time.time() + 5, time.time() + 5))
    assert store.resolve()["scope"]["forbidden_topics"] == ["b"]
    path.write_text("scope: [not, a, mapping]\n")
    os.utime(path, (time.time() + 10, time.time() + 10))
    assert store.resolve().get("scope") is None
    assert "must be a mapping" in store.error


def test_policy_hash_changes_with_content():
    assert policy_mod.policy_hash({"a": 1}) != policy_mod.policy_hash({"a": 2})
    assert policy_mod.policy_hash({"a": 1, "_meta": {"x": 1}}) == policy_mod.policy_hash({"a": 1})


@pytest.mark.parametrize("bad", ["- just\n- a list\n", "platforms: 3\n"])
def test_policy_parse_rejects_wrong_shapes(bad):
    with pytest.raises(policy_mod.PolicyError):
        policy_mod.parse(bad)


@pytest.mark.parametrize("phase", ["input", "tool_result", "output"])
@pytest.mark.parametrize("secrets", [{}, {"mode": "off"}, {"types": ["jwt"]}])
def test_credential_never_in_opt_in_excerpt_or_sink(phase, secrets):
    from hermes_guardrails.modules import load_modules
    from hermes_guardrails.modules.observability_bridge import decision_attributes

    # Synthetic credential matching an existing detector, not a real key.
    secret = "gh" + "p_" + "A" * 36
    engine = _engine(
        *load_modules(),
        _mod("test_audit", "test_audit", 9, phase, lambda e, c: Decision.flag("test_audit")),
        policy={"secrets": secrets, "test_audit": {}, "audit": {"include_excerpts": True}},
    )
    records = []
    engine.sinks.append(records.append)
    engine.evaluate(f"Example credential: {secret}", phase=phase)
    assert records and audit.read()
    assert secret not in json.dumps(audit.read())
    assert secret not in json.dumps(records)
    assert secret not in json.dumps([decision_attributes(r) for r in records])


def test_unavailable_excerpt_sanitizer_omits_excerpt(monkeypatch):
    from hermes_guardrails.modules import pii_guard

    def unavailable(*args, **kwargs):
        raise RuntimeError("synthetic redaction error")

    monkeypatch.setattr(pii_guard, "redact", unavailable)
    engine = _engine(_mod("a", "a", 10, "input", lambda e, c: Decision.block("x", "no")),
                     policy={"a": {}, "audit": {"include_excerpts": True}})
    outcome = engine.evaluate("synthetic message")
    assert outcome.blocked is not None
    [entry] = audit.read()
    assert "excerpt" not in entry["detail"]
