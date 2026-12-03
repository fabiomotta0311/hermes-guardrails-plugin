"""Policy sources (preset, config.yaml settings, policy file) and the per-call cascade."""

from __future__ import annotations

import pytest
import yaml

from hermes_guardrails import paths, policy as pm
from hermes_guardrails.engine import Engine
from hermes_guardrails.modules import load_modules

POLICY = {
    "policy_version": "2026-12-03.1",
    "scope": {"forbidden_topics": ["medical"], "canonical_fallback": "Orders only."},
    "cost": {"ceiling_per_session_usd": 0.5},
    "tools": {"denied_names": ["write_file"]},
    "platforms": {"telegram": {"cost": {"ceiling_per_session_usd": 0.2}},
                  "api_server": {"tools": {"denied_names": ["write_file", "terminal"]}}},
    "audiences": {"operators": {"sender_ids": ["op-1"], "modules": {"scope_intent_guard": {"mode": "off"}}}},
    "contexts": {"cron": {"cost": {"ceiling_per_day_usd": 5}},
                 "subagent": {"tools": {"denied_names": ["terminal"]}}},
}


def test_cascade_platform_audience_context():
    base = pm.resolve(POLICY, "cli")
    assert base["cost"]["ceiling_per_session_usd"] == 0.5 and base["_meta"]["layers"] == []
    tg = pm.resolve(POLICY, "telegram", sender_id="op-1")
    assert tg["cost"]["ceiling_per_session_usd"] == 0.2
    assert tg["modules"]["scope_intent_guard"]["mode"] == "off"
    assert tg["_meta"]["layers"] == ["platform:telegram", "audience:operators"]
    assert pm.resolve(POLICY, "cron")["cost"] == {"ceiling_per_session_usd": 0.5, "ceiling_per_day_usd": 5}
    sub = pm.resolve(POLICY, "cli", parent_session_id="parent")
    assert sub["tools"]["denied_names"] == ["terminal"] and "context:subagent" in sub["_meta"]["layers"]


def test_modules_mode_override_wins_over_section_mode():
    engine = Engine(load_modules(), policy_store=pm.PolicyStore())
    spec = engine.module("scope_intent_guard")
    assert engine.mode_of(spec, pm.resolve(POLICY, "cli")) == "enforce"
    assert engine.mode_of(spec, pm.resolve(POLICY, "cli", sender_id="op-1")) == "off"
    judge = engine.module("llm_judge")
    assert engine.mode_of(judge, {"modules": {"llm_judge": {"mode": "enforce"}}}) == "enforce"


def test_preset_then_settings_then_file():
    settings = {"preset": "strict", "policy": {"cost": {"ceiling_per_session_usd": 1}, "pii": {"mode": "audit"}}}
    file_policy = {"cost": {"ceiling_per_day_usd": 9}}
    combined = pm.combine(settings, file_policy)
    assert combined["preset"] == "strict"
    assert combined["injection"]["mode"] == "enforce"            # from the preset
    assert combined["pii"]["mode"] == "audit"                    # settings override the preset
    assert combined["cost"] == {"ceiling_per_session_usd": 1, "ceiling_per_day_usd": 9}


def test_store_reads_settings_and_custom_policy_file(tmp_path):
    custom = paths.hermes_home() / "policies" / "client-a.yaml"
    custom.parent.mkdir(parents=True)
    custom.write_text(yaml.safe_dump({"scope": {"forbidden_topics": ["x"]}}))
    store = pm.PolicyStore(settings_fn=lambda: {"preset": "balanced", "policy_file": "policies/client-a.yaml"})
    raw = store.raw()
    assert raw["scope"]["forbidden_topics"] == ["x"] and raw["preset"] == "balanced"
    assert store.source == str(custom)


def test_legacy_project_file_is_migrated_with_a_notice():
    legacy = paths.guardrails_dir() / "shop.yaml"
    legacy.parent.mkdir(parents=True, exist_ok=True)
    legacy.write_text(yaml.safe_dump({"project": "shop", "cost": {"ceiling_per_day_usd": 3},
                                      "channels": {"public": {"cost": {"ceiling_per_day_usd": 1}}}}))
    store = pm.PolicyStore()
    assert store.raw()["cost"] == {"ceiling_per_day_usd": 3} and "project" not in store.raw()
    assert "legacy policy shop.yaml" in store.notice
    assert store.resolve("public")["cost"]["ceiling_per_day_usd"] == 1


@pytest.mark.parametrize("bad,message", [
    ({"preset": "paranoid"}, "unknown preset"),
    ({"audiences": {"ops": {"sender_ids": "op-1"}}}, "must be a list"),
    ({"modules": ["scope"]}, "'modules' must map"),
    ({"platforms": {"telegram": "strict"}}, "must be a mapping"),
])
def test_validation_errors_are_actionable(bad, message):
    with pytest.raises(pm.PolicyError, match=message):
        pm.validate(bad)
