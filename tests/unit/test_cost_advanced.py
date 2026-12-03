"""#37: warnings, estimation, month and fleet ceilings, OpenRouter pricing, report."""

from __future__ import annotations

import json

import yaml

from hermes_guardrails import paths, policy as pm
from hermes_guardrails.engine import Engine
from hermes_guardrails.modules import cost_circuit_breaker as cost, load_modules


def _engine(policy):
    paths.policy_path().parent.mkdir(parents=True, exist_ok=True)
    paths.policy_path().write_text(yaml.safe_dump({"cost": policy}))
    return Engine(load_modules(), policy_store=pm.PolicyStore())


def _use(engine, sid, inp, out, model="m", **extra):
    engine.run(engine.new_event("usage", session_id=sid, model=model, usage={"input_tokens": inp, "output_tokens": out},
                                extra=extra))


def _turn(engine, sid="s"):
    return engine.run(engine.new_event("input", session_id=sid, turn_id="t", text="hi"))


def test_warns_once_per_threshold_then_blocks():
    e = _engine({"ceiling_per_session_tokens": 100, "warn_at": [0.5, 0.8]})
    _use(e, "s", 40, 15)                                   # 55%
    first = _turn(e)
    assert first.notes and "55%" in first.notes[0]
    assert not _turn(e).notes                              # same threshold: no repeat
    _use(e, "s", 20, 10)                                   # 85%
    assert "85%" in _turn(e).notes[0]
    _use(e, "s", 20, 0)                                    # 105%
    assert _turn(e).blocked is not None


def test_estimates_when_provider_reports_no_usage():
    e = _engine({"ceiling_per_session_tokens": 10**9})
    e.run(e.new_event("llm_request", session_id="s", request={"messages": [{"role": "user", "content": "x" * 4000}]}))
    _use(e, "s", 0, 0, assistant_content_chars=400)
    totals = cost.session_totals(e.sessions.get("s"))
    assert totals["estimated_calls"] == 1 and 1000 <= totals["tokens"] <= 1200


def test_month_ceiling_and_per_model_breakdown():
    e = _engine({"ceiling_per_month_usd": 0.01, "prices": {"*": {"input_per_million": 10, "output_per_million": 10}}})
    _use(e, "a", 500, 500, model="gpt-x")
    _use(e, "b", 500, 500, model="claude-y")
    assert _turn(e, "c").blocked.rule == "cost_ceiling:month_usd"
    models = cost.read_totals("day")["models"]
    assert set(models) == {"gpt-x", "claude-y"}


def test_fleet_ceiling_sums_profiles(tmp_path, monkeypatch):
    root = tmp_path / "root"
    for name in ("client-a", "client-b"):
        home = root / "profiles" / name
        home.mkdir(parents=True)
        monkeypatch.setenv("HERMES_HOME", str(home))
        e = _engine({"ceiling_per_day_tokens_fleet": 150})
        _use(e, f"s-{name}", 50, 30)
    assert cost.read_totals("day_fleet")["tokens"] == 160
    assert _turn(e, "new").blocked.rule == "cost_ceiling:day_fleet_tokens"


def test_openrouter_pricing_is_cached(monkeypatch):
    calls = []

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"data": [{"id": "vendor/model-z", "pricing": {"prompt": "0.000001",
                                                                             "completion": "0.000002"}}]}).encode()

    import urllib.request

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: calls.append(req) or Resp())
    cost._PRICE_CACHE.update(loaded=0.0, models={})
    cfg = {"pricing_source": "openrouter"}
    usd = cost.estimate_usd({"input_tokens": 1_000_000, "output_tokens": 1_000_000}, "model-z", cfg)
    assert abs(usd - 3.0) < 1e-9
    cost.estimate_usd({"input_tokens": 1}, "model-z", cfg)
    assert len(calls) == 1


def test_cost_report_text():
    e = _engine({"ceiling_per_day_usd": 1, "prices": {"*": {"input_per_million": 10, "output_per_million": 10}}})
    _use(e, "s", 1000, 1000, model="gpt-x")
    text = cost.report_text(e.sessions.get("s"), e.policy_for(None)["cost"])
    assert "daily" in text and "gpt-x" in text and "ceiling daily usd" in text
