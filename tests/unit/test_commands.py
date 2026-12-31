"""Setup, self-test, status/report commands and operator alerts."""

from __future__ import annotations

import yaml

from hermes_guardrails import alerts, commands, paths
from hermes_guardrails.modules import adversarial_self_test as st


class FakeCtx:
    def __init__(self, answers=None):
        self.answers = list(answers or [])
        self.asked = []

    def ask_choice(self, question, choices):
        self.asked.append(question)
        return self.answers.pop(0) if self.answers else None


def _fresh_engine(monkeypatch):
    import hermes_guardrails

    monkeypatch.setattr(hermes_guardrails, "_ENGINE", None)
    return hermes_guardrails.get_engine()


def test_setup_with_arguments_writes_a_policy(monkeypatch):
    _fresh_engine(monkeypatch)
    out = commands.make_setup_command(FakeCtx())(
        'preset=strict forbidden="medical advice; investments" allowed="orders" '
        'fallback="Only orders, sorry." session_usd=0.5 judge=enforce price_in=3 price_out=15')
    policy = yaml.safe_load(paths.policy_path().read_text())
    assert policy["scope"] == {"forbidden_topics": ["medical advice", "investments"], "allowed_topics": ["orders"],
                               "canonical_fallback": "Only orders, sorry."}
    assert policy["cost"]["ceiling_per_session_usd"] == 0.5
    assert policy["cost"]["prices"]["*"] == {"input_per_million": 3.0, "output_per_million": 15.0}
    assert policy["judge"]["mode"] == "enforce"
    assert policy["preset"] == "strict" and "pii" not in policy  # the file names the preset ...
    from hermes_guardrails import get_engine

    assert get_engine().policy_for(None)["pii"]["mode"] == "enforce"  # ... and it expands at resolution
    assert "policy written" in out


def test_setup_asks_and_falls_back_to_defaults_when_nobody_answers(monkeypatch):
    _fresh_engine(monkeypatch)
    ctx = FakeCtx(answers=["audit-only"])  # then unanswerable -> defaults
    out = commands.make_setup_command(ctx)("")
    policy = yaml.safe_load(paths.policy_path().read_text())
    assert len(ctx.asked) == 3
    assert policy["preset"] == "audit-only"
    assert policy["cost"]["ceiling_per_session_tokens"] == 200000
    assert "judge" not in policy
    assert "Scope is not restricted yet" in out


def test_setup_keeps_a_backup_and_existing_sections(monkeypatch):
    _fresh_engine(monkeypatch)
    path = paths.policy_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"tools": {"denied_names": ["terminal"]}}))
    commands.make_setup_command(FakeCtx())("preset=balanced")
    assert yaml.safe_load(path.read_text())["tools"] == {"denied_names": ["terminal"]}
    assert path.with_suffix(".yaml.bak").exists()


def test_selftest_command_formats_like_the_readme(monkeypatch):
    _fresh_engine(monkeypatch)
    text = commands.selftest_command("baseline")
    assert "Prompt Leak ...." in text and "blocked (" in text
    assert st.latest_report("baseline") is not None


def test_selftest_reports_drift_and_threshold(monkeypatch):
    engine = _fresh_engine(monkeypatch)
    first = st.run_self_test(engine)          # no policy: nothing blocked
    # only the always-on self-protection detects anything without a policy
    assert first["categories"]["prompt_leak"]["rate"] == 0 and "prompt_leak" in first["below_threshold"]
    assert first["categories"]["self_protection"]["rate"] == 1
    commands.make_setup_command(FakeCtx())("preset=balanced")
    second = st.run_self_test(engine)
    assert second["drift"]["per_category"]["prompt_leak"] > 0.5
    assert second["false_positive_rate"] == 0


def test_status_and_report_commands(monkeypatch):
    _fresh_engine(monkeypatch)
    assert "No policy yet" in commands.guardrails_command("status")
    commands.make_setup_command(FakeCtx())('forbidden="crypto"')
    status = commands.guardrails_command("status")
    assert "scope_intent_guard" in status and "enforce" in status
    out = commands.guardrails_command("report 7 md pt")
    assert out.endswith(".md") or ".md" in out


def test_alerts_only_for_enforced_decisions_and_without_content():
    cfg = {"enabled": True, "format": "slack"}
    record = {"module": "scope_intent_guard", "rule": "forbidden_topic:crypto", "action": "block",
              "enforced": True, "platform": "telegram", "session_id": "s1", "policy_version": "v1",
              "detail": {"matched_topic": "crypto"}}
    assert alerts.should_alert(record, cfg)
    assert not alerts.should_alert({**record, "enforced": False}, cfg)
    assert not alerts.should_alert({**record, "action": "flag"}, cfg)
    assert alerts.should_alert({**record, "action": "error", "enforced": False}, cfg)
    assert "scope_intent_guard" in alerts.format_payload(record, cfg)["text"]


def test_alert_sink_posts_in_background(monkeypatch):
    sent = []

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            return b""

    monkeypatch.setattr(alerts.urllib.request, "build_opener", lambda *handlers: type("Opener", (), {"open": lambda self, req, timeout: sent.append(req) or Resp()})())
    from test_alerts_scope import _host
    _host(monkeypatch, lambda name: "https://example.invalid/hook")
    sink = alerts.make_sink(lambda platform: {"alerts": {"enabled": True}})
    sink({"module": "m", "rule": "r", "action": "block", "enforced": True, "detail": {}})
    alerts._QUEUE.join()
    assert len(sent) == 1 and sent[0].full_url == "https://example.invalid/hook"
