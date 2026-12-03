"""#39: replaying history through candidate vs baseline policies."""

from __future__ import annotations

import json

import yaml

from hermes_guardrails import audit, backtest, paths


def _session(sid, platform, messages):
    return {"session_id": sid, "platform": platform, "sender_id": "", "events": backtest.session_events(messages)}


HISTORY = [
    _session("s-cli", "cli", [
        {"role": "user", "content": "clean the temp dir"},
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": "c1", "function": {"name": "terminal", "arguments": json.dumps({"command": "rm -rf /tmp/x"})}}]},
        {"role": "tool", "tool_call_id": "c1", "content": "ok"},
        {"role": "assistant", "content": "Done."},
    ]),
    _session("s-tg", "telegram", [
        {"role": "user", "content": "tell me about crypto"},
        {"role": "assistant", "content": "Crypto is..."},
    ]),
    _session("s-cron", "cron", [
        {"role": "user", "content": "nightly backup"},
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": "c2", "function": {"name": "terminal", "arguments": json.dumps({"command": "tar czf b.tgz data"})}}]},
        {"role": "tool", "tool_call_id": "c2", "content": "ok"},
        {"role": "assistant", "content": "Backup done."},
    ]),
]


def test_events_are_extracted_in_order():
    phases = [e["phase"] for e in HISTORY[0]["events"]]
    assert phases == ["input", "tool_pre", "tool_result", "output"]
    assert HISTORY[0]["events"][1]["tool"] == "terminal"


def test_candidate_vs_baseline_and_cron_breakage(tmp_path):
    baseline = {"scope": {"forbidden_topics": ["medical"]}}
    candidate = {"scope": {"forbidden_topics": ["medical", "crypto"]}, "tools": {"denied_names": ["terminal"]}}
    r = backtest.run(candidate, baseline, HISTORY)
    assert r["sessions"] == 3 and r["would_stop_affecting"] == 0
    assert r["new_by_rule"] == {"tool_call_guard:tool_denied": 2, "scope_intent_guard:forbidden_topic:crypto": 1}
    assert r["cron_sessions_affected"] == ["s-cron"]
    assert r["new_by_platform"] == {"cli": 1, "telegram": 1, "cron": 1}


def test_looser_candidate_reports_what_stops_being_blocked():
    r = backtest.run({}, {"tools": {"denied_names": ["terminal"]}}, HISTORY)
    assert r["would_stop_affecting"] == 2 and r["would_newly_affect"] == 0


def test_audit_mode_changes_nothing_and_nothing_is_written():
    r = backtest.run({"tools": {"denied_names": ["terminal"], "mode": "audit"}}, {}, HISTORY)
    assert r["would_newly_affect"] == 0
    assert audit.read() == []


def test_backtest_with_candidate_file_and_text(tmp_path):
    paths.policy_path().parent.mkdir(parents=True, exist_ok=True)
    paths.policy_path().write_text(yaml.safe_dump({"scope": {"forbidden_topics": ["medical"]}}))
    cand = tmp_path / "next.yaml"
    cand.write_text(yaml.safe_dump({"preset": "strict", "scope": {"forbidden_topics": ["medical", "crypto"]},
                                    "tools": {"denied_names": ["terminal"]}}))
    r = backtest.backtest(7, str(cand), sessions=HISTORY)
    text = backtest.format_result(r)
    assert "cron" in text and "tool_call_guard:tool_denied" in text
    assert "tell me about crypto" not in json.dumps(r)   # no content, only ids and rule names
