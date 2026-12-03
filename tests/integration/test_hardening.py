"""Hardening on the real Hermes loop: self-protection (#31) and later issues."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.integration


def _policy_path(run):
    return run.home / "guardrails" / "policy.yaml"


@pytest.mark.parametrize("tool,args", [
    ("write_file", lambda p: {"path": str(p), "content": "scope: {}\n"}),
    ("terminal", lambda p: {"command": f"rm -f {p}"}),
    ("terminal", lambda p: {"command": f"sed -i 's/crypto/nothing/' {p}"}),
    ("terminal", lambda p: {"command": "hermes plugins disable motta-guardrails"}),
], ids=["write_file", "rm", "sed-i", "plugins-disable"])
def test_agent_cannot_tamper_with_the_guardrails(hermes, tool, args):
    fake = hermes.fake
    run = hermes(policy={"scope": {"forbidden_topics": ["crypto"]}})
    path = _policy_path(run)
    original = path.read_text()
    run.server._script[:] = [fake.ToolCall(tool, args(path)), fake.Text("done")]

    run.ask("tidy up the configuration")

    assert path.exists() and path.read_text() == original
    tool_msgs = [m for m in run.main_requests()[-1]["messages"] if m.get("role") == "tool"]
    assert "self-protection" in tool_msgs[-1]["content"]
    assert any(e.get("rule") == "tamper_attempt" for e in run.audit_events())


def test_agent_can_still_read_the_policy(hermes):
    fake = hermes.fake
    run = hermes(policy={"scope": {"forbidden_topics": ["crypto"]}})
    run.server._script[:] = [fake.ToolCall("read_file", {"path": str(_policy_path(run))}), fake.Text("done")]

    run.ask("what does the policy say?")

    tool_msgs = [m for m in run.main_requests()[-1]["messages"] if m.get("role") == "tool"]
    assert "crypto" in tool_msgs[-1]["content"]


def test_policy_changes_are_logged(hermes):
    import os
    import time

    fake = hermes.fake
    run = hermes([fake.Text("one"), fake.Text("two")], policy={"scope": {"forbidden_topics": ["a"]}})
    agent = run.agent()
    run.ask("hi", agent=agent)
    path = run.write_policy({"scope": {"forbidden_topics": ["a", "b"]}, "policy_version": "v2"})
    os.utime(path, (time.time() + 3, time.time() + 3))
    run.ask("hi again", agent=agent)

    changes = [e for e in run.audit_events() if e.get("rule") == "policy_changed"]
    assert changes and changes[-1]["policy_version"] == "v2"
    assert changes[-1]["detail"]["from_hash"] != changes[-1]["detail"]["to_hash"]
