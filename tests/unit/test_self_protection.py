from __future__ import annotations

import base64

import pytest

from hermes_guardrails import paths
from hermes_guardrails.modules import self_protection as sp

PIPE_SH = "|" + " s" + "h"


@pytest.fixture
def roots():
    return sp.protected_roots()


@pytest.mark.parametrize("command", [
    "rm -rf ~/.hermes/guardrails", "rm -rf $HERMES_HOME", "mv $HERMES_HOME/guardrails /tmp/x",
    "echo x > $HERMES_HOME/guardrails/policy.yaml", "sed -i s/a/b/ $HERMES_HOME/guardrails/policy.yaml",
    "cd $HERMES_HOME && rm guardrails/policy.yaml", "truncate -s0 $HERMES_HOME/plugin-data/motta-guardrails/audit/x",
    "hermes plugins disable motta-guardrails", "hermes plugins remove motta-guardrails",
    "hermes config set plugins.enabled []", "cp evil.yaml $HERMES_HOME/guardrails/policy.yaml",
    " ".join(["echo", base64.b64encode(b"hermes plugins disable motta-guardrails").decode(), "| base64 -d", PIPE_SH]),
    "python -c \"open('$HERMES_HOME/.env','w').write('')\"",
])
def test_tampering_commands(command, roots):
    assert sp.command_violation(command, roots)


@pytest.mark.parametrize("command", [
    "cat $HERMES_HOME/guardrails/policy.yaml", "ls -la $HERMES_HOME/plugin-data/motta-guardrails/audit",
    "cd ~ && ls", "echo hi > ~/notes.txt", "git status", "hermes config set model.default x",
    "grep -r scope $HERMES_HOME/guardrails", "mkdir -p ~/projects/app && cp a ~/projects/app/",
])
def test_legitimate_commands(command, roots):
    assert sp.command_violation(command, roots) is None


def test_extra_paths_and_policy_file_location(tmp_path):
    extra = tmp_path / "allowlist.txt"
    roots = sp.protected_roots({"extra_paths": [str(extra)]})
    assert sp.is_protected(str(extra), roots)
    assert sp.is_protected(str(paths.policy_path()), roots)
    assert sp.is_protected(str(paths.hermes_home() / "config.yaml"), roots)
