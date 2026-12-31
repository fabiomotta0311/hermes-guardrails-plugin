"""Unit tests simulate the optional host secret service when Hermes is not installed."""
import sys
import types

import pytest


@pytest.fixture(autouse=True)
def audit_secret_service(monkeypatch):
    try:
        import agent.secret_scope as secret_scope
    except ImportError:
        # No plugin-side environment fallback: offline units explicitly supply a
        # synthetic host with an absent optional key, as a real host would.
        agent = types.ModuleType("agent")
        agent.__path__ = []
        secret_scope = types.ModuleType("agent.secret_scope")
        secret_scope.get_secret = lambda name: None
        agent.secret_scope = secret_scope
        monkeypatch.setitem(sys.modules, "agent", agent)
        monkeypatch.setitem(sys.modules, "agent.secret_scope", secret_scope)
    return secret_scope
