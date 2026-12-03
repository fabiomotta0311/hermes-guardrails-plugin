"""#36: cockpit backend routes (FastAPI) — contracts and no conversation content."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import yaml

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from hermes_guardrails import paths  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def client(monkeypatch):
    import hermes_guardrails

    monkeypatch.setattr(hermes_guardrails, "_ENGINE", None)
    paths.policy_path().parent.mkdir(parents=True, exist_ok=True)
    paths.policy_path().write_text(yaml.safe_dump({"preset": "balanced", "policy_version": "v9",
                                                   "scope": {"forbidden_topics": ["crypto"]},
                                                   "cost": {"ceiling_per_day_tokens": 1000}}))
    spec = importlib.util.spec_from_file_location("motta_plugin_api", ROOT / "dashboard" / "plugin_api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    app = fastapi.FastAPI()
    app.include_router(mod.router, prefix="/api/plugins/motta-guardrails")
    engine = hermes_guardrails.get_engine()
    engine.run(engine.new_event("input", session_id="s", platform="telegram", text="secret crypto question 9876"))
    return TestClient(app)


def test_routes_return_metadata_only(client):
    base = "/api/plugins/motta-guardrails"
    bodies = {}
    for route in ("/status", "/summary?days=1", "/events", "/cost", "/selftest", "/chain", "/chip"):
        r = client.get(base + route)
        assert r.status_code == 200, route
        bodies[route] = r.json()
    assert "secret crypto question" not in json.dumps(bodies)
    assert bodies["/status"]["policy"]["version"] == "v9" and bodies["/status"]["policy"]["preset"] == "balanced"
    assert bodies["/summary?days=1"]["totals"]["enforced"] == 1
    assert bodies["/events"]["events"][0]["rule"] == "forbidden_topic:crypto"
    assert bodies["/chip"] == {**bodies["/chip"], "enforced_today": 1, "alarm": False}
    assert bodies["/chain"]["ok"] is True
    assert bodies["/cost"]["ceilings"][0]["scope"] == "day"


def test_actions(client):
    base = "/api/plugins/motta-guardrails"
    st = client.post(base + "/selftest/run").json()
    assert st["available"] and "prompt_leak" in st["categories"]
    rep = client.post(base + "/report", json={"days": 7, "format": "md", "lang": "pt"}).json()
    assert rep["path"].endswith(".md") and Path(rep["path"]).exists()


def test_desktop_plugin_uses_only_allowed_imports():
    src = (ROOT / "desktop" / "plugin.js").read_text()
    import re

    imports = set(re.findall(r"\bfrom\s+['\"]([^'\"]+)['\"]", src)) | set(re.findall(r"\bimport\(\s*['\"]([^'\"]+)", src))
    assert imports <= {"@hermes/plugin-sdk", "react", "react/jsx-runtime"}
    assert "eval(" not in src and "new Function" not in src and "document." not in src
