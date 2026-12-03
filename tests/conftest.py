from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
for _p in (ROOT, ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import hermes_harness as hh  # noqa: E402


def pytest_collection_modifyitems(config, items):
    if hh.hermes_available():
        return
    skip = pytest.mark.skip(
        reason="integration tests need hermes-agent installed and HERMES_SRC pointing at its checkout"
    )
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _isolated_hermes_home(tmp_path, monkeypatch):
    """Every test gets its own HERMES_HOME so nothing touches the developer's real one."""
    home = tmp_path / ".hermes-default"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    yield
    hh.reset_hermes_plugins()


@pytest.fixture
def hermes(tmp_path, monkeypatch):
    """Factory: ``run = hermes(script, policy={...}, settings={...})`` → :class:`HermesRun`.

    ``script`` is a list of the fake provider's scripted responses (``Text``,
    ``ToolCall`` ...); obtain the classes from ``hermes.fake``.
    """
    servers = []

    def factory(script=(), *, policy: dict | None = None, settings: dict | None = None,
                platform: str = "cli", aux=None):
        fake = hh.fake_llm()
        server = fake.FakeLLMServer(list(script), aux=aux)
        server.__enter__()
        servers.append(server)
        home = hh.make_home(tmp_path / f"run{len(servers)}", server.base_url, plugin_settings=settings)
        monkeypatch.setenv("HERMES_HOME", str(home))
        hh.reset_hermes_plugins()
        run = hh.HermesRun(home=home, server=server, platform=platform)
        if policy is not None:
            run.write_policy(policy)
        return run

    factory.fake = hh.fake_llm() if hh.hermes_available() else None
    yield factory
    for server in servers:
        try:
            server.__exit__(None, None, None)
        except Exception:
            pass


@pytest.fixture
def side_effect_file(tmp_path):
    """A path a scripted terminal command writes to: its existence proves the tool really ran."""
    path = tmp_path / "side-effect.txt"
    yield path
    if path.exists():
        path.unlink()


def pytest_configure(config):
    config.addinivalue_line("markers", "integration: drives the real Hermes agent loop in-process")
