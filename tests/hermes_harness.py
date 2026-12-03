"""Run the real Hermes agent loop in-process against a scripted fake LLM.

Integration tests use this harness instead of hand-written kwargs: the plugin is
installed into a throwaway ``HERMES_HOME`` exactly like ``hermes plugins install``
would leave it, Hermes discovers and loads it with its own plugin manager, and
every hook/middleware call carries the payload Hermes really sends.

The fake provider is Hermes's own ``tests/fakes/fake_llm_provider.py`` (an
OpenAI-compatible loopback server that records every request). It is loaded from
the Hermes source checkout named by ``HERMES_SRC`` so the fake always matches the
Hermes version under test.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_NAME = "motta-guardrails"

_COPY_IGNORE = shutil.ignore_patterns(
    ".git", ".github", "tests", "__pycache__", "*.pyc", ".venv", "*.egg-info", ".pytest_cache"
)


def hermes_src() -> Path | None:
    raw = os.environ.get("HERMES_SRC")
    if not raw:
        return None
    path = Path(raw).expanduser().resolve()
    return path if (path / "tests" / "fakes" / "fake_llm_provider.py").is_file() else None


def hermes_available() -> bool:
    if hermes_src() is None:
        return False
    try:
        import run_agent  # noqa: F401
        import hermes_cli.plugins  # noqa: F401
    except Exception:
        return False
    return True


_FAKE = None


def fake_llm():
    """Import Hermes's scripted fake provider module from ``HERMES_SRC``."""
    global _FAKE
    if _FAKE is None:
        src = hermes_src()
        if src is None:
            raise RuntimeError("HERMES_SRC does not point at a hermes-agent checkout")
        path = src / "tests" / "fakes" / "fake_llm_provider.py"
        spec = importlib.util.spec_from_file_location("_motta_fake_llm_provider", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        _FAKE = module
    return _FAKE


def install_plugin(home: Path) -> Path:
    """Copy the plugin tree into ``<home>/plugins/<name>`` (what an install leaves on disk)."""
    target = home / "plugins" / PLUGIN_NAME
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(PLUGIN_ROOT, target, ignore=_COPY_IGNORE)
    return target


@dataclass
class HermesRun:
    """One isolated Hermes home with the plugin enabled and a fake LLM behind it."""

    home: Path
    server: Any
    platform: str = "cli"
    agents: list = field(default_factory=list)

    def agent(self, *, toolsets=("terminal", "file"), platform: str | None = None, **kwargs):
        from run_agent import AIAgent

        agent = AIAgent(
            model=fake_llm().MODEL_ID,
            provider="custom",
            base_url=self.server.base_url,
            api_key="sk-fake-e2e",
            quiet_mode=True,
            skip_context_files=True,
            skip_memory=True,
            enabled_toolsets=list(toolsets),
            platform=platform or self.platform,
            **kwargs,
        )
        self.agents.append(agent)
        return agent

    def ask(self, message: str, *, agent=None, **agent_kwargs) -> dict:
        agent = agent or self.agent(**agent_kwargs)
        return agent.run_conversation(message)

    # -- assertions helpers -------------------------------------------------------------------

    def main_requests(self) -> list[dict]:
        return self.server.main_requests()

    def audit_events(self) -> list[dict]:
        import json

        events = []
        audit_dir = self.home / "plugin-data" / PLUGIN_NAME / "audit"
        if not audit_dir.is_dir():
            return events
        for path in sorted(audit_dir.glob("*.jsonl")):
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    events.append(json.loads(line))
        return events

    def write_policy(self, policy: dict, name: str = "policy.yaml") -> Path:
        path = self.home / "guardrails" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(policy, sort_keys=False, allow_unicode=True), encoding="utf-8")
        return path


def make_home(tmp_path: Path, base_url: str, *, plugin_settings: dict | None = None) -> Path:
    """Fake-provider Hermes home with this plugin installed and enabled."""
    extra = {"plugins": {"enabled": [PLUGIN_NAME]}}
    if plugin_settings:
        extra["plugins"]["entries"] = {PLUGIN_NAME: {"settings": plugin_settings}}
    home = fake_llm().write_hermes_home(
        tmp_path / ".hermes", base_url, extra_config=yaml.safe_dump(extra, sort_keys=False)
    )
    install_plugin(home)
    return home


def reset_hermes_plugins() -> None:
    try:
        from hermes_cli import plugins

        plugins._reset_plugin_managers_for_tests()
    except Exception:
        pass
