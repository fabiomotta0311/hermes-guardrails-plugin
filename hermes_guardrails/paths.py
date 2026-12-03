"""Where the plugin reads configuration and writes state.

Both locations follow the active Hermes profile through Hermes's documented
helpers, so every profile (one agent per client/deployment) gets its own policy
and its own audit trail without any extra key:

- policy (user-edited):   ``<HERMES_HOME>/guardrails/policy.yaml``
- runtime state (ours):   ``<HERMES_HOME>/plugin-data/motta-guardrails/``
  (audit log, cost counters, self-test reports, compliance reports)

Outside Hermes (unit tests, the red-team bridge CLI) the same layout is used
under ``$HERMES_HOME`` or ``~/.hermes``.
"""

from __future__ import annotations

import os
from pathlib import Path

PLUGIN_NAME = "motta-guardrails"


def hermes_home() -> Path:
    try:
        from hermes_constants import get_hermes_home  # documented public helper

        return Path(get_hermes_home())
    except Exception:
        raw = os.environ.get("HERMES_HOME")
        return Path(raw).expanduser() if raw else Path.home() / ".hermes"


def guardrails_dir() -> Path:
    return hermes_home() / "guardrails"


def policy_path() -> Path:
    return guardrails_dir() / "policy.yaml"


def data_dir() -> Path:
    """Profile-scoped plugin data root (survives ``hermes plugins update``)."""
    try:
        from plugins.plugin_storage import plugin_data_dir  # documented public helper
    except Exception:
        plugin_data_dir = None
    if plugin_data_dir is not None:
        path = Path(plugin_data_dir(PLUGIN_NAME))
    else:
        path = hermes_home() / "plugin-data" / PLUGIN_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def sub_dir(name: str) -> Path:
    path = data_dir() / name
    path.mkdir(parents=True, exist_ok=True)
    return path
