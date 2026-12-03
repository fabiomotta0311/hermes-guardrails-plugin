"""Module auto-discovery.

Every file in this directory (except ``__init__.py`` and names starting with
``_``) is imported and must expose a module-level ``MODULE`` dict::

    MODULE = {
        "name": "scope_intent_guard",
        "section": "scope",          # policy section that configures (and enables) it
        "priority": 100,             # lower runs first within a phase
        "default_mode": "enforce",   # off | audit | enforce when the section omits "mode"
        "phases": {                  # any of: input, tool_pre, tool_result, output, usage
            "input": handler,        # handler(event, cfg) -> Decision | None
        },
    }

Modules without phases (self-test, report exporter, bridges) declare an empty
``phases`` dict and are used by commands. See ``docs/module-contract.md``.
"""

from __future__ import annotations

import importlib
import logging
import pkgutil

logger = logging.getLogger("motta_guardrails.modules")


def load_modules() -> list[dict]:
    modules = []
    for info in pkgutil.iter_modules(__path__):
        if info.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"{__name__}.{info.name}")
        except Exception:
            logger.exception("motta-guardrails: failed to import module %s", info.name)
            continue
        declared = getattr(mod, "MODULE", None)
        if not isinstance(declared, dict) or "name" not in declared:
            logger.warning("motta-guardrails: %s has no valid MODULE dict, skipping", info.name)
            continue
        modules.append(declared)
    return modules
