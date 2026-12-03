"""Policy loading and resolution.

The policy for the active Hermes profile lives at
``<HERMES_HOME>/guardrails/policy.yaml``. It is re-read when the file changes
(hot reload) and resolved per call for the current platform: top-level keys are
the profile defaults, and ``platforms.<platform>`` overrides them (section by
section, one level deep).

Every resolved policy carries ``_meta`` with the declared ``policy_version`` and
a short hash of the effective content, which the engine stamps on each audit
entry so a report can tell which policy was in force for every decision.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover - declared dependency
    yaml = None

from hermes_guardrails import paths

logger = logging.getLogger("motta_guardrails.policy")

# Sections that are not module configuration.
RESERVED_KEYS = frozenset({"policy_version", "platforms", "channels", "_meta", "audit", "project"})


class PolicyError(ValueError):
    pass


def policy_hash(policy: dict) -> str:
    body = {k: v for k, v in policy.items() if k != "_meta"}
    blob = json.dumps(body, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


def parse(text: str, source: str = "<policy>") -> dict:
    if yaml is None:
        raise PolicyError("PyYAML is not installed")
    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise PolicyError(f"{source}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError(f"{source}: the policy must be a YAML mapping at the top level")
    for key, value in data.items():
        if key in ("platforms", "channels") and value is not None and not isinstance(value, dict):
            raise PolicyError(f"{source}: '{key}' must be a mapping of platform name to overrides")
        if key not in RESERVED_KEYS and value is not None and not isinstance(value, dict):
            raise PolicyError(f"{source}: section '{key}' must be a mapping")
    return data


def _merge_section(base: Any, override: Any) -> Any:
    if isinstance(base, dict) and isinstance(override, dict):
        merged = dict(base)
        merged.update(override)
        return merged
    return copy.deepcopy(override)


def resolve(policy: dict, platform: str | None = None) -> dict:
    """Effective policy for ``platform``: profile defaults + ``platforms.<platform>``."""
    effective = {k: copy.deepcopy(v) for k, v in policy.items() if k not in ("platforms", "channels")}
    overrides = {}
    for key in ("channels", "platforms"):  # "channels" is the pre-1.0 spelling
        block = policy.get(key) or {}
        if platform and isinstance(block.get(platform), dict):
            overrides.update(block[platform])
    for key, value in overrides.items():
        effective[key] = _merge_section(effective.get(key), value)
    effective["_meta"] = {
        "policy_version": str(policy.get("policy_version") or ""),
        "policy_hash": policy_hash(policy),
        "platform": platform or "",
    }
    return effective


@dataclass
class PolicyStore:
    """Hot-reloading reader for the profile's policy file."""

    path_fn: Any = paths.policy_path
    _cached: dict | None = None
    _mtime: float | None = None
    _path: Path | None = None
    error: str | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def raw(self) -> dict:
        path = Path(self.path_fn())
        with self._lock:
            try:
                mtime = path.stat().st_mtime
            except OSError:
                self._cached, self._mtime, self._path, self.error = {}, None, path, None
                return {}
            if self._cached is not None and self._mtime == mtime and self._path == path:
                return self._cached
            try:
                data = parse(path.read_text(encoding="utf-8"), str(path))
                self.error = None
            except (OSError, PolicyError) as exc:
                self.error = str(exc)
                logger.error("motta-guardrails: %s", exc)
                data = {}
            self._cached, self._mtime, self._path = data, mtime, path
            return data

    def resolve(self, platform: str | None = None) -> dict:
        return resolve(self.raw(), platform)

    def invalidate(self) -> None:
        with self._lock:
            self._cached = None
