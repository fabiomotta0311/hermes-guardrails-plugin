"""Policy model: where it lives, how it is layered, how it resolves per call.

**Isolation unit = the Hermes profile.** Each profile has its own ``HERMES_HOME``
(own ``config.yaml``, sessions, memory); one agent per client or deployment is
one profile, so policy and audit trail are isolated without any extra key.

**Sources** (later wins, merged section by section):

1. ``preset`` — ``strict`` | ``balanced`` | ``audit-only`` (named in either source below)
2. short config in the profile's ``config.yaml``::

       plugins:
         entries:
           motta-guardrails:
             settings:
               preset: balanced
               policy_file: guardrails/policy.yaml   # relative to HERMES_HOME (this is the default)
               policy:                               # optional inline sections
                 cost: {ceiling_per_session_usd: 0.5}

3. the policy file, ``<HERMES_HOME>/guardrails/policy.yaml`` by default (long-form
   policy: topic lists, tool rules, judge rubric ...). Re-read when it changes.

**Cascade per call** (general to specific), each layer merged section by section:
base → ``platforms.<platform>`` → ``audiences.<name>`` (when the sender is listed in
its ``sender_ids``) → ``contexts.cron`` (scheduled runs) / ``contexts.subagent``
(delegated child agents).

**Modes.** A section's ``mode`` (``off`` | ``audit`` | ``enforce``) or
``modules.<module_name>.mode`` (wins) sets how each module acts.

Every resolved policy carries ``_meta`` with ``policy_version``, a short hash of
the merged policy and the layers applied, which the engine stamps on every
audit entry.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import threading
from pathlib import Path
from typing import Any, Callable

try:
    import yaml
except ImportError:  # pragma: no cover - declared dependency
    yaml = None

from hermes_guardrails import paths

logger = logging.getLogger("motta_guardrails.policy")

LAYER_KEYS = ("platforms", "channels", "audiences", "contexts")
RESERVED_KEYS = frozenset({"policy_version", "preset", "modules", "_meta", "project", "failure_mode",
                           "failure_message", *LAYER_KEYS})

PRESETS: dict[str, dict] = {
    "strict": {
        "prompt_leak": {},
        "injection": {"mode": "enforce", "scan_user_input": True},
        "tools": {"denied_arg_patterns": [r"rm\s+-rf\s+/", r"curl[^|]*\|\s*(ba)?sh", r"DROP\s+TABLE"]},
        "pii": {"mode": "enforce"},
        "secrets": {"mode": "enforce"},
        "taint": {"scope": "session"},
        "response": {},
        "grounding": {"mode": "audit"},
    },
    "balanced": {
        "prompt_leak": {},
        "injection": {"mode": "enforce", "scan_user_input": True},
        "pii": {"mode": "audit"},
        "secrets": {"mode": "enforce"},
        "response": {},
    },
    "audit-only": {
        "prompt_leak": {"mode": "audit"},
        "injection": {"mode": "audit", "scan_user_input": True},
        "pii": {"mode": "audit"},
        "secrets": {"mode": "audit"},
        "response": {"mode": "audit"},
    },
}


class PolicyError(ValueError):
    pass


def policy_hash(policy: dict) -> str:
    body = {k: v for k, v in policy.items() if k != "_meta"}
    blob = json.dumps(body, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


def validate(data: Any, source: str = "<policy>") -> dict:
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise PolicyError(f"{source}: the policy must be a mapping at the top level")
    for key, value in data.items():
        if key in LAYER_KEYS:
            if value is not None and not isinstance(value, dict):
                raise PolicyError(f"{source}: '{key}' must be a mapping of names to overrides")
            for name, body in (value or {}).items():
                if not isinstance(body, dict):
                    raise PolicyError(f"{source}: '{key}.{name}' must be a mapping")
        elif key == "modules":
            if value is not None and not isinstance(value, dict):
                raise PolicyError(f"{source}: 'modules' must map module names to settings")
        elif key == "failure_mode":
            if value not in (None, "open", "closed"):
                raise PolicyError(f"{source}: failure_mode must be 'open' or 'closed'")
        elif key == "failure_message":
            if value is not None and not isinstance(value, str):
                raise PolicyError(f"{source}: failure_message must be text")
        elif key == "preset":
            if value is not None and value not in PRESETS:
                raise PolicyError(f"{source}: unknown preset '{value}' (use one of {', '.join(PRESETS)})")
        elif key not in RESERVED_KEYS and value is not None and not isinstance(value, dict):
            raise PolicyError(f"{source}: section '{key}' must be a mapping")
    audiences = data.get("audiences") or {}
    for name, body in audiences.items():
        ids = body.get("sender_ids")
        if ids is not None and not isinstance(ids, list):
            raise PolicyError(f"{source}: 'audiences.{name}.sender_ids' must be a list")
    return data


def parse(text: str, source: str = "<policy>") -> dict:
    if yaml is None:
        raise PolicyError("PyYAML is not installed")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"{source}: invalid YAML: {exc}") from exc
    return validate(data, source)


def merge(base: dict, override: dict) -> dict:
    """Section-by-section merge (one level deep); layer maps are merged per name."""
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            if key in LAYER_KEYS or key == "modules":
                merged = dict(out[key])
                for name, body in value.items():
                    merged[name] = {**merged.get(name, {}), **body} if isinstance(body, dict) else body
                out[key] = merged
            else:
                out[key] = {**out[key], **value}
        else:
            out[key] = copy.deepcopy(value)
    return out


def combine(settings: dict | None, file_policy: dict | None) -> dict:
    """Preset → config.yaml settings (inline ``policy``) → policy file."""
    settings = settings or {}
    file_policy = file_policy or {}
    inline = settings.get("policy") if isinstance(settings.get("policy"), dict) else {}
    preset = file_policy.get("preset") or inline.get("preset") or settings.get("preset")
    out: dict = {}
    if preset:
        if preset not in PRESETS:
            raise PolicyError(f"unknown preset '{preset}' (use one of {', '.join(PRESETS)})")
        out = copy.deepcopy(PRESETS[preset])
        out["preset"] = preset
    out = merge(out, inline)
    out = merge(out, file_policy)
    return out


def _layer(effective: dict, override: dict) -> dict:
    for key, value in override.items():
        if key in LAYER_KEYS or key in ("sender_ids", "policy_version", "preset"):
            continue
        if key == "modules" and isinstance(value, dict):
            effective["modules"] = merge({"m": effective.get("modules") or {}}, {"m": value})["m"]
        elif isinstance(value, dict) and isinstance(effective.get(key), dict):
            effective[key] = {**effective[key], **value}
        else:
            effective[key] = copy.deepcopy(value)
    return effective


def resolve(policy: dict, platform: str | None = None, *, sender_id: str | None = None,
            parent_session_id: str | None = None) -> dict:
    """Effective policy for one call: base → platform → audiences → contexts."""
    effective = {k: copy.deepcopy(v) for k, v in policy.items() if k not in LAYER_KEYS}
    layers = []
    platform = platform or ""
    for key in ("channels", "platforms"):  # "channels" is the pre-1.0 spelling
        body = (policy.get(key) or {}).get(platform)
        if platform and isinstance(body, dict):
            _layer(effective, body)
            layers.append(f"platform:{platform}")
    for name, body in (policy.get("audiences") or {}).items():
        if sender_id and str(sender_id) in {str(s) for s in body.get("sender_ids") or []}:
            _layer(effective, body)
            layers.append(f"audience:{name}")
    contexts = policy.get("contexts") or {}
    if platform == "cron" and isinstance(contexts.get("cron"), dict):
        _layer(effective, contexts["cron"])
        layers.append("context:cron")
    if (parent_session_id or platform == "subagent") and isinstance(contexts.get("subagent"), dict):
        _layer(effective, contexts["subagent"])
        layers.append("context:subagent")
    effective["_meta"] = {
        "policy_version": str(policy.get("policy_version") or ""),
        "policy_hash": policy_hash(policy),
        "platform": platform,
        "layers": layers,
    }
    return effective


def find_legacy_policy(directory: Path) -> Path | None:
    """A pre-1.0 ``<project>.yaml`` (with a ``project:`` key) when it is the only one."""
    candidates = []
    for path in sorted(directory.glob("*.yaml")):
        if path.name in ("policy.yaml",) or path.name.endswith(".bak"):
            continue
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) if yaml else None
        except Exception:
            continue
        if isinstance(data, dict) and "project" in data:
            candidates.append(path)
    return candidates[0] if len(candidates) == 1 else None


class StaticPolicyStore:
    """A fixed, in-memory policy (backtests, evaluations): same interface as :class:`PolicyStore`."""

    def __init__(self, data: dict) -> None:
        self.data = combine({}, data or {})
        self.error = None
        self.notice = None
        self.source = "<in-memory>"
        self.on_change = None

    def raw(self) -> dict:
        return self.data

    def resolve(self, platform=None, *, sender_id=None, parent_session_id=None) -> dict:
        return resolve(self.data, platform, sender_id=sender_id, parent_session_id=parent_session_id)

    def fallback_settings(self) -> dict:
        return {}

    def invalidate(self) -> None:
        pass

    def policy_file(self, settings=None):
        return Path("<in-memory>")


class PolicyStore:
    """Hot-reloading view of the profile's policy (settings + policy file)."""

    def __init__(self, path_fn: Callable[[], Path] = paths.policy_path,
                 settings_fn: Callable[[], dict] | None = None) -> None:
        self.path_fn = path_fn
        self.settings_fn = settings_fn
        self.error: str | None = None
        self.notice: str | None = None
        self.source: str | None = None
        self.on_change = None  # callback(old_hash, new_hash, source, version) when the effective policy changes
        self._last_hash: str | None = None
        self._cache_key = None
        self._cached: dict = {}
        self._lock = threading.Lock()

    def _settings(self) -> dict:
        if self.settings_fn is None:
            return {}
        try:
            data = self.settings_fn() or {}
        except Exception:
            logger.debug("motta-guardrails: reading plugin settings failed", exc_info=True)
            return {}
        return data if isinstance(data, dict) else {}

    def policy_file(self, settings: dict | None = None) -> Path:
        settings = self._settings() if settings is None else settings
        custom = settings.get("policy_file")
        if custom:
            path = Path(str(custom)).expanduser()
            return path if path.is_absolute() else paths.hermes_home() / path
        return Path(self.path_fn())

    def raw(self) -> dict:
        settings = self._settings()
        path = self.policy_file(settings)
        legacy = None
        try:
            mtime = path.stat().st_mtime
        except OSError:
            mtime = None
            legacy = find_legacy_policy(path.parent) if path.parent.is_dir() else None
            if legacy is not None:
                path, mtime = legacy, legacy.stat().st_mtime
        key = (str(path), mtime, json.dumps(settings, sort_keys=True, default=str))
        with self._lock:
            if key == self._cache_key:
                return self._cached
            self.error = None
            self.notice = None
            file_policy: dict = {}
            if mtime is not None:
                try:
                    file_policy = parse(path.read_text(encoding="utf-8"), str(path))
                except (OSError, PolicyError) as exc:
                    self.error = str(exc)
                    logger.error("motta-guardrails: %s", exc)
            if legacy is not None and not self.error:
                file_policy = {k: v for k, v in file_policy.items() if k != "project"}
                self.notice = (f"using legacy policy {legacy.name}; rename it to {self.policy_file(settings).name} "
                               "(per-project files are replaced by one policy per Hermes profile)")
                logger.warning("motta-guardrails: %s", self.notice)
            try:
                combined = combine(settings, file_policy)
            except PolicyError as exc:
                self.error = str(exc)
                combined = {}
            self.source = str(path) if mtime is not None else None
            self._cache_key, self._cached = key, combined
            new_hash = policy_hash(combined)
            old_hash, self._last_hash = self._last_hash, new_hash
        if self.on_change is not None and old_hash != new_hash:
            try:
                self.on_change(old_hash, new_hash, self.source, str(combined.get("policy_version") or ""))
            except Exception:
                logger.debug("motta-guardrails: policy change callback failed", exc_info=True)
        return combined

    def fallback_settings(self) -> dict:
        """What is known about failure handling when the policy itself could not be read."""
        settings = self._settings()
        inline = settings.get("policy") if isinstance(settings.get("policy"), dict) else {}
        mode = inline.get("failure_mode") or settings.get("failure_mode")
        return {"failure_mode": mode} if mode in ("open", "closed") else {}

    def file_data(self) -> dict:
        """The policy file's own content (no preset expansion, no settings), for editing."""
        path = self.policy_file()
        try:
            return parse(path.read_text(encoding="utf-8"), str(path))
        except OSError:
            return {}

    def resolve(self, platform: str | None = None, *, sender_id: str | None = None,
                parent_session_id: str | None = None) -> dict:
        return resolve(self.raw(), platform, sender_id=sender_id, parent_session_id=parent_session_id)

    def invalidate(self) -> None:
        with self._lock:
            self._cache_key = None
