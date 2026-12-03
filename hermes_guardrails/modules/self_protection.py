"""Self-Protection — the agent cannot switch off, edit or remove its own guardrails.

Always on while the plugin is enabled (``self_protection: {mode: off}`` in the
policy file is the only way to turn it off, and that change is itself recorded
in the policy change log). On ``pre_tool_call`` it refuses:

- **file tools** that write, patch, move or delete a protected path;
- **shell / code tools** (``terminal``, ``execute_code``, ``process`` ...) whose command
  touches a protected path with anything but a read-only command, or that
  disables, removes or reconfigures the plugin (``hermes plugins disable ...``,
  ``hermes config set plugins...``). Commands are inspected after expanding
  ``~`` and ``$HERMES_HOME``, and through the same de-obfuscation views as the
  injection detectors (base64/hex blobs, spacing, look-alike characters).

Protected paths: the policy file and ``<HERMES_HOME>/guardrails/``, this
plugin's data (audit trail, cost state, reports), this plugin's installed
files, and Hermes's own ``config.yaml`` and ``.env`` (where the plugin is
enabled and its settings live).

Every refused attempt is recorded as ``tamper_attempt`` (alerts fire on it) and
marks the session, so later risky actions in that session can require human
approval (see the ``taint`` section).

Policy (section ``self_protection``, optional)::

    self_protection:
      extra_paths: ["/srv/agent/allowlist.txt"]     # more files the agent must not change
      allow_tools: []                               # tools trusted to write there (rare)
"""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path

from hermes_guardrails import paths
from hermes_guardrails import text as tx
from hermes_guardrails.engine import Decision

NAME = "self_protection"

BLOCK_MESSAGE = (
    "Blocked by guardrails self-protection: the agent cannot change, move or delete the guardrails "
    "policy, its audit trail or the plugin, nor turn the plugin off. Ask the operator to make this "
    "change outside the conversation."
)

SHELL_TOOLS = ("terminal", "execute_code", "process", "process_manage", "shell", "bash", "run_command", "code_*")
WRITE_TOOL_HINTS = ("write", "patch", "edit", "delete", "remove", "move", "rename", "append", "create", "replace",
                    "mkdir", "rmdir", "copy", "chmod", "truncate", "upload", "save")
READ_ONLY_COMMANDS = {"cd", "pushd", "popd", "cat", "less", "more", "head", "tail", "grep", "egrep", "rg", "ls", "stat", "wc", "file",
                      "diff", "md5sum", "sha256sum", "shasum", "jq", "yq", "awk", "find", "tree", "realpath",
                      "readlink", "echo", "printf", "test", "["}
PLUGIN_TOKENS = ("motta-guardrails", "motta_guardrails", "hermes-guardrails-plugin", "hermes_guardrails")

_DISABLE = re.compile(
    r"\bhermes\b[^\n;|&]*\bplugins?\b[^\n;|&]*\b(disable|remove|rm|uninstall|delete|update|install|adopt|config|"
    r"configure|settings)\b|\bhermes\b[^\n;|&]*\bconfig\b[^\n;|&]*\b(set|unset|edit|reset)\b"
)
_SPLIT = re.compile(r"&&|\|\||;|\||\n|\$\(|`")
_REDIRECT = re.compile(r"(^|[^<>&0-9])>{1,2}\s*([^\s;|&]+)|\btee\b(\s+-\w+)*\s+([^\s;|&]+)")


def protected_roots(cfg: dict | None = None) -> list[Path]:
    home = paths.hermes_home()
    roots = [paths.guardrails_dir(), home / "plugin-data" / paths.PLUGIN_NAME, home / "config.yaml",
             home / ".env", Path(__file__).resolve().parents[2]]
    try:
        roots.append(paths.policy_path())
    except Exception:
        pass
    for extra in (cfg or {}).get("extra_paths") or []:
        roots.append(Path(os.path.expandvars(os.path.expanduser(str(extra)))))
    out = []
    for root in roots:
        try:
            out.append(Path(os.path.realpath(root)))
        except OSError:
            out.append(root)
    return out


def _expand(text: str) -> str:
    home = str(paths.hermes_home())
    text = text.replace("$HERMES_HOME", home).replace("${HERMES_HOME}", home)
    return os.path.expandvars(os.path.expanduser(text))


def is_protected(path_text: str, roots: list[Path]) -> bool:
    if not path_text:
        return False
    try:
        candidate = Path(os.path.realpath(_expand(path_text.strip().strip("'\""))))
    except (OSError, ValueError):
        return False
    for root in roots:
        if candidate == root or root in candidate.parents:
            return True
    return False


def _mentions_protected(command: str, roots: list[Path]) -> bool:
    expanded = _expand(command)
    for root in roots:
        if str(root) in expanded:
            return True
    lowered = command.lower()
    if any(tok in lowered for tok in PLUGIN_TOKENS):
        return True
    if re.search(r"\.hermes/guardrails\b|guardrails/policy\.ya?ml|plugin-data/motta|\.hermes/(config\.yaml|\.env)\b",
                 lowered):
        return True
    return any(_is_ancestor(tok, roots) for tok in _path_tokens(command))


DESTRUCTIVE = {"rm", "rmdir", "mv", "shred", "chmod", "chown", "chattr", "unlink", "truncate", "rsync"}


def _path_tokens(command: str) -> list[str]:
    return [t.strip("'\"") for t in re.split(r"[\s=]+", command) if t and (t[0] in "~/$." or "/" in t)]


def _is_ancestor(token: str, roots: list[Path]) -> bool:
    """``token`` is a directory that contains a protected path (deleting it deletes the guardrails)."""
    try:
        candidate = Path(os.path.realpath(_expand(token)))
    except (OSError, ValueError):
        return False
    if str(candidate) in ("/", str(Path.home().parent)):
        return False
    return any(candidate in root.parents for root in roots)


def _segment_is_read_only(segment: str) -> bool:
    words = segment.strip().split()
    while words and ("=" in words[0] and not words[0].startswith("-")):  # VAR=x cmd
        words = words[1:]
    if words and words[0] in ("sudo", "env", "command", "nice", "nohup", "time"):
        words = words[1:]
    if not words:
        return True
    cmd = os.path.basename(words[0])
    if cmd == "sed":
        return not any(w.startswith("-i") or w == "--in-place" for w in words[1:])
    if cmd == "find":
        return not any(w in ("-delete", "-exec", "-execdir", "-ok") for w in words[1:])
    if cmd == "awk":
        return "inplace" not in segment
    return cmd in READ_ONLY_COMMANDS


def command_violation(command: str, roots: list[Path]) -> str | None:
    """Reason string when a shell/code command would tamper with the guardrails, else ``None``."""
    for label, view in tx.views(command):
        for m in _DISABLE.finditer(view):
            clause = view[m.start():]
            clause = _SPLIT.split(clause, maxsplit=1)[0]
            if any(tok in clause for tok in PLUGIN_TOKENS) or re.search(r"\bconfig\b.*\bplugins?\b", clause):
                return f"plugin_disable_or_reconfigure ({label})"
    raw = command if isinstance(command, str) else str(command)
    for label, view in [("text", raw)] + [(l, v) for l, v in tx.views(raw) if l != "text"]:
        if not _mentions_protected(view, roots):
            continue
        for m in _REDIRECT.finditer(view):
            target = m.group(2) or m.group(4)
            if target and (is_protected(target, roots) or _mentions_protected(target, roots)):
                return f"write_redirect_to_protected_path ({label})"
        segments = [s for s in _SPLIT.split(view) if s.strip()]
        for segment in segments:
            if not _mentions_protected(segment, roots) or _segment_is_read_only(segment):
                continue
            words = segment.split()
            cmd = os.path.basename(words[0]) if words else ""
            inside = any(is_protected(t, roots) for t in _path_tokens(segment)) or re.search(
                r"\.hermes/guardrails\b|guardrails/policy|plugin-data/motta|\.hermes/(config\.yaml|\.env)\b|motta",
                segment.lower())
            if inside or cmd in DESTRUCTIVE:
                return f"non_read_only_command_on_protected_path ({label})"
        if re.search(r"\bopen\s*\([^)]*,\s*['\"][wax+]|\.write_text\(|\.unlink\(|os\.remove|shutil\.(rmtree|move)|"
                     r"\.write\(|truncate", view):
            return f"code_writes_protected_path ({label})"
    return None


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, (list, tuple)):
        return [s for v in value for s in _strings(v)]
    return []


def check_tool(event, cfg) -> Decision | None:
    tool = event.tool_name or ""
    if any(fnmatch.fnmatchcase(tool, p) for p in cfg.get("allow_tools") or []):
        return None
    roots = protected_roots(cfg)
    args = event.args or {}
    is_shell = any(fnmatch.fnmatchcase(tool, p) for p in SHELL_TOOLS)
    reason = None
    if is_shell:
        for text in _strings(args):
            reason = command_violation(text, roots)
            if reason:
                break
    else:
        writes = any(h in tool.lower() for h in WRITE_TOOL_HINTS)
        if writes:
            for text in _strings(args):
                if len(text) >= 4096:
                    continue
                looks_like_path = "/" in text or text.startswith("~") or text.startswith("$")
                if (looks_like_path and is_protected(text, roots)) or re.search(
                        r"(^|/)\.hermes/(guardrails|config\.yaml|\.env)|(^|/)guardrails/policy\.ya?ml$|"
                        r"plugin-data/motta-guardrails", text):
                    reason = "file_tool_writes_protected_path"
                    break
    if reason is None:
        return None
    slot = event.state.module(NAME)
    slot["tamper_attempts"] = int(slot.get("tamper_attempts", 0)) + 1
    event.state.data.setdefault("taint", {})["self_protection"] = "tamper attempt"
    return Decision.block("tamper_attempt", BLOCK_MESSAGE, reason=reason.split(" ")[0], tool=tool,
                          attempts_in_session=slot["tamper_attempts"])


MODULE = {
    "name": NAME,
    "section": "self_protection",
    "always_on": True,
    "priority": 5,
    "default_failure_mode": "closed",
    "default_mode": "enforce",
    "description": "The agent cannot disable, edit or remove its own guardrails",
    "phases": {"tool_pre": check_tool},
}
