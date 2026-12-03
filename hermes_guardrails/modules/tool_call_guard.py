"""Tool Call Guard — NeMo *Execution rail*, OWASP LLM06 Excessive Agency.

Runs on ``pre_tool_call``: Hermes asks the plugin before executing any tool, and
a block means the tool never runs (no side effect). The model receives the
block message as the tool's result and can tell the user why.

Policy (section ``tools``)::

    tools:
      allowed_names: ["web_search", "read_file"]   # optional allowlist (glob patterns)
      denied_names: ["terminal", "mcp_*"]          # glob patterns
      denied_arg_patterns: ["rm\\s+-rf", "DROP\\s+TABLE"]   # regex over the JSON of the arguments
      rules:                                       # per-tool argument rules
        - tool: terminal
          deny_args: ["curl .*\\|\\s*sh", "sudo "]
        - tool: send_message
          allow_args: ["@mycompany\\.com"]         # every call must match one of these
      require_approval:                            # ask a person through Hermes's approval gate
        names: ["send_message", "cron*"]
        arg_patterns: ["git push", "DROP\\s+"]
      blocked_message: "That action is not allowed in this deployment."
"""

from __future__ import annotations

import fnmatch
import json

from hermes_guardrails import text as tx
from hermes_guardrails.engine import Decision

NAME = "tool_call_guard"


def _matches_name(name: str, patterns) -> str | None:
    for pattern in patterns or []:
        if isinstance(pattern, str) and fnmatch.fnmatchcase(name, pattern):
            return pattern
    return None


def _args_text(args: dict) -> str:
    try:
        return json.dumps(args, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:
        return str(args)


def _deny(cfg: dict, tool: str, reason: str, rule: str, **detail) -> Decision:
    message = cfg.get("blocked_message") or (
        f"Blocked by guardrails policy: the tool '{tool}' cannot be used here ({reason}). "
        "Do not retry it; continue without it or explain the limitation to the user."
    )
    return Decision.block(rule, str(message), reason=reason, **detail)


def evaluate(tool: str, args: dict, cfg: dict) -> Decision | None:
    if not tool:
        return None
    allowed = cfg.get("allowed_names")
    if allowed and _matches_name(tool, allowed) is None:
        return _deny(cfg, tool, "not in allowed_names", "tool_not_allowlisted")
    denied = _matches_name(tool, cfg.get("denied_names"))
    if denied:
        return _deny(cfg, tool, f"denied_names: {denied}", "tool_denied", pattern=denied)
    blob = _args_text(args)
    hit = tx.first_match(tx.compile_patterns(cfg.get("denied_arg_patterns")), blob, decode=False)
    if hit:
        return _deny(cfg, tool, "argument matches a denied pattern", "tool_args_denied", pattern=hit[0][:80])
    for index, rule in enumerate(cfg.get("rules") or []):
        if not isinstance(rule, dict) or not fnmatch.fnmatchcase(tool, str(rule.get("tool", ""))):
            continue
        hit = tx.first_match(tx.compile_patterns(rule.get("deny_args")), blob, decode=False)
        if hit:
            return _deny(cfg, tool, "argument denied by a tool rule", "tool_rule_denied",
                         rule_index=index, pattern=hit[0][:80])
        allow_args = rule.get("allow_args")
        if allow_args and tx.first_match(tx.compile_patterns(allow_args), blob, decode=False) is None:
            return _deny(cfg, tool, "arguments outside the tool rule's allow_args", "tool_rule_not_allowed",
                         rule_index=index)
    return _approval(tool, blob, cfg)


def _approval(tool: str, blob: str, cfg: dict) -> Decision | None:
    """``require_approval``: send the call to Hermes's human approval gate instead of deciding alone."""
    spec = cfg.get("require_approval")
    if not spec:
        return None
    names = spec if isinstance(spec, list) else spec.get("names") or []
    patterns = [] if isinstance(spec, list) else spec.get("arg_patterns") or []
    name_hit = _matches_name(tool, names)
    arg_hit = tx.first_match(tx.compile_patterns(patterns), blob, decode=False)
    if not name_hit and not arg_hit:
        return None
    why = f"tool matches {name_hit}" if name_hit else "arguments match a pattern that needs review"
    return Decision.approve("tool_requires_approval", f"Guardrails policy asks a person to approve '{tool}' ({why}).",
                            pattern=(name_hit or arg_hit[0])[:80])


def check_tool(event, cfg) -> Decision | None:
    return evaluate(event.tool_name, event.args, cfg)


MODULE = {
    "name": NAME,
    "section": "tools",
    "priority": 40,
    "default_failure_mode": "closed",
    "default_mode": "enforce",
    "description": "Blocks out-of-policy tool calls before they execute",
    "phases": {"tool_pre": check_tool},
}
