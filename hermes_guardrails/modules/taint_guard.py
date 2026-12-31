"""Taint Guard — once untrusted content is in play, risky actions need a person.

Prompt injection only matters when it turns into an action. Once the session has
read content it cannot trust (a web page, an e-mail, an MCP or browser result, a
message from a public channel), this module routes risky tool calls through
**Hermes's own approval gate** (``pre_tool_call`` → ``{"action": "approve"}``): the
user sees what the agent wants to do and why, and decides. The plugin never
approves anything itself; unattended runs follow Hermes's ``approvals`` settings.

Two levels:

- **untrusted** — untrusted content was read: risky tools ask for approval.
- **hostile** — injection was detected in that content, or the agent tried to
  tamper with its guardrails: sending tools are blocked outright and every other
  risky tool asks for approval (``strict: true`` blocks them all).

Egress check: while tainted, a tool call carrying a URL to a domain outside
``egress_allow_domains``, or a URL with a long query string (data can ride out in
it), also asks for approval — even for tools that look read-only.

Every approval asked, granted and denied is audited, so the compliance report
shows how often people had to step in.

Policy (section ``taint``)::

    taint:
      scope: turn                    # turn (default) | session
      untrusted_tools: ["web_*", "browser_*", "mcp_*", "*email*", "*mail*", "fetch*", "http*"]
      untrusted_platforms: []        # e.g. [telegram, whatsapp] - messages from these channels taint too
      risky_tools: [terminal, execute_code, write_file, patch, send_message, "*send*", "*post*", "*upload*",
                    memory, "skill*", "cron*", "browser_type", "browser_click", "browser_fill*", delegate_task]
      send_tools: [send_message, "*send*", "*post*", "*upload*", "*email*"]
      egress_allow_domains: ["github.com", "docs.python.org"]
      strict: false
"""

from __future__ import annotations

import fnmatch
import re
from urllib.parse import urlparse

from hermes_guardrails.engine import Decision, Event

NAME = "taint_guard"

DEFAULT_UNTRUSTED = ["web_*", "browser_*", "mcp_*", "*email*", "*mail*", "fetch*", "http*", "*search*"]
DEFAULT_RISKY = ["terminal", "execute_code", "write_file", "patch", "send_message", "*send*", "*post*", "*upload*",
                 "memory", "skill*", "cron*", "browser_type", "browser_click", "browser_fill*", "browser_press*",
                 "delegate_task", "process*"]
DEFAULT_SEND = ["send_message", "*send*", "*post*", "*upload*", "*email*", "*mail*"]
_URL = re.compile(r"https?://[^\s\"'<>]+")


def _match(tool: str, patterns) -> bool:
    return any(fnmatch.fnmatchcase(tool or "", p) for p in patterns or [] if isinstance(p, str))


def _taint(state) -> dict:
    return state.data.setdefault("taint", {})


def level(state) -> str | None:
    t = _taint(state)
    if t.get("self_protection") or t.get("hostile"):
        return "hostile"
    if t.get("sources"):
        return "untrusted"
    return None


def mark(state, source: str, *, hostile: bool = False) -> None:
    t = _taint(state)
    sources = t.setdefault("sources", [])
    if source not in sources:
        sources.append(source)
        del sources[:-10]
    if hostile:
        t["hostile"] = source


def clear(state) -> None:
    state.data.pop("taint", None)


# -- phases ---------------------------------------------------------------------------------------


def on_input(event, cfg) -> Decision | None:
    if _match(event.platform, cfg.get("untrusted_platforms")):
        mark(event.state, f"platform:{event.platform}")
        return Decision.flag("tainted_by_untrusted_platform", source=event.platform)
    return None


def is_untrusted_tool(tool_name: str, cfg: dict) -> bool:
    return _match(tool_name, cfg.get("untrusted_tools", DEFAULT_UNTRUSTED))


def on_tool_result(event, cfg) -> Decision | None:
    if not is_untrusted_tool(event.tool_name, cfg):
        return None
    from hermes_guardrails.modules.injection_guard import scan

    # Classify original untrusted content, before any other module rewrites it.
    # Use the configured injection patterns so both controls agree on policy.
    hostile = bool(scan(event.text or "", event.section("injection").get("extra_patterns") or ()))
    was = level(event.state)
    mark(event.state, f"tool:{event.tool_name}", hostile=hostile)
    now = level(event.state)
    if now != was:
        return Decision.flag(f"tainted_{now}", source=event.tool_name, injection_detected=hostile)
    return None


def _urls(value) -> list[str]:
    if isinstance(value, str):
        return _URL.findall(value)
    if isinstance(value, dict):
        return [u for v in value.values() for u in _urls(v)]
    if isinstance(value, (list, tuple)):
        return [u for v in value for u in _urls(v)]
    return []


def _egress_problem(args: dict, cfg: dict) -> str | None:
    allow = [d.lower() for d in cfg.get("egress_allow_domains") or []]
    for url in _urls(args):
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        allowed = any(host == d or host.endswith("." + d) for d in allow)
        if len(parsed.query) > int(cfg.get("max_query_chars", 80)):
            return f"long query string to {host}"
        if allow and not allowed:
            return f"domain {host} is not in egress_allow_domains"
    return None


def on_tool_pre(event, cfg) -> Decision | None:
    lvl = level(event.state)
    if lvl is None:
        return None
    tool = event.tool_name or ""
    sources = ", ".join(_taint(event.state).get("sources", [])[-3:])
    risky = _match(tool, cfg.get("risky_tools", DEFAULT_RISKY))
    if lvl == "hostile" and (cfg.get("strict") and risky or _match(tool, cfg.get("send_tools", DEFAULT_SEND))):
        return Decision.block("tainted_hostile_action_blocked", (
            f"Blocked by guardrails: this session read content with injected instructions ({sources}), so "
            f"'{tool}' is not allowed now. Finish the task without it or ask the user to do it."),
            level=lvl, tool=tool)
    egress = _egress_problem(event.args or {}, cfg)
    if not risky and not egress:
        return None
    if cfg.get("strict") and not egress:
        return Decision.block("tainted_action_blocked", (
            f"Blocked by guardrails: '{tool}' is not allowed after reading untrusted content ({sources})."),
            level=lvl, tool=tool)
    why = egress or "risky action after reading untrusted content"
    return Decision.approve("tainted_action_needs_approval", (
        f"Guardrails: the agent read untrusted content ({sources}) and now wants to run '{tool}' ({why}). "
        "Approve only if you expected this action."), level=lvl, tool=tool, reason=why[:120])


# -- approval outcome tracking (called from the hook bindings) ------------------------------------


def _pending(state) -> dict:
    return state.module(NAME).setdefault("pending", {})


def approval_requested(event, decision, tool_call_id: str) -> None:
    _pending(event.state)[tool_call_id or f"_{event.tool_name}"] = {
        "tool": event.tool_name, "rule": decision.rule, "module": decision.module, "turn": event.turn_id,
        "platform": event.platform,
    }


def _record_outcome(engine, state, info: dict, outcome: str) -> None:
    event = Event(phase="tool_pre", engine=engine, state=state, policy=engine.policy_for(info.get("platform")),
                  session_id=state.session_id, turn_id=info.get("turn", ""), platform=info.get("platform", ""),
                  tool_name=info.get("tool", ""))
    decision = Decision("flag", f"approval_{outcome}", None, {"tool": info.get("tool"), "for_rule": info.get("rule")})
    decision.module = info.get("module") or NAME
    engine.record(event, decision, mode="enforce", enforced=False)


def tool_ran(engine, session_id: str, tool_call_id: str, tool_name: str) -> None:
    state = engine.sessions.peek(session_id)
    if state is None:
        return
    info = _pending(state).pop(tool_call_id or f"_{tool_name}", None)
    if info:
        _record_outcome(engine, state, info, "granted")


def close_turn(engine, session_id: str, turn_id: str) -> None:
    state = engine.sessions.peek(session_id)
    if state is None:
        return
    pending = _pending(state)
    for call_id in [c for c, i in pending.items() if i.get("turn") == turn_id or not turn_id]:
        _record_outcome(engine, state, pending.pop(call_id), "denied")
    cfg = (engine.policy_for(state.platform).get("taint") or {})
    if cfg.get("scope", "turn") == "turn" and not _taint(state).get("self_protection"):
        clear(state)


MODULE = {
    "name": NAME,
    "section": "taint",
    "priority": 11,  # classify untrusted results before secret/injection sanitization
    "default_failure_mode": "closed",
    "default_mode": "enforce",
    "description": "Risky actions after reading untrusted content go through Hermes's human approval",
    "phases": {"input": on_input, "tool_result": on_tool_result, "tool_pre": on_tool_pre},
}
