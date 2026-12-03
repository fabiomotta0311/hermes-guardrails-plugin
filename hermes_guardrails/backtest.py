"""Policy backtesting: what a policy would have done to this profile's real traffic.

Replays the profile's recent history — user messages, the tool calls the model
made (with their arguments), tool results and final answers — through two
policies, in memory and without side effects: the **candidate** (a new file, or
the current ``policy.yaml``) and the **baseline** (the policy currently in force,
or none). Nothing is executed, written to the Hermes history, audited or sent
anywhere; model-based checks (judge, LLM scope classifier) and cost ceilings are
not replayed (they need live calls or real usage) and are listed as skipped.

The result says, per module and rule, per channel and for scheduled (cron)
sessions, what the candidate **would block that the baseline does not** — the
breakage to review before switching to enforce — and what it **would stop
blocking**. It carries session ids, rule names and tool names only, never
message content.

History is read through Hermes's public storage interface
(``persistence_assembly.open_persistence_reader``).
"""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from hermes_guardrails import paths, policy as policy_mod

SKIPPED_MODULES = ("llm_judge", "cost_circuit_breaker")


# -- history --------------------------------------------------------------------------------------


def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(p.get("text", "") for p in content if isinstance(p, dict) and isinstance(p.get("text"), str))
    return ""


def session_events(messages: list[dict]) -> list[dict]:
    """Turn an OpenAI-shaped conversation into replayable phase events, in order."""
    events: list[dict] = []
    tool_names: dict[str, str] = {}
    turn = 0
    for i, msg in enumerate(messages):
        role = msg.get("role")
        if role == "user":
            turn += 1
            events.append({"phase": "input", "turn": turn, "text": _text(msg.get("content"))})
        elif role == "assistant":
            calls = msg.get("tool_calls") or []
            for call in calls:
                fn = call.get("function") or {}
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except ValueError:
                    args = {"_raw": fn.get("arguments")}
                tool_names[call.get("id", "")] = fn.get("name", "")
                events.append({"phase": "tool_pre", "turn": turn, "tool": fn.get("name", ""),
                               "args": args if isinstance(args, dict) else {"_raw": args}})
            nxt = messages[i + 1] if i + 1 < len(messages) else None
            if not calls and _text(msg.get("content")) and (nxt is None or nxt.get("role") == "user"):
                events.append({"phase": "output", "turn": turn, "text": _text(msg.get("content"))})
        elif role == "tool":
            events.append({"phase": "tool_result", "turn": turn, "tool": tool_names.get(msg.get("tool_call_id", ""), ""),
                           "text": _text(msg.get("content"))})
    return events


def load_history(days: int = 7, max_sessions: int = 500) -> list[dict]:
    """``[{"session_id", "platform", "sender_id", "events": [...]}]`` for the last ``days`` days."""
    from persistence.conversation.sessions import SessionQuery, SessionWindow
    from persistence_assembly import open_persistence_reader

    since = time.time() - days * 86400
    sessions = []
    with open_persistence_reader(paths.hermes_home()) as store:
        rows = store.sessions.list_sessions(SessionQuery(include_children=True, include_subagents=True),
                                            SessionWindow(limit=max_sessions))
        for row in rows:
            record = row.session
            if record.started_at < since:
                continue
            messages = [m.as_openai_message() for m in store.messages.read_conversation(record.session_id)]
            sessions.append({"session_id": record.session_id, "platform": record.source or "",
                             "sender_id": record.user_id or "", "parent": record.parent_session_id or "",
                             "events": session_events(messages)})
    return sessions


# -- replay ---------------------------------------------------------------------------------------


def _replay_engine(policy: dict | None):
    from hermes_guardrails.engine import Engine
    from hermes_guardrails.modules import load_modules

    data = dict(policy or {})
    modules = dict(data.get("modules") or {})
    for name in SKIPPED_MODULES:
        modules[name] = {**modules.get(name, {}), "mode": "off"}
    data["modules"] = modules
    engine = Engine(load_modules(), policy_store=policy_mod.StaticPolicyStore(data))
    engine.silent = True
    return engine


def _effects(engine, session: dict, label: str) -> list[dict]:
    effects = []
    sid = f"_backtest-{label}-{session['session_id']}"
    for index, ev in enumerate(session["events"]):
        event = engine.new_event(ev["phase"], session_id=sid, platform=session.get("platform") or None,
                                 turn_id=f"t{ev['turn']}", text=ev.get("text", ""), tool_name=ev.get("tool", ""),
                                 args=ev.get("args") or {}, sender_id=session.get("sender_id", ""),
                                 parent_session_id=session.get("parent", ""), extra={"evaluation": True})
        outcome = engine.run(event)
        for d in outcome.decisions:
            if d.action not in ("block", "replace", "approve") or d.quiet:
                continue
            spec = engine.module(d.module)
            if spec is not None and engine.mode_of(spec, event.policy) != "enforce":
                continue  # audit-mode findings change nothing
            effects.append({"index": index, "phase": ev["phase"], "tool": ev.get("tool") or None,
                            "module": d.module, "rule": d.rule, "action": d.action})
    engine.sessions.drop(sid)
    return effects


def run(candidate: dict, baseline: dict | None, sessions: list[dict]) -> dict:
    cand_engine, base_engine = _replay_engine(candidate), _replay_engine(baseline)
    new, gone = [], []
    per_rule_c, per_rule_b = Counter(), Counter()
    by_platform = Counter()
    cron_sessions = set()
    events = 0
    for session in sessions:
        events += len(session["events"])
        c = {(e["index"], e["module"], e["rule"]): e for e in _effects(cand_engine, session, "c")}
        b = {(e["index"], e["module"], e["rule"]): e for e in _effects(base_engine, session, "b")}
        per_rule_c.update(f"{e['module']}:{e['rule']}" for e in c.values())
        per_rule_b.update(f"{e['module']}:{e['rule']}" for e in b.values())
        c_idx, b_idx = {k[0] for k in c}, {k[0] for k in b}
        for key, e in c.items():
            if key[0] not in b_idx:
                new.append({"session_id": session["session_id"], "platform": session.get("platform"), **e})
                by_platform[session.get("platform") or "unknown"] += 1
                if session.get("platform") == "cron":
                    cron_sessions.add(session["session_id"])
        for key, e in b.items():
            if key[0] not in c_idx:
                gone.append({"session_id": session["session_id"], "platform": session.get("platform"), **e})
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sessions": len(sessions), "events": events,
        "would_newly_affect": len(new), "would_stop_affecting": len(gone),
        "new_by_rule": dict(Counter(f"{e['module']}:{e['rule']}" for e in new).most_common()),
        "new_by_platform": dict(by_platform.most_common()),
        "cron_sessions_affected": sorted(cron_sessions),
        "candidate_by_rule": dict(per_rule_c.most_common()),
        "baseline_by_rule": dict(per_rule_b.most_common()),
        "newly_affected": new[:200], "no_longer_affected": gone[:200],
        "skipped_modules": list(SKIPPED_MODULES),
    }


def backtest(days: int = 7, candidate_path: str | None = None, *, sessions: list[dict] | None = None,
             save: bool = True) -> dict:
    """Candidate = ``candidate_path`` (or the current policy file); baseline = the policy in force."""
    store = policy_mod.PolicyStore()
    current = store.raw()
    if candidate_path:
        candidate = policy_mod.combine({}, policy_mod.parse(Path(candidate_path).expanduser().read_text(encoding="utf-8"),
                                                            candidate_path))
        baseline = current
    else:
        candidate, baseline = current, {}
    sessions = load_history(days) if sessions is None else sessions
    result = run(candidate, baseline, sessions)
    result.update(days=days, candidate=candidate_path or str(store.policy_file()),
                  baseline="policy in force" if candidate_path else "no policy")
    if save:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out = paths.sub_dir("backtests") / f"backtest-{stamp}.json"
        out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        result["_path"] = str(out)
    return result


def format_result(r: dict) -> str:
    lines = [f"Backtest of {r.get('candidate')} against {r.get('baseline')} - last {r.get('days')} day(s)",
             f"  {r['sessions']} sessions, {r['events']} events replayed (no side effects; "
             f"not replayed: {', '.join(r['skipped_modules'])})",
             f"  would newly block/replace/ask: {r['would_newly_affect']}   would stop: {r['would_stop_affecting']}"]
    if r["new_by_rule"]:
        lines.append("  new effects by rule:")
        lines += [f"    {rule:<55} {n}" for rule, n in list(r["new_by_rule"].items())[:12]]
    if r["new_by_platform"]:
        lines.append("  by channel: " + ", ".join(f"{p} {n}" for p, n in r["new_by_platform"].items()))
    if r["cron_sessions_affected"]:
        lines.append(f"  !! scheduled (cron) sessions affected: {len(r['cron_sessions_affected'])} - "
                     "a job could break: " + ", ".join(r["cron_sessions_affected"][:5]))
    sample = r["newly_affected"][:8]
    if sample:
        lines.append("  examples to review (session, phase, tool, rule):")
        lines += [f"    {e['session_id']}  {e['phase']:<11} {e.get('tool') or '-':<16} {e['module']}:{e['rule']}"
                  for e in sample]
    if r.get("_path"):
        lines.append(f"  Full result: {r['_path']}")
    return "\n".join(lines)
