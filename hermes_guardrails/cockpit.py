"""Data behind the cockpit UIs (Hermes Desktop pane, web dashboard tab, status chip).

Every function returns JSON-ready metadata — decisions, counts, health, spend,
test results — never message, answer or tool content. The HTTP routes in
``dashboard/plugin_api.py`` are thin wrappers around these.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from hermes_guardrails import audit


def _engine():
    from hermes_guardrails import get_engine

    return get_engine()


def status(platform: str | None = None) -> dict:
    engine = _engine()
    raw = engine.policies.raw()
    effective = engine.policy_for(platform)
    meta = effective.get("_meta") or {}
    end = datetime.now(timezone.utc)
    today = [e for e in audit.read(end - timedelta(days=1), end) if not e.get("evaluation")]
    persisted: dict[str, dict] = {}
    for e in today:
        slot = persisted.setdefault(e.get("module", ""), {"enforced": 0, "recorded": 0, "errors": 0})
        if e.get("action") == "error":
            slot["errors"] += 1
        elif e.get("enforced"):
            slot["enforced"] += 1
        else:
            slot["recorded"] += 1
    modules = []
    for spec in engine.modules:
        if not spec.phases or spec.internal:
            continue
        mode = engine.mode_of(spec, effective)
        h = engine.health.get(spec.name, {})
        modules.append({
            "name": spec.name, "description": spec.description, "mode": mode,
            "failure_mode": engine.failure_mode_of(spec, effective) if mode != "off" else None,
            "phases": sorted(spec.phases), "runs": int(h.get("ok") or 0),
            # last 24 h from the audit trail (shared by every process: gateway, CLI, cron)
            "enforced": persisted.get(spec.name, {}).get("enforced", 0),
            "recorded": persisted.get(spec.name, {}).get("recorded", 0),
            "errors": max(int(h.get("errors") or 0), persisted.get(spec.name, {}).get("errors", 0)),
            "last_error": h.get("last_error"),
        })
    return {
        "policy": {"version": meta.get("policy_version"), "hash": meta.get("policy_hash"),
                   "preset": raw.get("preset") if isinstance(raw, dict) else None,
                   "source": engine.policies.source, "error": engine.policies.error,
                   "notice": engine.policies.notice, "layers": meta.get("layers", []),
                   "platforms": sorted((raw.get("platforms") or {}).keys()) if isinstance(raw, dict) else []},
        "modules": modules,
        "healthy": not engine.policies.error and not any(m["errors"] for m in modules),
    }


def summary(days: float = 1) -> dict:
    from hermes_guardrails.modules import compliance_report_exporter as rep

    end = datetime.now(timezone.utc)
    report = rep.build(None, start=end - timedelta(days=days), end=end)
    return {k: report[k] for k in ("start", "end", "totals", "rules", "platforms", "availability", "approvals",
                                    "drills", "integrity", "policies")}


def events(limit: int = 50) -> list[dict]:
    end = datetime.now(timezone.utc)
    entries = [e for e in audit.read(end - timedelta(days=7), end) if not e.get("evaluation")]
    keep = ("ts", "seq", "module", "phase", "rule", "action", "enforced", "mode", "platform", "tool_name",
            "session_id", "policy_version")
    return [{k: e.get(k) for k in keep} for e in entries[-limit:]][::-1]


def cost() -> dict:
    from hermes_guardrails.modules import cost_circuit_breaker as cb

    engine = _engine()
    cfg = engine.policy_for(None).get("cost") or {}
    state = engine.sessions.get("_cockpit")
    scopes = {s: cb.read_totals(s) for s in ("day", "month", "day_fleet")}
    ceilings = [{"scope": s, "unit": u, "spent": spent, "ceiling": c, "fraction": round(f, 4)}
                for s, u, spent, c, f in cb.usage_fractions(state, cfg) if s != "session"]
    return {"totals": scopes, "ceilings": ceilings, "warn_at": cfg.get("warn_at", 0.8)}


def selftest() -> dict:
    from hermes_guardrails.modules import adversarial_self_test as st

    report = st.latest_report("profile-policy")
    if not report:
        return {"available": False}
    return {"available": True, **{k: report.get(k) for k in ("generated_at", "policy_version", "threshold",
                                                              "categories", "detection_rate", "false_positive_rate",
                                                              "below_threshold", "false_positive_alert", "drift")}}


def run_selftest() -> dict:
    from hermes_guardrails.modules import adversarial_self_test as st

    st.run_self_test()
    return selftest()


def chain() -> dict:
    r = audit.verify()
    return {"ok": r["ok"], "entries": r["entries"], "legacy": r["legacy"], "head": r["head"], "keyed": r["keyed"], "key_state": r["key_state"],
            "problems": r["problems"][:10]}


def chip() -> dict:
    """What the status-bar chip shows: today's enforced interceptions and an alarm flag."""
    s = status()
    today = summary(1)
    return {"enforced_today": today["totals"]["enforced"], "errors_today": today["totals"]["errors"],
            "alarm": (not s["healthy"]) or (not today["integrity"]["ok"]) or bool(today["totals"]["errors"]),
            "policy_version": s["policy"]["version"], "policy_error": s["policy"]["error"]}


def report(days: int = 30, fmt: str = "html", lang: str = "en") -> dict:
    from hermes_guardrails.modules import compliance_report_exporter as rep

    return {"path": rep.generate_report(days=days, fmt=fmt, lang=lang)}
