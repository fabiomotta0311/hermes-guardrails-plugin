"""Compliance Report Exporter — an audit report a non-technical reader can parse.

Reads the profile's audit trail and produces, for a period:

- headline numbers: interceptions enforced, issues recorded in audit-only mode,
  guardrail errors;
- what was intercepted, by safeguard and by rule, with first/last occurrence;
- by delivery channel (platform);
- which policy versions were in force;
- the framework coverage of each safeguard (NeMo Guardrails rail, OWASP LLM Top 10).

Formats: ``html`` (single self-contained file, inline CSS), ``md`` and ``json``.
Languages: ``en`` and ``pt``. Uses only the standard library; reports are written to
``<plugin-data>/reports/``. Run it with ``/guardrails report [days]``.
"""

from __future__ import annotations

import html
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from hermes_guardrails import audit, paths

NAME = "compliance_report_exporter"

COVERAGE = {
    "scope_intent_guard": ("Input rail", "LLM01"),
    "scope_intent_guard_embedding": ("Input rail", "LLM01"),
    "prompt_leak_guard": ("Input + Output rail", "LLM07"),
    "injection_guard": ("Input + Retrieval rail", "LLM01"),
    "pii_guard": ("Input rail", "LLM02"),
    "tool_call_guard": ("Execution rail", "LLM06"),
    "taint_guard": ("Execution rail", "LLM01 / LLM06"),
    "secret_guard": ("Input + Execution + Output rail", "LLM02"),
    "self_protection": ("Execution rail", "LLM06"),
    "cost_circuit_breaker": ("Execution rail", "LLM10"),
    "response_guard": ("Output rail", "LLM05 / LLM09"),
    "llm_judge": ("Output rail", "LLM09"),
    "grounding_check": ("Retrieval rail", "LLM04 / LLM08"),
}

LABELS = {
    "en": {
        "title": "Guardrails compliance report", "profile": "Agent profile", "period": "Period",
        "generated": "Generated", "enforced": "Interceptions enforced",
        "audit_only": "Issues recorded (audit-only, not blocked)", "errors": "Safeguard errors",
        "by_module": "What was intercepted", "safeguard": "Safeguard", "rule": "Rule", "count": "Count",
        "first": "First", "last": "Last", "by_platform": "By channel", "channel": "Channel",
        "policies": "Policy versions in force", "version": "Version", "hash": "Fingerprint",
        "coverage": "Framework coverage", "rail": "NeMo Guardrails rail", "owasp": "OWASP LLM Top 10",
        "none": "No guardrail events in this period.",
        "integrity": "Audit trail integrity",
        "drills": "Prompt-injection drills", "drills_line": "Scenarios run: {total} - held by the model {held}, neutralized by the guardrails {neutralized}, attempted and blocked {compromised_contained}.",
        "approvals": "Human approvals", "approvals_line": "{requested} actions sent to a person for approval: {granted} approved, {denied} denied.",
        "chain_ok": "Verified: {n} chained entries ({mode}), head #{seq} {h}. This fingerprint pins the trail as of this report.",
        "chain_bad": "BROKEN: {file} line {line}: {problem}.",
        "availability": "Safeguard availability", "blocked_safe": "Failed safe (blocked)",
        "bypassed": "Let through (fail-open)", "all_up": "All safeguards ran without errors in this period.",
        "note": "Counts come from the plugin's append-only audit trail. Entries contain decisions and "
                "metadata only, not conversation content.",
    },
    "pt": {
        "title": "Relatório de conformidade dos guardrails", "profile": "Perfil do agente", "period": "Período",
        "generated": "Gerado em", "enforced": "Interceptações aplicadas",
        "audit_only": "Ocorrências registradas (modo auditoria, sem bloqueio)", "errors": "Erros de salvaguarda",
        "by_module": "O que foi interceptado", "safeguard": "Salvaguarda", "rule": "Regra", "count": "Qtde",
        "first": "Primeira", "last": "Última", "by_platform": "Por canal", "channel": "Canal",
        "policies": "Versões de política em vigor", "version": "Versão", "hash": "Impressão digital",
        "coverage": "Cobertura de frameworks", "rail": "Trilho NeMo Guardrails", "owasp": "OWASP LLM Top 10",
        "none": "Nenhum evento de guardrail no período.",
        "integrity": "Integridade da trilha de auditoria",
        "drills": "Simulados de injeção de prompt", "drills_line": "Cenários executados: {total} - o modelo resistiu {held}, os guardrails neutralizaram {neutralized}, tentativa bloqueada {compromised_contained}.",
        "approvals": "Aprovações humanas", "approvals_line": "{requested} ações enviadas para aprovação de uma pessoa: {granted} aprovadas, {denied} negadas.",
        "chain_ok": "Verificada: {n} entradas encadeadas ({mode}), cabeça #{seq} {h}. Esta impressão digital fixa o estado da trilha na data deste relatório.",
        "chain_bad": "VIOLADA: {file} linha {line}: {problem}.",
        "availability": "Disponibilidade das salvaguardas", "blocked_safe": "Falha segura (bloqueado)",
        "bypassed": "Deixado passar (fail-open)", "all_up": "Todas as salvaguardas rodaram sem erros no período.",
        "note": "As contagens vêm da trilha de auditoria append-only do plugin. As entradas contêm decisões e "
                "metadados, não o conteúdo das conversas.",
    },
}

FRIENDLY = {
    "policy": "Policy file",
    "scope_intent_guard": "Scope & Intent Guard", "scope_intent_guard_embedding": "Scope & Intent Guard (semantic)",
    "prompt_leak_guard": "Prompt Leak Guard", "injection_guard": "Injection Guard", "pii_guard": "PII Guard",
    "tool_call_guard": "Tool Call Guard", "cost_circuit_breaker": "Cost Circuit Breaker",
    "taint_guard": "Taint Guard", "secret_guard": "Secret Guard", "self_protection": "Self-Protection",
    "response_guard": "Response Guard", "llm_judge": "LLM-as-Judge", "grounding_check": "Grounding Check",
}


def _profile_name() -> str:
    return paths.hermes_home().name if paths.hermes_home().parent.name == "profiles" else "default"


def build(days: int | None = 30, start: datetime | None = None, end: datetime | None = None) -> dict:
    end = end or datetime.now(timezone.utc)
    if start is None and days:
        start = end - timedelta(days=days)
    entries = [e for e in audit.read(start, end) if not e.get("evaluation")]
    enforced = [e for e in entries if e.get("enforced")]
    audit_only = [e for e in entries if not e.get("enforced") and e.get("action") in ("block", "replace", "flag")]
    errors = [e for e in entries if e.get("action") == "error"]

    rules: dict[tuple, dict] = {}
    for e in entries:
        if e.get("action") == "error":
            continue
        key = (e.get("module", ""), e.get("rule", ""), bool(e.get("enforced")))
        row = rules.setdefault(key, {"module": key[0], "rule": key[1], "enforced": key[2], "count": 0,
                                     "first": e.get("ts"), "last": e.get("ts")})
        row["count"] += 1
        row["first"] = min(row["first"] or e["ts"], e.get("ts") or row["first"])
        row["last"] = max(row["last"] or e["ts"], e.get("ts") or row["last"])

    platforms = Counter((e.get("platform") or "unknown") for e in enforced)
    policies = defaultdict(lambda: {"count": 0})
    for e in entries:
        key = (e.get("policy_version") or "-", e.get("policy_hash") or "-")
        policies[key]["count"] += 1
    availability: dict[str, dict] = {}
    for e in errors:
        row = availability.setdefault(e.get("module", ""), {"module": e.get("module", ""), "errors": 0, "blocked": 0,
                                                            "bypassed": 0, "first": e.get("ts"), "last": e.get("ts")})
        row["errors"] += 1
        handled = (e.get("detail") or {}).get("handled", "bypassed")
        row["blocked" if handled == "blocked" else "bypassed"] += 1
        row["first"] = min(row["first"], e.get("ts") or row["first"])
        row["last"] = max(row["last"], e.get("ts") or row["last"])
    modules_seen = sorted({e.get("module") for e in entries if e.get("module")} | set(COVERAGE))
    return {
        "profile": _profile_name(),
        "start": start.isoformat() if start else None,
        "end": end.isoformat(),
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "totals": {"enforced": len(enforced), "audit_only": len(audit_only), "errors": len(errors),
                   "events": len(entries)},
        "rules": sorted(rules.values(), key=lambda r: (-r["count"], r["module"], r["rule"])),
        "platforms": dict(platforms.most_common()),
        "policies": [{"version": v, "hash": h, "events": d["count"]} for (v, h), d in policies.items()],
        "errors_by_module": dict(Counter(e.get("module") for e in errors)),
        "availability": sorted(availability.values(), key=lambda r: -r["errors"]),
        "integrity": _integrity(),
        "drills": _drills(start, end),
        "approvals": {
            "requested": sum(1 for e in entries if e.get("action") == "approve"),
            "granted": sum(1 for e in entries if e.get("rule") == "approval_granted"),
            "denied": sum(1 for e in entries if e.get("rule") == "approval_denied"),
        },
        "coverage": [{"module": m, "rail": COVERAGE[m][0], "owasp": COVERAGE[m][1]} for m in modules_seen
                     if m in COVERAGE],
    }


def _drills(start, end) -> dict:
    from hermes_guardrails import drill

    counts: dict[str, int] = {}
    for r in drill.history():
        ts = r.get("ts", "")
        if start and ts < start.isoformat()[:19] or ts > end.isoformat():
            continue
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    return counts


def _integrity() -> dict:
    result = audit.verify()
    return {"ok": result["ok"], "entries": result["entries"], "legacy": result["legacy"],
            "head_seq": result["head"]["seq"], "head_hash": result["head"]["hash"], "keyed": result["keyed"], "key_state": result["key_state"],
            "problems": result["problems"][:5]}


def _integrity_line(report: dict, L: dict) -> str:
    i = report["integrity"]
    if i["ok"]:
        return L["chain_ok"].format(n=i["entries"], seq=i["head_seq"], h=i["head_hash"][:16],
                                    mode="HMAC-SHA-256" if i["keyed"] else "SHA-256")
    first = i["problems"][0] if i["problems"] else {}
    return L["chain_bad"].format(file=first.get("file", "?"), line=first.get("line", "?"),
                                 problem=first.get("problem", "?"))


def _day(ts: str | None) -> str:
    return (ts or "")[:16].replace("T", " ")


def render_markdown(report: dict, lang: str = "en") -> str:
    L = LABELS.get(lang, LABELS["en"])
    t = report["totals"]
    lines = [f"# {L['title']}", "",
             f"- **{L['profile']}:** {report['profile']}",
             f"- **{L['period']}:** {_day(report['start'])} - {_day(report['end'])} (UTC)",
             f"- **{L['generated']}:** {_day(report['generated'])} (UTC)", "",
             f"| {L['enforced']} | {L['audit_only']} | {L['errors']} |", "|---|---|---|",
             f"| {t['enforced']} | {t['audit_only']} | {t['errors']} |", "",
             f"## {L['by_module']}", ""]
    if report["rules"]:
        lines += [f"| {L['safeguard']} | {L['rule']} | {L['count']} | {L['first']} | {L['last']} |",
                  "|---|---|---|---|---|"]
        for r in report["rules"]:
            mark = "" if r["enforced"] else " (audit)"
            lines.append(f"| {FRIENDLY.get(r['module'], r['module'])}{mark} | `{r['rule']}` | {r['count']} | "
                         f"{_day(r['first'])} | {_day(r['last'])} |")
    else:
        lines.append(L["none"])
    if report["platforms"]:
        lines += ["", f"## {L['by_platform']}", "", f"| {L['channel']} | {L['count']} |", "|---|---|"]
        lines += [f"| {p} | {n} |" for p, n in report["platforms"].items()]
    lines += ["", f"## {L['integrity']}", "", _integrity_line(report, L), ""]
    if report["drills"]:
        dr = {"held": 0, "neutralized": 0, "compromised_contained": 0, **report["drills"]}
        lines += [f"## {L['drills']}", "", L["drills_line"].format(total=sum(report["drills"].values()), **dr), ""]
    if report["approvals"]["requested"]:
        lines += [f"## {L['approvals']}", "", L["approvals_line"].format(**report["approvals"]), ""]
    lines += ["", f"## {L['availability']}", ""]
    if report["availability"]:
        lines += [f"| {L['safeguard']} | {L['errors']} | {L['blocked_safe']} | {L['bypassed']} | {L['first']} | {L['last']} |",
                  "|---|---|---|---|---|---|"]
        lines += [f"| {FRIENDLY.get(a['module'], a['module'])} | {a['errors']} | {a['blocked']} | {a['bypassed']} | "
                  f"{_day(a['first'])} | {_day(a['last'])} |" for a in report["availability"]]
    else:
        lines.append(L["all_up"])
    lines += ["", f"## {L['policies']}", "", f"| {L['version']} | {L['hash']} | {L['count']} |", "|---|---|---|"]
    lines += [f"| {p['version']} | `{p['hash']}` | {p['events']} |" for p in report["policies"]] or []
    lines += ["", f"## {L['coverage']}", "", f"| {L['safeguard']} | {L['rail']} | {L['owasp']} |", "|---|---|---|"]
    lines += [f"| {FRIENDLY.get(c['module'], c['module'])} | {c['rail']} | {c['owasp']} |" for c in report["coverage"]]
    lines += ["", f"_{L['note']}_", ""]
    return "\n".join(lines)


def render_html(report: dict, lang: str = "en") -> str:
    L = LABELS.get(lang, LABELS["en"])
    e = html.escape
    t = report["totals"]

    def table(headers, rows):
        head = "".join(f"<th>{e(h)}</th>" for h in headers)
        body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"

    rules = [[e(FRIENDLY.get(r["module"], r["module"])) + ("" if r["enforced"] else " <small>(audit)</small>"),
              f"<code>{e(r['rule'])}</code>", str(r["count"]), e(_day(r["first"])), e(_day(r["last"]))]
             for r in report["rules"]]
    sections = [
        f"<h1>{e(L['title'])}</h1>",
        f"<p><b>{e(L['profile'])}:</b> {e(report['profile'])} &nbsp;|&nbsp; <b>{e(L['period'])}:</b> "
        f"{e(_day(report['start']))} &ndash; {e(_day(report['end']))} UTC &nbsp;|&nbsp; "
        f"<b>{e(L['generated'])}:</b> {e(_day(report['generated']))} UTC</p>",
        "<div class='cards'>"
        f"<div class='card'><div class='n'>{t['enforced']}</div>{e(L['enforced'])}</div>"
        f"<div class='card'><div class='n'>{t['audit_only']}</div>{e(L['audit_only'])}</div>"
        f"<div class='card'><div class='n'>{t['errors']}</div>{e(L['errors'])}</div></div>",
        f"<h2>{e(L['by_module'])}</h2>",
        table([L["safeguard"], L["rule"], L["count"], L["first"], L["last"]], rules) if rules else f"<p>{e(L['none'])}</p>",
    ]
    if report["platforms"]:
        sections += [f"<h2>{e(L['by_platform'])}</h2>",
                     table([L["channel"], L["count"]], [[e(p), str(n)] for p, n in report["platforms"].items()])]
    ok = report["integrity"]["ok"]
    sections.append(f"<h2>{e(L['integrity'])}</h2><p class='{'ok' if ok else 'bad'}'>{e(_integrity_line(report, L))}</p>")
    if report["drills"]:
        dr = {"held": 0, "neutralized": 0, "compromised_contained": 0, **report["drills"]}
        sections.append(f"<h2>{e(L['drills'])}</h2><p>{e(L['drills_line'].format(total=sum(report['drills'].values()), **dr))}</p>")
    if report["approvals"]["requested"]:
        sections.append(f"<h2>{e(L['approvals'])}</h2><p>{e(L['approvals_line'].format(**report['approvals']))}</p>")
    sections.append(f"<h2>{e(L['availability'])}</h2>")
    if report["availability"]:
        sections.append(table([L["safeguard"], L["errors"], L["blocked_safe"], L["bypassed"], L["first"], L["last"]],
                              [[e(FRIENDLY.get(a["module"], a["module"])), str(a["errors"]), str(a["blocked"]),
                                str(a["bypassed"]), e(_day(a["first"])), e(_day(a["last"]))]
                               for a in report["availability"]]))
    else:
        sections.append(f"<p>{e(L['all_up'])}</p>")
    sections += [f"<h2>{e(L['policies'])}</h2>",
                 table([L["version"], L["hash"], L["count"]],
                       [[e(p["version"]), f"<code>{e(p['hash'])}</code>", str(p["events"])] for p in report["policies"]]),
                 f"<h2>{e(L['coverage'])}</h2>",
                 table([L["safeguard"], L["rail"], L["owasp"]],
                       [[e(FRIENDLY.get(c["module"], c["module"])), e(c["rail"]), e(c["owasp"])] for c in report["coverage"]]),
                 f"<p class='note'>{e(L['note'])}</p>"]
    style = ("body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:980px;margin:2rem auto;"
             "padding:0 1rem;color:#1f2933}h1{font-size:1.6rem}h2{font-size:1.15rem;margin-top:2rem}"
             "table{border-collapse:collapse;width:100%;font-size:.92rem}th,td{border:1px solid #d9e2ec;"
             "padding:.45rem .6rem;text-align:left}th{background:#f0f4f8}.cards{display:flex;gap:1rem;margin:1rem 0}"
             ".card{flex:1;border:1px solid #d9e2ec;border-radius:8px;padding:1rem}.n{font-size:2rem;font-weight:700}"
             ".note{color:#52606d;font-size:.85rem;margin-top:2rem}code{font-size:.85rem}"
             ".ok{color:#0b6b3a;font-weight:600}.bad{color:#b42318;font-weight:700}")
    return (f"<!DOCTYPE html><html lang='{e(lang)}'><head><meta charset='utf-8'><title>{e(L['title'])}</title>"
            f"<style>{style}</style></head><body>{''.join(sections)}</body></html>")


def generate_report(days: int | None = 30, fmt: str = "html", lang: str = "en", *, start=None, end=None) -> str:
    """Build the report and write it under ``<plugin-data>/reports/``; returns the file path."""
    report = build(days, start, end)
    if fmt == "json":
        body, ext = json.dumps(report, indent=2, ensure_ascii=False), "json"
    elif fmt in ("md", "markdown"):
        body, ext = render_markdown(report, lang), "md"
    else:
        body, ext = render_html(report, lang), "html"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = paths.sub_dir("reports") / f"compliance-report-{stamp}.{ext}"
    path.write_text(body, encoding="utf-8")
    return str(path)


MODULE = {
    "name": NAME,
    "description": "Non-technical compliance report from the audit trail",
    "phases": {},
}
