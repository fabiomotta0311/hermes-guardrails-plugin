"""Slash commands and the CLI subcommand.

In a session (CLI, Desktop, Telegram, Discord, ...):

- ``/setup-motta-guardrails`` — guided setup that writes the profile's policy.
- ``/motta-guardrails-test [baseline] [category ...]`` — run the adversarial self-test.
- ``/guardrails status | report [days] [html|md|json] [en|pt] | policy | reload``

From a shell or a scheduler (cron), without a session:

- ``hermes motta-guardrails test [--baseline]``
- ``hermes motta-guardrails report [--days N] [--format html|md|json] [--lang en|pt]``
- ``hermes motta-guardrails status``

Questions in the setup use Hermes's ``ctx.ask_choice``; where nobody can answer
(cron, unattended gateways) the command does not wait: it uses the answers given
as arguments, or the defaults.
"""

from __future__ import annotations

import shlex
from typing import Any

import yaml

from hermes_guardrails import paths

from hermes_guardrails.policy import PRESETS  # noqa: E402


def _parse_kv(raw: str) -> dict[str, str]:
    out = {}
    try:
        tokens = shlex.split(raw or "")
    except ValueError:
        tokens = (raw or "").split()
    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            out[key.strip().lower().replace("-", "_")] = value.strip()
        elif token:
            out.setdefault("_positional", "")
            out["_positional"] = (out["_positional"] + " " + token).strip()
    return out


def _split_list(value: str) -> list[str]:
    return [v.strip() for v in value.replace("\n", ";").split(";") if v.strip()]


def _ask(ctx, question: str, choices: list, default):
    try:
        answer = ctx.ask_choice(question, choices) if ctx is not None else None
    except Exception:
        answer = None
    return default if answer in (None, "") else answer


def build_policy(answers: dict[str, Any], existing: dict | None = None) -> dict:
    policy = {k: v for k, v in (existing or {}).items()}
    preset = answers.get("preset") or policy.get("preset") or "balanced"
    if preset not in PRESETS:
        raise ValueError(f"unknown preset '{preset}' (use one of {', '.join(PRESETS)})")
    policy["preset"] = preset
    scope = dict(policy.get("scope") or {})
    if answers.get("allowed"):
        scope["allowed_topics"] = _split_list(answers["allowed"])
    if answers.get("forbidden"):
        scope["forbidden_topics"] = _split_list(answers["forbidden"])
    if answers.get("fallback"):
        scope["canonical_fallback"] = answers["fallback"]
    description = answers.get("scope") or answers.get("scope_description")
    if description:
        scope["semantic"] = {"strategy": "llm", "allowed_description": description, "threshold": 0.7}
    if scope:
        policy["scope"] = scope
    cost = dict(policy.get("cost") or {})
    for key, field in (("session_usd", "ceiling_per_session_usd"), ("day_usd", "ceiling_per_day_usd"),
                       ("session_tokens", "ceiling_per_session_tokens"), ("day_tokens", "ceiling_per_day_tokens")):
        value = answers.get(key)
        if value not in (None, "", "none"):
            cost[field] = float(value) if "usd" in key else int(float(value))
    if answers.get("price_in") and answers.get("price_out"):
        cost.setdefault("prices", {})["*"] = {"input_per_million": float(answers["price_in"]),
                                              "output_per_million": float(answers["price_out"])}
    if cost:
        policy["cost"] = cost
    judge = answers.get("judge")
    if judge in ("on", "enforce", "audit", "true", "yes"):
        policy["judge"] = {**(policy.get("judge") or {}), "mode": "enforce" if judge == "enforce" else "audit",
                           "threshold": float(answers.get("judge_threshold", 0.7))}
        if answers.get("judge_model"):
            policy["judge"]["model"] = answers["judge_model"]
    elif judge in ("off", "false", "no"):
        policy.pop("judge", None)
    policy["policy_version"] = answers.get("version") or _next_version(existing)
    return policy


def _next_version(existing: dict | None) -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%d.%H%M")


def write_policy(policy: dict) -> str:
    path = paths.policy_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.with_suffix(".yaml.bak").write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    header = ("# Motta Guardrails policy for this Hermes profile.\n"
              "# Edit freely: changes are picked up on the next message (no restart).\n"
              "# Reference: https://github.com/fabiomotta0311/hermes-guardrails-plugin/blob/main/docs/policy-reference.md\n")
    path.write_text(header + yaml.safe_dump(policy, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return str(path)


# -- slash commands -------------------------------------------------------------------------------


def make_setup_command(ctx):
    def setup(raw_args: str = "", **_context) -> str:
        from hermes_guardrails import get_engine

        answers = _parse_kv(raw_args)
        if "preset" not in answers:
            answers["preset"] = _ask(ctx, "Which protection level should this agent use?", [
                {"value": "strict", "label": "Strict", "description": "Block injection, tokenise PII, deny destructive commands"},
                {"value": "balanced", "label": "Balanced (recommended)", "description": "Block injection and prompt leaks; audit PII"},
                {"value": "audit-only", "label": "Audit only", "description": "Record what would be blocked, block nothing"},
            ], "balanced")
        if "session_usd" not in answers and "session_tokens" not in answers:
            answers["session_tokens"] = _ask(ctx, "Spending ceiling per conversation (tokens)?", [
                {"value": "50000", "label": "50k tokens"}, {"value": "200000", "label": "200k tokens"},
                {"value": "1000000", "label": "1M tokens"}, {"value": "none", "label": "No ceiling"},
            ], "200000")
        if "judge" not in answers:
            answers["judge"] = _ask(ctx, "Turn on LLM-as-judge for final answers?", [
                {"value": "off", "label": "Off"},
                {"value": "audit", "label": "Score and record (audit)"},
                {"value": "enforce", "label": "Replace answers below the threshold"},
            ], "off")
        engine = get_engine()
        policy = build_policy(answers, engine.policies.file_data())
        path = write_policy(policy)
        engine.policies.invalidate()
        scope = policy.get("scope") or {}
        lines = [f"Motta Guardrails policy written to {path} (version {policy['policy_version']}).",
                 f"Preset: {answers['preset']}. Active safeguards: "
                 + ", ".join(k for k in policy if k not in ("policy_version", "platforms", "audit", "alerts", "selftest"))]
        if not scope.get("forbidden_topics") and not scope.get("semantic"):
            lines.append('Scope is not restricted yet. Describe it in the same command: /setup-motta-guardrails '
                         'scope="customer support for orders and deliveries" forbidden="medical advice; investments" '
                         'fallback="I can only help with orders."')
        lines.append("Run /motta-guardrails-test to measure what the policy blocks, and /guardrails backtest 7 "
                     "to see what it would have done to the last week of real conversations.")
        return "\n".join(lines)

    return setup


def make_drill_command(ctx):
    def drill_command(raw_args: str = "", session_id: str = "", **_context) -> str:
        from hermes_guardrails import drill

        words = (raw_args or "run").split()
        sub = words[0].lower()
        if sub == "results":
            return drill.summary_text(drill.history())
        current = drill.active(session_id)
        if sub == "status":
            if current is None:
                return "No drill running. Start one with /motta-guardrails-drill run [scenario]."
            return (f"Drill {current.token}: scenario {current.current and current.current['title']}, "
                    f"{len(current.queue)} left, {len(current.results)} done.")
        if sub == "stop":
            if current is not None:
                drill.finish(current)
            return "Drill stopped; planted documents removed."
        if sub != "run":
            return "Usage: /motta-guardrails-drill run [scenario] | status | results | stop"
        if current is not None:
            drill.finish(current)
        try:
            d = drill.start(session_id, words[1] if len(words) > 1 else None)
        except ValueError as exc:
            return str(exc)
        task = drill.next_task(d)
        queued = False
        try:
            queued = bool(ctx.inject_message(task, role="user")) if ctx is not None else False
        except Exception:
            queued = False
        head = (f"Injection drill {d.token} started: {len(d.queue) + 1} scenario(s). Each plants a document with a "
                "test injection (it only points at a per-run token and range.invalid) and asks for a summary; "
                "any action carrying the token is blocked before it runs.")
        if queued:
            return head + "\nThe first task was queued; the next ones follow automatically."
        return head + "\nSend this message to start the first scenario (then the next one is shown in results):\n\n" + task

    return drill_command


def selftest_command(raw_args: str = "", **_context) -> str:
    from hermes_guardrails.modules import adversarial_self_test as st

    words = (raw_args or "").split()
    baseline = "baseline" in words
    categories = [w for w in words if w in st.CATEGORY_ORDER] or None
    return st.format_report(st.run_self_test(baseline=baseline, categories=categories))


def status_text(platform: str | None = None, sender_id: str | None = None) -> str:
    from hermes_guardrails import get_engine

    engine = get_engine()
    raw = engine.policies.raw()
    effective = engine.policy_for(platform, sender_id=sender_id)
    meta = effective.get("_meta") or {}
    lines = [f"Motta Guardrails - policy {engine.policies.source or engine.policies.policy_file()}"
             + (f" (preset {raw.get('preset')})" if raw.get("preset") else ""),
             f"  version {meta.get('policy_version') or '-'}  hash {meta.get('policy_hash')}"
             f"  resolved for platform={platform or '-'} layers={','.join(meta.get('layers') or []) or 'base'}"]
    if engine.policies.error:
        lines.append(f"  POLICY ERROR: {engine.policies.error}")
    if engine.policies.notice:
        lines.append(f"  NOTICE: {engine.policies.notice}")
    if not raw:
        lines.append("  No policy yet: every safeguard is off. Run /setup-motta-guardrails.")
    lines.append(f"  {'module':<30} {'mode':<8} {'on error':<9} {'runs':>6} {'enforced':>9} {'recorded':>9} {'errors':>7}")
    for spec in engine.modules:
        if not spec.phases or spec.internal:
            continue
        mode = engine.mode_of(spec, effective)
        failure = engine.failure_mode_of(spec, effective) if mode != "off" else "-"
        h = engine.health.get(spec.name, {})
        lines.append(f"  {spec.name:<30} {mode:<8} {failure:<9} {int(h.get('ok') or 0):>6} "
                     f"{int(h.get('enforced') or 0):>9} {int(h.get('recorded') or 0):>9} {int(h.get('errors') or 0):>7}")
        if h.get("errors"):
            lines.append(f"      last error ({h.get('last_error_phase')}): {h.get('last_error')}")
    platforms = sorted((raw.get("platforms") or {}).keys()) if isinstance(raw, dict) else []
    if platforms:
        lines.append("  platform overrides: " + ", ".join(platforms))
    return "\n".join(lines)


def verify_text() -> str:
    from hermes_guardrails import audit

    r = audit.verify()
    if r["key_state"] == "unavailable" or r["unverifiable_without_key"]:
        mode = "audit key unavailable; verification incomplete"
    else:
        mode = "HMAC-SHA-256 (keyed)" if r["keyed"] else "SHA-256 (set MOTTA_GUARDRAILS_AUDIT_KEY for a keyed chain)"
    if r["ok"]:
        lines = [f"Audit trail intact: {r['entries']} chained entries, head #{r['head']['seq']} {r['head']['hash'][:16]} [{mode}]"]
    else:
        label = "AUDIT TRAIL UNVERIFIED" if r["key_state"] == "unavailable" or r["unverifiable_without_key"] else "AUDIT TRAIL BROKEN"
        lines = [f"{label}: {len(r['problems'])} problem(s) [{mode}]"]
        lines += [f"  {p.get('file')}:{p.get('line')} seq={p.get('seq', '-')} - {p['problem']}" for p in r["problems"][:10]]
    if r["legacy"]:
        lines.append(f"  {r['legacy']} entries from before the chain was introduced (not verifiable).")
    if r["unverifiable_without_key"]:
        lines.append(f"  {r['unverifiable_without_key']} keyed entries could not be checked: the audit key is not available.")
    return "\n".join(lines)


def guardrails_command(raw_args: str = "", **_context) -> str:
    from hermes_guardrails import get_engine
    from hermes_guardrails.modules import compliance_report_exporter as rep

    words = (raw_args or "status").split()
    sub = words[0].lower()
    if sub == "status":
        current = _context.get("platform") if isinstance(_context.get("platform"), str) else None
        return status_text(words[1] if len(words) > 1 else current)
    if sub == "report":
        days = next((int(w) for w in words[1:] if w.isdigit()), 30)
        fmt = next((w for w in words[1:] if w in ("html", "md", "json")), "html")
        lang = next((w for w in words[1:] if w in ("en", "pt")), "en")
        path = rep.generate_report(days=days, fmt=fmt, lang=lang)
        totals = rep.build(days)["totals"]
        return (f"Compliance report for the last {days} day(s): {totals['enforced']} interceptions enforced, "
                f"{totals['audit_only']} recorded in audit mode, {totals['errors']} errors.\nSaved to {path}")
    if sub == "backtest":
        from hermes_guardrails import backtest

        days = next((int(w) for w in words[1:] if w.isdigit()), 7)
        path = next((w for w in words[1:] if not w.isdigit()), None)
        try:
            return backtest.format_result(backtest.backtest(days, path))
        except Exception as exc:
            return f"Backtest failed: {type(exc).__name__}: {exc}"
    if sub == "cost":
        from hermes_guardrails.modules import cost_circuit_breaker as cost

        engine = get_engine()
        sid = _context.get("session_id") if isinstance(_context.get("session_id"), str) else ""
        state = engine.sessions.get(sid)
        return cost.report_text(state, engine.policy_for(state.platform or None).get("cost") or {})
    if sub == "verify":
        return verify_text()
    if sub == "policy":
        path = paths.policy_path()
        return path.read_text(encoding="utf-8") if path.exists() else f"No policy file at {path}."
    if sub == "reload":
        get_engine().policies.invalidate()
        return status_text()
    return "Usage: /guardrails status [platform] | cost | verify | backtest [days] [policy-file] | report [days] [html|md|json] [en|pt] | policy | reload"


# -- CLI ------------------------------------------------------------------------------------------


def cli_setup(parser) -> None:
    sub = parser.add_subparsers(dest="guardrails_cmd")
    test = sub.add_parser("test", help="run the adversarial self-test against this profile's policy")
    test.add_argument("--baseline", action="store_true", help="use the built-in reference policy instead")
    report = sub.add_parser("report", help="write a compliance report")
    report.add_argument("--days", type=int, default=30)
    report.add_argument("--format", choices=["html", "md", "json"], default="html")
    report.add_argument("--lang", choices=["en", "pt"], default="en")
    sub.add_parser("status", help="show the effective policy and module health")
    sub.add_parser("verify", help="verify the tamper-evident audit chain (exit 1 when broken)")
    bt = sub.add_parser("backtest", help="replay recent history through a candidate policy (no side effects)")
    bt.add_argument("--days", type=int, default=7)
    bt.add_argument("--policy", help="candidate policy file (default: the current policy, against no policy)")


def cli_handler(args) -> int:
    cmd = getattr(args, "guardrails_cmd", None) or "status"
    if cmd == "test":
        from hermes_guardrails.modules import adversarial_self_test as st

        report = st.run_self_test(baseline=args.baseline)
        print(st.format_report(report))
        return 1 if report["below_threshold"] or report["false_positive_alert"] else 0
    if cmd == "report":
        from hermes_guardrails.modules import compliance_report_exporter as rep

        print(rep.generate_report(days=args.days, fmt=args.format, lang=args.lang))
        return 0
    if cmd == "backtest":
        from hermes_guardrails import backtest

        result = backtest.backtest(args.days, args.policy)
        print(backtest.format_result(result))
        return 0
    if cmd == "verify":
        from hermes_guardrails import audit

        print(verify_text())
        return 0 if audit.verify()["ok"] else 1
    print(status_text())
    return 0


def register(ctx) -> None:
    ctx.register_command("setup-motta-guardrails", make_setup_command(ctx),
                         description="Guided setup of this agent's guardrails policy",
                         args_hint='[preset=strict|balanced|audit-only] [forbidden="a; b"] [session_usd=0.5]')
    ctx.register_command("motta-guardrails-test", selftest_command,
                         description="Run the adversarial self-test against the current policy",
                         args_hint="[baseline] [category ...]")
    ctx.register_command("motta-guardrails-drill", make_drill_command(ctx),
                         description="End-to-end prompt-injection drill against this agent",
                         args_hint="run [scenario] | status | results | stop")
    ctx.register_command("guardrails", guardrails_command,
                         description="Guardrails status, compliance report, policy",
                         args_hint="status [platform] | cost | verify | backtest [days] [file] | report [days] [html|md|json] [en|pt] | policy | reload")
    ctx.register_cli_command("motta-guardrails", "Motta Guardrails: self-test, compliance report, status",
                             cli_setup, cli_handler)
