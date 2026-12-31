# Catalog submission kit

Everything needed to list Motta Guardrails in the Hermes plugin catalog
(`plugin-catalog/<name>.yaml` in `NousResearch/hermes-agent`), following
[Submitting to the Plugin Catalog](https://github.com/NousResearch/hermes-agent/blob/main/website/docs/developer-guide/plugins/catalog-submission.md).

## Before opening the PR

1. Pick the commit to pin: the merge commit of the release on `main` (full 40-character SHA).
2. Validate a fresh clone at that commit with the same gate catalog CI runs:

   ```bash
   git clone https://github.com/fabiomotta0311/hermes-guardrails-plugin /tmp/mg && git -C /tmp/mg checkout <sha>
   hermes plugins validate /tmp/mg --install-deps
   ```

   Expected: every check passes, `security scan — safe`, no warnings.
3. Confirm CI is green for that commit (Hermes `v0.23.6`, `v1.1.2` and `main`, including the native install and Doctor on v1.1.2).
4. The PR must come from the repository owner (rule 5).

## `plugin-catalog/motta-guardrails.yaml`

```yaml
# Owner submission (rule 5): submitted by fabiomotta0311, owner of the plugin repo.
name: motta-guardrails
repo: https://github.com/fabiomotta0311/hermes-guardrails-plugin
sha: <40-character commit sha>
title: "Motta Guardrails"
description: "Guardrails cockpit for Hermes Agent: one per-profile policy enforced from native hooks — scope/intent, prompt-injection (direct, indirect, multi-turn, encoded), prompt-leak, credential and PII protection in transit, tool-call policy with human approval after untrusted content, self-protection, cost ceilings (session/day/month/fleet), response guard, LLM-as-judge and grounding — with a tamper-evident audit trail, compliance reports, adversarial self-test, end-to-end injection drill, policy backtesting and a Desktop/web cockpit. Disclosure — sees every user message, provider request, tool call and result, and final answer in the profile where it is enabled. Per policy it can answer without calling the LLM, refuse tool calls or send them to Hermes's own approval gate (it never approves anything), replace tool results or the final answer (transform_llm_output registered with hold_stream, so replies arrive whole instead of streamed), tokenise personal data and mask credentials in provider requests (restoring PII only into local tools), set tool_choice none after a spending ceiling, and refuse agent attempts to edit or disable its own policy, data or plugin files and Hermes's config.yaml/.env. Writes its policy to `$HERMES_HOME/guardrails/policy.yaml` (only through /setup-motta-guardrails, keeping a .bak) and, under `$HERMES_HOME/plugin-data/motta-guardrails/`, a hash-chained audit trail of decisions (metadata by default; optional local 160-character redacted excerpts with detected credential-bearing or unredactable excerpts omitted; never in telemetry or alerts), cost totals, self-test, drill, backtest and compliance reports; fleet-wide cost totals under `<Hermes root>/plugin-data/motta-guardrails-fleet/` only when a fleet ceiling is set. The injection drill writes test documents to a temp folder and deletes them after each scenario, and queues its task with ctx.inject_message only where Hermes allows it. Backtesting reads the profile's history read-only through persistence_assembly. Makes no network calls by default; opt-in: alert and audit-anchor webhooks to HTTPS destination secrets resolved in the active Hermes profile (explicit policy flags, metadata only, no redirects), OpenRouter's public price list (cost.pricing_source: openrouter, once a day), and judge / semantic scope checks through ctx.llm with your own provider. Ships a Desktop half (disabled until you enable it) and a web dashboard tab reading the plugin's own /api/plugins/motta-guardrails routes. Optional audit HMAC key MOTTA_GUARDRAILS_AUDIT_KEY and webhook destinations MOTTA_GUARDRAILS_ALERT_WEBHOOK_URL / MOTTA_GUARDRAILS_AUDIT_ANCHOR_WEBHOOK_URL via Hermes secrets. No shell commands, subprocesses or telemetry to the author."
maintainer: fabiomotta0311
tier: community
category: tools
requires_hermes: ">=0.23.6"
docs_url: https://github.com/fabiomotta0311/hermes-guardrails-plugin#readme
version: "1.2.0"
readme: true
platforms: [linux]
screenshots:
  - https://raw.githubusercontent.com/fabiomotta0311/hermes-guardrails-plugin/<sha>/docs/screenshots/cockpit-web-dashboard.png
known_issues:
  - "CI validates Linux; Windows cross-process audit locking and real Desktop runtime were not verified."
  - "The opt-in untrusted result envelope is a label, not HTML/CSS sanitization or an injection guarantee."
  - "USD spend ceilings need per-model prices in the policy (cost.prices) or pricing_source: openrouter; token ceilings work without them."
  - "Hermes auxiliary calls (title generation, context compression) have no request seam yet, so PII/credentials in them cannot be tokenised; see docs/upstream-hook-request.md."
capabilities:
  provides_tools: []
  provides_hooks:
    - pre_llm_call
    - pre_tool_call
    - transform_tool_result
    - transform_llm_output
    - post_api_request
    - post_auxiliary_call
  provides_middleware:
    - llm_request
    - tool_request
  requires_env: []
```

## PR description (paste and adjust)

> **Motta Guardrails** — a guardrails cockpit for Hermes Agent: one policy per
> profile, enforced from Hermes's native hooks, with evidence for the people who
> have to sign off on an agent (tamper-evident audit trail, compliance report,
> self-test, injection drill, policy backtesting).
>
> **Why a separate listing (rule 16).** The catalog has excellent single-purpose
> plugins (injection-shield, privacy-shield, redactgate, costguard, airlock,
> secretshield, policy-backtester, injection-range, siemless). Motta Guardrails is
> not a fork of any of them: it is one engine and one policy that orders all these
> controls deterministically (no conflicts between plugins rewriting the same reply
> or request), one audit trail and report across them, and it defers to
> injection-shield / privacy-shield when they are enabled instead of competing for
> the same data.
>
> **Surfaces used:** hooks `pre_llm_call` (block before the LLM; budget notices as
> context), `pre_tool_call` (block or Hermes approval), `transform_tool_result`,
> `transform_llm_output` (with `hold_stream`), `post_api_request` /
> `post_auxiliary_call`; middleware `llm_request` and `tool_request`; `ctx.llm`,
> `ctx.register_command`, `ctx.register_cli_command`, `ctx.ask_choice`,
> `ctx.inject_message` (drill, only where allowed), `ctx.get_config`,
> `ctx.has_plugin`, `ctx.emit`; `persistence_assembly.open_persistence_reader`
> (read-only, backtesting); Desktop SDK (`desktop/plugin.js`) and a dashboard
> backend (`dashboard/plugin_api.py`) with `broadcast_plugin_event`. No execution
> middleware, no core overrides.
>
> **Disclosure (rule 13):** as in the entry description above and `docs/disclosure.md`.
>
> **Evidence:** use the exact release commit and its linked CI results, including
> scripted Hermes loop integration tests, the native immutable Git install,
> Doctor on v1.1.2, and catalog validator. CI does not mean independent
> security certification, real Desktop runtime validation, or catalog approval.
