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
3. Confirm CI is green for that commit (Hermes `v0.23.6` and `main`).
4. The PR must come from the repository owner (rule 5).

## `plugin-catalog/motta-guardrails.yaml`

```yaml
# Owner submission (rule 5): submitted by fabiomotta0311, owner of the plugin repo.
name: motta-guardrails
repo: https://github.com/fabiomotta0311/hermes-guardrails-plugin
sha: <40-character commit sha>
description: "Guardrails cockpit for Hermes Agent: one per-profile policy for scope/intent enforcement, prompt-leak and prompt-injection defense, PII tokenisation in transit, tool-call policy, cost ceilings, LLM-as-judge and grounding checks, with an adversarial self-test, compliance reports and OpenTelemetry events. Disclosure — sees every user message, provider request, tool call and result, and final answer in the profile where it is enabled; per policy it can answer without calling the LLM, refuse tool calls, replace tool results or the final answer (transform_llm_output registered with hold_stream, so replies arrive whole instead of streamed), tokenise personal data in provider requests and restore it in tool arguments and replies, and set tool_choice none after a spending ceiling. Writes its policy to `$HERMES_HOME/guardrails/policy.yaml` (only through /setup-motta-guardrails, keeping a .bak) and an audit trail of decisions — metadata only, no message content — plus cost totals, self-test and compliance reports under `$HERMES_HOME/plugin-data/motta-guardrails/`. Makes no network calls by default; opt-in: alert webhooks to a URL you configure (decision metadata only), and judge / semantic scope checks that make extra model calls through ctx.llm with your own provider. Emits OpenTelemetry spans only into a tracer provider your process configured. No credentials, shell commands, subprocesses or telemetry to the author."
maintainer: fabiomotta0311
tier: community
category: tools
requires_hermes: ">=0.23.6"
docs_url: https://github.com/fabiomotta0311/hermes-guardrails-plugin#readme
version: "1.0.0"
readme: true
platforms: []
known_issues:
  - "USD spend ceilings need per-model prices in the policy (cost.prices); token ceilings work without them."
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
> profile, enforced from Hermes's native hooks.
>
> **Surfaces used:** hooks `pre_llm_call` (block before the LLM), `pre_tool_call`
> (refuse tools), `transform_tool_result`, `transform_llm_output` (registered with
> `hold_stream`), `post_api_request` / `post_auxiliary_call` (metering);
> middleware `llm_request` (PII tokenisation, `tool_choice: none` after a
> ceiling) and `tool_request` (restore PII in tool arguments); `ctx.llm` for the
> optional judge and scope classifier; `ctx.register_command` for
> `/setup-motta-guardrails`, `/motta-guardrails-test`, `/guardrails`;
> `ctx.register_cli_command` for `hermes motta-guardrails`; `ctx.ask_choice`,
> `ctx.get_config`, `ctx.has_plugin`, `ctx.emit`. No execution middleware, no
> core overrides, no private imports.
>
> **Disclosure (rule 13):**
> - Sees every user message, provider request, tool call/result and final answer in the profile.
> - Can block messages and tool calls and replace tool results/answers per the user's policy; never approves anything.
> - Writes `$HERMES_HOME/guardrails/policy.yaml` (setup command only) and `$HERMES_HOME/plugin-data/motta-guardrails/` (audit trail without content, cost totals, reports).
> - No network calls by default. Opt-in: alert webhook to a user-configured URL; judge/scope-classifier model calls via `ctx.llm`.
> - No credentials, shell commands, subprocesses, background processes (except the opt-in alert sender thread), self-updates or telemetry.
>
> **Evidence:** integration tests drive the real Hermes agent loop for every
> README claim (`tests/integration`), CI runs them against Hermes v0.23.6 and
> `main`; `hermes plugins validate` passes with a `safe` security scan.
