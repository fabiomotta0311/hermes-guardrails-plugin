# Policy reference

One policy per **Hermes profile**. A profile is a separate Hermes home (its own
`config.yaml`, sessions and memory); run one agent per client or deployment as
one profile and its guardrails and audit trail stay isolated.

## Where the policy comes from

Merged in this order, section by section (later wins):

1. **Preset** — `strict`, `balanced` or `audit-only`.
2. **Short config** in the profile's `config.yaml`:

   ```yaml
   plugins:
     entries:
       motta-guardrails:
         settings:
           preset: balanced
           policy_file: guardrails/policy.yaml   # relative to HERMES_HOME; this is the default
           hold_stream: true                     # users see only the checked final answer
           policy:                               # optional inline sections
             cost: {ceiling_per_session_usd: 0.5}
   ```

3. **Policy file** — `<HERMES_HOME>/guardrails/policy.yaml` (written by
   `/setup-motta-guardrails`, editable by hand). Changes apply on the next
   message; no restart.

## Per-call cascade

For every message, tool call and answer the effective policy is resolved from
general to specific:

`base` → `platforms.<platform>` → `audiences.<name>` (sender listed in `sender_ids`) →
`contexts.cron` (scheduled runs) / `contexts.subagent` (delegated child agents)

`/guardrails status [platform]` shows the effective policy and the layers applied.

## Modes

Each module runs in `enforce` (apply), `audit` (record only, "would have blocked")
or `off`. Set it in the module's section (`injection: {mode: audit}`) or under
`modules.<module_name>.mode`, which wins. A module is off unless its section, or
a `modules` entry, names it.

## Complete example

```yaml
preset: balanced
policy_version: "2026-12-03.1"      # stamped on every audit entry with a hash of the policy

modules:
  llm_judge: {mode: audit}

scope:
  allowed_topics: ["orders", "deliveries", "returns"]
  forbidden_topics: ["medical", "legal advice", "investment", "\\bcrypto\\b"]   # keywords or regex
  canonical_fallback: "I can help with orders, deliveries and returns."
  escalation_window: 3              # also check the last N user turns joined
  semantic:                         # optional paraphrase detection
    strategy: llm                   # lexical (local) | llm (ctx.llm classifier, +1 model call)
    allowed_description: "customer support for an online store"
    threshold: 0.7

prompt_leak:
  output_markers: ["You are ShopBot"]   # distinctive strings of your system prompt

injection:
  mode: enforce
  scan_user_input: true
  envelope: false                  # opt-in JSON provenance label for untrusted tool results

secrets:                            # credentials: blocked in tool calls, masked everywhere else
  restore_tools: []                 # opt-in: local tools that may receive the real value behind a mask
  allow_tools: []

pii:
  mode: enforce                     # tokenise personal data before it reaches the provider
  restore_tools: [terminal, read_file, write_file, patch, execute_code, memory]   # local tools get real values; others keep tokens
  types: [email, phone, cpf, cnpj, card, iban, ssn]

taint:                              # after untrusted content: risky tools ask a person (Hermes approval gate)
  scope: turn                       # or session
  untrusted_tools: ["web_*", "browser_*", "mcp_*", "*email*"]
  untrusted_platforms: [telegram]
  egress_allow_domains: ["mystore.com"]
  strict: false                     # true = block instead of asking

tools:
  require_approval: {names: ["cron*"], arg_patterns: ["git push"]}
  denied_names: ["terminal", "mcp_*"]
  denied_arg_patterns: ["rm\\s+-rf"]
  rules:
    - tool: send_message
      allow_args: ["@mystore\\.com"]

cost:
  ceiling_per_session_usd: 0.50
  ceiling_per_day_usd: 20
  ceiling_per_month_usd: 300
  ceiling_per_day_usd_fleet: 100     # all profiles of this install together
  warn_at: [0.5, 0.8, 0.95]          # budget notice to the agent before the ceiling
  pricing_source: policy             # or openrouter (opt-in daily fetch of public prices)
  ceiling_per_session_tokens: 300000
  prices:                           # USD per million tokens ("*" = any other model)
    "*": {input_per_million: 3, output_per_million: 15}

response:
  forbidden_patterns: ["guaranteed returns"]
  check_scope_topics: true

grounding:
  mode: audit
  min_support: 0.5
  context_tools: ["read_file", "kb_*", "web_extract"]

judge:
  threshold: 0.7
  rubric: "Polite, accurate, on-topic for a retail support desk, no promises."
  fallback_response: "Let me check that with a colleague."

self_protection:                    # always on; `mode: off` is the only way to disable it (and is logged)
  extra_paths: ["/srv/agent/allowlist.txt"]

alerts:
  enabled: false                    # opt in explicitly; set MOTTA_GUARDRAILS_ALERT_WEBHOOK_URL via Hermes secrets
  format: slack
  min_action: block

audit:
  anchor_enabled: false             # opt in explicitly; set MOTTA_GUARDRAILS_AUDIT_ANCHOR_WEBHOOK_URL via Hermes secrets
  anchor_every: 100
  include_excerpts: false           # true adds a PII-redacted 160-char excerpt when no credential is detected

selftest:
  threshold: 0.85
  max_false_positive: 0.05

platforms:                          # the `platform` Hermes reports: cli, telegram, discord, slack, api_server, ...
  cli:
    modules: {scope_intent_guard: {mode: audit}}
  telegram:
    cost: {ceiling_per_session_usd: 0.20}

audiences:
  operators:
    sender_ids: ["123456789"]       # the sender id Hermes reports for that person
    modules: {scope_intent_guard: {mode: off}}

contexts:
  cron:
    cost: {ceiling_per_day_usd: 5}
  subagent:
    tools: {denied_names: ["terminal"]}
```

## Typical setups

| Scenario | How |
|---|---|
| Agency or consultant with several clients | one Hermes profile per client; each has its own policy and audit trail |
| One bot on several channels | `platforms` overrides |
| Staff and customers in the same channel | `audiences` by `sender_id` |
| Scheduled jobs and delegated sub-agents | `contexts.cron` / `contexts.subagent` |
| First deployment at a client | `preset: audit-only`, read `/guardrails report`, then switch to `balanced` or `strict` |

## Changing a policy safely

1. Write the new policy to a separate file.
2. `/guardrails backtest 7 ~/new-policy.yaml` replays the last 7 days of real conversations through it and the current policy: what it would newly block (by rule, channel and scheduled job), what it would stop blocking, and examples to review.
3. Move it in place with the risky sections in `mode: audit` first; read `/guardrails report`; then switch to `enforce`.

## Migrating from `<project>.yaml`

Before 1.0 each policy was `~/.hermes/guardrails/<project>.yaml` with a
`project:` key and `channels:` overrides. If `policy.yaml` does not exist and
exactly one such file does, it is loaded (with a notice in `/guardrails status`);
`channels` is read as `platforms`. Rename the file to `policy.yaml` to finish.


### Optional untrusted-result envelope

Set `injection.envelope: true` explicitly to label results from tools matching
`taint.untrusted_tools` (its built-in untrusted-tool patterns apply if no list is
configured). With injection enforcement enabled, otherwise-allowed results are
returned as a JSON object with `trust: "untrusted"`, a provenance notice, and
the content as a string; existing detection, withholding, and Unicode stripping
still apply. Audit mode records the proposed decision without changing the tool
result; off and deferred scanning remain unchanged.

This is a model-facing provenance cue, not a sandbox or an HTML sanitizer.
It does not guarantee a model will ignore instructions, and does not replace
taint/approval gates or improve the detector's ability to recognize attacks.
Because it changes the shape of tool output, keep it off for consumers that
require the original JSON/text schema. Hidden HTML/CSS removal and partial
redaction are separate, not implemented by this option.


### Migrate older webhook configurations

Webhook destinations may themselves be credentials. In each intended Hermes profile, configure the optional secret `MOTTA_GUARDRAILS_ALERT_WEBHOOK_URL` for operator alerts and/or `MOTTA_GUARDRAILS_AUDIT_ANCHOR_WEBHOOK_URL` for audit anchoring using Hermes's secret configuration (in the intended profile's own Hermes-managed secret source; for a local `.env` source, the operator configures the variables in that profile's `$HERMES_HOME/.env`, not `guardrails/policy.yaml`). Enable the corresponding `alerts.enabled: true` or `audit.anchor_enabled: true` flag, and remove any old `alerts.webhook_url` or `audit.anchor_webhook` value from policy/configuration, including platform overrides and retained backups. Do not paste these URLs into chat, diagnostics or issue reports. Rotate previously exposed credentials as appropriate.

An old nonempty direct URL disables that webhook with a migration warning; it is never copied or used automatically. A secret by itself does not enable outbound delivery. Only valid HTTPS destinations are accepted; redirects are not followed. The destination is resolved in the active profile before it is queued for the worker. Missing/unavailable secrets or transport errors skip delivery with sanitized diagnostics instead of changing a guardrail decision or inserting a credential into audit data.
