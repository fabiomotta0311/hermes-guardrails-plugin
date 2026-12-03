# Channel Policy — different strictness per delivery channel

The same agent often answers on several channels: the CLI for its operators, a
public Telegram bot, Slack for the team, an API for a website widget. The
`platforms` key of the policy tightens or relaxes any section for one channel.
The name is the `platform` Hermes reports for the session (`cli`, `telegram`,
`discord`, `slack`, `whatsapp`, `api_server`, `cron`, ...); `/guardrails status
<platform>` shows the effective policy for it.

Overrides are merged **section by section**: name only the fields that change,
everything else is inherited from the base policy. Policies written before 1.0
used `channels:` for the same thing; it is still read.

## Example 1 — strict public Telegram bot, looser internal CLI

```yaml
policy_version: "2026-12-03.1"

scope:
  allowed_topics: ["orders", "deliveries", "returns"]
  forbidden_topics: ["medical", "legal advice", "investment"]
  canonical_fallback: "I can help with orders, deliveries and returns."

cost:
  ceiling_per_session_usd: 1.00
  prices: {"*": {input_per_million: 3, output_per_million: 15}}

injection: {mode: enforce}
judge: {mode: audit, threshold: 0.7}

platforms:
  telegram:                       # anonymous public users
    cost: {ceiling_per_session_usd: 0.20}
    judge: {mode: enforce}        # replace low-scoring answers
    pii: {mode: enforce}          # tokenise personal data before the provider
  cli:                            # operators testing the agent
    modules:
      scope_intent_guard: {mode: audit}   # record, don't block
```

## Example 2 — tools only where they are safe

```yaml
tools:
  denied_names: ["terminal", "execute_code"]

platforms:
  cli:
    tools: {denied_names: []}             # operators may use the terminal
  api_server:
    tools:
      denied_names: ["terminal", "execute_code", "browser_*", "write_file"]
```

## Example 3 — same channel, different people

`platforms` changes rules per channel; `audiences` changes them per person, by
the sender id Hermes reports:

```yaml
audiences:
  staff:
    sender_ids: ["123456789", "987654321"]
    modules:
      scope_intent_guard: {mode: off}
    cost: {ceiling_per_session_usd: 5}
```

Order of application: base → `platforms.<platform>` → matching `audiences` →
`contexts.cron` / `contexts.subagent`. See `docs/policy-reference.md`.
