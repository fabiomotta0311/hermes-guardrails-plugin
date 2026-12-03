# Changelog

## 1.1.0 — 2026-12-03

Closes the gaps found comparing against every guardrail, privacy, cost and
security plugin in the Hermes catalog, and goes further on each.

### Security
- **Self-Protection** (#31): the agent cannot edit, delete or switch off its own
  guardrails (file tools, shell/code commands incl. base64-wrapped, plugin
  disable/config changes); every policy change is logged with old/new hash.
- **Secret Guard** (#33): 24 credential formats plus high-entropy assignments;
  blocked in tool calls, masked in provider requests (system prompt included),
  tool results and answers; stable one-way masks with opt-in restore into local
  tools; audit fingerprints instead of values.
- **Taint Guard + human approval** (#35): after untrusted content, risky actions
  go to Hermes's own approval gate; injected content blocks sending tools;
  egress check on URLs; approval outcomes in the report.
- **Tamper-evident audit trail** (#34): hash chain with sequence numbers,
  optional HMAC key, cross-process locking, `/guardrails verify`, sealed
  reports, optional external anchoring.

### Privacy
- PII real values only for local tools; other tools keep tokens and the choice
  is audited (#32). PII and secrets inside earlier tool-call arguments in the
  history are tokenised too (leak found and fixed by the new tests).

### Cost (#37)
- Warnings to the agent at configurable thresholds; ceilings per session, day,
  month and fleet; usage estimated when providers report none; per-model
  breakdown and projection (`/guardrails cost`); opt-in OpenRouter pricing.

### Operations
- **Backtesting** (#39) of a candidate policy on the profile's real history,
  every phase, both directions, cron breakage flagged.
- **End-to-end injection drill** (#38): eight scenarios, verdict from what the
  agent did (held / neutralized / attempted-and-blocked). It uncovered that
  Hermes's file tools return JSON with numbered lines, which hid line-anchored
  injection patterns — fixed in the shared detectors.
- **Cockpit** (#36) in Hermes Desktop (pane, page, status chip, ⌘K, settings
  page, live updates) and as a web dashboard tab.

## 1.0.0 — 2026-12-03

First release for the Hermes plugin catalog. The cockpit was rebuilt on
Hermes's native extension points and every README promise is now proven by an
integration test that runs the real Hermes agent loop.

### Architecture (#21, #20)
- Phase-based engine: modules declare phases and a priority; each phase runs
  from the Hermes surface that owns it (`pre_llm_call`, `llm_request`,
  `tool_request`, `pre_tool_call`, `transform_tool_result`,
  `transform_llm_output` with `hold_stream`, `post_api_request`,
  `post_auxiliary_call`). No execution middleware: no provider call or tool
  can run twice.
- Blocks happen before the call: a blocked message never reaches the LLM and a
  denied tool never executes (previously both still ran).

### Safeguards
- Scope & Intent Guard: keywords/regex plus semantic check (local lexical
  similarity or an LLM classifier through `ctx.llm`); sees through Unicode
  look-alikes, zero-width characters, leetspeak, base64/hex; multi-turn window.
- Prompt Leak Guard on input and output.
- Injection Guard: direct (user input) and indirect (tool output), hidden
  Unicode stripping, attacks reassembled across turns; defers to
  `injection-shield` when enabled.
- PII Guard: e-mail, phone, CPF/CNPJ (check digits), cards (Luhn), IBAN, SSN;
  tokenised before the provider, restored in tool arguments and the answer;
  defers to `privacy-shield` / `privacy-gateway` when enabled.
- Tool Call Guard: allow/deny lists with globs, argument patterns, per-tool rules.
- Cost Circuit Breaker: token and USD ceilings per session and per day
  (persisted), auxiliary calls metered, `tool_choice: none` to end a runaway
  tool loop.
- Response Guard, LLM-as-Judge (`ctx.llm`, PII stays tokenised), Grounding
  check against the turn's retrieved context (numeric consistency).

### Cockpit
- `/setup-motta-guardrails`, `/motta-guardrails-test`, `/guardrails
  status|report|policy|reload`, and `hermes motta-guardrails test|report|status`.
- Adversarial self-test: template-generated bank in six attack categories plus
  benign controls, run against the live policy, with threshold, false-positive
  alert and drift tracking.
- Compliance report (HTML/Markdown/JSON, English/Portuguese) with interceptions
  by safeguard, rule and channel, policy versions in force, framework coverage
  and safeguard availability.
- Observability: OpenTelemetry spans and Hermes plugin events for every
  decision and every metered call; opt-in alert webhooks (Slack or JSON).

### Configuration (#24)
- One policy per Hermes profile; preset → `config.yaml` settings → policy file;
  per-call cascade platforms → audiences (sender id) → contexts (cron,
  sub-agents); per-module `enforce` / `audit` / `off`; hot reload; versioned
  and hashed; legacy `<project>.yaml` migrated automatically.

### Reliability (#22)
- Configurable `failure_mode` (closed by default for blocking safeguards); an
  invalid policy fails safe; every failure recorded; health in
  `/guardrails status`.

### Quality (#23)
- Integration suite on the real Hermes loop, unit tests, CI against Hermes
  v0.23.6 and `main`, catalog validator (`hermes plugins validate` checks).
