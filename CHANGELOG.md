# Changelog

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
