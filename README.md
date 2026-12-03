[🇧🇷 Português](README-pt.md) | 🇺🇸 English

# Motta Guardrails

An experimental Python plugin for Hermes Agent that explores policy checks across Hermes hooks and middleware. The current repository is a prototype, **not a production security boundary or a complete guardrails product**. Detection is heuristic, integrations are incomplete, and some modules are placeholders. Do not rely on it to protect sensitive data, enforce compliance, or guarantee tool safety.

## Current status

The plugin loads and registers 4 hooks and 4 middleware handlers. It reads project policy YAML under `$HERMES_HOME/guardrails/` (or `~/.hermes/guardrails/` when `HERMES_HOME` is unset) and some modules append audit/state files there. Exact data handling and limitations are described in [Technical disclosure](docs/disclosure.md).

This checkout does **not** register `/setup-motta-guardrails` or `/motta-guardrails-test`; the README does not claim those commands are available. The self-test's default target is a stub and does not measure live guardrail efficacy. LLM-as-Judge and embedding-based scope matching use local heuristics/placeholders, not a configured live judge/embedding service.

## Modules in this prototype

| Module | Current behavior / limitation |
|---|---|
| Scope & Intent | Keyword/policy checks; heuristic, not semantic classification. |
| PII Guard | Regex fallback; detection is incomplete and integration detection is best-effort. |
| Injection Guard | Heuristic scanning of tool output; not a general prompt-injection defense. |
| Prompt Leak Guard | Pattern matching; not a guarantee against prompt extraction. |
| Tool Call Guard | Policy checks at middleware boundary; not proven as a hard boundary at the actual side-effect executor. |
| Response Guard | Per-LLM-call response check; may not correspond to final user-visible output, and cannot retract streamed text. |
| Cost Circuit Breaker | Approximate cost accounting; in-memory session totals and local SQLite daily totals. Not a multi-process billing guarantee. |
| Grounding Check | Word-overlap heuristic; expected context kwargs are not confirmed against a stable Hermes contract. Logs unsupported sentence text. |
| LLM-as-Judge | Local stub heuristic; no live LLM judge is wired. |
| Adversarial Self-Test | Attack corpus and runner; default target is a stub, so results do not establish real detection rates. |
| Red-Team Bridge | Plain Python function; probes only a small set of checks and is not registered as a Hermes command or HTTP service. |
| Compliance Report Exporter | Local HTML report from audit files; report accuracy/privacy depends on the underlying logs. |
| Observability Bridge | Emits locally to an active OpenTelemetry span when available, otherwise writes a local JSONL fallback; no telemetry backend is configured by this plugin. |
| Channel Policy | Shallow policy override helper; not an independent channel integration. |

## Validation

From a checkout with Python and PyYAML installed:

```bash
python -m unittest discover -s tests -v
hermes plugins validate . --json
hermes plugins doctor . --ci
```

The Hermes commands require a Hermes installation. Passing validation verifies plugin loading and declared capabilities; it does **not** establish efficacy, security completeness, or production readiness. See [STATUS.md](STATUS.md) for verified project state and [docs/disclosure.md](docs/disclosure.md) for data handling.

## Catalog status and installation

This repository has not been approved or listed in the Hermes Plugin Catalog. Catalog admission is a human-reviewed pull request to `NousResearch/hermes-agent`, pinning an exact commit SHA. Until accepted, do not present this project as an approved catalog plugin. See the [official submission guide](https://hermes-agent.nousresearch.com/docs/developer-guide/plugins/catalog-submission).

## License

MIT
