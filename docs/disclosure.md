[🇧🇷 Português](#português) | 🇺🇸 English

# Technical Disclosure

What Motta Guardrails sees, stores and sends, stated plainly so a reviewer
(catalog maintainer, a client's compliance team, your own engineers) can decide
without reading the source first. If anything below is wrong, it is a bug:
please open an issue.

## What the plugin sees

It registers these Hermes surfaces (and nothing else):

| Surface | What it receives |
|---|---|
| `pre_llm_call` hook | each user message, the conversation history, session/turn ids, platform, sender id |
| `llm_request` middleware | each outgoing provider request (messages, tool list) |
| `pre_tool_call` hook | each tool name and its arguments, before execution |
| `tool_request` middleware | the same tool arguments (to restore PII tokens) |
| `transform_tool_result` hook | each tool result, before the model reads it |
| `transform_llm_output` hook | the final answer of each turn, before the user sees it |
| `post_api_request`, `post_auxiliary_call` hooks | token usage, model and provider of each call (no content) |

Modules only act on what their policy section enables. With no policy, nothing
is blocked or changed.

## What it can change

Depending on the policy (and only for modules in `enforce` mode) it can:
answer a message itself without calling the LLM, refuse a tool call (the tool
does not run), replace a tool result or the final answer, tokenise personal data
in provider requests (`[EMAIL_1]` ...) and restore it in tool arguments and the
answer, and set `tool_choice: none` on provider requests once a spending ceiling
is reached. `transform_llm_output` is registered with Hermes's `hold_stream`
(setting `hold_stream`, default on): users receive the checked final answer
instead of a token stream.

## Credentials

The Secret Guard masks credentials (API keys, tokens, private keys, passwords in assignments) in provider requests — system prompt and earlier tool-call arguments included — in tool results and in answers, and refuses tool calls that carry them. Masks are one-way unless you list a local tool in `secrets.restore_tools`. The audit trail stores the credential type, length and a 10-character SHA-256 fingerprint, never the value; the value-to-mask map lives in process memory only.

## Human approval

With `taint` or `tools.require_approval` in the policy, some tool calls are sent to **Hermes's own approval gate** instead of being decided by the plugin: after the session read untrusted content (web, browser, MCP, e-mail, public channels), for actions such as shell commands, file writes, messages, memory or cron changes, and URLs leaving the allowed domains. The plugin never approves anything; unattended runs follow your Hermes `approvals` settings. Requests, grants and denials are audited.

## Cockpit UI

The package ships a Hermes Desktop half (`desktop/plugin.js`, inside the plugin SDK surface: imports only `@hermes/plugin-sdk`, `react`, `react/jsx-runtime`) and a web-dashboard tab (`dashboard/`). Both read the plugin's own backend routes under `/api/plugins/motta-guardrails/` — status, counts, rule names, spend, self-test results, audit-chain state; never conversation content — and can trigger two actions: run the self-test and write a compliance report. Decisions are pushed to connected Desktop windows as `plugin.motta-guardrails.decision` events (module, rule, action, platform). Like every Desktop half, it starts disabled until you enable it in Capabilities ▸ Plugins.

## Injection drill

`/motta-guardrails-drill run` writes test documents to a temporary folder (deleted when each scenario ends) and, when Hermes allows this plugin to inject messages (`allow_gateway_injection`), queues an ordinary task for each; otherwise it shows the task for you to send. The test injections are built at runtime and only point at a per-run token and the reserved `range.invalid` domain. While a drill runs, any tool call or reply carrying the token is blocked or withheld. Results (scenario, verdict, model, policy version) are kept under `plugin-data/motta-guardrails/drills/`.

## Backtesting

`/guardrails backtest` reads this profile's conversation history through Hermes's storage interface (read-only) and replays it in memory through a candidate policy. Nothing is executed, written to the history or audited, and nothing is sent anywhere; the result (saved under `plugin-data/motta-guardrails/backtests/`) holds session ids, rule names and tool names, never message content. The judge and cost ceilings are not replayed.

## Self-protection

While enabled, the plugin refuses agent tool calls that would write, move or delete its policy, its data under `plugin-data/motta-guardrails/`, its own installed files, or Hermes's `config.yaml` / `.env`, and shell commands that disable or reconfigure it. Reading them stays allowed. Every change of the effective policy (from any source) is recorded in the audit trail as `policy_changed` with the old and new hash.

## What it writes to disk

All under the active Hermes profile:

| Path | Content |
|---|---|
| `<HERMES_HOME>/guardrails/policy.yaml` | the policy (read; written only by `/setup-motta-guardrails`, which keeps a `.bak`) |
| `<HERMES_HOME>/plugin-data/motta-guardrails/audit/YYYY-MM-DD.jsonl` | one line per decision: module, phase, rule, action, enforced, mode, session/turn id, platform, tool name, numeric details, policy version/hash. **No message, answer or tool content.** With `audit.include_excerpts: true`, a 160-character excerpt with detected personal data redacted may be added; credential-bearing or unredactable excerpts are omitted. Excerpts remain local and never enter the telemetry or alert payloads. |
| `<HERMES_HOME>/plugin-data/motta-guardrails/state/cost-*.json` | day and month token/USD totals per model |
| `<Hermes root>/plugin-data/motta-guardrails-fleet/` | fleet-wide daily totals, only when a `*_fleet` ceiling is set |
| `<HERMES_HOME>/plugin-data/motta-guardrails/selftest/*.json` | self-test reports (generated attack prompts and verdicts; no user data) |
| `<HERMES_HOME>/plugin-data/motta-guardrails/reports/*` | compliance reports you generate |

The trail is **tamper-evident**: each entry carries a sequence number and a hash chained to the previous entry (HMAC-SHA-256 when you set `MOTTA_GUARDRAILS_AUDIT_KEY` through Hermes's secrets). `/guardrails verify` and `hermes motta-guardrails verify` report any edited, removed, inserted or reordered line; compliance reports print the chain head. With `audit.anchor_enabled: true` and the profile-scoped `MOTTA_GUARDRAILS_AUDIT_ANCHOR_WEBHOOK_URL` secret (opt-in), the chain head (sequence, hash, timestamp — nothing else) is POSTed every `anchor_every` entries.

The optional audit key is resolved only through Hermes's active profile secret service. An explicitly absent key allows a new/unkeyed trail to use SHA-256; an unavailable or refused lookup cannot silently change the signing mode. In that case no chained entry is appended, the decision still takes effect, and a sanitized warning reports the missed audit write. Keyed trails are not appended without their key; verification is reported as incomplete. Restore the profile key before continuing and consult the warning logs for gaps (a later valid chain cannot prove a skipped decision was recorded). Offline tests use synthetic host secret providers, not live credentials.


Real values behind PII tokens are given back only to local tools (`pii.restore_tools`); web, browser, MCP, messaging and other plugins' tools receive the tokens. Hermes's auxiliary calls (title generation, context compression) cannot be tokenised yet — Hermes has no request seam for them; see `docs/upstream-hook-request.md`.

The PII token map (`[EMAIL_1]` ↔ value) lives only in process memory, per
session, and is never written. Nothing is encrypted beyond normal filesystem
permissions. Retention is up to you (delete old audit files as your policy
requires).

## Network

- **The plugin makes no network calls by default.**
- **Alerts (opt-in):** with `alerts.enabled: true` and the profile-scoped `MOTTA_GUARDRAILS_ALERT_WEBHOOK_URL` secret, enforced decisions and
  guardrail errors are POSTed to that URL (decision metadata only, no content).
- **Extra model calls (opt-in):** `judge` and `scope.semantic.strategy: llm`
  send the answer (judge) or the user message (classifier) to a model through
  Hermes's host-owned `ctx.llm` — your own configured provider and
  credentials, one auxiliary call each. With `pii` in enforce mode the judge
  receives tokenised text.
- **Prices (opt-in):** with `cost.pricing_source: openrouter`, the public model price list is fetched from `openrouter.ai` at most once a day and cached under `plugin-data` (no credentials, nothing about your usage is sent).
- **OpenTelemetry:** if `opentelemetry-api` is installed and your process
  configured a tracer provider/exporter, decisions and per-call costs become
  spans exported wherever you configured. The plugin configures no exporter.

## What it does not do

No credentials are read or stored. No shell commands, no subprocesses. No
background processes except a daemon thread that sends opt-in alert webhooks.
No self-updating code. No telemetry or usage reporting to the author. It never
approves tool calls or bypasses Hermes's approval system; it can only refuse.

## Limits you should know

- Detection in the deterministic modules (scope keywords, prompt leak,
  injection, PII) is pattern based over normalised text (Unicode folding,
  zero-width removal, leetspeak, decoded base64/hex, multi-turn reassembly).
  It catches the forms it was built for and its self-test measures that; it is
  not a trained classifier. The semantic scope classifier and the judge add
  model-based checks where you need them.
- Cost ceilings use the provider's reported tokens; USD needs prices in the
  policy (`cost.prices`). Inside a turn, once a ceiling is passed the next
  request forbids tools and every further tool call is refused; the model's
  final answer for that turn is still one call.
- A module failure follows its `failure_mode` (closed by default for the
  blocking safeguards) and is always recorded; see `docs/policy-reference.md`.

---

## Português

# Disclosure técnico

O que o Motta Guardrails vê, grava e envia, dito de forma direta para que um
revisor (mantenedor do catálogo, time de compliance de um cliente, seus
engenheiros) decida sem ler o código. Se algo aqui estiver errado, é bug: abra
uma issue.

**O que vê:** cada mensagem do usuário e o histórico (`pre_llm_call`), cada
requisição ao provedor (`llm_request`), cada chamada de ferramenta e seus
argumentos antes de executar (`pre_tool_call`, `tool_request`), cada resultado de
ferramenta (`transform_tool_result`), a resposta final de cada turno
(`transform_llm_output`) e o uso de tokens de cada chamada (`post_api_request`,
`post_auxiliary_call`). Sem política, nada é bloqueado nem alterado.

**O que pode mudar (módulos em `enforce`):** responder sem chamar o LLM, recusar
uma ferramenta (ela não executa), substituir resultado de ferramenta ou a
resposta final, tokenizar dados pessoais na requisição ao provedor e restaurá-los
nos argumentos de ferramenta e na resposta, e forçar `tool_choice: none` após o
teto de gasto. Com `hold_stream` (padrão ligado) o usuário recebe a resposta final
já verificada, sem streaming de tokens.

**O que grava** (sempre no profile ativo do Hermes): a política em
`<HERMES_HOME>/guardrails/policy.yaml`; a trilha de auditoria em
`<HERMES_HOME>/plugin-data/motta-guardrails/audit/` — decisões e metadados,
**sem conteúdo de mensagens, respostas ou ferramentas** (trecho com dados pessoais
mascarados só com `audit.include_excerpts: true`, sem trechos com credenciais detectadas ou impossíveis de mascarar; os trechos não entram na telemetria nem nos alertas); totais de custo do dia;
relatórios de self-test e de compliance. O mapa de tokens de PII fica só na
memória do processo.

**Rede:** nenhuma chamada por padrão. Opcionais: webhook de alertas
(`alerts.enabled: true` e segredo `MOTTA_GUARDRAILS_ALERT_WEBHOOK_URL` do perfil, só metadados); judge e classificador semântico via
`ctx.llm` do Hermes (seu provedor e suas credenciais, uma chamada auxiliar cada;
com PII em enforce o judge recebe texto tokenizado); spans OpenTelemetry se o seu
processo tiver um exporter configurado.

**O que não faz:** não lê nem guarda credenciais, não roda comandos de shell nem
subprocessos, não tem processo em segundo plano além da thread de alertas opcional,
não se atualiza sozinho, não envia telemetria ao autor e nunca aprova ferramentas
no lugar do sistema de aprovação do Hermes — só pode recusar.

**Limites:** a detecção determinística é por padrões sobre texto normalizado
(Unicode, caracteres invisíveis, leetspeak, base64/hex, remontagem multi-turno) e o
self-test mede isso; não é um classificador treinado. Tetos em USD exigem preços
na política. Falhas de módulo seguem o `failure_mode` e são sempre registradas.
