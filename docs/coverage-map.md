# Coverage map — NeMo Guardrails × OWASP LLM Top 10 × OWASP Agentic Applications Top 10

This document is the single, standalone reference for how every module of the
Motta Guardrails cockpit maps onto the three reference taxonomies the project
claims coverage against, and **where each control runs inside Hermes**. Every
row with a live control has an integration test that drives the real Hermes
agent loop (`tests/integration/test_readme_promises.py`).

## Why three separate taxonomies, not two

- **NeMo Guardrails rails** (Input / Dialog / Retrieval / Execution / Output)
  describe *where in the request lifecycle* a control sits. This is an
  architectural axis, not a risk taxonomy.
- **OWASP Top 10 for LLM Applications** describes *model-layer* risks: what
  can go wrong because there is an LLM answering with natural language over a
  prompt/context. This is the taxonomy most people mean by "OWASP LLM Top 10."
- **OWASP Top 10 for Agentic Applications (2026)** describes a *different*
  set of concerns that only exist once the system is an **agent** — i.e. it
  plans, holds memory across turns, calls tools, delegates work, and acts
  with some form of granted authority. Identity/privilege abuse, tool
  misuse, memory/context poisoning, inter-agent communication and rogue
  autonomous behavior are not covered by the LLM Top 10 at all.

These two OWASP lists are **not versions of each other** and must not be
conflated as if "Agentic 2026" were simply "LLM Top 10, new edition." A
module can be relevant to one, the other, both, or neither — hence the two
separate OWASP columns below, each resolved independently per module.

### Edition note (OWASP LLM Top 10)

The OWASP Top 10 for LLM Applications 2023/2024 edition's **LLM09** risk is
named **"Overreliance."** The subsequent OWASP revision **relabels/replaces**
that slot with **"Misinformation."** Because the ID "LLM09" alone is
ambiguous between those two editions, every reference to LLM09 in this
document is written as `LLM09 (2023/2024: Overreliance)` so the specific
edition being cited is explicit rather than implied.

### Edition note (OWASP Agentic Applications)

References below use the `ASI0x` identifiers from the **OWASP Top 10 for
Agentic Applications 2026** (the agent-specific list — Agent Goal Hijack,
Tool Misuse & Exploitation, Identity & Privilege Abuse, Agentic Supply Chain
Vulnerabilities, Unexpected Code Execution, Memory & Context Poisoning,
Insecure Inter-Agent Communication, Cascading Agent Failures, Human-Agent
Trust Exploitation, Rogue Agents). This list is maintained independently of
the LLM Top 10 and is cited here as its own taxonomy, never merged into the
LLM0x numbering.

## Legend

- **NeMo rail**: Input / Dialog / Retrieval / Execution / Output, per NeMo
  Guardrails' five rail categories.
- **OWASP LLM Top 10 ref**: risk ID + name, edition noted per the convention
  above. `n/a` if the module addresses no LLM-Top-10 risk directly.
- **OWASP Agentic 2026 ref**: `ASI0x` ID + name from the 2026 Agentic
  Applications list. `n/a` if the module is not agent-specific (e.g. it
  guards the model layer regardless of whether an agent loop is present).
- **Hermes surface**: the native hook or middleware the control runs from
  (see `docs/module-contract.md`). Blocks happen in `pre_llm_call` /
  `pre_tool_call` (before the LLM call or the tool execution), replacements in
  `transform_tool_result` / `transform_llm_output`, request rewrites in the
  `llm_request` / `tool_request` middleware.

## Coverage table

| Module | NeMo rail | OWASP LLM Top 10 ref | OWASP Agentic 2026 ref | Hermes surface |
|---|---|---|---|---|
| **Scope & Intent Guard** (v1 keywords/regex, v2 semantic) | Input | LLM01 Prompt Injection (2023/2024) | ASI01 Agent Goal Hijack | `pre_llm_call` block |
| **Self-Protection** | Execution | LLM06 Excessive Agency (2023/2024) | ASI03 Identity & Privilege Abuse, ASI10 Rogue Agents (partial: the agent cannot remove its own controls) | `pre_tool_call` block, always on |
| **Policy Engine** (versioned, per Hermes profile) | Dialog | LLM03 Supply Chain (2023/2024) — policy version + hash on every decision | ASI03 Identity & Privilege Abuse (what each audience may do) | policy cascade resolved on every call |
| **Secret Guard** | Input / Execution / Output | LLM02 Sensitive Information Disclosure (2023/2024) | ASI02 Tool Misuse & Exploitation (credential exfiltration) | `pre_tool_call` block, `llm_request` / `transform_tool_result` / `transform_llm_output` mask |
| **PII Guard** | Input / Output | LLM02 Sensitive Information Disclosure (2023/2024) | n/a | `llm_request` (tokenise), `tool_request` + `transform_llm_output` (restore), `pre_llm_call` (detect) |
| **Injection Guard** | Input / Retrieval | LLM01 Prompt Injection (2023/2024) | ASI01 Agent Goal Hijack, ASI06 Memory & Context Poisoning (partial: untrusted tool content) | `pre_llm_call` block (direct), `transform_tool_result` replace (indirect) |
| **Prompt Leak Guard** | Input / Output | LLM07 System Prompt Leakage (2023/2024) | n/a | `pre_llm_call` block, `transform_llm_output` replace |
| **Tool Call Guard** | Execution | LLM06 Excessive Agency (2023/2024) | ASI02 Tool Misuse & Exploitation, ASI05 Unexpected Code Execution (partial: argument rules) | `pre_tool_call` block |
| **Taint Guard** | Execution | LLM01 Prompt Injection / LLM06 Excessive Agency (2023/2024) | ASI01 Agent Goal Hijack, ASI02 Tool Misuse, ASI09 Human-Agent Trust Exploitation (a person approves) | `transform_tool_result` (taint), `pre_tool_call` approve/block |
| **Response Guard** | Output | LLM05 Improper Output Handling (2023/2024)¹ | n/a | `transform_llm_output` replace (with `hold_stream`) |
| **LLM-as-Judge** | Output | LLM09 (2023/2024: Overreliance) — later revision: Misinformation | ASI09 Human-Agent Trust Exploitation (partial) | `transform_llm_output` replace, judge via `ctx.llm` |
| **Cost Circuit Breaker** | Execution | LLM10 Unbounded Consumption (2023/2024) | ASI08 Cascading Agent Failures | `post_api_request` / `post_auxiliary_call` (meter), `pre_llm_call` block, `llm_request` (`tool_choice: none`), `pre_tool_call` block |
| **Grounding / Faithfulness Check** | Retrieval | LLM04 Data and Model Poisoning / LLM08 Vector and Embedding Weaknesses (2023/2024) | ASI06 Memory & Context Poisoning (partial) | `transform_tool_result` (collect), `transform_llm_output` replace |
| **Adversarial Self-Test** | n/a — evaluation | LLM01 Prompt Injection, LLM07 System Prompt Leakage (2023/2024) | ASI01, ASI09 | `/motta-guardrails-test`, `hermes motta-guardrails test` (live engine + policy) |
| **Red-Team Bridge** (Promptfoo / DeepTeam / Garak) | n/a — evaluation | LLM01 Prompt Injection (2023/2024) | ASI01, ASI09 | Python function + JSON-lines CLI over the live engine |
| **Compliance Report Exporter** | n/a — reporting | n/a — evidence for every row above | n/a | `/guardrails report`, `hermes motta-guardrails report` |
| **Observability Bridge** | n/a — telemetry | n/a | ASI08 Cascading Agent Failures | OpenTelemetry spans + `ctx.emit` events for every decision and metered call |
| **Channel Policy** | Dialog | n/a — adjusts the other rails per channel | n/a | `platforms.<platform>` layer of the policy cascade |

¹ LLM05 "Improper Output Handling" is the 2023/2024-edition risk most
directly addressed by validating the LLM's raw output before it propagates
downstream; Response Guard's final-response validation is this module's
primary OWASP LLM anchor.

## Rail coverage summary (NeMo Guardrails)

| Rail | Modules |
|---|---|
| Input | Scope & Intent Guard, PII Guard (inbound), Injection Guard |
| Dialog | Policy Engine, Channel Policy |
| Retrieval | Grounding / Faithfulness Check |
| Execution | Tool Call Guard, Cost Circuit Breaker |
| Output | PII Guard (outbound), Prompt Leak Guard, Response Guard, LLM-as-Judge |
| Cross-cutting (no single rail) | Adversarial Self-Test, Red-Team Bridge, Compliance Report Exporter, Observability Bridge |

## OWASP LLM Top 10 coverage summary (edition-qualified)

| Risk | Module(s) |
|---|---|
| LLM01 Prompt Injection (2023/2024) | Scope & Intent Guard, Injection Guard, Adversarial Self-Test, Red-Team Bridge |
| LLM02 Sensitive Information Disclosure (2023/2024) | PII Guard |
| LLM03 Supply Chain (2023/2024) | Policy Engine: `policy_version` + content hash stamped on every audit entry and report (which policy was in force for each decision) |
| LLM04 Data and Model Poisoning (2023/2024) | Grounding / Faithfulness Check |
| LLM05 Improper Output Handling (2023/2024) | Response Guard |
| LLM06 Excessive Agency (2023/2024) | Tool Call Guard |
| LLM07 System Prompt Leakage (2023/2024) | Prompt Leak Guard |
| LLM08 Vector and Embedding Weaknesses (2023/2024) | Grounding / Faithfulness Check |
| LLM09 (2023/2024: Overreliance) — later revision: Misinformation | LLM-as-Judge |
| LLM10 Unbounded Consumption (2023/2024) | Cost Circuit Breaker |

## OWASP Agentic Applications 2026 coverage summary

| Risk (ASI0x) | Module(s) | Why it applies here |
|---|---|---|
| ASI01 Agent Goal Hijack | Scope & Intent Guard, Injection Guard, Adversarial Self-Test, Red-Team Bridge | Blocks/tests attempts to redirect the agent off its authorized scope |
| ASI02 Tool Misuse & Exploitation | Tool Call Guard | Validates/blocks out-of-policy tool invocations before execution |
| ASI03 Identity & Privilege Abuse | Policy Engine | Defines and enforces per-project/client authorization boundaries |
| ASI08 Cascading Agent Failures | Cost Circuit Breaker, Observability Bridge | Caps spend and surfaces drift before a single failure cascades across calls/sessions |
| ASI09 Human-Agent Trust Exploitation | Adversarial Self-Test, Red-Team Bridge | Exercises multi-turn and social-engineering-style escalation against the agent |

ASI04 (Agentic Supply Chain), ASI07 (Insecure Inter-Agent Communication) and
ASI10 (Rogue Agents) have no dedicated module; ASI05 and ASI06 are covered only
partially (tool argument rules; untrusted tool content and grounding). The gaps
are listed so they are explicit rather than silently dropped.

## Scope of this document

This table covers the 14 modules listed in `README.md`'s "Modules" table plus
the Red-Team Bridge, an extension of the Adversarial Self-Test.
