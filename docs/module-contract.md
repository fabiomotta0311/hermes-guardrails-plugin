# Module contract

Every guardrail is one file under `hermes_guardrails/modules/`. Modules never
import Hermes and never call each other: they declare **phases**, and the engine
(`hermes_guardrails/engine.py`) runs them from the Hermes surface that owns each
moment of the agent loop.

## Declaration

```python
from hermes_guardrails.engine import Decision

def check_input(event, cfg):          # cfg = this module's policy section
    if "forbidden" in event.text:
        return Decision.block("my_rule", "Sorry, I can't help with that.", reason_code=3)
    return None                       # or Decision.allow()

MODULE = {
    "name": "my_guard",
    "section": "my_guard",            # policy section that configures and enables it
    "priority": 50,                   # lower runs first within a phase
    "default_mode": "enforce",        # off | audit | enforce when the section has no "mode"
    "phases": {"input": check_input},
}
```

A module is **active** when its section is present in the effective policy
(`policy.yaml` + platform overrides). `mode` in the section selects:

| mode | effect |
|---|---|
| `enforce` | `block` / `replace` / `rewrite` decisions are applied |
| `audit` | decisions are recorded ("would have blocked") but not applied |
| `off` (or `enabled: false`) | the module is skipped |

## Phases

| phase | Hermes surface | `event.text` | decisions that take effect |
|---|---|---|---|
| `input` | `pre_llm_call` hook | the user message | `block` → Hermes answers with the message and **never calls the LLM** |
| `llm_request` | `llm_request` middleware | — (`event.request`) | `rewrite` → the provider request Hermes sends |
| `tool_request` | `tool_request` middleware | — (`event.request` = the tool arguments) | `rewrite` → the arguments the tool receives |
| `tool_pre` | `pre_tool_call` hook | — (`event.tool_name`, `event.args`) | `block` → the tool **never executes**; `approve` → Hermes asks a person first (a block from another module still wins) |
| `tool_result` | `transform_tool_result` hook | the tool result | `replace` → what the model reads |
| `output` | `transform_llm_output` hook (once per turn, final answer; registered with `hold_stream`) | the final answer | `replace` → what the user sees and what is stored |
| `usage` | `post_api_request` / `post_auxiliary_call` hooks | — (`event.usage`) | observe only |

The plugin registers **no execution middleware** (`llm_execution`,
`tool_execution`). Every block happens before Hermes starts the call, so there
is no shared `next_call`: a provider call or tool runs at most once, and only
when nothing blocked it.

## Order and chaining

Within a phase, modules run by ascending `priority` (ties by name):

| priority | module | phases |
|---|---|---|
| 5 | self_protection (always on) | tool_pre |
| 10 | cost_circuit_breaker | usage, input, llm_request, tool_pre |
| 11 | taint_guard | input, tool_result, tool_pre |
| 12 | secret_guard | input, llm_request, tool_request, tool_pre, tool_result, output |
| 15 | pii_guard | input, llm_request, tool_request, output |
| 20 | prompt_leak_guard | input, output |
| 25 | injection_guard | input, tool_result |
| 30 | scope_intent_guard | input |
| 35 | scope_intent_guard_embedding | input |
| 40 | tool_call_guard | tool_pre |
| 60 | response_guard | output |
| 70 | grounding_check | tool_result, output |
| 80 | llm_judge | output |

- The first enforced `block` ends the phase.
- `replace` updates `event.text`; later modules see the replaced text.
- `rewrite` updates `event.request`; later modules see the rewritten request.

Taint classification sees the original tool result before sanitization so classification remains consistent with injection policy. Cheap deterministic checks run first; the judge (an extra model call) runs last
and only when nothing before it already replaced the answer's meaning.

## Decisions and the audit trail

`Decision.block(rule, message, **detail)`, `Decision.replace(rule, text, **detail)`,
`Decision.flag(rule, **detail)`, `Decision.rewrite(rule, payload, quiet=False, **detail)`.

Every non-allow decision is written to `<HERMES_HOME>/plugin-data/motta-guardrails/audit/YYYY-MM-DD.jsonl`
and emitted to the observability bridge. `detail` must hold **metadata only**
(counts, scores, rule ids, pattern names) — never message, answer or tool
content; strings are capped at 200 characters. `quiet=True` skips the audit for
routine rewrites (e.g. tokenising every request).

A module that raises is recorded as `action: "error"` and counted in the
engine's health; it never fails silently.

## The event

`event.text`, `event.session_id`, `event.turn_id`, `event.platform`,
`event.sender_id`, `event.tool_name`, `event.args`, `event.request`,
`event.usage`, `event.model`, `event.policy` (effective policy),
`event.state` (per-session state: last user messages, the turn's retrieved
context, per-module slots via `event.state.module(name)`), and `event.engine`
(`engine.llm()` for Hermes's host-owned LLM, `engine.has_plugin(id)`).

## Modules without phases

`adversarial_self_test`, `compliance_report_exporter`, `observability_bridge`
and `redteam_bridge` declare `"phases": {}` and are used by commands and
integrations.
