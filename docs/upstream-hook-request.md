# Upstream request: a request middleware for auxiliary LLM calls

Ready to open as an issue on [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent/issues),
following "Asking for a hook" in the catalog submission guide.

---

**Title:** Plugin seam to rewrite auxiliary LLM requests (`auxiliary_request` middleware)

**What we need.** A request middleware for auxiliary calls (`agent/auxiliary_client.py` —
title generation, context compression, MoA advisors, vision, approvals, `ctx.llm`) with the
same contract as `llm_request`: callbacks receive the request kwargs plus `aux_task`,
`session_id`, `platform`, and may return `{"request": {...}}` to replace them.

**Why.** Privacy plugins (Motta Guardrails, privacy-shield, redactgate, local-scout) tokenise
personal data and credentials in main-loop requests through `llm_request`, but auxiliary
calls carry the same conversation text — the first user message goes to title generation, the
whole history to compression — and today there is no public surface to rewrite them.
`pre_auxiliary_call` is an observer. The result is that a user who turned on PII tokenisation
still sends the raw values to the provider through auxiliary calls, which the plugins can only
disclose, not prevent.

**Proposed shape.**

```python
# hermes_cli/middleware.py
AUXILIARY_REQUEST_MIDDLEWARE = "auxiliary_request"

def apply_auxiliary_request_middleware(request: dict, **context) -> RequestMiddlewareResult:
    ...  # same chain as apply_llm_request_middleware; context includes aux_task
```

called in `auxiliary_client.call_llm` (and the async path) right before dispatch.

**Consumer.** `motta-guardrails` will register it for its PII and Secret Guard tokenisation on the
day it ships; the tokenisation code is already shared with `llm_request`.
