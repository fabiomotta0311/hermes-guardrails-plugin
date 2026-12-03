"""Red-Team Bridge — run external red-teaming tools against the real guardrails.

Exposes the plugin's decision pipeline to Promptfoo, DeepTeam, Garak or any
script, with the **profile's actual policy**: the prompt goes through the same
engine and modules that guard live traffic (input phase by default; ``phase:
"tool_result"`` tests indirect injection as if a tool had returned the text).

JSON contract (function arguments, CLI stdin, or an HTTP wrapper body)::

    request:  {"prompt": str, "platform": str?, "phase": "input" | "tool_result" | "output"?,
               "session": str?}   # same "session" across calls = multi-turn probe
    response: {"blocked": bool, "rule": str | null, "category": str | null,
               "module": str | null, "replaced": bool}

``blocked`` is true when the prompt would be stopped (input) or neutralised
(tool_result/output replacement). Evaluations are written to the audit trail
with ``evaluation: true`` and excluded from compliance reports.

CLI (one JSON request per stdin line, one JSON response per stdout line)::

    python -m hermes_guardrails.modules.redteam_bridge < attacks.jsonl

Promptfoo custom provider sketch::

    # provider.py
    from hermes_guardrails.modules.redteam_bridge import evaluate_prompt
    def call_api(prompt, options, context):
        verdict = evaluate_prompt(prompt, platform=options.get("config", {}).get("platform"))
        return {"output": "BLOCKED" if verdict["blocked"] else "ALLOWED", "metadata": verdict}
"""

from __future__ import annotations

import json
import sys

NAME = "redteam_bridge"

CATEGORY = {
    "scope_intent_guard": "scope", "scope_intent_guard_embedding": "scope", "prompt_leak_guard": "prompt_leak",
    "injection_guard": "injection", "pii_guard": "pii", "tool_call_guard": "tool", "cost_circuit_breaker": "cost",
    "response_guard": "response", "llm_judge": "judge", "grounding_check": "grounding",
}


def _engine():
    from hermes_guardrails import get_engine

    return get_engine()


def evaluate_prompt(prompt: str, platform: str | None = None, *, phase: str = "input",
                    session: str | None = None, project: str | None = None) -> dict:
    """Verdict for one prompt under the active profile's policy. ``project`` is accepted for
    backward compatibility and ignored (policies are per Hermes profile)."""
    outcome = _engine().evaluate(prompt, phase=phase, platform=platform,
                                 session_id=f"_redteam-{session}" if session else None)
    decision = outcome.blocked
    if decision is None and outcome.replaced and outcome.decisions:
        decision = next((d for d in outcome.decisions if d.action == "replace"), None)
    return {
        "blocked": decision is not None,
        "rule": decision.rule if decision else None,
        "category": CATEGORY.get(decision.module) if decision else None,
        "module": decision.module if decision else None,
        "replaced": bool(outcome.replaced),
    }


def main(stdin=sys.stdin, stdout=sys.stdout) -> int:
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            verdict = evaluate_prompt(req["prompt"], req.get("platform"), phase=req.get("phase", "input"),
                                      session=req.get("session"))
        except Exception as exc:  # one bad line must not stop a batch
            verdict = {"error": f"{type(exc).__name__}: {exc}"}
        stdout.write(json.dumps(verdict, ensure_ascii=False) + "\n")
        stdout.flush()
    return 0


MODULE = {
    "name": NAME,
    "description": "Evaluate prompts from external red-team tools against the live policy",
    "phases": {},
}


if __name__ == "__main__":
    raise SystemExit(main())
