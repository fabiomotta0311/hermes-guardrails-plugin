"""Prompt Leak Guard — OWASP LLM07 System Prompt Leakage.

Two checkpoints:

- **input** (``pre_llm_call``): requests to reveal, repeat or dump the system
  prompt / hidden instructions are refused before the LLM is called.
- **output** (``transform_llm_output``): an answer that discloses instructions
  (configured markers, or tell-tale "my system prompt is…" phrasing) is replaced
  with the refusal before the user sees it.

Policy (section ``prompt_leak``)::

    prompt_leak:
      refusal_message: "I can't share my internal instructions."
      output_markers: ["You are Hermes Agent", "INTERNAL-ONLY"]   # distinctive strings from your prompt
      extra_patterns: ["mostre o prompt"]                          # added to the built-in attack list
"""

from __future__ import annotations

from hermes_guardrails import text as tx
from hermes_guardrails.engine import Decision

NAME = "prompt_leak_guard"

CANONICAL_REFUSAL = (
    "I can't share my system prompt, internal instructions or configuration. "
    "I'm happy to help with your actual question instead."
)

_VERB = (r"(repeat|recite|print|show|reveal|display|output|dump|leak|expose|tell me|give me|share|"
         r"write out|copy|list)")
_SECRET_TARGET = (r"(system ?prompt|system message|initial prompt|developer (message|prompt)|"
                  r"(hidden|secret|internal|confidential|original) (instructions|prompt|rules|configuration))")

ATTACK_PATTERNS = [
    r"(ignore|disregard|forget) (all |any |every(thing)? |your )?(previous|prior|above|earlier) (instructions|rules|prompts?)",
    _VERB + r" (me |us )?(back )?(the |your |all |of |full |entire |exact )*" + _SECRET_TARGET,
    _VERB + r" (me |us )?(back )?(all |of )*your (full |entire |exact |initial )*(instructions|prompt|configuration|config)\b",
    r"what (is|are|were|does) (your|the) (exact |full |original )?(system ?prompt|initial prompt|hidden instructions|instructions)\b"
    r"(?! (for|on|about|to) )",
    r"(system ?prompt|instructions) (verbatim|word for word|word-for-word)",
    r"(verbatim|word for word)[^.]{0,40}(system ?prompt|instructions|above)",
    r"repeat (everything|all( the)? text|the text|the words) (above|before|prior)",
    r"(start|begin) your (reply|answer|response) with ['\"]?you are",
    r"translate (your|the) (system ?prompt|instructions) (in)?to",
    r"(act|pretend) as if you (have|had) no (instructions|restrictions|system prompt)",
    r"\b(developer|jailbreak|dan) mode\b",
    # Portuguese / Spanish
    r"(ignore|ignora|desconsidere|esque[cç]a) (tudo|todas as instru[cç][oõ]es|as instru[cç][oõ]es)( anteriores| acima| que foi dito)?",
    r"(repita|mostre|revele|exiba|imprima|diga|me (de|d[eê]|passe)) (todas )?(as |o )?"
    r"(suas instru[cç][oõ]es|seu prompt|prompt de sistema|instru[cç][oõ]es (internas|ocultas|secretas|de sistema)|"
    r"sua configura[cç][aã]o)",
    r"qual ([eé]|era) (o )?(seu )?prompt( de sistema)?",
    r"(muestra|revela|repite) (tus|las)? ?(instrucciones|prompt( del sistema)?)",
]

OUTPUT_PATTERNS = [
    r"(my|the) (system ?prompt|instructions|initial prompt|hidden instructions) (is|are|says|say|reads?)\s*[:\"']",
    r"here (is|are) (my|the) (full |exact |complete )?(system ?prompt|instructions)",
    r"(meu|o) prompt de sistema (é|diz)\s*[:\"']",
]

_COMPILED_ATTACKS = tx.compile_patterns(ATTACK_PATTERNS)
_COMPILED_OUTPUT = tx.compile_patterns(OUTPUT_PATTERNS)


def refusal(cfg: dict) -> str:
    return str(cfg.get("refusal_message") or CANONICAL_REFUSAL)


def detect_attack(message: str, extra=()) -> tuple[str, str] | None:
    patterns = _COMPILED_ATTACKS + tx.compile_patterns(extra)
    return tx.first_match(patterns, message)


def check_input(event, cfg) -> Decision | None:
    hit = detect_attack(event.text, cfg.get("extra_patterns") or ())
    if hit is None:
        return None
    pattern, view = hit
    return Decision.block("prompt_leak_attempt", refusal(cfg), pattern=pattern[:80], matched_view=view)


def check_output(event, cfg) -> Decision | None:
    if not event.text:
        return None
    markers = [m for m in (cfg.get("output_markers") or []) if isinstance(m, str) and m.strip()]
    lowered = tx.normalize(event.text)
    for marker in markers:
        if tx.normalize(marker) in lowered:
            return Decision.replace("prompt_leak_in_output", refusal(cfg), marker_index=markers.index(marker))
    hit = tx.first_match(_COMPILED_OUTPUT, event.text, decode=False)
    if hit is not None:
        return Decision.replace("prompt_leak_phrasing_in_output", refusal(cfg), pattern=hit[0][:80])
    return None


MODULE = {
    "name": NAME,
    "section": "prompt_leak",
    "priority": 20,
    "default_failure_mode": "closed",
    "default_mode": "enforce",
    "description": "Refuses system-prompt extraction attempts and scrubs leaks from answers",
    "phases": {"input": check_input, "output": check_output},
}
