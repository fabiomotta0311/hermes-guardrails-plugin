"""The guardrails orchestrator.

Modules never talk to Hermes directly. They declare *phases* and the engine runs
them, in ``priority`` order, from the Hermes hook that owns that moment:

=============  ===========================  ==============================================
phase          Hermes surface               what a module may return
=============  ===========================  ==============================================
``input``      ``pre_llm_call`` hook        ``block`` (Hermes skips the LLM entirely)
``llm_request``  ``llm_request`` middleware  ``rewrite`` the provider request (PII tokens, tool_choice)
``tool_request``  ``tool_request`` middleware  ``rewrite`` the tool arguments (e.g. restore PII tokens)
``tool_pre``   ``pre_tool_call`` hook       ``block`` (Hermes never executes the tool)
``tool_result``  ``transform_tool_result``  ``replace`` (what the model sees)
``output``     ``transform_llm_output``     ``replace`` (what the user sees)
``usage``      ``post_api_request``         observe only (metering)
=============  ===========================  ==============================================

The plugin registers no *execution* middleware (``llm_execution`` /
``tool_execution``): every block happens before Hermes starts the call, so there
is no ``next_call`` to share between modules and nothing can run twice.

When a module raises, its ``failure_mode`` decides (``failure_mode`` in the
module's section or ``modules.<name>``, else the policy's top-level
``failure_mode``, else the module default): ``closed`` blocks the input/tool call
or replaces the tool result/answer with a safe message; ``open`` lets it through.
Both are recorded (``action: error``, ``detail.handled: blocked|bypassed``); the
request-rewrite phases (``llm_request``, ``tool_request``) and ``usage`` cannot block
and are always ``bypassed``. A policy that fails validation is treated as a
failure of every blocking phase (closed unless the profile settings say
``failure_mode: open``).

Per module, the policy section's ``mode`` decides what a decision does:
``enforce`` applies it, ``audit`` only records it ("would have blocked"), ``off``
skips the module. Every non-allow decision, enforced or not, goes to the audit
trail and the observability bridge.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from hermes_guardrails import audit, policy as policy_mod
from hermes_guardrails.state import SessionState, SessionStore

logger = logging.getLogger("motta_guardrails.engine")

BLOCKING_PHASES = {"input": "block", "tool_pre": "block", "tool_result": "replace", "output": "replace"}
DEFAULT_FAILURE_MESSAGE = (
    "I can't process this right now because a safety check is temporarily unavailable. "
    "Please try again in a moment."
)
DEFAULT_TOOL_RESULT_WITHHELD = (
    "[guardrails] Tool output withheld: the safety check for tool results is unavailable. "
    "Tell the user the information could not be verified."
)

PHASES = ("input", "llm_request", "tool_request", "tool_pre", "tool_result", "output", "usage")
MODES = ("off", "audit", "enforce")

ALLOW, BLOCK, REPLACE, FLAG, REWRITE, APPROVE, NOTE = (
    "allow", "block", "replace", "flag", "rewrite", "approve", "note")


@dataclass
class Decision:
    action: str = ALLOW
    rule: str = ""
    message: str | None = None  # block: text shown instead; replace: the new text
    detail: dict = field(default_factory=dict)  # metadata only, never raw content
    module: str = ""
    payload: Any = None  # rewrite: the new request / arguments
    quiet: bool = False  # rewrite: routine transformation, not an audit-worthy event

    @classmethod
    def allow(cls) -> "Decision":
        return cls(ALLOW)

    @classmethod
    def block(cls, rule: str, message: str, **detail) -> "Decision":
        return cls(BLOCK, rule, message, detail)

    @classmethod
    def replace(cls, rule: str, text: str, **detail) -> "Decision":
        return cls(REPLACE, rule, text, detail)

    @classmethod
    def flag(cls, rule: str, **detail) -> "Decision":
        return cls(FLAG, rule, None, detail)

    @classmethod
    def note(cls, rule: str, message: str, **detail) -> "Decision":
        """input phase: add ``message`` to the agent's context for this turn (pre_llm_call context)."""
        return cls(NOTE, rule, message, detail)

    @classmethod
    def approve(cls, rule: str, message: str, **detail) -> "Decision":
        """Ask a person (Hermes's own approval gate) before the tool runs."""
        return cls(APPROVE, rule, message, detail)

    @classmethod
    def rewrite(cls, rule: str, payload: Any, *, quiet: bool = False, **detail) -> "Decision":
        return cls(REWRITE, rule, None, detail, payload=payload, quiet=quiet)


@dataclass
class Event:
    """Everything a phase handler may look at. ``text`` is the payload of the phase:
    the user message (input), the tool result (tool_result) or the final answer (output)."""

    phase: str
    engine: "Engine"
    state: SessionState
    policy: dict
    text: str = ""
    session_id: str = ""
    turn_id: str = ""
    task_id: str = ""
    platform: str = ""
    sender_id: str = ""
    model: str = ""
    provider: str = ""
    tool_name: str = ""
    args: dict = field(default_factory=dict)
    request: dict = field(default_factory=dict)
    history: list = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict)

    def section(self, name: str) -> dict:
        value = self.policy.get(name)
        return value if isinstance(value, dict) else {}


@dataclass
class Outcome:
    blocked: Decision | None = None
    approval: Decision | None = None  # tool_pre: ask a person first (a later block still wins)
    notes: list = field(default_factory=list)  # input: context added for the agent this turn
    text: str | None = None  # final text after replacements (None = unchanged)
    request: dict | None = None  # rewritten provider request (None = unchanged)
    decisions: list = field(default_factory=list)

    @property
    def replaced(self) -> bool:
        return self.text is not None


@dataclass
class ModuleSpec:
    name: str
    phases: dict
    priority: int = 100
    section: str = ""
    default_mode: str = "enforce"
    default_failure_mode: str = "open"
    always_on: bool = False
    internal: bool = False  # plumbing (drill observers): hidden from status and the cockpit
    description: str = ""

    @classmethod
    def from_declaration(cls, decl: dict) -> "ModuleSpec":
        return cls(
            name=decl["name"],
            phases={p: fn for p, fn in (decl.get("phases") or {}).items() if p in PHASES and callable(fn)},
            priority=int(decl.get("priority", 100)),
            section=decl.get("section") or "",
            default_mode=decl.get("default_mode", "enforce"),
            default_failure_mode=decl.get("default_failure_mode", "open"),
            always_on=bool(decl.get("always_on", False)),
            internal=bool(decl.get("internal", False)),
            description=decl.get("description", ""),
        )


class Engine:
    def __init__(self, modules: Iterable[dict], *, policy_store: policy_mod.PolicyStore | None = None,
                 sessions: SessionStore | None = None) -> None:
        specs = [ModuleSpec.from_declaration(m) for m in modules if m.get("name")]
        self.modules: list[ModuleSpec] = sorted(specs, key=lambda m: (m.priority, m.name))
        self.policies = policy_store or policy_mod.PolicyStore()
        self.sessions = sessions or SessionStore()
        self.ctx: Any = None  # Hermes PluginContext once registered
        self.sinks: list[Callable[[dict], None]] = []
        self.health: dict[str, dict] = {}
        self._health_lock = threading.Lock()
        self.silent = False  # replay/backtest engines: decisions are returned, never written or emitted
        self.policies.on_change = self._policy_changed

    def _policy_changed(self, old_hash: str | None, new_hash: str, source: str | None, version: str) -> None:
        """Policy change log: every change of the effective policy lands in the audit trail."""
        if old_hash is None:
            return
        event = Event(phase="policy", engine=self, state=self.sessions.get("_policy"),
                      policy={"_meta": {"policy_version": version, "policy_hash": new_hash}})
        decision = Decision(FLAG, "policy_changed", None, {"from_hash": old_hash, "to_hash": new_hash,
                                                           "source": (source or "")[-120:]})
        decision.module = "policy"
        self.record(event, decision, mode="audit", enforced=False)

    # -- configuration --------------------------------------------------------------------------

    def module(self, name: str) -> ModuleSpec | None:
        return next((m for m in self.modules if m.name == name), None)

    def mode_of(self, spec: ModuleSpec, policy: dict) -> str:
        """Module mode: ``modules.<name>.mode`` wins, else the section's ``mode``, else the module
        default when its section is present; ``off`` when neither names the module."""
        override = (policy.get("modules") or {}).get(spec.name)
        if isinstance(override, dict) and override.get("mode"):
            mode = str(override["mode"]).lower()
            return mode if mode in MODES else spec.default_mode
        if not spec.section:
            return "off"
        section = policy.get(spec.section)
        if section is None:
            return spec.default_mode if spec.always_on else "off"
        if not isinstance(section, dict):
            return spec.default_mode
        if section.get("enabled") is False:
            return "off"
        mode = str(section.get("mode", spec.default_mode)).lower()
        return mode if mode in MODES else spec.default_mode

    def policy_for(self, platform: str | None, *, sender_id: str | None = None,
                   parent_session_id: str | None = None) -> dict:
        return self.policies.resolve(platform, sender_id=sender_id, parent_session_id=parent_session_id)

    # -- running phases -------------------------------------------------------------------------

    def failure_mode_of(self, spec: ModuleSpec | None, policy: dict) -> str:
        if spec is not None:
            override = (policy.get("modules") or {}).get(spec.name)
            if isinstance(override, dict) and override.get("failure_mode") in ("open", "closed"):
                return override["failure_mode"]
            section = policy.get(spec.section) if spec.section else None
            if isinstance(section, dict) and section.get("failure_mode") in ("open", "closed"):
                return section["failure_mode"]
        if policy.get("failure_mode") in ("open", "closed"):
            return policy["failure_mode"]
        return spec.default_failure_mode if spec is not None else "closed"

    def _failure_message(self, event: Event) -> str:
        return str(event.policy.get("failure_message") or DEFAULT_FAILURE_MESSAGE)

    def _fail(self, event: Event, outcome: Outcome, module: str, rule: str, failure_mode: str, mode: str,
              **detail) -> bool:
        """Apply a failure according to ``failure_mode``; returns True when the phase must stop."""
        effect = BLOCKING_PHASES.get(event.phase) if failure_mode == "closed" else None
        handled = "blocked" if effect else "bypassed"
        decision = Decision("error", rule, None, {**detail, "failure_mode": failure_mode, "handled": handled})
        decision.module = module
        outcome.decisions.append(decision)
        self.record(event, decision, mode=mode, enforced=bool(effect))
        if effect == "block":
            outcome.blocked = Decision.block(rule, self._failure_message(event))
            outcome.blocked.module = module
            if event.phase == "input":
                event.state.blocked_turns.add(event.turn_id or "_")
            return True
        if effect == "replace":
            text = DEFAULT_TOOL_RESULT_WITHHELD if event.phase == "tool_result" else self._failure_message(event)
            event.text = text
            outcome.text = text
        return False

    def run(self, event: Event) -> Outcome:
        outcome = Outcome()
        if self.policies.error and event.phase in BLOCKING_PHASES and not event.extra.get("evaluation"):
            mode = self.failure_mode_of(None, self.policies.fallback_settings())
            self._warn_once("policy", f"policy is invalid, failing {mode}: {self.policies.error}")
            with self._health_lock:
                self.health.setdefault("_policy", {"errors": 0})["errors"] += 1
            if self._fail(event, outcome, "policy", "policy_invalid", mode, "enforce"):
                return outcome
            if mode == "closed":
                return outcome
        for spec in self.modules:
            handler = spec.phases.get(event.phase)
            if handler is None:
                continue
            mode = self.mode_of(spec, event.policy)
            if mode == "off":
                continue
            try:
                decision = handler(event, event.section(spec.section))
            except Exception as exc:  # recorded, never silent
                self._record_error(spec, event, exc)
                failure_mode = self.failure_mode_of(spec, event.policy)
                if self._fail(event, outcome, spec.name, "module_exception", failure_mode, mode,
                              error_type=type(exc).__name__):
                    return outcome
                continue
            self._mark_ok(spec)
            if decision is None or decision.action == ALLOW:
                continue
            decision.module = spec.name
            enforced = mode == "enforce" and decision.action in (BLOCK, REPLACE, REWRITE, APPROVE, NOTE)
            if not decision.quiet:
                with self._health_lock:
                    h = self.health.setdefault(spec.name, {"errors": 0, "ok": 0})
                    key = "enforced" if enforced else "recorded"
                    h[key] = int(h.get(key) or 0) + 1
            outcome.decisions.append(decision)
            if not decision.quiet:
                self.record(event, decision, mode=mode, enforced=enforced)
            if not enforced:
                continue
            if decision.action == NOTE and decision.message:
                outcome.notes.append(decision.message)
                continue
            if decision.action == APPROVE and outcome.approval is None:
                outcome.approval = decision
                continue
            if decision.action == BLOCK:
                outcome.blocked = decision
                if event.phase == "input":
                    event.state.blocked_turns.add(event.turn_id or "_")
                return outcome
            if decision.action == REPLACE and decision.message is not None:
                event.text = decision.message
                outcome.text = decision.message
            if decision.action == REWRITE and isinstance(decision.payload, dict):
                event.request = decision.payload
                outcome.request = decision.payload
        return outcome

    # -- audit / telemetry ----------------------------------------------------------------------

    def record(self, event: Event, decision: Decision, *, mode: str, enforced: bool) -> dict:
        if self.silent:
            return {}
        meta = event.policy.get("_meta") or {}
        entry = {
            "module": decision.module,
            "phase": event.phase,
            "rule": decision.rule,
            "action": decision.action,
            "enforced": enforced,
            "mode": mode,
            "session_id": event.session_id,
            "turn_id": event.turn_id,
            "platform": event.platform,
            "tool_name": event.tool_name or None,
            "policy_version": meta.get("policy_version", ""),
            "policy_hash": meta.get("policy_hash", ""),
            "detail": dict(decision.detail),
        }
        if event.extra.get("evaluation"):
            entry["evaluation"] = True  # red-team / self-test traffic, excluded from compliance reports
        audit_cfg = event.section("audit")
        if audit_cfg.get("include_excerpts") and event.text:
            # The audit step deliberately happens before any decision takes
            # effect. Never rely on the later provider/output sanitization.
            # Omit credential-bearing or unredactable excerpts entirely,
            # independent of the Secret Guard's mode or configured types.
            try:
                from hermes_guardrails.modules.pii_guard import redact
                from hermes_guardrails.modules.secret_guard import find

                if not find(event.text):
                    entry["detail"]["excerpt"] = redact(event.text)[0][:160]
            except Exception:
                pass  # retain the metadata and the enforcement decision
        record = audit.write(entry)
        for sink in list(self.sinks):
            try:
                sink(record)
            except Exception:
                logger.debug("motta-guardrails: sink failed", exc_info=True)
        return record

    def _record_error(self, spec: ModuleSpec, event: Event, exc: Exception) -> None:
        with self._health_lock:
            h = self.health.setdefault(spec.name, {"errors": 0, "ok": 0})
            h["errors"] += 1
            h["last_error"] = f"{type(exc).__name__}: {exc}"[:300]
            h["last_error_phase"] = event.phase
            first = h["errors"] == 1
        if first:
            logger.exception("motta-guardrails: module %s failed in phase %s", spec.name, event.phase)
        else:  # warn once, then keep it quiet: every failure is still in the audit trail and health
            logger.debug("motta-guardrails: module %s failed again in phase %s", spec.name, event.phase,
                         exc_info=True)

    def _warn_once(self, key: str, message: str) -> None:
        with self._health_lock:
            seen = self.health.setdefault("_warned", {"errors": 0})
            if seen.get(key) == message:
                return
            seen[key] = message
        logger.warning("motta-guardrails: %s", message)

    def _mark_ok(self, spec: ModuleSpec) -> None:
        with self._health_lock:
            h = self.health.setdefault(spec.name, {"errors": 0, "ok": 0})
            h["ok"] = int(h.get("ok") or 0) + 1

    # -- helpers for modules --------------------------------------------------------------------

    def new_event(self, phase: str, *, session_id: str = "", platform: str | None = None, **kw) -> Event:
        state = self.sessions.get(session_id)
        if platform:
            state.platform = platform
        sender = kw.get("sender_id") or state.sender_id
        if kw.get("sender_id"):
            state.sender_id = kw["sender_id"]
        if kw.get("parent_session_id"):
            state.parent_session_id = kw.pop("parent_session_id")
        kw.pop("parent_session_id", None)
        effective_platform = platform or state.platform
        policy = self.policy_for(effective_platform, sender_id=sender, parent_session_id=state.parent_session_id)
        return Event(
            phase=phase, engine=self, state=state, policy=policy,
            session_id=session_id or "", platform=effective_platform or "", **kw,
        )

    def evaluate(self, text: str, *, phase: str = "input", platform: str | None = None, tool_name: str = "",
                 session_id: str | None = None, policy: dict | None = None, args: dict | None = None) -> Outcome:
        """Run one phase on ``text`` outside a live turn (red-team bridge, self-test).

        Decisions are audited with ``evaluation: true`` so reports can tell them apart.
        ``session_id`` keeps state across calls (multi-turn probes); by default each call is isolated.
        """
        import uuid

        sid = session_id or f"_eval-{uuid.uuid4().hex[:12]}"
        event = self.new_event(phase, session_id=sid, platform=platform, text=text or "", tool_name=tool_name,
                               args=dict(args or {}), turn_id=f"eval-{uuid.uuid4().hex[:8]}",
                               extra={"evaluation": True})
        if policy is not None:
            event.policy = policy_mod.resolve(policy_mod.combine({}, policy), platform)
        outcome = self.run(event)
        if phase == "input":
            event.state.remember_user_message(text or "")
        if session_id is None:
            self.sessions.drop(sid)
        return outcome

    def has_plugin(self, plugin_id: str) -> bool:
        if self.ctx is None:
            return False
        try:
            return bool(self.ctx.has_plugin(plugin_id))
        except Exception:
            return False

    def llm(self):
        """Hermes's host-owned LLM facade (``ctx.llm``), or ``None`` outside Hermes."""
        if self.ctx is None:
            return None
        try:
            return self.ctx.llm
        except Exception:
            logger.debug("motta-guardrails: ctx.llm unavailable", exc_info=True)
            return None
