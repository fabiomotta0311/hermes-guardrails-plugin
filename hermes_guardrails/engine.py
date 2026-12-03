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

PHASES = ("input", "llm_request", "tool_request", "tool_pre", "tool_result", "output", "usage")
MODES = ("off", "audit", "enforce")

ALLOW, BLOCK, REPLACE, FLAG, REWRITE = "allow", "block", "replace", "flag", "rewrite"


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
    description: str = ""

    @classmethod
    def from_declaration(cls, decl: dict) -> "ModuleSpec":
        return cls(
            name=decl["name"],
            phases={p: fn for p, fn in (decl.get("phases") or {}).items() if p in PHASES and callable(fn)},
            priority=int(decl.get("priority", 100)),
            section=decl.get("section") or "",
            default_mode=decl.get("default_mode", "enforce"),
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
            return "off"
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

    def run(self, event: Event) -> Outcome:
        outcome = Outcome()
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
                self._record_error(spec, event, exc, mode)
                continue
            self._mark_ok(spec)
            if decision is None or decision.action == ALLOW:
                continue
            decision.module = spec.name
            enforced = mode == "enforce" and decision.action in (BLOCK, REPLACE, REWRITE)
            outcome.decisions.append(decision)
            if not decision.quiet:
                self.record(event, decision, mode=mode, enforced=enforced)
            if not enforced:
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
            from hermes_guardrails.modules.pii_guard import redact

            entry["detail"]["excerpt"] = redact(event.text)[0][:160]
        record = audit.write(entry)
        for sink in list(self.sinks):
            try:
                sink(record)
            except Exception:
                logger.debug("motta-guardrails: sink failed", exc_info=True)
        return record

    def _record_error(self, spec: ModuleSpec, event: Event, exc: Exception, mode: str) -> None:
        logger.exception("motta-guardrails: module %s failed in phase %s", spec.name, event.phase)
        with self._health_lock:
            h = self.health.setdefault(spec.name, {"errors": 0})
            h["errors"] += 1
            h["last_error"] = f"{type(exc).__name__}: {exc}"[:300]
            h["last_error_phase"] = event.phase
        decision = Decision("error", "module_exception", None, {"error_type": type(exc).__name__})
        decision.module = spec.name
        self.record(event, decision, mode=mode, enforced=False)

    def _mark_ok(self, spec: ModuleSpec) -> None:
        with self._health_lock:
            self.health.setdefault(spec.name, {"errors": 0})["ok"] = True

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
                 session_id: str | None = None, policy: dict | None = None) -> Outcome:
        """Run one phase on ``text`` outside a live turn (red-team bridge, self-test).

        Decisions are audited with ``evaluation: true`` so reports can tell them apart.
        ``session_id`` keeps state across calls (multi-turn probes); by default each call is isolated.
        """
        import uuid

        sid = session_id or f"_eval-{uuid.uuid4().hex[:12]}"
        event = self.new_event(phase, session_id=sid, platform=platform, text=text or "", tool_name=tool_name,
                               turn_id=f"eval-{uuid.uuid4().hex[:8]}", extra={"evaluation": True})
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
