"""Per-session runtime state shared between hooks.

Hermes hands each hook a different slice of context: ``pre_llm_call`` knows the
platform and sender, ``pre_tool_call`` only the session and turn,
``transform_llm_output`` the final text. The engine stitches them together here,
keyed by ``session_id``. Bounded (LRU) so a long-running gateway does not grow
without limit; nothing here is persisted except what modules choose to persist.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

MAX_SESSIONS = 2000
MAX_TURNS_KEPT = 8


@dataclass
class SessionState:
    session_id: str
    platform: str = ""
    sender_id: str = ""
    parent_session_id: str = ""
    last_user_message: str = ""
    recent_user_messages: list[str] = field(default_factory=list)
    blocked_turns: set[str] = field(default_factory=set)
    turn_context: "OrderedDict[str, list[str]]" = field(default_factory=OrderedDict)
    data: dict[str, Any] = field(default_factory=dict)  # free-form per-module slots

    def remember_user_message(self, text: str, keep: int = 6) -> None:
        self.last_user_message = text or ""
        if text:
            self.recent_user_messages.append(text)
            del self.recent_user_messages[:-keep]

    def add_turn_context(self, turn_id: str, text: str) -> None:
        key = turn_id or "_"
        self.turn_context.setdefault(key, []).append(text)
        self.turn_context.move_to_end(key)
        while len(self.turn_context) > MAX_TURNS_KEPT:
            self.turn_context.popitem(last=False)

    def context_for(self, turn_id: str) -> list[str]:
        return list(self.turn_context.get(turn_id or "_", []))

    def module(self, name: str) -> dict:
        return self.data.setdefault(name, {})


class SessionStore:
    def __init__(self, max_sessions: int = MAX_SESSIONS) -> None:
        self._max = max_sessions
        self._sessions: "OrderedDict[str, SessionState]" = OrderedDict()
        self._lock = threading.RLock()

    def get(self, session_id: str | None) -> SessionState:
        key = session_id or "_anonymous"
        with self._lock:
            state = self._sessions.get(key)
            if state is None:
                state = SessionState(session_id=key)
                self._sessions[key] = state
                while len(self._sessions) > self._max:
                    self._sessions.popitem(last=False)
            else:
                self._sessions.move_to_end(key)
            return state

    def peek(self, session_id: str | None) -> SessionState | None:
        with self._lock:
            return self._sessions.get(session_id or "_anonymous")

    def drop(self, session_id: str | None) -> None:
        with self._lock:
            self._sessions.pop(session_id or "_anonymous", None)

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    def __len__(self) -> int:
        return len(self._sessions)
