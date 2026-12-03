"""Cockpit HTTP API, mounted by Hermes at /api/plugins/motta-guardrails/.

Read-only routes plus two actions (run the self-test, write a compliance report).
Every response is metadata — counts, rule names, health, spend — never conversation
content. Plain ``def`` routes keep file reads off the event loop.
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi import APIRouter

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(_PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_ROOT))

from hermes_guardrails import cockpit  # noqa: E402

router = APIRouter()


@router.get("/status")
def get_status(platform: str | None = None):
    return cockpit.status(platform)


@router.get("/summary")
def get_summary(days: float = 1):
    return cockpit.summary(max(0.01, min(days, 365)))


@router.get("/events")
def get_events(limit: int = 50):
    return {"events": cockpit.events(max(1, min(limit, 500)))}


@router.get("/cost")
def get_cost():
    return cockpit.cost()


@router.get("/selftest")
def get_selftest():
    return cockpit.selftest()


@router.post("/selftest/run")
def post_selftest():
    return cockpit.run_selftest()


@router.get("/chain")
def get_chain():
    return cockpit.chain()


@router.get("/chip")
def get_chip():
    return cockpit.chip()


@router.post("/report")
def post_report(body: dict | None = None):
    body = body or {}
    fmt = body.get("format") if body.get("format") in ("html", "md", "json") else "html"
    lang = body.get("lang") if body.get("lang") in ("en", "pt") else "en"
    days = int(body.get("days") or 30)
    return cockpit.report(max(1, min(days, 365)), fmt, lang)
