"""Operator alerts: "get notified automatically when it strays".

Opt-in. When the policy has an ``alerts.webhook_url``, every enforced decision
(and every guardrail error) is POSTed to that URL from a background thread, so
the agent never waits on it. The payload carries the decision metadata only
(module, rule, action, platform, session id, policy version) — never message,
answer or tool content.

    alerts:
      webhook_url: https://hooks.slack.com/services/...   # or any HTTPS endpoint
      format: slack            # slack ({"text": ...}) | json (the decision record)
      min_action: block        # block | replace | flag  (flag = everything recorded)
      modules: []              # optional allowlist of module names
      include_audit_mode: false

This is the plugin's only outbound network call, and it only happens when you
configure a webhook URL.
"""

from __future__ import annotations

import json
import logging
import queue
import threading
import urllib.request

logger = logging.getLogger("motta_guardrails.alerts")

_RANK = {"flag": 0, "note": 0, "approve": 1, "replace": 1, "block": 2, "error": 3}
_QUEUE: "queue.Queue[tuple[str, bytes, dict]]" = queue.Queue(maxsize=500)
_WORKER: threading.Thread | None = None
_LOCK = threading.Lock()


def _worker() -> None:
    while True:
        url, body, headers = _QUEUE.get()
        try:
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 - operator-configured URL
                resp.read(0)
        except Exception as exc:
            logger.warning("motta-guardrails: alert webhook failed: %s", exc)
        finally:
            _QUEUE.task_done()


def _ensure_worker() -> None:
    global _WORKER
    with _LOCK:
        if _WORKER is None or not _WORKER.is_alive():
            _WORKER = threading.Thread(target=_worker, name="motta-guardrails-alerts", daemon=True)
            _WORKER.start()


def should_alert(record: dict, cfg: dict) -> bool:
    if not cfg.get("webhook_url"):
        return False
    action = record.get("action", "")
    if action != "error" and not record.get("enforced") and not cfg.get("include_audit_mode"):
        return False
    if _RANK.get(action, -1) < _RANK.get(str(cfg.get("min_action", "block")), 2):
        return False
    modules = cfg.get("modules")
    return not modules or record.get("module") in modules


def format_payload(record: dict, cfg: dict) -> dict:
    if str(cfg.get("format", "json")).lower() == "slack":
        verb = {"block": "blocked", "replace": "rewrote", "flag": "flagged", "error": "failed in"}.get(
            record.get("action"), record.get("action"))
        mode = "" if record.get("enforced") or record.get("action") == "error" else " (audit mode)"
        text = (f":shield: Motta Guardrails {verb}{mode} - {record.get('module')} / {record.get('rule')} "
                f"on {record.get('platform') or 'unknown channel'} (session {record.get('session_id') or '-'}, "
                f"policy {record.get('policy_version') or record.get('policy_hash') or '-'})")
        return {"text": text}
    # Excerpts are an opt-in local audit feature, not outbound telemetry.
    return {k: v for k, v in record.items() if k != "detail"} | {
        "detail": {k: v for k, v in record.get("detail", {}).items() if k != "excerpt"}}


def anchor(record: dict, cfg: dict) -> None:
    """Publish the chain head every ``anchor_every`` entries to ``audit.anchor_webhook`` (opt-in)."""
    url = cfg.get("anchor_webhook")
    every = int(cfg.get("anchor_every", 100) or 100)
    if not url or not record.get("seq") or int(record["seq"]) % every:
        return
    if not str(url).startswith("https://"):
        logger.warning("motta-guardrails: audit.anchor_webhook must be https://; anchor skipped")
        return
    body = json.dumps({"plugin": "motta-guardrails", "seq": record["seq"], "hash": record.get("hash"),
                       "ts": record.get("ts")}).encode("utf-8")
    _ensure_worker()
    try:
        _QUEUE.put_nowait((str(url), body, {"Content-Type": "application/json", "User-Agent": "motta-guardrails"}))
    except queue.Full:
        logger.warning("motta-guardrails: alert queue full, dropping anchor")


def make_sink(policy_for):
    """Engine sink; ``policy_for(platform)`` returns the effective policy for the record."""

    def sink(record: dict) -> None:
        policy = policy_for(record.get("platform") or None) or {}
        anchor(record, policy.get("audit") or {})
        if record.get("evaluation"):
            return
        cfg = policy.get("alerts") or {}
        if not should_alert(record, cfg):
            return
        url = str(cfg["webhook_url"])
        if not url.startswith("https://") and not url.startswith("http://localhost"):
            logger.warning("motta-guardrails: alerts.webhook_url must be https://; alert skipped")
            return
        body = json.dumps(format_payload(record, cfg), default=str).encode("utf-8")
        _ensure_worker()
        try:
            _QUEUE.put_nowait((url, body, {"Content-Type": "application/json", "User-Agent": "motta-guardrails"}))
        except queue.Full:
            logger.warning("motta-guardrails: alert queue full, dropping alert")

    return sink
