"""Operator alerts: "get notified automatically when it strays".

Opt-in. When the policy has ``alerts.enabled: true`` and the active Hermes profile
has the optional secret ``MOTTA_GUARDRAILS_ALERT_WEBHOOK_URL``, every enforced decision
(and every guardrail error) is POSTed to that URL from a background thread, so
the agent never waits on it. The payload carries the decision metadata only
(module, rule, action, platform, session id, policy version) — never message,
answer or tool content.

    alerts:
      enabled: true             # destination is a host-managed secret
      format: slack            # slack ({"text": ...}) | json (the decision record)
      min_action: block        # block | replace | flag  (flag = everything recorded)
      modules: []              # optional allowlist of module names
      include_audit_mode: false

This is the plugin's only outbound network call, and it only happens when you
explicitly enable a webhook and configure its URL through Hermes's secret service.
"""

from __future__ import annotations

import json
import logging
import queue
import threading
import urllib.request
from urllib.parse import urlsplit

logger = logging.getLogger("motta_guardrails.alerts")

_RANK = {"flag": 0, "note": 0, "approve": 1, "replace": 1, "block": 2, "error": 3}
_QUEUE: "queue.Queue[tuple[str, bytes, dict]]" = queue.Queue(maxsize=500)
_WORKER: threading.Thread | None = None
_LOCK = threading.Lock()
ALERT_URL_ENV = "MOTTA_GUARDRAILS_ALERT_WEBHOOK_URL"
ANCHOR_URL_ENV = "MOTTA_GUARDRAILS_AUDIT_ANCHOR_WEBHOOK_URL"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # never resend a credential-bearing URL or payload to another destination


def _valid_webhook_url(value) -> bool:
    if not isinstance(value, str) or not value or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        return False
    try:
        parsed = urlsplit(value)
        port = parsed.port  # force malformed port validation
        return bool(parsed.scheme == "https" and parsed.hostname and parsed.username is None
                    and parsed.password is None and not parsed.fragment and "#" not in value
                    and "\\" not in parsed.netloc and "%" not in parsed.netloc
                    and (port is None or 0 < port <= 65535))
    except ValueError:
        return False


def _configured_destination(cfg: dict, *, flag: str, legacy: str, env: str) -> str | None:
    # Never reuse or copy a URL from policy files: migration is an operator action.
    if cfg.get(legacy):
        logger.warning("motta-guardrails: legacy webhook configuration disabled; migrate %s to Hermes secret %s and remove the old policy URL", legacy, env)
        return None
    if cfg.get(flag) is not True:
        return None
    try:
        from agent.secret_scope import get_secret
        url = get_secret(env)
    except Exception:
        logger.warning("motta-guardrails: webhook skipped; profile secret lookup unavailable")
        return None
    if not _valid_webhook_url(url):
        logger.warning("motta-guardrails: webhook skipped; configure a valid HTTPS destination using Hermes secret %s", env)
        return None
    return url


def _send(url: str, body: bytes, headers: dict) -> None:
    # This may run after the profile turn has ended: the destination was resolved
    # in the producer's active scope. Never retrieve credentials on this thread.
    if not _valid_webhook_url(url):
        logger.warning("motta-guardrails: webhook delivery skipped; invalid destination")
        return
    try:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=5) as resp:
            resp.read(0)
    except Exception:
        # HTTP errors and request exceptions may render credential-bearing URLs.
        logger.warning("motta-guardrails: webhook delivery failed")


def _worker() -> None:
    while True:
        url, body, headers = _QUEUE.get()
        try:
            _send(url, body, headers)
        finally:
            _QUEUE.task_done()


def _ensure_worker() -> None:
    global _WORKER
    with _LOCK:
        if _WORKER is None or not _WORKER.is_alive():
            _WORKER = threading.Thread(target=_worker, name="motta-guardrails-alerts", daemon=True)
            _WORKER.start()


def should_alert(record: dict, cfg: dict) -> bool:
    if cfg.get("enabled") is not True:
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
    """Publish the chain head every ``anchor_every`` entries (explicit opt-in)."""
    if cfg.get("anchor_webhook"):
        _configured_destination(cfg, flag="anchor_enabled", legacy="anchor_webhook", env=ANCHOR_URL_ENV)
        return
    if cfg.get("anchor_enabled") is not True or not record.get("seq") or not record.get("hash"):
        return
    every = cfg.get("anchor_every", 100)
    if isinstance(every, bool) or not isinstance(every, int) or every <= 0:
        logger.warning("motta-guardrails: audit anchor skipped; anchor_every must be a positive integer")
        return
    if int(record["seq"]) % every:
        return
    url = _configured_destination(cfg, flag="anchor_enabled", legacy="anchor_webhook", env=ANCHOR_URL_ENV)
    if url is None:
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
        if cfg.get("webhook_url"):
            _configured_destination(cfg, flag="enabled", legacy="webhook_url", env=ALERT_URL_ENV)
            return
        if not should_alert(record, cfg):
            return
        url = _configured_destination(cfg, flag="enabled", legacy="webhook_url", env=ALERT_URL_ENV)
        if url is None:
            return
        body = json.dumps(format_payload(record, cfg), default=str).encode("utf-8")
        _ensure_worker()
        try:
            _QUEUE.put_nowait((url, body, {"Content-Type": "application/json", "User-Agent": "motta-guardrails"}))
        except queue.Full:
            logger.warning("motta-guardrails: alert queue full, dropping alert")

    return sink
