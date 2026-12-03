"""Append-only audit trail of guardrail decisions.

One JSON line per decision in ``<plugin-data>/audit/YYYY-MM-DD.jsonl`` (UTC day).
Entries carry *decisions and metadata*, never raw message, response or tool
content: module, phase, rule, action, whether it was enforced, session/turn ids,
platform, tool name, numeric details and the policy version/hash in force. A
redacted excerpt is added only when the policy opts in with
``audit.include_excerpts: true``.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from hermes_guardrails import paths

logger = logging.getLogger("motta_guardrails.audit")

_LOCK = threading.Lock()

# Detail values that are allowed into the log as-is. Strings are capped so a module
# cannot smuggle content in through a "detail" field by accident.
_MAX_DETAIL_STR = 200


def audit_dir() -> Path:
    return paths.sub_dir("audit")


def _clean_detail(detail: dict | None) -> dict:
    out: dict[str, Any] = {}
    for key, value in (detail or {}).items():
        if value is None or isinstance(value, (bool, int, float)):
            out[key] = value
        elif isinstance(value, str):
            out[key] = value[:_MAX_DETAIL_STR]
        elif isinstance(value, (list, tuple)):
            out[key] = [v if isinstance(v, (bool, int, float)) else str(v)[:_MAX_DETAIL_STR] for v in value][:20]
        elif isinstance(value, dict):
            out[key] = _clean_detail(value)
        else:
            out[key] = str(value)[:_MAX_DETAIL_STR]
    return out


def write(entry: dict) -> dict:
    """Append one decision; never raises into the request path."""
    record = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds")}
    record.update({k: v for k, v in entry.items() if k != "detail"})
    record["detail"] = _clean_detail(entry.get("detail"))
    try:
        path = audit_dir() / f"{record['ts'][:10]}.jsonl"
        line = json.dumps(record, ensure_ascii=False, default=str)
        with _LOCK, open(path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception:
        logger.exception("motta-guardrails: failed to write audit entry")
    return record


def read(start: datetime | None = None, end: datetime | None = None) -> list[dict]:
    """All entries in ``[start, end]`` (inclusive, UTC), oldest first."""
    entries: list[dict] = []
    directory = audit_dir()
    for path in sorted(directory.glob("*.jsonl")):
        day = path.stem
        if start and day < start.strftime("%Y-%m-%d"):
            continue
        if end and day > end.strftime("%Y-%m-%d"):
            continue
        entries.extend(_read_file(path))
    if start or end:
        entries = [e for e in entries if _in_range(e.get("ts"), start, end)]
    return entries


def _read_file(path: Path) -> Iterable[dict]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _in_range(ts: str | None, start, end) -> bool:
    if not ts:
        return False
    try:
        when = datetime.fromisoformat(ts)
    except ValueError:
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    if start and when < start:
        return False
    if end and when > end:
        return False
    return True
