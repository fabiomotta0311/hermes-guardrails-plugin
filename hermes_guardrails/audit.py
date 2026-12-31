"""Append-only, tamper-evident audit trail of guardrail decisions.

One JSON line per decision in ``<plugin-data>/audit/YYYY-MM-DD.jsonl`` (UTC day).

**Tamper evidence.** Every entry carries ``seq`` (monotonic for the profile),
``prev`` (the previous entry's hash) and ``hash`` = SHA-256 over ``prev`` plus the
canonical JSON of the entry — HMAC-SHA-256 instead when an audit key is set
(``MOTTA_GUARDRAILS_AUDIT_KEY``, read through Hermes's secret scope), so even a
rewrite of the whole chain cannot be forged without the key. The chain is
continuous across the daily files; ``chain-head.json`` holds the last ``seq`` and
hash, so deleting lines from the end is detected too. ``verify()`` walks the
chain and reports the first edited, removed, inserted or reordered entry.
Writers from several processes (gateway, CLI, cron) are serialised with a file
lock.
Entries carry *decisions and metadata*, never raw message, response or tool
content: module, phase, rule, action, whether it was enforced, session/turn ids,
platform, tool name, numeric details and the policy version/hash in force. A
redacted excerpt is added only when the policy opts in with
``audit.include_excerpts: true``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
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


GENESIS = "0" * 64
KEY_ENV = "MOTTA_GUARDRAILS_AUDIT_KEY"
_HASH_FIELDS_EXCLUDED = ("hash",)


class _AuditKeyUnavailable(RuntimeError):
    """Host lookup failed; never turn this into an optional-key miss."""


def _audit_key() -> bytes | None:
    try:
        from agent.secret_scope import get_secret  # Hermes's profile-aware route (catalog rule 11)

        value = get_secret(KEY_ENV)
        if value is None or value == "":
            return None
        if not isinstance(value, str):
            raise _AuditKeyUnavailable("unexpected audit key type")
        return value.encode("utf-8")
    except Exception:
        # The host can intentionally refuse an unscoped read. Do not inspect any
        # other source, and do not retain exception text (a provider may quote it).
        raise _AuditKeyUnavailable("audit key lookup unavailable") from None


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in _HASH_FIELDS_EXCLUDED}
    return json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")


def entry_hash(record: dict, key: bytes | None = None) -> str:
    data = str(record.get("prev", "")).encode("ascii") + canonical(record)
    if key:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def _head_path():
    return audit_dir() / "chain-head.json"


def read_head() -> dict:
    try:
        return json.loads(_head_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"seq": 0, "hash": GENESIS}


def _head_mac(head: dict) -> str | None:
    """Recognize a keyed head, including head files written by older versions."""
    if not head.get("seq"):
        return None
    if head.get("mac") in {"hmac-sha256", "sha256"}:
        return head["mac"]
    # Earlier heads did not carry the scheme. Inspect only the named daily file
    # and require its final record to agree with the head before using it.
    filename = head.get("file")
    if not isinstance(filename, str) or Path(filename).name != filename or not filename.endswith(".jsonl"):
        raise _AuditKeyUnavailable("audit chain scheme unavailable")
    try:
        last = None
        with (audit_dir() / filename).open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
        record = json.loads(last) if last is not None else {}
        if record.get("hash") == head.get("hash") and record.get("seq") == head.get("seq") and record.get("mac") in {"hmac-sha256", "sha256"}:
            return record["mac"]
    except (OSError, ValueError, TypeError):
        pass
    raise _AuditKeyUnavailable("audit chain scheme unavailable")


class _FileLock:
    """Cross-process lock (fcntl where available) plus the in-process lock."""

    def __enter__(self):
        _LOCK.acquire()
        self._fh = open(audit_dir() / ".lock", "a+")
        try:
            import fcntl

            fcntl.flock(self._fh, fcntl.LOCK_EX)
        except ImportError:  # pragma: no cover - Windows: in-process lock only
            pass
        return self

    def __exit__(self, *exc):
        try:
            import fcntl

            fcntl.flock(self._fh, fcntl.LOCK_UN)
        except ImportError:  # pragma: no cover
            pass
        self._fh.close()
        _LOCK.release()
        return False


def write(entry: dict) -> dict:
    """Append one chained decision; never raises into the request path."""
    record = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds")}
    record.update({k: v for k, v in entry.items() if k != "detail"})
    record["detail"] = _clean_detail(entry.get("detail"))
    try:
        key = _audit_key()
        with _FileLock():
            head = read_head()
            if key is None and _head_mac(head) == "hmac-sha256":
                raise _AuditKeyUnavailable("audit key unavailable for keyed trail")
            record["seq"] = int(head.get("seq", 0)) + 1
            record["prev"] = head.get("hash", GENESIS)
            record["mac"] = "hmac-sha256" if key else "sha256"
            record["hash"] = entry_hash(record, key)
            path = audit_dir() / f"{record['ts'][:10]}.jsonl"
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            tmp = _head_path().with_suffix(".tmp")
            tmp.write_text(json.dumps({"seq": record["seq"], "hash": record["hash"], "ts": record["ts"],
                                       "file": path.name, "mac": record["mac"]}), encoding="utf-8")
            os.replace(tmp, _head_path())
    except _AuditKeyUnavailable:
        # Enforcement proceeds; downstream sinks must not anchor a nonexistent entry.
        for field in ("seq", "prev", "mac", "hash"):
            record.pop(field, None)
        record["audit_status"] = "unavailable"
        logger.warning("motta-guardrails: audit entry not written (host audit key unavailable)")
    except Exception:
        logger.exception("motta-guardrails: failed to write audit entry")
    return record


def verify() -> dict:
    """Walk the whole chain. Returns ``{"ok", "entries", "legacy", "head", "problems": [...]}``.

    A problem names the file and line and what is wrong: a hash that does not match the entry
    (edited), a ``prev`` that does not match the previous hash or a ``seq`` gap (removed,
    inserted or reordered lines), or a head newer than the last entry (lines removed at the end).
    """
    problems: list[dict] = []
    try:
        key = _audit_key()
        key_state = "available" if key else "absent"
    except _AuditKeyUnavailable:
        key = None
        key_state = "unavailable"
        problems.append({"file": "", "line": 0, "problem": "host audit key lookup unavailable; verification incomplete"})
    prev_hash, prev_seq, entries, legacy, keyed_without_key = GENESIS, 0, 0, 0, 0
    for path in sorted(audit_dir().glob("*.jsonl")):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            problems.append({"file": path.name, "line": 0, "problem": f"unreadable: {exc}"})
            continue
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            where = {"file": path.name, "line": number}
            try:
                record = json.loads(line)
            except ValueError:
                problems.append({**where, "problem": "not valid JSON"})
                continue
            if "hash" not in record:
                if entries:
                    problems.append({**where, "problem": "entry without hash inside the chain (inserted)"})
                else:
                    legacy += 1
                continue
            entries += 1
            if record.get("mac") == "hmac-sha256" and not key:
                keyed_without_key += 1
            elif entry_hash(record, key if record.get("mac") == "hmac-sha256" else None) != record["hash"]:
                problems.append({**where, "seq": record.get("seq"), "problem": "content does not match its hash (edited)"})
            if record.get("prev") != prev_hash:
                problems.append({**where, "seq": record.get("seq"),
                                 "problem": "does not follow the previous entry (removed, inserted or reordered)"})
            if prev_seq and record.get("seq") != prev_seq + 1:
                problems.append({**where, "seq": record.get("seq"), "problem": f"sequence jumps from {prev_seq}"})
            prev_hash, prev_seq = record["hash"], int(record.get("seq") or 0)
    head = read_head()
    if int(head.get("seq", 0)) > prev_seq:
        problems.append({"file": head.get("file", ""), "line": 0, "seq": head.get("seq"),
                         "problem": f"entries {prev_seq + 1}..{head.get('seq')} are missing (removed from the end)"})
    elif int(head.get("seq", 0)) and head.get("hash") != prev_hash:
        problems.append({"file": head.get("file", ""), "line": 0, "problem": "chain head does not match the last entry"})
    if keyed_without_key:
        problems.append({"file": "", "line": 0, "problem": "keyed audit entries could not be verified: audit key unavailable"})
    return {"ok": not problems, "entries": entries, "legacy": legacy, "head": {"seq": prev_seq, "hash": prev_hash},
            "keyed": bool(key), "key_state": key_state, "unverifiable_without_key": keyed_without_key, "problems": problems[:50]}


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
