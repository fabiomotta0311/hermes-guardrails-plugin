"""#34: tamper-evident audit chain."""

from __future__ import annotations

import json
import multiprocessing
import os

import pytest

from hermes_guardrails import audit
from hermes_guardrails.modules import compliance_report_exporter as rep


def _write(n):
    for i in range(n):
        audit.write({"module": "m", "rule": "r", "action": "block", "enforced": True, "detail": {"i": i}})


def _lines():
    [path] = sorted(audit.audit_dir().glob("*.jsonl"))
    return path, path.read_text().splitlines()


def test_intact_chain_verifies():
    _write(6)
    r = audit.verify()
    assert r["ok"] and r["entries"] == 6 and r["head"]["seq"] == 6


@pytest.mark.parametrize("tamper,expected", [
    (lambda L: L.__setitem__(2, L[2].replace('"i": 2', '"i": 7')), "edited"),
    (lambda L: L.pop(3), "removed"),
    (lambda L: L.insert(1, L.pop(4)), "reordered"),
    (lambda L: L.pop(), "removed from the end"),
    (lambda L: L.__setitem__(1, json.dumps({**json.loads(L[1]), "enforced": False})), "edited"),
])
def test_tampering_is_detected(tamper, expected):
    _write(6)
    path, lines = _lines()
    tamper(lines)
    path.write_text("\n".join(lines) + "\n")
    r = audit.verify()
    assert not r["ok"]
    assert any(expected.split()[0] in p["problem"] for p in r["problems"]), r["problems"]


def test_rehashing_an_edit_without_the_key_is_detected(monkeypatch):
    monkeypatch.setenv(audit.KEY_ENV, "operator-secret")
    _write(3)
    path, lines = _lines()
    rec = json.loads(lines[1])
    rec["enforced"] = False
    rec["hash"] = audit.entry_hash(rec)          # attacker recomputes a plain SHA-256
    lines[1] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n")
    assert not audit.verify()["ok"]


def _worker(home, n):
    os.environ["HERMES_HOME"] = home
    _write(n)


def test_concurrent_writers_keep_the_chain_valid():
    home = os.environ["HERMES_HOME"]
    ctx = multiprocessing.get_context("fork")
    procs = [ctx.Process(target=_worker, args=(home, 25)) for _ in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
    r = audit.verify()
    assert r["ok"] and r["entries"] == 100, r["problems"]


def test_legacy_entries_are_reported_not_failed():
    audit.audit_dir().joinpath("2026-01-01.jsonl").write_text(json.dumps({"ts": "2026-01-01T00:00:00+00:00",
                                                                          "module": "old"}) + "\n")
    _write(2)
    r = audit.verify()
    assert r["ok"] and r["legacy"] == 1 and r["entries"] == 2


def test_report_shows_integrity_and_flags_a_broken_chain():
    _write(3)
    assert "Verified: 3 chained entries" in rep.render_markdown(rep.build(1))
    path, lines = _lines()
    lines.pop(0)
    path.write_text("\n".join(lines) + "\n")
    assert "BROKEN" in rep.render_markdown(rep.build(1))
