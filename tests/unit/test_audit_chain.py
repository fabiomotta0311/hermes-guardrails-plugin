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


def test_rehashing_an_edit_without_the_key_is_detected(monkeypatch, audit_secret_service):
    monkeypatch.setattr(audit_secret_service, "get_secret", lambda name: "operator-secret")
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


def test_failed_host_lookup_never_persists_or_reports_verified(monkeypatch, audit_secret_service, caplog):
    from hermes_guardrails import cockpit, commands
    monkeypatch.setattr(audit_secret_service, "get_secret", lambda name: "synthetic-key")
    _write(1)
    head = audit.read_head()
    before = audit.read()
    def unavailable(name):
        raise RuntimeError("synthetic-sensitive-error-detail")
    monkeypatch.setattr(audit_secret_service, "get_secret", unavailable)
    monkeypatch.setenv(audit.KEY_ENV, "unrelated-process-key")
    record = audit.write({"module": "m", "action": "block"})
    assert record["audit_status"] == "unavailable"
    assert "seq" not in record and "hash" not in record
    assert audit.read_head() == head and audit.read() == before
    report = audit.verify()
    assert not report["ok"] and report["key_state"] == "unavailable"
    assert not cockpit.chain()["ok"] and "unavailable" in commands.verify_text().lower()
    assert "synthetic-sensitive-error-detail" not in caplog.text + json.dumps(report)
    monkeypatch.setattr(audit_secret_service, "get_secret", lambda name: "synthetic-key")
    _write(1)
    assert audit.verify()["ok"] and audit.read_head()["seq"] == 2


def test_resolved_absent_key_is_optional_on_new_chain_but_not_keyed_head(monkeypatch, audit_secret_service):
    monkeypatch.setattr(audit_secret_service, "get_secret", lambda name: None)
    _write(1)
    assert audit.read()[-1]["mac"] == "sha256"
    monkeypatch.setattr(audit_secret_service, "get_secret", lambda name: "synthetic-key")
    _write(1)
    head = audit.read_head()
    monkeypatch.setattr(audit_secret_service, "get_secret", lambda name: None)
    record = audit.write({"module": "m"})
    assert record["audit_status"] == "unavailable"
    assert audit.read_head() == head
    report = audit.verify()
    assert not report["ok"] and report["unverifiable_without_key"] == 1


def test_two_synthetic_profiles_resolve_independent_keys(monkeypatch, tmp_path, audit_secret_service):
    from contextvars import ContextVar
    profile = ContextVar("profile", default="A")
    keys = {"A":"synthetic-key-a", "B":"synthetic-key-b"}
    monkeypatch.setattr(audit_secret_service, "get_secret", lambda name: keys[profile.get()])
    monkeypatch.setattr(audit, "audit_dir", lambda: tmp_path / profile.get())
    for name in keys:
        (tmp_path / name).mkdir()
    for name, count in (("A", 1), ("B", 1), ("A", 2)):
        profile.set(name)
        _write(1)
        report = audit.verify()
        assert report["ok"] and report["keyed"]
        assert report["entries"] == count
        assert all(entry["hash"] == audit.entry_hash(entry, keys[name].encode()) for entry in audit.read())
    profile.set("A")
    assert audit.read_head()["seq"] == 2
    profile.set("B")
    assert audit.read_head()["seq"] == 1


def test_missing_host_route_is_not_optional_key_absence(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "agent.secret_scope", None)
    monkeypatch.setenv(audit.KEY_ENV, "synthetic-unrelated-key")
    assert audit.write({"module":"m"})["audit_status"] == "unavailable"
    assert audit.read() == []
    assert audit.verify()["key_state"] == "unavailable"


def test_legacy_keyed_head_is_not_downgraded(monkeypatch, audit_secret_service):
    monkeypatch.setattr(audit_secret_service, "get_secret", lambda name: "synthetic-key")
    _write(1)
    head = audit.read_head()
    head.pop("mac")
    audit._head_path().write_text(json.dumps(head))
    monkeypatch.setattr(audit_secret_service, "get_secret", lambda name: None)
    assert audit.write({"module":"m"})["audit_status"] == "unavailable"
    assert audit.read_head() == head


def test_real_host_scopes_keep_engine_enforcement_and_audit_isolated(monkeypatch, tmp_path, audit_secret_service):
    from test_engine import _engine, _mod
    from hermes_guardrails.engine import Decision
    host = audit_secret_service
    if not hasattr(host, "set_secret_scope"):
        pytest.skip("requires real Hermes secret scope implementation")
    engine = _engine(_mod("m", "m", 10, "input", lambda e,c: Decision.block("r", "blocked")), policy={"m":{}})
    keys = {"a":"synthetic-profile-a", "b":"synthetic-profile-b"}
    active = "a"
    monkeypatch.setattr(audit, "audit_dir", lambda: tmp_path / active)
    for name in keys: (tmp_path / name).mkdir()
    monkeypatch.setenv(audit.KEY_ENV, "synthetic-unrelated-process-key")
    was_multiplexed = host.is_multiplex_active()
    host.set_multiplex_active(True)
    try:
        for active in ("a", "b", "a"):
            token = host.set_secret_scope({audit.KEY_ENV:keys[active]}, profile_home=str(tmp_path / active))
            try:
                assert engine.evaluate("fixture").blocked.rule == "r"
                assert audit.verify()["ok"]
                assert all(e["hash"] == audit.entry_hash(e, keys[active].encode()) for e in audit.read())
            finally:
                host.reset_secret_scope(token)
        active = "a"
        before = audit.read_head()
        assert engine.evaluate("fixture").blocked.rule == "r"
        assert audit.read_head() == before
        assert not audit.verify()["ok"]
        assert audit.verify()["key_state"] == "unavailable"
    finally:
        host.set_multiplex_active(was_multiplexed)
