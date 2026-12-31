"""Webhook opt-in and host-credential boundary; no actual network calls."""
from contextvars import ContextVar
import json
import queue
import sys
import types

import pytest

from hermes_guardrails import alerts

RECORD={"module":"fixture", "rule":"fixture", "action":"block", "enforced":True,
        "seq":100,"hash":"a"*64,"ts":"fixture", "detail":{"excerpt":"never-send-excerpt"}}


def _host(monkeypatch, lookup):
    try:
        import agent.secret_scope as service
    except ImportError:
        agent=types.ModuleType("agent"); agent.__path__=[]
        service=types.ModuleType("agent.secret_scope"); service.get_secret=lookup
        agent.secret_scope=service
        monkeypatch.setitem(sys.modules,"agent",agent)
        monkeypatch.setitem(sys.modules,"agent.secret_scope",service)
    else:
        monkeypatch.setattr(service,"get_secret",lookup)


@pytest.fixture
def pending(monkeypatch):
    queued=queue.Queue(maxsize=20)
    monkeypatch.setattr(alerts,"_QUEUE",queued)
    monkeypatch.setattr(alerts,"_ensure_worker",lambda:None)
    return queued


def test_default_and_legacy_config_never_resolve_or_queue(monkeypatch,pending,caplog):
    _host(monkeypatch,lambda name:pytest.fail("must not look up a disabled or legacy endpoint"))
    alerts.make_sink(lambda _: {})(RECORD)
    alerts.make_sink(lambda _: {"alerts":{"webhook_url":"https://example.invalid/legacy-secret"},
                               "audit":{"anchor_webhook":"https://example.invalid/legacy-secret"}})(RECORD)
    assert pending.empty()
    assert "legacy-secret" not in caplog.text and "migrate" in caplog.text.lower()


def test_destinations_are_scoped_at_enqueue_time(monkeypatch,pending):
    profile=ContextVar("profile",default="a")
    calls=[]
    def lookup(name):
        calls.append((profile.get(),name))
        return f"https://{profile.get()}.example.invalid/{name.lower()}"
    _host(monkeypatch,lookup)
    sink=alerts.make_sink(lambda _: {"alerts":{"enabled":True},"audit":{"anchor_enabled":True}})
    for name in ("a","b","a"):
        profile.set(name);sink(RECORD)
    assert len(calls)==6
    for profile_name in ("a","b","a"):
        for kind in ("anchor","alert"):
            url,body,headers=pending.get_nowait()
            assert url.startswith(f"https://{profile_name}.example.invalid/")
            assert kind in url and b"never-send-excerpt" not in body
            assert url.encode() not in body
    assert pending.empty()


@pytest.mark.parametrize("value",[None,"http://example.invalid/x","https://user:pass@example.invalid/x","https://example.invalid/x#fragment","https://example.invalid/\nsecret","https://[::1", "https://example.invalid:99999/x"])
def test_invalid_or_absent_destination_is_not_queued(monkeypatch,pending,value,caplog):
    _host(monkeypatch,lambda name:value)
    alerts.make_sink(lambda _: {"alerts":{"enabled":True}})(RECORD)
    assert pending.empty()
    if value: assert str(value) not in caplog.text


def test_host_refusal_not_global_fallback(monkeypatch,pending,caplog):
    monkeypatch.setenv("MOTTA_GUARDRAILS_ALERT_WEBHOOK_URL","https://example.invalid/ambient-secret")
    def unavailable(name):raise RuntimeError("synthetic-error-secret")
    _host(monkeypatch,unavailable)
    alerts.make_sink(lambda _: {"alerts":{"enabled":True}})(RECORD)
    assert pending.empty() and "synthetic-error-secret" not in caplog.text


def test_delivery_does_not_follow_redirect_or_render_credential_error(monkeypatch,caplog):
    seen=[]
    class Opener:
        def open(self, req, timeout):
            seen.append((req, timeout))
            raise RuntimeError("synthetic-credential-bearing-url")
    def build(*handlers):
        [handler]=handlers
        assert isinstance(handler,alerts._NoRedirect)
        request=alerts.urllib.request.Request("https://example.invalid/source",method="POST",data=b"fixture")
        assert handler.redirect_request(request,None,302,"redirect",{},"https://other.invalid/target") is None
        return Opener()
    monkeypatch.setattr(alerts.urllib.request,"build_opener",build)
    alerts._send("https://example.invalid/synthetic-credential-bearing-url",b"fixture",{})
    assert len(seen)==1 and seen[0][1]==5
    assert "synthetic-credential-bearing-url" not in caplog.text
    alerts._send("http://example.invalid/secret",b"fixture",{})
    assert len(seen)==1


def test_flag_must_be_explicit_boolean_and_anchor_only_for_committed_record(monkeypatch,pending):
    _host(monkeypatch,lambda name:pytest.fail("must not resolve an ineligible destination"))
    alerts.make_sink(lambda _: {"alerts":{"enabled":"true"},"audit":{"anchor_enabled":True}})({**RECORD,"hash":None})
    assert pending.empty()


def test_real_host_routed_profile_destinations_are_resolved_before_enqueue(monkeypatch,pending,tmp_path):
    scope=pytest.importorskip('agent.secret_scope')
    if not hasattr(scope,'set_secret_scope'):
        pytest.skip('real Hermes secret scope required')
    sink=alerts.make_sink(lambda _: {"alerts":{"enabled":True},"audit":{"anchor_enabled":True}})
    monkeypatch.setenv(alerts.ALERT_URL_ENV,"https://ambient.invalid/synthetic")
    was=scope.is_multiplex_active()
    scope.set_multiplex_active(True)
    try:
        for name in ('a','b'):
            token=scope.set_secret_scope({alerts.ALERT_URL_ENV:f'https://{name}.example.invalid/alert',
                                          alerts.ANCHOR_URL_ENV:f'https://{name}.example.invalid/anchor'},profile_home=str(tmp_path/name))
            try:sink(RECORD)
            finally:scope.reset_secret_scope(token)
        token=scope.set_secret_scope({},profile_home=str(tmp_path/'c'))
        try:sink(RECORD)
        finally:scope.reset_secret_scope(token)
        sink(RECORD)  # unbound multiplexing: refuse, not ambient credentials
        got=[pending.get_nowait()[0] for _ in range(4)]
        assert got==['https://a.example.invalid/anchor','https://a.example.invalid/alert',
                     'https://b.example.invalid/anchor','https://b.example.invalid/alert']
        assert pending.empty()
    finally:
        scope.set_multiplex_active(was)
