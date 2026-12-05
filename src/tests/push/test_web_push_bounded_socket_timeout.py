"""Web Push must hand pywebpush a bounded socket deadline.

pywebpush's ``webpush()`` defaults to ``timeout=None``; requests then waits
forever on a hung push service. Push sends run in ``asyncio.to_thread`` workers
under ``bounded_fanout`` -- cancelling the awaited future cannot stop a thread
blocked in a socket, so an unbounded deadline pins a shared worker and reduces
fleet capacity. APNs (httpx timeout=10.0) and the other transports already set
bounded deadlines; Web Push was the outlier.

Everything here is an in-process stub: no real network, no Valkey, no sleeps.
"""

import math
import sys
import types

import pytest

import src.core.push.manager.web_push as web_push
from src.core.push.manager import PushManager

pytestmark = pytest.mark.unit

_ENDPOINT = "https://push.example.test/ep"
_CONFIG = {"vapid_private_key": "k", "vapid_subject": "mailto:a@b.c"}


def _install_fake_pywebpush(monkeypatch, calls, error=None):
    fake = types.ModuleType("pywebpush")

    class WebPushException(Exception):
        def __init__(self, message, response=None):
            super().__init__(message)
            self.response = response

    def webpush(**kwargs):
        calls.append(kwargs)
        if error is not None:
            raise error
        return types.SimpleNamespace(status_code=201, reason="Created")

    fake.WebPushException = WebPushException
    fake.webpush = webpush
    monkeypatch.setitem(sys.modules, "pywebpush", fake)


def _manager():
    # No __init__: VAPID availability is the only state this path reads.
    mgr = object.__new__(PushManager)
    mgr._vapid_available = True
    return mgr


def _record():
    return {"token": _ENDPOINT, "p256dh": "key", "auth": "secret"}


def _pin(monkeypatch):
    # Avoid a real DNS lookup while leaving the rest of the path intact.
    monkeypatch.setattr(
        web_push, "_resolve_public_endpoint", lambda url: (url, "203.0.113.9")
    )


def test_web_push_passes_a_bounded_socket_timeout(monkeypatch):
    calls = []
    _install_fake_pywebpush(monkeypatch, calls)
    _pin(monkeypatch)

    assert _manager()._send_web_push(_record(), "t", "b", None, _CONFIG) is True
    assert len(calls) == 1
    timeout = calls[0]["timeout"]
    assert isinstance(timeout, (int, float)) and not isinstance(timeout, bool)
    assert math.isfinite(timeout)
    assert 0.0 < timeout <= web_push.MAX_WEB_PUSH_TIMEOUT_S


def test_bounded_timeout_helper_fails_closed_on_bad_values():
    for bad in (None, True, False, 0, -1, float("inf"), float("nan"), "10", [], 31):
        assert web_push._bounded_web_push_timeout(bad) == web_push.WEB_PUSH_TIMEOUT_S
    assert web_push._bounded_web_push_timeout(5.0) == 5.0


def test_socket_timeout_fails_closed_and_keeps_the_subscription(monkeypatch):
    calls = []

    class _SocketTimeout(Exception):
        pass

    _install_fake_pywebpush(monkeypatch, calls, error=_SocketTimeout("hung endpoint"))
    _pin(monkeypatch)

    # A timed-out send is transient: return None (skip, keep token), never
    # False (which would delete a still-valid subscription).
    assert _manager()._send_web_push(_record(), "t", "b", None, _CONFIG) is None
    assert len(calls) == 1
    assert 0.0 < calls[0]["timeout"] <= web_push.MAX_WEB_PUSH_TIMEOUT_S
    assert calls[0]["timeout"] <= web_push.WEB_PUSH_TIMEOUT_S
