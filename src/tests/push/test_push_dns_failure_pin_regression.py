"""SEC-14r4: a Web Push endpoint whose validation DNS lookup fails must still
be pinned at the transport, so the HTTP client never re-resolves the name.

``_resolve_public_endpoint`` used to catch ``socket.gaierror``/``OSError`` and
return ``(endpoint, None)``. ``_send_web_push`` then built an *unpinned*
``_NoRedirectSession``, and pywebpush/requests resolved the hostname a second
time at connect time. An attacker-controlled subscription name can answer
NXDOMAIN to the validation lookup and 127.0.0.1 (or 169.254.169.254) to that
second lookup -- a DNS-rebinding SSRF that defeats the pin the success path
already applies.

The fix hands the transport a blackhole pin whenever no address could be
validated, so the connection can never be re-pointed into internal networks.
"""

import socket
import sys
import types

import pytest

from src.core.push.manager import PushManager
from src.core.push.manager.web_push import (
    _NoRedirectSession,
    _UNRESOLVED_ENDPOINT_PIN,
    _resolve_public_endpoint,
)

pytestmark = pytest.mark.unit

ENDPOINT = "https://rebind.attacker.example/ep"
HOST = "rebind.attacker.example"
PUBLIC_IP = "93.184.216.34"


def _answer(ip, port=None):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 443))]


def test_unresolvable_endpoint_is_still_pinned(monkeypatch):
    def nxdomain(host, port=None, *args, **kwargs):
        raise socket.gaierror("name resolution failed")

    monkeypatch.setattr("src.core.push.manager.web_push.socket.getaddrinfo", nxdomain)
    endpoint, pinned = _resolve_public_endpoint(ENDPOINT)
    assert endpoint == ENDPOINT
    assert pinned == _UNRESOLVED_ENDPOINT_PIN


def test_empty_dns_answer_is_still_pinned(monkeypatch):
    monkeypatch.setattr(
        "src.core.push.manager.web_push.socket.getaddrinfo",
        lambda *a, **k: [],
    )
    _, pinned = _resolve_public_endpoint(ENDPOINT)
    assert pinned == _UNRESOLVED_ENDPOINT_PIN


def test_resolved_public_endpoint_still_pins_to_validated_address(monkeypatch):
    monkeypatch.setattr(
        "src.core.push.manager.web_push.socket.getaddrinfo",
        lambda host, port=None, *a, **k: _answer(PUBLIC_IP, port),
    )
    _, pinned = _resolve_public_endpoint("https://push-public.example/ep")
    assert pinned == PUBLIC_IP


def test_public_literal_endpoint_still_needs_no_pin():
    endpoint, pinned = _resolve_public_endpoint("https://8.8.8.8/ep")
    assert endpoint == "https://8.8.8.8/ep"
    assert pinned is None


def test_blackhole_pin_is_applied_by_the_transport():
    session = _NoRedirectSession(
        pinned_ip=_UNRESOLVED_ENDPOINT_PIN, tls_hostname=HOST
    )
    adapter = session._session.get_adapter(ENDPOINT)
    assert adapter._target == _UNRESOLVED_ENDPOINT_PIN
    session.close()


def test_second_rebound_answer_never_reaches_the_transport(monkeypatch):
    dns_calls = []
    sends = []
    fake = types.ModuleType("pywebpush")

    class WebPushException(Exception):
        pass

    def webpush(**kwargs):
        sends.append(kwargs)

    fake.WebPushException = WebPushException
    fake.webpush = webpush
    monkeypatch.setitem(sys.modules, "pywebpush", fake)

    def rebinding(host, port=None, *args, **kwargs):
        dns_calls.append(host)
        if len(dns_calls) == 1:
            raise socket.gaierror("name resolution failed")
        return _answer("127.0.0.1", port)

    monkeypatch.setattr(
        "src.core.push.manager.web_push.socket.getaddrinfo", rebinding
    )

    mgr = object.__new__(PushManager)
    mgr._vapid_available = True
    record = {"token": ENDPOINT, "p256dh": "key", "auth": "secret"}
    config = {"vapid_private_key": "k", "vapid_subject": "mailto:a@b.c"}

    assert mgr._send_web_push(record, "t", "b", None, config) is True
    # The gate resolved the name exactly once; no second lookup (and thus no
    # rebound private answer) ever reached pywebpush/requests.
    assert dns_calls == [HOST]
    assert len(sends) == 1
    session = sends[0]["requests_session"]
    adapter = session._session.get_adapter(ENDPOINT)
    assert adapter._target == _UNRESOLVED_ENDPOINT_PIN
    session.close()
