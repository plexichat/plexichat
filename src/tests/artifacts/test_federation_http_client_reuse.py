"""Artifact federation reuses ONE pooled HTTP client across many POSTs.

``HttpFederationTransport._post_with_retry`` used to build a fresh
``httpx.Client`` for every artifact op (and every retry), paying a TCP + TLS
handshake each time. The shipped transport now reuses a single pooled client
and retires it after a transport error (fail-closed reconnect).

Every assertion here is a scalar/attribute check against in-process stubs:
no sockets, no Valkey, no sleeps.
"""

from __future__ import annotations

import sys
import threading
import types
from concurrent.futures import ThreadPoolExecutor

import pytest

from src.core.artifacts import federation

pytestmark = pytest.mark.unit

_ENDPOINT = "https://peer.example"
_PATH = "/artifact-op"
_SENDS = 12


class _Response:
    status_code = 200


class _Client:
    instances = 0
    posts = []

    def __init__(self, **kwargs):
        type(self).instances += 1
        self.kwargs = kwargs
        self.closed = 0

    def post(self, url, **kwargs):
        type(self).posts.append((url, kwargs))
        return _Response()

    def close(self):
        self.closed += 1


class _FailingClient(_Client):
    fail_next = 0

    def post(self, url, **kwargs):
        if type(self).fail_next > 0:
            type(self).fail_next -= 1
            raise RuntimeError("simulated transport error")
        return super().post(url, **kwargs)


@pytest.fixture
def transport(monkeypatch):
    _Client.instances = 0
    _Client.posts = []
    _FailingClient.instances = 0
    _FailingClient.posts = []
    _FailingClient.fail_next = 0

    fake_httpx = types.ModuleType("httpx")
    fake_httpx.Client = _Client
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    # Pinning is derived by these helpers; stub them so no DNS/network occurs.
    monkeypatch.setattr(
        federation,
        "resolve_remote_target",
        lambda url: ("peer.example", "93.184.216.34"),
    )
    monkeypatch.setattr(
        federation,
        "pinned_request_target",
        lambda url, host, ip: (url, {"host": "peer.example"}, {"sni": "peer.example"}),
    )
    return federation.HttpFederationTransport(object(), timeout=1.0, max_retries=0)


def _send(transport, i):
    transport._post_with_retry(_ENDPOINT, "shared-key", {"op": i}, _PATH)


def test_many_sends_construct_one_client(transport):
    for i in range(_SENDS):
        _send(transport, i)

    # Before the fix this was _SENDS constructions (one per artifact op).
    assert _Client.instances == 1
    assert transport._client_constructions == 1
    assert len(_Client.posts) == _SENDS
    assert all(url == _ENDPOINT + _PATH for url, _ in _Client.posts)
    assert all(
        kwargs["headers"].get("x-plexijoin-signature")
        for _, kwargs in _Client.posts
    )
    # Pool safety flags are unchanged from the old per-call client.
    assert transport._http_client.kwargs["trust_env"] is False
    assert transport._http_client.kwargs["follow_redirects"] is False
    assert transport._http_client.kwargs["timeout"] == 1.0


def test_concurrent_fanout_constructs_one_client(transport):
    barrier = threading.Barrier(_SENDS)

    def send(i):
        barrier.wait()
        _send(transport, i)

    with ThreadPoolExecutor(max_workers=_SENDS) as pool:
        list(pool.map(send, range(_SENDS)))

    assert _Client.instances == 1
    assert transport._client_constructions == 1
    assert len(_Client.posts) == _SENDS


def test_transport_error_reconnects_fail_closed(monkeypatch, transport):
    fake_httpx = types.ModuleType("httpx")
    fake_httpx.Client = _FailingClient
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    monkeypatch.setattr(federation.time, "sleep", lambda _seconds: None)
    transport._max_retries = 1
    _FailingClient.fail_next = 1

    _send(transport, 0)

    # The failed handle was retired and the retry rebuilt a fresh client.
    assert _FailingClient.instances == 2
    assert transport._client_constructions == 2
    assert len(_FailingClient.posts) == 1
    assert transport._http_client.closed == 0
