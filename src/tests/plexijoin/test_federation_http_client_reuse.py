"""PlexiJoin reuses ONE pooled AsyncClient per event loop.

``PlexiJoinManager._post_signed`` / ``test_connection`` used to build (and tear
down) a fresh ``httpx.AsyncClient`` for every outbound federation call, paying
SSL-context setup plus a TCP + TLS handshake each time only to discard the warm
connection. The client is now cached per running event loop and reused; a new
loop gets its own client because an httpx connection pool is bound to the loop
that created it.

Every assertion here is a scalar/attribute check against an in-process stub:
no sockets, no DNS, no sleeps.
"""

from __future__ import annotations

import asyncio
import sys
import types

import pytest

from src.core.plexijoin import manager as pj_manager

pytestmark = pytest.mark.unit

_ENDPOINT = "https://peer.example"
_PATH = "/api/v1/federation/message"
_SENDS = 5


class _Response:
    status_code = 200

    def json(self):
        return {}


class _Client:
    instances = 0
    posts = []

    def __init__(self, **kwargs):
        type(self).instances += 1
        self.kwargs = kwargs
        self.is_closed = False

    async def post(self, url, **kwargs):
        type(self).posts.append((url, kwargs))
        return _Response()

    async def get(self, url, **kwargs):
        type(self).posts.append((url, kwargs))
        return _Response()


@pytest.fixture
def pooled(monkeypatch):
    _Client.instances = 0
    _Client.posts = []
    fake_httpx = types.ModuleType("httpx")
    fake_httpx.AsyncClient = _Client
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    # Pinning is derived by these helpers; stub them so no DNS/network occurs.
    monkeypatch.setattr(
        pj_manager,
        "resolve_remote_target",
        lambda url: ("peer.example", "93.184.216.34"),
    )
    monkeypatch.setattr(pj_manager, "_tls_verify", lambda: True)
    pj_manager._reset_plexijoin_http_client()
    # The construction/send counters are module-global: without a reset an
    # earlier test's launches leak into this test's expected delta once the
    # files share a worker in a different order.
    pj_manager._reset_plexijoin_transport_stats()
    yield
    pj_manager._reset_plexijoin_http_client()
    pj_manager._reset_plexijoin_transport_stats()


def _send():
    return pj_manager.PlexiJoinManager(db=None)._post_signed(
        _ENDPOINT, "shared-key", _PATH, {"content": "hi"}
    )


def test_many_sends_in_one_loop_construct_one_client(pooled):
    async def scenario():
        for _ in range(_SENDS):
            result = await _send()
            assert result["success"] is True

    asyncio.run(scenario())

    # Before the fix this was one construction per send.
    assert _Client.instances == 1
    stats = pj_manager.get_plexijoin_transport_stats()
    assert stats["client_constructions"] == 1
    assert stats["sends"] == _SENDS
    assert len(_Client.posts) == _SENDS
    # Requests stay pinned to the address the SSRF gate approved.
    assert all(url == "https://93.184.216.34:443" + _PATH for url, _ in _Client.posts)
    assert all(
        kwargs["headers"].get("x-plexijoin-signature") for _, kwargs in _Client.posts
    )
    # Pool safety flags are unchanged from the old per-call client.
    client = pj_manager._PLEXIJOIN_HTTP_CLIENT
    assert client.kwargs["trust_env"] is False
    assert client.kwargs["follow_redirects"] is False
    assert client.kwargs["timeout"] == 10.0


def test_each_event_loop_gets_its_own_client(pooled):
    asyncio.run(_send())
    asyncio.run(_send())

    # An httpx pool is bound to the loop that created it: the cache must not
    # hand a client from a closed loop to a new one.
    assert _Client.instances == 2


def test_a_closed_client_is_replaced(pooled):
    async def scenario():
        await _send()
        pj_manager._PLEXIJOIN_HTTP_CLIENT.is_closed = True
        await _send()

    asyncio.run(scenario())

    assert _Client.instances == 2
