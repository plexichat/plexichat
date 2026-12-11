"""Pooled federation clients must never be shared across peer hostnames.

Federation requests are IP-pinned: httpx sees ``https://<pinned-ip>:443``
and the real peer survives only in the ``Host`` header and the
``sni_hostname`` extension. httpcore pools connections by that URL origin
alone (scheme/host/port) and applies SNI only when a connection is first
opened, so one pooled client shared by every peer would reuse a warm TLS
connection opened (and certificate-checked) for peer A for a signed POST
minted for peer B whenever both names resolve to the same address. Each
peer hostname must get its own client/pool; reuse stays allowed within a
peer.

Assertions are scalar/attribute checks against in-process fakes: no
sockets, no DNS.
"""

from __future__ import annotations

import asyncio
import sys
import types

import pytest

from src.core.artifacts import federation as artifact_federation
from src.core.plexijoin import manager as pj_manager

pytestmark = pytest.mark.unit

_SHARED_IP = "93.184.216.34"
_PATH = "/api/v1/federation/message"


def _host_of(url: str) -> str:
    if "peer-a" in url:
        return "peer-a.example"
    return "peer-b.example"


# --- PlexiJoin manager (async) --------------------------------------------


class _AsyncResponse:
    status_code = 200

    def json(self):
        return {}


class _AsyncClient:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.is_closed = False
        self.posts = []
        type(self).instances.append(self)

    async def post(self, url, **kwargs):
        self.posts.append((url, kwargs))
        return _AsyncResponse()

    async def get(self, url, **kwargs):
        self.posts.append((url, kwargs))
        return _AsyncResponse()


@pytest.fixture
def pooled_manager(monkeypatch):
    _AsyncClient.instances = []
    fake_httpx = types.ModuleType("httpx")
    fake_httpx.AsyncClient = _AsyncClient
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    # Both peers pin to the SAME address: only the hostname differs.
    monkeypatch.setattr(
        pj_manager,
        "resolve_remote_target",
        lambda url: (_host_of(url), _SHARED_IP),
    )
    monkeypatch.setattr(pj_manager, "_tls_verify", lambda: True)
    pj_manager._reset_plexijoin_http_client()
    pj_manager._reset_plexijoin_transport_stats()
    yield
    pj_manager._reset_plexijoin_http_client()
    pj_manager._reset_plexijoin_transport_stats()


def _manager_send(host: str):
    return pj_manager.PlexiJoinManager(db=None)._post_signed(
        f"https://{host}", "shared-key", _PATH, {"content": "hi"}
    )


def test_manager_pools_are_isolated_per_peer_hostname(pooled_manager):
    async def scenario():
        assert (await _manager_send("peer-a.example"))["success"] is True
        assert (await _manager_send("peer-b.example"))["success"] is True
        # Repeat sends to the same peers reuse each peer's own client.
        assert (await _manager_send("peer-a.example"))["success"] is True
        assert (await _manager_send("peer-b.example"))["success"] is True

    asyncio.run(scenario())

    # One construction per peer, not one shared client for both.
    assert len(_AsyncClient.instances) == 2
    assert _AsyncClient.instances[0] is not _AsyncClient.instances[1]
    assert len(_AsyncClient.instances[0].posts) == 2
    assert len(_AsyncClient.instances[1].posts) == 2
    # Each request went out on the client for its own peer (same pinned IP
    # URL, different SNI), so no warm connection crosses hostnames.
    assert (
        _AsyncClient.instances[0].posts[0][1]["extensions"]["sni_hostname"]
        == "peer-a.example"
    )
    assert (
        _AsyncClient.instances[1].posts[0][1]["extensions"]["sni_hostname"]
        == "peer-b.example"
    )
    assert _AsyncClient.instances[0].kwargs["follow_redirects"] is False
    assert _AsyncClient.instances[0].kwargs["trust_env"] is False


def test_manager_pool_key_ignores_case_and_trailing_dot(pooled_manager, monkeypatch):
    # PEER-A.example. is the same peer as peer-a.example: one pool.
    hosts = iter(["peer-a.example", "PEER-A.example."])
    monkeypatch.setattr(
        pj_manager,
        "resolve_remote_target",
        lambda url: (next(hosts), _SHARED_IP),
    )

    async def scenario():
        await _manager_send("peer-a.example")
        await _manager_send("peer-a.example")

    asyncio.run(scenario())
    assert len(_AsyncClient.instances) == 1
    assert len(_AsyncClient.instances[0].posts) == 2


# --- Artifact federation transport (sync) ---------------------------------


class _SyncResponse:
    status_code = 200


class _SyncClient:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.posts = []
        self.closed = 0
        type(self).instances.append(self)

    def post(self, url, **kwargs):
        self.posts.append((url, kwargs))
        return _SyncResponse()

    def close(self):
        self.closed += 1


@pytest.fixture
def artifact_transport(monkeypatch):
    _SyncClient.instances = []
    fake_httpx = types.ModuleType("httpx")
    fake_httpx.Client = _SyncClient
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    # Both peers pin to the SAME address: only the hostname differs.
    monkeypatch.setattr(
        artifact_federation,
        "resolve_remote_target",
        lambda url: (_host_of(url), _SHARED_IP),
    )
    monkeypatch.setattr(
        artifact_federation,
        "pinned_request_target",
        lambda url, host, ip: (url, {"Host": host}, {"sni_hostname": host}),
    )
    return artifact_federation.HttpFederationTransport(
        object(), timeout=1.0, max_retries=0
    )


def _artifact_send(transport, host: str):
    transport._post_with_retry(
        f"https://{host}", "shared-key", {"op": 1}, "/api/v1/federation/artifact-op"
    )


def test_artifact_transport_pools_are_isolated_per_peer_hostname(artifact_transport):
    _artifact_send(artifact_transport, "peer-a.example")
    _artifact_send(artifact_transport, "peer-b.example")
    _artifact_send(artifact_transport, "peer-a.example")
    _artifact_send(artifact_transport, "peer-b.example")

    assert len(_SyncClient.instances) == 2
    assert _SyncClient.instances[0] is not _SyncClient.instances[1]
    assert artifact_transport._client_constructions == 2
    assert len(_SyncClient.instances[0].posts) == 2
    assert len(_SyncClient.instances[1].posts) == 2
    assert (
        _SyncClient.instances[0].posts[0][1]["extensions"]["sni_hostname"]
        == "peer-a.example"
    )
    assert (
        _SyncClient.instances[1].posts[0][1]["extensions"]["sni_hostname"]
        == "peer-b.example"
    )
    assert _SyncClient.instances[0].kwargs["follow_redirects"] is False
    assert _SyncClient.instances[0].kwargs["trust_env"] is False


def test_artifact_transport_error_drops_only_that_peers_client(
    artifact_transport, monkeypatch
):
    _artifact_send(artifact_transport, "peer-a.example")
    _artifact_send(artifact_transport, "peer-b.example")
    peer_a_client = _SyncClient.instances[0]
    peer_b_client = _SyncClient.instances[1]

    # Peer A now fails at transport level: only A's client is retired.
    def _boom(self, url, **kwargs):
        raise RuntimeError("simulated transport error")

    monkeypatch.setattr(_SyncClient, "post", _boom)
    monkeypatch.setattr(artifact_federation.time, "sleep", lambda _s: None)
    _artifact_send(artifact_transport, "peer-a.example")

    assert peer_a_client.closed == 1
    assert peer_b_client.closed == 0

    # Peer B still reuses its pooled client; peer A builds a fresh one.
    monkeypatch.setattr(
        _SyncClient,
        "post",
        lambda self, url, **kw: self.posts.append((url, kw)) or _SyncResponse(),
    )
    _artifact_send(artifact_transport, "peer-b.example")
    _artifact_send(artifact_transport, "peer-a.example")

    assert len(_SyncClient.instances) == 3
    assert len(peer_b_client.posts) == 2
    assert _SyncClient.instances[2] is not peer_a_client
    assert len(_SyncClient.instances[2].posts) == 1
