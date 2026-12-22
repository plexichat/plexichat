"""PlexiJoin federation never materialises a peer's response body.

``_post_signed`` only consumes the status code and ``test_connection`` treats
the health payload as informational, but a plain ``await client.post()`` /
``get()`` makes httpx read -- and content-decode -- the whole body first. A
hostile or compromised federation peer could answer with an endless body or a
gzip/br/zstd bomb and exhaust the worker's memory despite the per-read
timeout. The manager now drives real clients through ``stream()`` and reads at
most a raw-byte cap, leaving the content decoder out of the path entirely.

Every assertion is a scalar/attribute check against in-process stubs: no
sockets, no DNS, no sleeps.
"""

from __future__ import annotations

import asyncio
import json
import sys
import types

import pytest

from src.core.plexijoin import manager as pj_manager

pytestmark = pytest.mark.unit

_ENDPOINT = "https://peer.example"
_PATH = "/api/v1/federation/message"
_CHUNK = 8 * 1024


async def _chunks(items):
    for item in items:
        yield item


async def _endless_chunks():
    while True:
        yield b"x" * _CHUNK


async def _stalled_chunks():
    yield b"x" * _CHUNK
    # The peer keeps the exchange open without finishing. A per-read timeout
    # never fires here (no read is left pending long enough), so only a total
    # deadline can stop it.
    await asyncio.sleep(3600)
    yield b"x" * _CHUNK


class _StreamingResponse:
    """Minimal httpx async streaming response with a raw iterator."""

    def __init__(self, chunks, status: int = 200):
        self.status_code = status
        self._chunks = chunks
        self.raw_read = 0
        self.closed = False
        self.decoded_iterations = 0

    async def aiter_raw(self):
        async for chunk in self._chunks:
            self.raw_read += len(chunk)
            yield chunk

    async def aiter_bytes(self):
        # httpx's decoded iterator is what runs content decoders; the bounded
        # read must never touch it.
        self.decoded_iterations += 1
        raise AssertionError("content-decoded iterator must not run")

    def json(self):
        raise AssertionError("buffered json() must not run on a streaming client")

    async def aclose(self):
        self.closed = True


class _StreamContext:
    def __init__(self, response: _StreamingResponse):
        self._response = response

    async def __aenter__(self):
        return self._response

    async def __aexit__(self, *exc):
        await self._response.aclose()
        return False


class _BufferedResponse:
    status_code = 200

    def json(self):
        return {"ok": True}


class _StreamingClient:
    """httpx.AsyncClient stand-in exposing ``stream()`` and recording calls."""

    instances = []
    response_factory = staticmethod(lambda: _StreamingResponse(_chunks([b""])))

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.is_closed = False
        self.responses = []
        self.streamed = []
        self.posted = []
        self.fetched = []
        type(self).instances.append(self)

    def stream(self, method, url, **kwargs):
        self.streamed.append((method, url, kwargs))
        response = type(self).response_factory()
        self.responses.append(response)
        return _StreamContext(response)

    async def post(self, url, **kwargs):
        self.posted.append((url, kwargs))
        return _BufferedResponse()

    async def get(self, url, **kwargs):
        self.fetched.append((url, kwargs))
        return _BufferedResponse()


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr(
        pj_manager,
        "resolve_remote_target",
        lambda url: ("peer.example", "203.0.113.7"),
    )
    monkeypatch.setattr(
        pj_manager,
        "_pinned_target",
        lambda url, host, ip: (url, {"Host": host}, {"sni_hostname": host}),
    )
    monkeypatch.setattr(pj_manager, "_tls_verify", lambda: True)
    fake_httpx = types.ModuleType("httpx")
    fake_httpx.AsyncClient = _StreamingClient
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)
    _StreamingClient.instances = []
    _StreamingClient.response_factory = staticmethod(
        lambda: _StreamingResponse(_chunks([b""]))
    )
    pj_manager._reset_plexijoin_http_client()
    pj_manager._reset_plexijoin_transport_stats()
    yield
    pj_manager._reset_plexijoin_http_client()
    pj_manager._reset_plexijoin_transport_stats()


def _manager():
    mgr = pj_manager.PlexiJoinManager(db=None)
    mgr.get_connection = lambda connection_id: {
        "id": connection_id,
        "remote_url": _ENDPOINT,
        "status": "active",
        "shared_key": "shared-key",
    }
    return mgr


def _assert_bounded(response: _StreamingResponse):
    assert response.closed
    assert response.decoded_iterations == 0
    # Never unbounded: the read stops at the first chunk crossing the cap.
    assert response.raw_read <= pj_manager.MAX_PLEXIJOIN_RESPONSE_DRAIN_BYTES + _CHUNK
    assert response.raw_read >= pj_manager.MAX_PLEXIJOIN_RESPONSE_DRAIN_BYTES


def test_signed_post_endless_peer_body_is_bounded():
    _StreamingClient.response_factory = staticmethod(
        lambda: _StreamingResponse(_endless_chunks())
    )

    result = asyncio.run(
        _manager()._post_signed(_ENDPOINT, "shared-key", _PATH, {"content": "hi"})
    )

    assert result == {"success": True, "status_code": 200}
    client = _StreamingClient.instances[0]
    assert client.posted == []
    method, _url, kwargs = client.streamed[0]
    assert method == "POST"
    assert kwargs["content"] == b'{"content": "hi"}'
    assert kwargs["timeout"] == pj_manager._PLEXIJOIN_REQUEST_TIMEOUT_SECONDS
    _assert_bounded(client.responses[0])


def test_signed_post_rejection_still_reports_status():
    _StreamingClient.response_factory = staticmethod(
        lambda: _StreamingResponse(_chunks([b"busy"]), status=503)
    )

    result = asyncio.run(
        _manager()._post_signed(_ENDPOINT, "shared-key", _PATH, {"content": "hi"})
    )

    assert result == {
        "success": False,
        "status_code": 503,
        "error": "remote returned 503",
    }
    response = _StreamingClient.instances[0].responses[0]
    assert response.closed
    assert response.decoded_iterations == 0
    assert response.raw_read == len(b"busy")


def test_health_probe_endless_body_is_bounded():
    _StreamingClient.response_factory = staticmethod(
        lambda: _StreamingResponse(_endless_chunks())
    )

    result = asyncio.run(_manager().test_connection(1))

    assert result["success"] is True
    assert result["status_code"] == 200
    # A truncated (capped) body is never trusted as JSON.
    assert result["remote_status"] is None
    client = _StreamingClient.instances[0]
    assert client.fetched == []
    assert client.streamed[0][0] == "GET"
    _assert_bounded(client.responses[0])


def test_health_probe_parses_a_small_json_body():
    body = json.dumps({"ok": True}).encode()
    _StreamingClient.response_factory = staticmethod(
        lambda: _StreamingResponse(_chunks([body]))
    )

    result = asyncio.run(_manager().test_connection(1))

    assert result["success"] is True
    assert result["remote_status"] == {"ok": True}
    response = _StreamingClient.instances[0].responses[0]
    assert response.closed
    assert response.raw_read == len(body)


def test_health_probe_capped_prefix_is_never_parsed():
    # json.loads stops after the first value, and a JSON scalar has no closing
    # delimiter: the first 64 KiB of this body are a valid object followed by
    # whitespace, while the peer's document continues with an unterminated
    # object -- the whole body is NOT valid JSON. A capped prefix must fail
    # closed instead of being reported as the peer's health payload.
    head = b'{"ok": true}'
    body = (
        head
        + b" " * (pj_manager.MAX_PLEXIJOIN_RESPONSE_DRAIN_BYTES - len(head))
        + b'{"unterminated":'
    )
    assert len(body) > pj_manager.MAX_PLEXIJOIN_RESPONSE_DRAIN_BYTES
    _StreamingClient.response_factory = staticmethod(
        lambda: _StreamingResponse(_chunks([body]))
    )

    result = asyncio.run(_manager().test_connection(1))

    assert result["success"] is True
    assert result["status_code"] == 200
    assert result["remote_status"] is None


def test_a_stalled_peer_is_cut_off_by_the_total_deadline(monkeypatch):
    """``timeout`` is a total budget, not just httpx's per-read timeout.

    A peer that trickles (or stalls between chunks) keeps every socket read
    "successful", so without an overall deadline the worker stays pinned for
    as long as the peer likes. The exchange must be cancelled at the deadline,
    the response closed, and the failure reported without raw peer detail.
    """
    monkeypatch.setattr(pj_manager, "_PLEXIJOIN_REQUEST_TIMEOUT_SECONDS", 0.05)
    _StreamingClient.response_factory = staticmethod(
        lambda: _StreamingResponse(_stalled_chunks())
    )

    result = asyncio.run(
        _manager()._post_signed(_ENDPOINT, "shared-key", _PATH, {"content": "hi"})
    )

    assert result == {
        "success": False,
        "error": "federation peer did not respond within 0.05s",
    }
    response = _StreamingClient.instances[0].responses[0]
    assert response.closed
    assert response.raw_read == _CHUNK


def test_client_without_stream_keeps_the_buffered_call_shape(monkeypatch):
    class _BufferedOnlyClient:
        def __init__(self):
            self.posted = []
            self.fetched = []

        async def post(self, url, **kwargs):
            self.posted.append((url, kwargs))
            return _BufferedResponse()

        async def get(self, url, **kwargs):
            self.fetched.append((url, kwargs))
            return _BufferedResponse()

    client = _BufferedOnlyClient()
    monkeypatch.setattr(pj_manager, "_get_http_client", lambda hostname="": client)
    mgr = _manager()

    posted = asyncio.run(
        mgr._post_signed(_ENDPOINT, "shared-key", _PATH, {"content": "hi"})
    )
    probed = asyncio.run(mgr.test_connection(1))

    assert posted == {"success": True, "status_code": 200}
    assert probed["success"] is True
    assert probed["remote_status"] == {"ok": True}
    assert len(client.posted) == 1
    assert len(client.fetched) == 1
    url, kwargs = client.posted[0]
    assert kwargs["content"] == b'{"content": "hi"}'
    assert kwargs["timeout"] == pj_manager._PLEXIJOIN_REQUEST_TIMEOUT_SECONDS
