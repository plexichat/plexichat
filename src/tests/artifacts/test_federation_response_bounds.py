"""Artifact federation never materialises the peer's response body.

``HttpFederationTransport._post_with_retry`` only consumes the response status
code, but a plain ``client.post()`` makes httpx read -- and content-decode --
the whole body first. A hostile or compromised federation peer could answer
with an endless body or a gzip/br/zstd bomb and exhaust the delivering
worker's memory despite the per-read timeout. The transport now drives real
clients through ``stream()`` and drains at most a raw-byte cap, leaving the
content decoder out of the path entirely.

Every assertion is a scalar/attribute check against in-process stubs: no
sockets, no DNS, no sleeps.
"""

from __future__ import annotations

import threading

import pytest

from src.core.artifacts import federation as fed

pytestmark = pytest.mark.unit

_ENDPOINT = "https://peer.example"
_PATH = "/api/v1/federation/artifact-op"
_CHUNK = 8 * 1024


class _StreamingResponse:
    """Minimal httpx streaming response with a raw (undecoded) iterator."""

    def __init__(self, chunks, status: int = 200):
        self.status_code = status
        self._chunks = chunks
        self.raw_read = 0
        self.closed = False
        self.decoded_iterations = 0

    def iter_raw(self):
        for chunk in self._chunks:
            self.raw_read += len(chunk)
            yield chunk

    def iter_bytes(self):
        # httpx's decoded iterator is what runs content decoders; the bounded
        # drain must never touch it.
        self.decoded_iterations += 1
        raise AssertionError("content-decoded iterator must not run")

    def close(self):
        self.closed = True


class _StreamContext:
    def __init__(self, response: _StreamingResponse):
        self._response = response

    def __enter__(self):
        return self._response

    def __exit__(self, *exc):
        self._response.close()
        return False


class _StreamingClient:
    """httpx-like client exposing ``stream()`` and recording every call."""

    def __init__(self, response_factory):
        self._response_factory = response_factory
        self.responses = []
        self.streamed = []
        self.posted = []

    def stream(self, method, url, **kwargs):
        self.streamed.append((method, url, kwargs))
        response = self._response_factory()
        self.responses.append(response)
        return _StreamContext(response)

    def post(self, *args, **kwargs):
        self.posted.append((args, kwargs))
        return self._response_factory()


class _BufferedOnlyClient:
    """Legacy/test-double shape: only ``post`` exists, no ``stream``."""

    def __init__(self, status: int = 200):
        self.status = status
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return type("_Response", (), {"status_code": self.status})()


def _transport(client, max_retries: int = 0):
    transport = object.__new__(fed.HttpFederationTransport)
    transport._timeout = 1.0
    transport._max_retries = max_retries
    transport._http_client = None
    transport._http_client_host = ""
    transport._http_clients = {"peer.example": client}
    transport._http_client_lock = threading.Lock()
    transport._client_constructions = 0
    return transport


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr(
        fed, "resolve_remote_target", lambda url: ("peer.example", "203.0.113.7")
    )
    monkeypatch.setattr(
        fed,
        "pinned_request_target",
        lambda url, host, address: (url, {"Host": host}, {"sni_hostname": host}),
    )


def _endless_chunks():
    while True:
        yield b"x" * _CHUNK


def test_endless_peer_body_is_drained_to_the_cap():
    client = _StreamingClient(lambda: _StreamingResponse(_endless_chunks()))

    status = fed.HttpFederationTransport._post_bounded(
        client, "https://203.0.113.7:443/x", b"{}", {"Host": "peer.example"}, {}, 1.0
    )

    response = client.responses[0]
    assert status == 200
    assert response.closed
    assert response.decoded_iterations == 0
    # Stops at the first chunk that crosses the cap: never unbounded.
    assert response.raw_read <= fed.MAX_FEDERATION_RESPONSE_DRAIN_BYTES + _CHUNK
    assert response.raw_read >= fed.MAX_FEDERATION_RESPONSE_DRAIN_BYTES
    assert client.posted == []
    method, _url, kwargs = client.streamed[0]
    assert method == "POST"
    assert kwargs["content"] == b"{}"
    assert kwargs["headers"] == {"Host": "peer.example"}
    assert kwargs["timeout"] == 1.0


def test_small_peer_body_is_fully_drained_and_closed():
    body = [b"ok"]
    client = _StreamingClient(lambda: _StreamingResponse(iter(body)))

    status = fed.HttpFederationTransport._post_bounded(
        client, "https://203.0.113.7:443/x", b"{}", {}, {}, 1.0
    )

    assert status == 200
    assert client.responses[0].raw_read == 2
    assert client.responses[0].closed


class _AdvancingClock:
    """Monotonic clock stand-in: every read advances time by ``step``."""

    def __init__(self, step: float = 0.01):
        self.now = 0.0
        self.step = step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def test_a_trickling_peer_is_cut_off_by_the_total_deadline():
    """The drain honours a total deadline, not just httpx's per-read timeout.

    A peer that keeps making progress just inside the read timeout never trips
    it, so an endless body could hold a delivery worker for days. With a clock
    that advances on every chunk and a 0.05s budget, the drain must stop after
    a handful of one-byte chunks instead of consuming the whole stream.
    """
    chunks = [b"x"] * 10_000
    client = _StreamingClient(lambda: _StreamingResponse(iter(chunks)))

    status = fed.HttpFederationTransport._post_bounded(
        client,
        "https://203.0.113.7:443/x",
        b"{}",
        {},
        {},
        0.05,
        clock=_AdvancingClock(),
    )

    response = client.responses[0]
    assert status == 200
    assert response.closed
    assert client.posted == []
    # Deadline at entry (0.01) + 0.05 => stops around the sixth chunk.
    assert response.raw_read <= 10
    assert response.raw_read < len(chunks)


def test_streaming_rejection_is_retried(monkeypatch):
    monkeypatch.setattr(fed.time, "sleep", lambda _seconds: None)
    client = _StreamingClient(lambda: _StreamingResponse([b"busy"], status=503))

    _transport(client, max_retries=2)._post_with_retry(
        _ENDPOINT, "shared-key", {"artifact_id": 1}, _PATH
    )

    assert len(client.streamed) == 3
    assert all(response.closed for response in client.responses)


def test_streaming_success_is_not_retried():
    client = _StreamingClient(lambda: _StreamingResponse([b"ok"], status=200))

    _transport(client, max_retries=2)._post_with_retry(
        _ENDPOINT, "shared-key", {"artifact_id": 1}, _PATH
    )

    assert len(client.streamed) == 1


def test_client_without_stream_keeps_the_buffered_post_shape():
    client = _BufferedOnlyClient(status=204)

    _transport(client)._post_with_retry(
        _ENDPOINT, "shared-key", {"artifact_id": 1}, _PATH
    )

    assert len(client.calls) == 1
    url, kwargs = client.calls[0]
    assert url == _ENDPOINT + _PATH
    assert kwargs["content"] == b'{"artifact_id": 1}'
