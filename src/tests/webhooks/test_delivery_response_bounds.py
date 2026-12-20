"""Outbound webhook responses are never buffered whole.

A webhook endpoint is attacker-controlled. httpx's plain ``post()`` reads (and
content-decodes) the entire response body before returning, so an endpoint
could answer with an endless body -- or a small gzip/br/zstd bomb -- and
exhaust the delivering worker's memory even though the request timeout bounds
each socket read. ``deliver()`` only consumes the status code and, for a
redirect, the ``Location`` header, so it must stream the response, read a
bounded amount of *raw* (still-encoded) bytes and close.
"""

import socket

import pytest

from src.core.webhooks.delivery import (
    MAX_DELIVERY_RESPONSE_DRAIN_BYTES,
    WebhookDeliverer,
)

pytestmark = pytest.mark.unit

PUBLIC_IP = "93.184.216.34"
_REAL_GETADDRINFO = socket.getaddrinfo


def _fake_getaddrinfo(host, port, *args, **kwargs):
    if host in ("127.0.0.1", "::1", "localhost"):
        return _REAL_GETADDRINFO(host, port, *args, **kwargs)
    return [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (PUBLIC_IP, 0))
    ]


@pytest.fixture(autouse=True)
def _pinned_dns(monkeypatch):
    monkeypatch.setattr("src.utils.security.socket.getaddrinfo", _fake_getaddrinfo)


class _BombResponse:
    """Streamed response whose body is endless and must never be decoded."""

    def __init__(self, chunk_size=64 * 1024):
        self.status_code = 200
        self.headers = {"Content-Type": "text/plain"}
        self.chunk_size = chunk_size
        self.raw_bytes_read = 0
        self.raw_chunks_read = 0
        self.closed = False
        self.iter_bytes_called = False

    def iter_raw(self):
        while True:
            self.raw_chunks_read += 1
            self.raw_bytes_read += self.chunk_size
            yield b"x" * self.chunk_size

    def iter_bytes(self):  # pragma: no cover - must never be reached
        self.iter_bytes_called = True
        raise AssertionError("decoded body must never be read from a webhook")


class _StreamContext:
    def __init__(self, response):
        self._response = response

    def __enter__(self):
        return self._response

    def __exit__(self, *exc_info):
        self._response.closed = True
        return False


class _StreamingClient:
    """httpx-shaped client: exposes both post() and stream()."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.stream_calls = []
        self.post_calls = 0

    def post(self, url, json=None, headers=None, extensions=None, **kwargs):
        # The old code path: pretend the whole (endless) body was buffered.
        self.post_calls += 1
        raise AssertionError("webhook delivery must not buffer the response body")

    def stream(self, method, url, **kwargs):
        self.stream_calls.append({"method": method, "url": url, "kwargs": kwargs})
        return _StreamContext(self._responses.pop(0))


def _record(url="https://example.com/hook"):
    return {"endpoint_url": url, "webhook_id": 1, "payload": {"a": 1}}


def test_endless_response_body_is_bounded_and_closed():
    response = _BombResponse()
    client = _StreamingClient([response])
    deliverer = WebhookDeliverer(client=client)

    assert deliverer.deliver(_record()) == 200

    assert client.post_calls == 0
    assert len(client.stream_calls) == 1
    assert client.stream_calls[0]["method"] == "POST"
    # Raw bytes only, and no more than the cap plus at most one chunk.
    assert not response.iter_bytes_called
    assert response.raw_bytes_read <= (
        MAX_DELIVERY_RESPONSE_DRAIN_BYTES + response.chunk_size
    )
    assert response.raw_chunks_read == 2
    assert response.closed is True


def test_streamed_redirect_still_reaches_second_hop():
    first = _BombResponse()
    first.status_code = 302
    first.headers = {"Location": "https://example.com/hook2"}
    second = _BombResponse()

    client = _StreamingClient([first, second])
    deliverer = WebhookDeliverer(client=client)

    assert deliverer.deliver(_record()) == 200
    assert client.post_calls == 0
    assert len(client.stream_calls) == 2
    assert first.closed is True
    assert second.closed is True
