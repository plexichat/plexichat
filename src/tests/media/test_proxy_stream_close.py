"""Early close of a proxy response stream must release the upstream body.

``ResponseStreamWrapper`` is an ``io.RawIOBase`` adapter over the urllib3
response body iterator, and that iterator is a generator whose frame owns the
``HTTPResponse``.  ``RawIOBase.close`` only flips the closed flag, so without
propagation an abandoned fetch -- size-cap rejection, storage failure, a caller
that stops reading -- strands the connection until garbage collection.
"""

from types import SimpleNamespace

import pytest

from src.core.media.exceptions import ProxyCacheError, ProxyFetchError
from src.core.media.security.proxy import ExternalProxy, ResponseStreamWrapper

pytestmark = [pytest.mark.media]

_URL = "https://example.com/a.png"


def _tracked(chunks, state):
    """Upstream body generator that records when its ``finally`` runs."""
    try:
        for chunk in chunks:
            yield chunk
    finally:
        state["closed"] = True
        state["close_calls"] += 1


def _state():
    return {"closed": False, "close_calls": 0}


def test_early_close_closes_upstream_generator():
    state = _state()
    stream = ResponseStreamWrapper(
        _tracked([b"a" * 32, b"b" * 32], state), max_size=1024
    )

    # Partially consume, like a client that disconnects mid-response.
    assert stream.read(8) == b"a" * 8
    assert state["closed"] is False

    stream.close()

    assert stream.closed is True
    assert state["closed"] is True


def test_close_is_idempotent():
    state = _state()
    stream = ResponseStreamWrapper(_tracked([b"x"], state), max_size=16)

    # Start the generator so its try/finally is live before the first close.
    assert stream.read(1) == b"x"
    stream.close()
    stream.close()

    assert state["close_calls"] == 1


class _FailingStorage:
    """Storage whose write trips the wrapper's size cap mid-body."""

    def __init__(self):
        self.deleted = []

    def store_stream(self, stream, path, content_type, size):
        stream.read(64)

    def delete(self, path):
        self.deleted.append(path)
        return True


def test_cache_content_closes_stream_when_storing_fails():
    storage = _FailingStorage()
    proxy = ExternalProxy(
        storage_backend=storage, db=SimpleNamespace(), cache_ttl=60, max_size=1024
    )
    state = _state()
    wrapper = ResponseStreamWrapper(_tracked([b"x" * 16], state), max_size=8)

    with pytest.raises(ProxyCacheError):
        proxy._cache_content(_URL, "image/png", wrapper)

    # The partial object is removed and the upstream body is released now,
    # not when the wrapper is garbage collected.
    assert storage.deleted
    assert wrapper.closed is True
    assert state["closed"] is True


# ---------------------------------------------------------------------------
# _fetch_url: every early exit must close the urllib3 response it opened
# ---------------------------------------------------------------------------

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class _TrackedPoolResponse:
    """urllib3-like response that records deterministic ``close()`` calls."""

    def __init__(self, chunks, status=200, headers=None):
        self.status = status
        self.headers = headers or {}
        self.closed = False
        self.close_calls = 0
        self._chunks = chunks

    def stream(self, amt=None, decode_content=None):
        for chunk in self._chunks:
            yield chunk

    def close(self):
        self.close_calls += 1
        self.closed = True


class _FakePool:
    def __init__(self, response):
        self._response = response

    def urlopen(self, *args, **kwargs):
        return self._response


def _proxy_with_response(monkeypatch, response, max_size=1024):
    import src.core.media.security.proxy as proxy_module

    def _pool(*args, **kwargs):
        return _FakePool(response)

    monkeypatch.setattr(proxy_module, "HTTPConnectionPool", _pool)
    monkeypatch.setattr(proxy_module, "HTTPSConnectionPool", _pool)
    return ExternalProxy(
        storage_backend=SimpleNamespace(),
        db=SimpleNamespace(),
        cache_ttl=60,
        max_size=max_size,
    )


def test_fetch_url_closes_response_on_http_error(monkeypatch):
    response = _TrackedPoolResponse([], status=500)
    proxy = _proxy_with_response(monkeypatch, response)

    with pytest.raises(ProxyFetchError):
        proxy._fetch_url(_URL, "example.com", "93.184.216.34")

    assert response.close_calls == 1


def test_fetch_url_closes_response_on_redirect(monkeypatch):
    response = _TrackedPoolResponse([], status=302)
    proxy = _proxy_with_response(monkeypatch, response)

    with pytest.raises(ProxyFetchError):
        proxy._fetch_url(_URL, "example.com", "93.184.216.34")

    assert response.close_calls == 1


def test_fetch_url_closes_response_on_disallowed_content_type(monkeypatch):
    response = _TrackedPoolResponse([b"x"], headers={"Content-Type": "text/plain"})
    proxy = _proxy_with_response(monkeypatch, response)

    with pytest.raises(ProxyFetchError):
        proxy._fetch_url(_URL, "example.com", "93.184.216.34")

    assert response.close_calls == 1


def test_fetch_url_closes_response_on_declared_size_cap(monkeypatch):
    response = _TrackedPoolResponse(
        [b"x"], headers={"Content-Type": "image/png", "Content-Length": "4096"}
    )
    proxy = _proxy_with_response(monkeypatch, response, max_size=64)

    with pytest.raises(ProxyFetchError):
        proxy._fetch_url(_URL, "example.com", "93.184.216.34")

    assert response.close_calls == 1


def test_fetch_url_closes_response_on_sniff_failure(monkeypatch):
    response = _TrackedPoolResponse(
        [b"not-a-png"], headers={"Content-Type": "image/png"}
    )
    proxy = _proxy_with_response(monkeypatch, response)

    with pytest.raises(ProxyFetchError):
        proxy._fetch_url(_URL, "example.com", "93.184.216.34")

    assert response.close_calls == 1


def _timeout_chunks():
    yield _PNG_SIGNATURE
    raise TimeoutError("read timed out")


def test_fetch_url_closes_response_on_timeout_mid_body(monkeypatch):
    response = _TrackedPoolResponse(
        _timeout_chunks(), headers={"Content-Type": "image/png"}
    )
    proxy = _proxy_with_response(monkeypatch, response)

    with pytest.raises(ProxyFetchError):
        proxy._fetch_url(_URL, "example.com", "93.184.216.34")

    assert response.close_calls == 1


def test_fetch_url_closes_response_when_sniffed_prefix_exceeds_cap(monkeypatch):
    response = _TrackedPoolResponse(
        [_PNG_SIGNATURE + b"x" * 128], headers={"Content-Type": "image/png"}
    )
    proxy = _proxy_with_response(monkeypatch, response, max_size=8)

    with pytest.raises(ProxyFetchError):
        proxy._fetch_url(_URL, "example.com", "93.184.216.34")

    assert response.close_calls == 1


def test_fetch_url_keeps_response_open_on_success(monkeypatch):
    response = _TrackedPoolResponse(
        [_PNG_SIGNATURE], headers={"Content-Type": "image/png"}
    )
    proxy = _proxy_with_response(monkeypatch, response)

    content_type, wrapper = proxy._fetch_url(
        _URL, "example.com", "93.184.216.34"
    )

    assert content_type == "image/png"
    assert wrapper.read() == _PNG_SIGNATURE
    # Ownership moved to the wrapper: _fetch_url must not close the body it
    # hands to the caller.
    assert response.close_calls == 0
    wrapper.close()
