"""Early close of a proxy response stream must release the upstream body.

``ResponseStreamWrapper`` is an ``io.RawIOBase`` adapter over the urllib3
response body iterator, and that iterator is a generator whose frame owns the
``HTTPResponse``.  ``RawIOBase.close`` only flips the closed flag, so without
propagation an abandoned fetch -- size-cap rejection, storage failure, a caller
that stops reading -- strands the connection until garbage collection.
"""

from types import SimpleNamespace

import pytest

from src.core.media.exceptions import ProxyCacheError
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
