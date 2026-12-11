"""A closed HTTP SFU adapter must stay closed.

``MediasoupAdapter.close()`` / ``JanusAdapter.close()`` close the httpx
client and drop it (``self._session = None``), but ``_get_session()``
lazily *creates* a fresh client whenever ``_session`` is ``None`` -- the
same resurrection shape fixed for ``SignalingManager._get_sfu`` and for
``ConnectionPool.get_connection``. A stale holder of the adapter calling
any request-backed operation after ``close()`` silently resurrects a
brand-new HTTP client on an adapter operators believe is shut down.
``set_quality_mixin`` had the twin flaw for the quality reporter:
``close()`` stopped and dropped it, and rewiring recreated and restarted
its polling loop.

``close()`` must therefore latch a closed flag that ``_get_session()``
(and ``set_quality_mixin``) consult before creating anything. The latch
is set after recording/session teardown, which itself still needs the
session. Re-opening builds a new adapter (via the signaling manager's
``setup()``), so no legitimate flow needs a closed instance back.
"""

import asyncio

import pytest

import src.core.voice.signaling.sfu.janus as janus_module
import src.core.voice.signaling.sfu.mediasoup as mediasoup_module
from src.core.voice.signaling.sfu.janus import JanusAdapter
from src.core.voice.signaling.sfu.mediasoup import MediasoupAdapter


class _FakeAsyncClient:
    def __init__(self, *args, **kwargs):
        self.closed = False

    async def aclose(self):
        self.closed = True


@pytest.fixture
def created_clients(monkeypatch):
    created = []

    def fake_client(*args, **kwargs):
        client = _FakeAsyncClient(*args, **kwargs)
        created.append(client)
        return client

    monkeypatch.setattr(mediasoup_module.httpx, "AsyncClient", fake_client)
    monkeypatch.setattr(janus_module.httpx, "AsyncClient", fake_client)
    return created


@pytest.mark.parametrize(
    "adapter_cls,url",
    [
        (MediasoupAdapter, "http://localhost:3000"),
        (JanusAdapter, "http://localhost:8088/janus"),
    ],
)
def test_get_session_after_close_raises_and_creates_nothing(
    created_clients, adapter_cls, url
):
    adapter = adapter_cls(api_url=url)
    first = asyncio.run(adapter._get_session())
    assert len(created_clients) == 1

    asyncio.run(adapter.close())
    assert first.closed is True

    with pytest.raises(RuntimeError, match="closed"):
        asyncio.run(adapter._get_session())

    # The lazy factory ran exactly once: close() did not resurrect.
    assert len(created_clients) == 1


@pytest.mark.parametrize(
    "adapter_cls,url",
    [
        (MediasoupAdapter, "http://localhost:3000"),
        (JanusAdapter, "http://localhost:8088/janus"),
    ],
)
def test_close_without_session_still_latches_closed(created_clients, adapter_cls, url):
    adapter = adapter_cls(api_url=url)

    asyncio.run(adapter.close())
    asyncio.run(adapter.close())

    with pytest.raises(RuntimeError, match="closed"):
        asyncio.run(adapter._get_session())
    assert len(created_clients) == 0


@pytest.mark.parametrize(
    "adapter_cls,url",
    [
        (MediasoupAdapter, "http://localhost:3000"),
        (JanusAdapter, "http://localhost:8088/janus"),
    ],
)
def test_set_quality_mixin_after_close_does_not_resurrect_reporter(
    created_clients, adapter_cls, url
):
    adapter = adapter_cls(api_url=url)
    asyncio.run(adapter.close())

    with pytest.raises(RuntimeError, match="closed"):
        adapter.set_quality_mixin(object())

    assert adapter._quality_reporter is None


@pytest.mark.parametrize(
    "adapter_cls,url",
    [
        (MediasoupAdapter, "http://localhost:3000"),
        (JanusAdapter, "http://localhost:8088/janus"),
    ],
)
def test_fresh_adapter_after_close_still_creates_client(
    created_clients, adapter_cls, url
):
    closed_adapter = adapter_cls(api_url=url)
    asyncio.run(closed_adapter.close())

    fresh = adapter_cls(api_url=url)
    client = asyncio.run(fresh._get_session())
    assert client is created_clients[-1]
    assert client.closed is False
