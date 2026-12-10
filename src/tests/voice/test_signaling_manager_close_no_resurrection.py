"""A closed signaling manager must stay closed.

``SignalingManager.close()`` closes the SFU adapter and drops it
(``self._sfu = None``), but ``_get_sfu()`` lazily *creates* a fresh
adapter whenever ``_sfu`` is ``None`` -- the same shape as the
connection-pool resurrection fixed for ``ConnectionPool.get_connection``.
A stale holder of the manager (the module-level ``close()`` seals the
module facade, but direct manager holders are not sealed) calling any
SFU-backed operation after ``close()`` silently resurrects a brand-new
SFU client -- with its HTTP/websocket sessions -- on a manager the
operator believes is shut down.

``close()`` must therefore latch a closed flag that ``_get_sfu()``
consults before creating anything. Re-opening after shutdown goes
through ``signaling.setup()``, which builds a *new* manager, so no
legitimate flow needs a closed instance to come back.
"""

import asyncio

import pytest

import src.core.voice.signaling.manager.base as base
from src.core.voice.signaling.manager import SignalingManager


class _FakeAdapter:
    def __init__(self):
        self.closed = False

    async def close(self):
        self.closed = True


@pytest.fixture
def created_adapters(monkeypatch):
    created = []

    def fake_create_adapter(**kwargs):
        adapter = _FakeAdapter()
        created.append(adapter)
        return adapter

    monkeypatch.setattr(base, "create_adapter", fake_create_adapter)
    return created


def test_get_sfu_after_close_raises_and_creates_nothing(created_adapters):
    manager = SignalingManager(sfu_backend="aiortc")
    first = manager._get_sfu()
    assert len(created_adapters) == 1

    asyncio.run(manager.close())
    assert first.closed is True

    with pytest.raises(RuntimeError, match="closed"):
        manager._get_sfu()

    # The lazy factory ran exactly once: close() did not resurrect.
    assert len(created_adapters) == 1


def test_close_is_idempotent_and_manager_stays_closed(created_adapters):
    manager = SignalingManager(sfu_backend="aiortc")
    manager._get_sfu()

    asyncio.run(manager.close())
    asyncio.run(manager.close())

    with pytest.raises(RuntimeError, match="closed"):
        manager._get_sfu()
    assert len(created_adapters) == 1


def test_fresh_manager_after_close_still_creates_adapter(created_adapters):
    # Module ``setup()`` after ``close()`` builds a new manager; that
    # path must keep working -- only the closed *instance* is latched.
    closed_manager = SignalingManager(sfu_backend="aiortc")
    asyncio.run(closed_manager.close())

    fresh = SignalingManager(sfu_backend="aiortc")
    adapter = fresh._get_sfu()
    assert adapter is created_adapters[-1]
    assert adapter.closed is False
