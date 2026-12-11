"""A closed aiortc adapter must stay closed.

``AiortcAdapter.close()`` stops and drops the quality reporter
(``self._quality_reporter = None``), but ``set_quality_mixin()`` lazily
*creates and starts* a fresh ``QualityReporter`` whenever the reporter is
``None`` -- the same reporter-resurrection twin shape fixed for the
Mediasoup/Janus HTTP adapters (``test_sfu_adapter_close_no_resurrection``)
and for ``SignalingManager._get_sfu``. A stale holder rewiring the quality
sink after ``close()`` silently restarted the reporter's polling loop on
an adapter operators believe is shut down.

``create_room()`` / ``join_room()`` had the companion flaw: both remained
callable after ``close()`` tore every room down, so a stale holder could
open fresh rooms and peer connections (``join_room`` builds an
``RTCPeerConnection``) on the closed adapter, and ``health_check()`` kept
reporting healthy.

``close()`` must therefore latch a closed flag that ``set_quality_mixin``,
``create_room``, ``join_room`` and ``health_check`` consult before creating
anything. The latch is set after recording/room teardown, which itself
still needs the live rooms. Re-opening builds a new adapter, so no
legitimate flow needs a closed instance back.
"""

import asyncio
from types import SimpleNamespace

import pytest

from src.core.voice.signaling.sfu.aiortc_adapter import AiortcAdapter


@pytest.mark.asyncio
async def test_set_quality_mixin_after_close_does_not_resurrect_reporter():
    adapter = AiortcAdapter()
    adapter.set_quality_mixin(SimpleNamespace())
    assert adapter._quality_reporter is not None
    assert adapter._quality_reporter.running is True

    await adapter.close()
    assert adapter._quality_reporter is None

    with pytest.raises(RuntimeError, match="closed"):
        adapter.set_quality_mixin(object())

    assert adapter._quality_reporter is None


def test_set_quality_mixin_after_close_without_reporter_still_latches():
    adapter = AiortcAdapter()

    asyncio.run(adapter.close())
    asyncio.run(adapter.close())

    with pytest.raises(RuntimeError, match="closed"):
        adapter.set_quality_mixin(object())

    assert adapter._quality_reporter is None


def test_create_room_after_close_raises_and_opens_nothing():
    adapter = AiortcAdapter()
    asyncio.run(adapter.close())

    with pytest.raises(RuntimeError, match="closed"):
        asyncio.run(adapter.create_room("voice_1"))

    assert adapter._rooms == {}


def test_join_room_after_close_raises_and_opens_nothing():
    adapter = AiortcAdapter()
    asyncio.run(adapter.close())
    asyncio.run(adapter.close())

    with pytest.raises(RuntimeError, match="closed"):
        asyncio.run(adapter.join_room("voice_1", "user_1"))

    assert adapter._rooms == {}


def test_health_check_after_close_is_false():
    adapter = AiortcAdapter()
    assert asyncio.run(adapter.health_check()) is True

    asyncio.run(adapter.close())

    assert asyncio.run(adapter.health_check()) is False


@pytest.mark.asyncio
async def test_fresh_adapter_after_close_still_works():
    closed_adapter = AiortcAdapter()
    await closed_adapter.close()

    fresh = AiortcAdapter()
    fresh.set_quality_mixin(SimpleNamespace())
    assert fresh._quality_reporter is not None
    assert fresh._quality_reporter.running is True

    room_info = await fresh.create_room("voice_1")
    assert room_info.id == "voice_1"
    assert await fresh.health_check() is True

    await fresh.close()
    assert fresh._quality_reporter is None
