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

Audit of the remaining adapter methods found one more rewiring setter the
latch did not reach: ``set_renegotiation_sink`` lives only on the shared
base class, so nothing overrode it to consult ``_closed``. ``close()``
also never dropped the sink it had wired, so a stale holder could rewire
the SFU-initiated-offer delivery path after close (and the pre-close sink
stayed live for captured peers). The peer-scoped operations
(``produce``/``consume``/``create_transport``/``start_recording``/...),
by contrast, already fail closed once ``close()`` empties ``_rooms``, and
the teardown operations (``stop_recording``/``close_room``/...) must stay
callable for ``close()`` itself, so they need no latch.

Follow-up audit of the captured-peer paths found the latch still did not
reach two of them: ``_request_renegotiation`` took the peer directly, so
after ``close()`` it built an offer on the (closed) peer connection before
discovering the sink was gone, and the ``track``/``negotiationneeded``
callbacks ``join_room`` registered on each peer connection kept mutating
the captured peer (incoming-track lists, auto-recording, offer creation)
after ``leave_room``/``close_room``/adapter ``close()`` had torn it down.
Both now consult the latch / room membership before touching the peer.

One captured callback remained: the ``icegatheringstatechange`` handler
``create_transport`` registers while it waits for ICE gathering to finish.
It only set a local event, but that woke the awaiting ``create_transport``
to read the (now closed) peer connection's local description and store a
fresh transport on the detached peer. ``create_transport`` now revalidates
room membership after the gather wait, before it stores anything.

``consume`` had the same shape through a different await: it wires the
producer track onto the peer and awaits renegotiation (offer creation plus
sink delivery) *before* storing the new consumer on the peer. A peer that
left during that await got the consumer stored on its detached peer object
anyway. ``consume`` now revalidates room membership (captured peer
identity) after the renegotiation await, before storing anything.

``produce`` had the companion shape through its forwarding loop: it stores
the producer, then awaits renegotiation for every other peer while
iterating the live room dict. A producing peer torn down during one of
those awaits mutated the dict mid-iteration (``RuntimeError``) and could
still be handed back a phantom producer for the departed peer. ``produce``
now iterates a snapshot and revalidates the captured producing peer after
the forwarding awaits, failing closed as at entry. The same loop also
revalidates each snapshot target before forwarding to it: a target torn
down during an earlier forwarding await must not receive the track (its
``addTrack``/renegotiation would run on the detached peer connection),
while a still-live publisher still returns its producer.

``_request_renegotiation`` is the shared chokepoint ``produce`` forwarding
and ``consume`` wiring both await, so its own awaits had the remaining
window: a target torn down by ``leave_room``/``close_room``/``close()``
while ``createOffer`` (or ``setLocalDescription``) was in flight still got
the local description installed on its detached peer connection and the
offer delivered through the sink for the departed peer. It now revalidates
the captured peer identity against the live room after each of those
awaits and reports ``False`` without touching the detached peer.

``apply_remote_offer`` is the answer-building twin of those offer paths:
it awaited ``setRemoteDescription`` / ``createAnswer`` /
``setLocalDescription`` with no room-membership revalidation after any of
them, so a peer torn down while ``createAnswer`` was in flight still got
a local description installed on its detached peer connection (and the
answer handed back to the caller). It now revalidates the captured peer
identity after each await, failing closed as at entry.
"""

import asyncio
from types import SimpleNamespace

import pytest

from src.core.voice.signaling.exceptions import SFUConnectionError
from src.core.voice.signaling.sfu.aiortc_adapter import AiortcAdapter
from src.core.voice.signaling.sfu.aiortc_adapter.models import AiortcPeer
from src.core.voice.signaling.sfu.base import (
    MediaKind,
    SFUProducer,
    TransportDirection,
)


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


def test_set_renegotiation_sink_after_close_raises_and_stays_dropped():
    adapter = AiortcAdapter()

    def sink(*args):
        return None

    adapter.set_renegotiation_sink(sink)
    assert adapter._renegotiation_sink is sink

    asyncio.run(adapter.close())
    # close() dropped the pre-close sink rather than leaving it live.
    assert adapter._renegotiation_sink is None

    with pytest.raises(RuntimeError, match="closed"):
        adapter.set_renegotiation_sink(object())

    assert adapter._renegotiation_sink is None

    # Double close stays idempotent and the sink stays dropped.
    asyncio.run(adapter.close())
    assert adapter._renegotiation_sink is None


class _FakePeerConnection:
    """Minimal live-looking PC for ``_request_renegotiation``."""

    def __init__(self):
        self.remoteDescription = object()
        self.localDescription = SimpleNamespace(sdp="v=0 offer", type="offer")
        self.create_offer_calls = 0

    async def createOffer(self):
        self.create_offer_calls += 1
        return SimpleNamespace(sdp="v=0 offer", type="offer")

    async def setLocalDescription(self, description):
        self.localDescription = description


@pytest.mark.asyncio
async def test_renegotiation_offer_not_delivered_after_close():
    adapter = AiortcAdapter()
    delivered = []
    adapter.set_renegotiation_sink(lambda *args: delivered.append(args))
    peer = AiortcPeer(peer_id="user_1", pc=_FakePeerConnection(), room_id="voice_1")
    adapter._rooms["voice_1"] = {"user_1": peer}

    # Fresh adapter: the offer is built and delivered through the sink.
    assert await adapter._request_renegotiation("voice_1", "user_1", peer) is True
    assert len(delivered) == 1

    await adapter.close()

    # Closed adapter (even for a captured peer): sink dropped, no delivery,
    # and rewiring a new sink is refused rather than resurrecting the path.
    assert await adapter._request_renegotiation("voice_1", "user_1", peer) is False
    assert len(delivered) == 1
    with pytest.raises(RuntimeError, match="closed"):
        adapter.set_renegotiation_sink(lambda *args: delivered.append(args))
    assert adapter._renegotiation_sink is None


@pytest.mark.asyncio
async def test_fresh_adapter_still_wires_renegotiation_sink():
    closed_adapter = AiortcAdapter()
    await closed_adapter.close()

    fresh = AiortcAdapter()

    def sink(*args):
        return None

    fresh.set_renegotiation_sink(sink)
    assert fresh._renegotiation_sink is sink

    await fresh.close()
    assert fresh._renegotiation_sink is None


@pytest.mark.asyncio
async def test_request_renegotiation_after_close_does_not_touch_peer_pc():
    adapter = AiortcAdapter()
    delivered = []
    adapter.set_renegotiation_sink(lambda *args: delivered.append(args))
    pc = _FakePeerConnection()
    peer = AiortcPeer(peer_id="user_1", pc=pc, room_id="voice_1")
    adapter._rooms["voice_1"] = {"user_1": peer}

    assert await adapter._request_renegotiation("voice_1", "user_1", peer) is True
    assert pc.create_offer_calls == 1
    assert len(delivered) == 1

    await adapter.close()

    # Post-close the captured peer's PC is not even offered to: the dropped
    # sink stopped delivery, and the latch now stops the offer build too.
    assert await adapter._request_renegotiation("voice_1", "user_1", peer) is False
    assert pc.create_offer_calls == 1
    assert len(delivered) == 1


class _CallbackFakePeerConnection:
    """PC double capturing ``join_room`` callbacks instead of emitting them."""

    def __init__(self):
        self.handlers = {}
        self.create_offer_calls = 0
        self.remoteDescription = object()
        self.localDescription = SimpleNamespace(sdp="v=0 offer", type="offer")

    def on(self, event):
        def decorator(fn):
            self.handlers[event] = fn
            return fn

        return decorator

    def addTrack(self, track):
        return None

    async def createOffer(self):
        self.create_offer_calls += 1
        return SimpleNamespace(sdp="v=0 offer", type="offer")

    async def setLocalDescription(self, description):
        self.localDescription = description

    async def close(self):
        return None


@pytest.mark.asyncio
async def test_join_room_callbacks_do_not_fire_after_close(monkeypatch):
    fake_pc = _CallbackFakePeerConnection()
    monkeypatch.setattr(
        "src.core.voice.signaling.sfu.aiortc_adapter.rooms._make_rtc_peer_connection",
        lambda: fake_pc,
    )
    adapter = AiortcAdapter()
    await adapter.create_room("voice_1")
    await adapter.join_room("voice_1", "user_1")
    peer = adapter._rooms["voice_1"]["user_1"]

    # Pre-close control: both captured callbacks act on the live peer.
    live_track = SimpleNamespace(kind="video")
    await fake_pc.handlers["track"](live_track)
    assert peer.incoming_video_tracks == [live_track]
    await fake_pc.handlers["negotiationneeded"]()
    assert fake_pc.create_offer_calls == 1

    await adapter.close()

    # Post-close a late aiortc event must not resurrect incoming tracks or
    # build an offer on the torn-down peer connection.
    await fake_pc.handlers["track"](SimpleNamespace(kind="video"))
    assert peer.incoming_video_tracks == [live_track]
    await fake_pc.handlers["negotiationneeded"]()
    assert fake_pc.create_offer_calls == 1


class _IceWaitFakePeerConnection:
    """PC double whose ICE gathering completes only when the test fires it."""

    def __init__(self):
        self.handlers = {}
        self.localDescription = None
        self.remoteDescription = None
        self.signalingState = "stable"
        self.iceGatheringState = "gathering"
        self.closed = False

    def on(self, event):
        def decorator(fn):
            self.handlers[event] = fn
            return fn

        return decorator

    def createDataChannel(self, label):
        return SimpleNamespace(label=label)

    async def createOffer(self):
        return SimpleNamespace(sdp="v=0 offer", type="offer")

    async def setLocalDescription(self, description):
        self.localDescription = description

    async def close(self):
        self.closed = True

    def fire_ice_complete(self):
        self.iceGatheringState = "complete"
        self.handlers["icegatheringstatechange"]()


async def _transport_waiting_on_ice(adapter, pc):
    """Start ``create_transport`` and yield until it waits on ICE gathering."""
    peer = AiortcPeer(peer_id="user_1", pc=pc, room_id="voice_1")
    adapter._rooms["voice_1"] = {"user_1": peer}
    task = asyncio.create_task(
        adapter.create_transport("voice_1", "user_1", TransportDirection.SEND)
    )
    for _ in range(50):
        await asyncio.sleep(0)
        if "icegatheringstatechange" in pc.handlers:
            break
    assert "icegatheringstatechange" in pc.handlers
    return peer, task


@pytest.mark.asyncio
async def test_create_transport_live_peer_still_stores_after_ice():
    adapter = AiortcAdapter()
    pc = _IceWaitFakePeerConnection()
    peer, task = await _transport_waiting_on_ice(adapter, pc)

    pc.fire_ice_complete()
    transport = await asyncio.wait_for(task, timeout=2)

    assert transport.id in peer.transports
    await adapter.close()


class _ConsumeWaitFakePeerConnection:
    """PC double whose ``createOffer`` completes only when released."""

    def __init__(self, *, gated=True):
        self.remoteDescription = object()
        self.localDescription = None
        self.signalingState = "stable"
        self.iceGatheringState = "complete"
        self.closed = False
        self.added_tracks = []
        self.create_offer_calls = 0
        self.handlers = {}
        self._senders = []
        self._offer_gate = asyncio.Event()
        if not gated:
            self._offer_gate.set()

    def release_offer(self):
        self._offer_gate.set()

    async def createOffer(self):
        self.create_offer_calls += 1
        await self._offer_gate.wait()
        return SimpleNamespace(sdp="v=0 offer", type="offer")

    async def setLocalDescription(self, description):
        self.localDescription = description

    def addTrack(self, track):
        self.added_tracks.append(track)
        sender = SimpleNamespace(track=track)
        self._senders.append(sender)
        return sender

    def getSenders(self):
        return list(self._senders)

    def getReceivers(self):
        return []

    async def close(self):
        self.closed = True

    def createDataChannel(self, label):
        return SimpleNamespace(label=label)

    def on(self, event):
        def decorator(fn):
            self.handlers[event] = fn
            return fn

        return decorator


class _FakeConsumeTrack:
    """Hashable produced-track double (fan-out relays key on the track)."""

    def __init__(self):
        self.kind = "audio"
        self.label = "fake-audio-track"
        self.readyState = "live"


def _consume_room(adapter, pc):
    """Install a producing peer (user_2) and a consuming peer (user_1)."""
    producer_peer = AiortcPeer(
        peer_id="user_2",
        pc=_ConsumeWaitFakePeerConnection(gated=False),
        room_id="voice_1",
    )
    producer_peer.producers["prod-1"] = SFUProducer(
        id="prod-1", kind=MediaKind.AUDIO, rtp_parameters={}, paused=False
    )
    producer_peer.producer_tracks["prod-1"] = _FakeConsumeTrack()
    peer = AiortcPeer(peer_id="user_1", pc=pc, room_id="voice_1")
    adapter._rooms["voice_1"] = {"user_1": peer, "user_2": producer_peer}
    return peer


@pytest.mark.asyncio
async def test_consume_live_peer_still_stores_after_renegotiation():
    adapter = AiortcAdapter()
    pc = _ConsumeWaitFakePeerConnection(gated=False)
    peer = _consume_room(adapter, pc)
    try:
        consumer = await adapter.consume("voice_1", "user_1", "t-1", "prod-1", {})
        assert consumer.id in peer.consumers
        assert consumer.producer_id == "prod-1"
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_consume_fails_closed_when_peer_leaves_during_renegotiation():
    adapter = AiortcAdapter()
    pc = _ConsumeWaitFakePeerConnection(gated=True)
    peer = _consume_room(adapter, pc)
    try:
        task = asyncio.create_task(
            adapter.consume("voice_1", "user_1", "t-1", "prod-1", {})
        )
        for _ in range(50):
            await asyncio.sleep(0)
            if pc.create_offer_calls:
                break
        assert pc.create_offer_calls == 1

        # Teardown while ``consume`` is parked inside renegotiation offer
        # creation: the peer is removed from the room and its PC closed.
        await adapter.leave_room("voice_1", "user_1")
        assert pc.closed is True
        assert "user_1" not in adapter._rooms.get("voice_1", {})

        # The late offer wake must fail closed instead of storing a fresh
        # consumer on the detached peer.
        pc.release_offer()
        with pytest.raises(SFUConnectionError, match="not in room"):
            await asyncio.wait_for(task, timeout=2)
        assert peer.consumers == {}
    finally:
        await adapter.close()


def _produce_room(adapter, target_pc):
    """Install a publishing peer (user_1) and a forwarding target (user_2)."""
    producer_peer = AiortcPeer(
        peer_id="user_1",
        pc=_ConsumeWaitFakePeerConnection(gated=False),
        room_id="voice_1",
    )
    producer_peer.incoming_video_tracks.append(_FakeConsumeTrack())
    target_peer = AiortcPeer(peer_id="user_2", pc=target_pc, room_id="voice_1")
    adapter._rooms["voice_1"] = {"user_1": producer_peer, "user_2": target_peer}
    return producer_peer


@pytest.mark.asyncio
async def test_produce_live_peer_still_forwards_and_returns():
    adapter = AiortcAdapter()
    target_pc = _ConsumeWaitFakePeerConnection(gated=False)
    producer_peer = _produce_room(adapter, target_pc)
    try:
        producer = await adapter.produce(
            "voice_1", "user_1", "t-1", MediaKind.VIDEO, {}
        )
        assert producer.id in producer_peer.producers
        assert producer.id in producer_peer.producer_tracks
        assert target_pc.added_tracks
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_produce_fails_closed_when_publisher_leaves_during_forwarding():
    adapter = AiortcAdapter()
    target_pc = _ConsumeWaitFakePeerConnection(gated=True)
    producer_peer = _produce_room(adapter, target_pc)
    try:
        task = asyncio.create_task(
            adapter.produce("voice_1", "user_1", "t-1", MediaKind.VIDEO, {})
        )
        for _ in range(50):
            await asyncio.sleep(0)
            if target_pc.create_offer_calls:
                break
        assert target_pc.create_offer_calls == 1

        # Teardown while ``produce`` is parked forwarding to user_2: the
        # publisher is removed from the room and its tracks cleared.
        await adapter.leave_room("voice_1", "user_1")
        assert "user_1" not in adapter._rooms.get("voice_1", {})

        # The late renegotiation wake must fail closed (not ``RuntimeError``
        # from the mutated room dict, and not a phantom producer returned
        # for the departed peer).
        target_pc.release_offer()
        with pytest.raises(SFUConnectionError, match="not in room"):
            await asyncio.wait_for(task, timeout=2)
        assert producer_peer.producers == {}
        assert producer_peer.producer_tracks == {}
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_produce_skips_forwarding_target_that_left_during_forwarding():
    adapter = AiortcAdapter()
    gated_pc = _ConsumeWaitFakePeerConnection(gated=True)
    producer_peer = _produce_room(adapter, gated_pc)
    third_pc = _ConsumeWaitFakePeerConnection(gated=False)
    third_peer = AiortcPeer(peer_id="user_3", pc=third_pc, room_id="voice_1")
    adapter._rooms["voice_1"]["user_3"] = third_peer
    try:
        task = asyncio.create_task(
            adapter.produce("voice_1", "user_1", "t-1", MediaKind.VIDEO, {})
        )
        for _ in range(50):
            await asyncio.sleep(0)
            if gated_pc.create_offer_calls:
                break
        assert gated_pc.create_offer_calls == 1
        assert gated_pc.added_tracks

        # A later snapshot target tears down while ``produce`` is parked
        # forwarding to user_2. The publisher stays live, so forwarding
        # must skip the departed target instead of adding the track (and
        # building an offer) on its detached peer connection.
        await adapter.leave_room("voice_1", "user_3")
        assert "user_3" not in adapter._rooms.get("voice_1", {})

        gated_pc.release_offer()
        producer = await asyncio.wait_for(task, timeout=2)
        assert producer.id in producer_peer.producers
        assert third_pc.added_tracks == []
        assert third_pc.create_offer_calls == 0
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_renegotiation_skips_peer_that_left_during_offer_creation():
    adapter = AiortcAdapter()
    delivered = []
    adapter.set_renegotiation_sink(lambda *args: delivered.append(args))
    pc = _ConsumeWaitFakePeerConnection(gated=True)
    peer = AiortcPeer(peer_id="user_1", pc=pc, room_id="voice_1")
    other = AiortcPeer(
        peer_id="user_2",
        pc=_ConsumeWaitFakePeerConnection(gated=False),
        room_id="voice_1",
    )
    adapter._rooms["voice_1"] = {"user_1": peer, "user_2": other}
    try:
        task = asyncio.create_task(
            adapter._request_renegotiation("voice_1", "user_1", peer)
        )
        for _ in range(50):
            await asyncio.sleep(0)
            if pc.create_offer_calls:
                break
        assert pc.create_offer_calls == 1

        # The renegotiation target tears down while createOffer is in
        # flight. Releasing the gate must not install a local description
        # on the detached PC or deliver an offer for the departed peer.
        await adapter.leave_room("voice_1", "user_1")
        assert "user_1" not in adapter._rooms.get("voice_1", {})

        pc.release_offer()
        assert await asyncio.wait_for(task, timeout=2) is False
        assert pc.localDescription is None
        assert delivered == []
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_create_transport_fails_closed_when_peer_leaves_during_ice():
    adapter = AiortcAdapter()
    pc = _IceWaitFakePeerConnection()
    peer, task = await _transport_waiting_on_ice(adapter, pc)

    # Teardown while ``create_transport`` is parked on the ICE event: the
    # peer is removed from the room and its PC closed.
    await adapter.leave_room("voice_1", "user_1")
    assert pc.closed is True

    # The late gathered-ICE callback wakes the waiter; it must fail closed
    # instead of storing a transport on the detached peer.
    pc.fire_ice_complete()
    with pytest.raises(SFUConnectionError, match="not in room"):
        await asyncio.wait_for(task, timeout=2)
    assert peer.transports == {}


@pytest.mark.asyncio
async def test_create_transport_skips_set_local_when_peer_leaves_during_create_offer():
    adapter = AiortcAdapter()
    pc = _ConsumeWaitFakePeerConnection(gated=True)
    peer = AiortcPeer(peer_id="user_1", pc=pc, room_id="voice_1")
    adapter._rooms["voice_1"] = {"user_1": peer}
    try:
        task = asyncio.create_task(
            adapter.create_transport("voice_1", "user_1", TransportDirection.SEND)
        )
        for _ in range(50):
            await asyncio.sleep(0)
            if pc.create_offer_calls:
                break
        assert pc.create_offer_calls == 1

        # Teardown while ``create_transport`` is parked inside createOffer:
        # releasing the gate must not install a local description on the
        # detached PC (the revalidation after the ICE wait came too late).
        await adapter.leave_room("voice_1", "user_1")
        assert "user_1" not in adapter._rooms.get("voice_1", {})

        pc.release_offer()
        with pytest.raises(SFUConnectionError, match="not in room"):
            await asyncio.wait_for(task, timeout=2)
        assert pc.localDescription is None
        assert peer.transports == {}
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_negotiationneeded_skips_set_local_when_peer_leaves_during_create_offer(
    monkeypatch,
):
    fake_pc = _ConsumeWaitFakePeerConnection(gated=True)
    monkeypatch.setattr(
        "src.core.voice.signaling.sfu.aiortc_adapter.rooms._make_rtc_peer_connection",
        lambda: fake_pc,
    )
    adapter = AiortcAdapter()
    try:
        await adapter.create_room("voice_1")
        await adapter.join_room("voice_1", "user_1")

        task = asyncio.create_task(fake_pc.handlers["negotiationneeded"]())
        for _ in range(50):
            await asyncio.sleep(0)
            if fake_pc.create_offer_calls:
                break
        assert fake_pc.create_offer_calls == 1

        # Teardown while the captured ``negotiationneeded`` handler is
        # parked inside createOffer: releasing the gate must not install
        # a local description on the detached PC. The handler checked
        # room membership before createOffer, but not after the await.
        await adapter.leave_room("voice_1", "user_1")
        assert "user_1" not in adapter._rooms.get("voice_1", {})

        fake_pc.release_offer()
        await asyncio.wait_for(task, timeout=2)
        assert fake_pc.localDescription is None
    finally:
        await adapter.close()


class _GatedAnswerFakePeerConnection:
    """PC double whose ``createAnswer`` completes only when released."""

    def __init__(self, *, gated=True):
        self.remoteDescription = None
        self.localDescription = None
        self.signalingState = "stable"
        self.closed = False
        self.create_answer_calls = 0
        self._answer_gate = asyncio.Event()
        if not gated:
            self._answer_gate.set()

    def release_answer(self):
        self._answer_gate.set()

    async def setRemoteDescription(self, description):
        self.remoteDescription = description
        self.signalingState = "have-remote-offer"

    async def createAnswer(self):
        self.create_answer_calls += 1
        await self._answer_gate.wait()
        return SimpleNamespace(sdp="v=0 answer", type="answer")

    async def setLocalDescription(self, description):
        self.localDescription = description

    async def close(self):
        self.closed = True


_VALID_OFFER_SDP = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=audio 9 RTP/AVP 0\r\n"


@pytest.mark.asyncio
async def test_apply_remote_offer_live_peer_still_returns_answer(monkeypatch):
    monkeypatch.setattr(
        "src.core.voice.signaling.sfu.aiortc_adapter.negotiation._rtc_session_description",
        lambda **kwargs: SimpleNamespace(**kwargs),
    )
    adapter = AiortcAdapter()
    pc = _GatedAnswerFakePeerConnection(gated=False)
    peer = AiortcPeer(peer_id="user_1", pc=pc, room_id="voice_1")
    adapter._rooms["voice_1"] = {"user_1": peer}
    try:
        result = await adapter.apply_remote_offer("voice_1", "user_1", _VALID_OFFER_SDP)
        assert result == {"sdp": "v=0 answer", "type": "answer"}
    finally:
        await adapter.close()


@pytest.mark.asyncio
async def test_apply_remote_offer_skips_set_local_when_peer_leaves_during_create_answer(
    monkeypatch,
):
    monkeypatch.setattr(
        "src.core.voice.signaling.sfu.aiortc_adapter.negotiation._rtc_session_description",
        lambda **kwargs: SimpleNamespace(**kwargs),
    )
    adapter = AiortcAdapter()
    pc = _GatedAnswerFakePeerConnection(gated=True)
    peer = AiortcPeer(peer_id="user_1", pc=pc, room_id="voice_1")
    adapter._rooms["voice_1"] = {"user_1": peer}
    try:
        task = asyncio.create_task(
            adapter.apply_remote_offer("voice_1", "user_1", _VALID_OFFER_SDP)
        )
        for _ in range(50):
            await asyncio.sleep(0)
            if pc.create_answer_calls:
                break
        assert pc.create_answer_calls == 1

        # Teardown while ``apply_remote_offer`` is parked inside
        # createAnswer: releasing the gate must not install a local
        # description on the detached PC or hand back its answer. The
        # method checked room membership at entry, but not after the
        # setRemoteDescription/createAnswer awaits.
        await adapter.leave_room("voice_1", "user_1")
        assert "user_1" not in adapter._rooms.get("voice_1", {})

        pc.release_answer()
        with pytest.raises(SFUConnectionError, match="not in room"):
            await asyncio.wait_for(task, timeout=2)
        assert pc.localDescription is None
    finally:
        await adapter.close()
