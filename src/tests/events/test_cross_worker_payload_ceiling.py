"""Cross-worker payload ceiling: one oversized event cannot saturate the bus.

A full message/artifact object used to be serialized into the shared Valkey
channel on every change with no size cap. The publisher now emits a bounded
id/summary above a byte ceiling while local delivery and the envelope's
scope/audience remain unchanged.
"""

import json

import pytest

import src.core.database as db
import src.core.events.manager as manager_mod
from src.api.websocket.dispatcher import _cross_worker_revocation_target
from src.core.events.manager import (
    EventManager,
    _CROSS_WORKER_DATA_BYTE_CEILING,
    clear_envelope_template_cache,
)
from src.core.events.models import Event
from src.core.events.types import EventType


class _FakeClient:
    def __init__(self):
        self.published = []

    def publish(self, channel, payload):
        self.published.append((channel, payload))


@pytest.fixture(autouse=True)
def fake_bus(monkeypatch):
    """In-memory bus: no real Valkey, no sleeps, isolated cache/dedupe."""
    clear_envelope_template_cache()
    manager_mod.cross_worker_dedupe.clear()
    client = _FakeClient()
    monkeypatch.setattr(db, "valkey_available", lambda: True)
    monkeypatch.setattr(db, "get_valkey_client", lambda: client)
    yield client
    clear_envelope_template_cache()
    manager_mod.cross_worker_dedupe.clear()


def _huge_message_event():
    # Concrete case: a MESSAGE_CREATE carrying the full message object.
    return Event(
        event_type=EventType.MESSAGE_CREATE,
        data={
            "id": "123456789",
            "message_id": "123456789",
            "channel_id": "987654321",
            "server_id": "444555666",
            "author_id": "111222333",
            "content": "x" * (256 * 1024),
            "attachments": [{"id": "a1", "filename": "f", "size": 1024}],
        },
        server_id=444555666,
        channel_id=987654321,
    )


def test_oversized_message_payload_is_bounded_on_the_wire(fake_bus):
    em = EventManager()
    em.set_worker_id("worker-a")
    event = _huge_message_event()

    em._publish_cross_worker(event, [101, 102])

    assert len(fake_bus.published) == 1
    channel, payload = fake_bus.published[0]
    body = json.loads(payload)

    # SIZE CEILING: the serialized data field, and the whole frame, are bound.
    assert len(json.dumps(body["d"]).encode("utf-8")) <= _CROSS_WORKER_DATA_BYTE_CEILING
    assert len(payload.encode("utf-8")) < 2 * _CROSS_WORKER_DATA_BYTE_CEILING

    # BOUNDED ID SUMMARY: the full body is gone, routing ids survive.
    assert "content" not in body["d"]
    assert "attachments" not in body["d"]
    assert body["d"]["_truncated"] is True
    assert body["d"]["id"] == "123456789"
    assert body["d"]["channel_id"] == "987654321"
    assert body["d"]["server_id"] == "444555666"
    assert body["d"]["author_id"] == "111222333"

    # AUTHORIZATION / ROUTING: envelope fields are untouched.
    assert body["t"] == EventType.MESSAGE_CREATE.value
    assert body["u"] == [101, 102]
    assert body["sw"] == "worker-a"
    assert body["scope"] == [444555666, 987654321]
    assert em._cross_worker_drops == 0

    # LOCAL DELIVERY: the event handed to local subscribers is unchanged.
    assert len(event.data["content"]) == 256 * 1024
    assert len(event.data["attachments"]) == 1


def test_small_payload_is_published_unchanged(fake_bus):
    em = EventManager()
    em.set_worker_id("worker-a")
    data = {"k": "v", "nested": {"ids": [7, 8]}}

    em._publish_cross_worker(
        Event(event_type=EventType.PRESENCE_UPDATE, data=data), [1]
    )

    body = json.loads(fake_bus.published[0][1])
    assert body["d"] == data
    assert "_truncated" not in body["d"]
    assert em._cross_worker_drops == 0


def test_truncation_preserves_revocation_target(fake_bus):
    em = EventManager()
    em.set_worker_id("worker-a")
    event = Event(
        event_type=EventType.SECURITY_ALERT,
        data={
            "user_id": "42",
            "action": "totp_disabled",
            "detail": {
                "revoke": True,
                "session_ids": ["7", "8"],
                "private_body": "z" * (256 * 1024),
            },
        },
    )

    em._publish_cross_worker(event, [42])

    body = json.loads(fake_bus.published[0][1])
    assert len(json.dumps(body["d"]).encode("utf-8")) <= _CROSS_WORKER_DATA_BYTE_CEILING
    assert body["d"]["_truncated"] is True
    assert body["d"]["user_id"] == "42"
    assert body["d"]["action"] == "totp_disabled"
    assert body["d"]["detail"]["revoke"] is True
    assert body["d"]["detail"]["session_ids"] == ["7", "8"]


def _publish_oversized_revocation(fake_bus, detail_ids="ABSENT", top_ids="ABSENT"):
    em = EventManager()
    em.set_worker_id("worker-a")
    detail = {"revoke": True, "private_body": "z" * (256 * 1024)}
    if detail_ids != "ABSENT":
        detail["session_ids"] = detail_ids
    data = {"user_id": "42", "action": "session_revoked", "detail": detail}
    if top_ids != "ABSENT":
        data["session_ids"] = top_ids
    em._publish_cross_worker(
        Event(event_type=EventType.SECURITY_ALERT, data=data), [42]
    )
    return json.loads(fake_bus.published[0][1])["d"]


@pytest.mark.parametrize(
    "malformed", [101, "101", 101.9, True, {"id": 101}, "", [101.9, True]]
)
def test_truncation_keeps_malformed_scalar_bound_fail_closed(fake_bus, malformed):
    # A present-but-malformed session bound must survive truncation in a
    # form the receiver fails closed on. Dropping it would make the wire
    # payload indistinguishable from a legitimate user-wide revocation
    # and widen the close to every socket of the user.
    wire = _publish_oversized_revocation(fake_bus, detail_ids=malformed)
    assert wire["_truncated"] is True
    assert "session_ids" in wire["detail"]
    assert _cross_worker_revocation_target("SECURITY_ALERT", wire) is None


def test_truncation_keeps_top_level_malformed_scalar_bound_fail_closed(fake_bus):
    wire = _publish_oversized_revocation(fake_bus, top_ids=101)
    assert wire["_truncated"] is True
    assert "session_ids" in wire
    assert _cross_worker_revocation_target("SECURITY_ALERT", wire) is None


def test_truncation_absent_bound_stays_user_wide(fake_bus):
    # Legitimate user-wide emitters omit the bound; truncation must not
    # invent one for them.
    wire = _publish_oversized_revocation(fake_bus)
    assert "session_ids" not in wire.get("detail", {})
    assert _cross_worker_revocation_target("SECURITY_ALERT", wire) == ([42], [])
