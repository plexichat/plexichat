"""One outbound federated message serializes its large payload once.

``POST /Join/{id}/message`` used to fully serialize the (up to 32 KiB) payload
twice: once for the byte-size gate in the route and again inside
``PlexiJoinManager._post_signed`` for the transmitted envelope.  Both sinks now
share one derivation.  This bounded-work test counts whole-payload/envelope
serializations through one request and pins the throwaway second pass at zero.
"""

import asyncio
import json
from types import SimpleNamespace

import pytest

import src.api.routes.join as join_route

pytestmark = pytest.mark.unit


class _SpyManager:
    """Record the bytes a real writer would transmit for one message."""

    def __init__(self):
        self.posted = []
        self.calls = 0

    async def send_message(self, connection_id, message_type, payload, **kwargs):
        self.calls += 1
        body_bytes = kwargs.get("body_bytes")
        envelope = {"message_type": message_type, "payload": payload}
        if body_bytes is None:
            # Pre-fix sink: re-serialize the whole envelope for the wire.
            body_bytes = json.dumps(envelope).encode("utf-8")
        self.posted.append(body_bytes)
        return {"success": True}


class _Request:
    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


def _is_heavy(obj):
    if not isinstance(obj, dict):
        return False
    if "message_type" in obj and "payload" in obj:
        return True
    return any(isinstance(v, str) and len(v) > 100 for v in obj.values())


def test_send_join_message_serializes_envelope_once(monkeypatch):
    # Ten bounded 2048-char fields: a large (20 KiB) but schema-valid payload.
    payload = {f"f{i}": "x" * 2048 for i in range(10)}
    body = {"message_type": "chat.message", "payload": payload}
    real_dumps = json.dumps
    serialized = []
    manager = _SpyManager()

    def counting(obj, *args, **kwargs):
        serialized.append(obj)
        return real_dumps(obj, *args, **kwargs)

    monkeypatch.setattr(join_route, "_require_manage", lambda request, user: 1)
    monkeypatch.setattr(join_route, "_get_manager", lambda request: manager)
    monkeypatch.setattr(json, "dumps", counting)

    result = asyncio.run(
        join_route.send_join_message(
            _Request(body), "123", SimpleNamespace()
        )
    )

    assert result == {"success": True}
    assert manager.calls == 1
    heavy = [obj for obj in serialized if _is_heavy(obj)]
    assert len(heavy) == 1, (
        "one federated message fully serialized the large payload "
        f"{len(heavy)} time(s); the byte-size gate and the wire writer must "
        "share one derivation"
    )
    # The transmitted body IS the single serialization produced for the gate.
    assert manager.posted == [real_dumps(body).encode("utf-8")]
