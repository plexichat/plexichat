"""USER_UPDATE frames must carry only the public user subset.

Regression: the profile-update route built the emitter's ``user`` dict from a
full re-fetched user row and included ``email``; ``emit_user_update`` then
forwarded that dict verbatim into the broadcast payload. Any sensitive column
on that row (email, password hash, token, private flags) could therefore reach
connected clients. The emitter must build the frame from an explicit allowlist
of public identity fields.
"""

import src.core.events.gateway_emit as gateway_emit
from src.core.events.types import EventType

SENSITIVE_CANARY = "SEC-238-CANARY-5f2a9c31-DO-NOT-LEAK"
PRIVATE_FIELDS = ("email", "password_hash", "token", "email_verified", "is_private")


def test_user_update_allowlists_public_fields_and_drops_sensitive_canary(monkeypatch):
    captured = {}

    def fake_emit(event_type, data, **kwargs):
        captured["event_type"] = event_type
        captured["data"] = data
        captured["kwargs"] = kwargs

    monkeypatch.setattr(gateway_emit, "_emit", fake_emit)

    gateway_emit.emit_user_update(
        {
            "id": 1234567890123456789,
            "username": "alice",
            "avatar_url": "/api/v1/avatars/users/1234567890123456789",
            "created_at": 1700000000000,
            "badges": ["early-supporter"],
            # Sensitive canaries: none of these may appear in the emitted frame.
            "email": SENSITIVE_CANARY,
            "password_hash": SENSITIVE_CANARY,
            "token": SENSITIVE_CANARY,
            "email_verified": SENSITIVE_CANARY,
            "is_private": SENSITIVE_CANARY,
        },
        exclude_user_id=42,
    )

    assert captured["event_type"] == EventType.USER_UPDATE
    wire_user = captured["data"]["user"]

    # Public subset survives; ids are stringified as on every gateway frame.
    assert wire_user["id"] == "1234567890123456789"
    assert wire_user["username"] == "alice"
    assert wire_user["avatar_url"] == "/api/v1/avatars/users/1234567890123456789"
    assert wire_user["created_at"] == 1700000000000
    assert wire_user["badges"] == ["early-supporter"]

    # Unique canary is absent from the whole frame and no private key is sent.
    assert SENSITIVE_CANARY not in repr(captured["data"])
    for field in PRIVATE_FIELDS:
        assert field not in wire_user

    # Routing keys are unchanged by the payload allowlist.
    assert captured["kwargs"]["user_ids"] == [1234567890123456789]
    assert captured["kwargs"]["exclude_user_ids"] == [42]
