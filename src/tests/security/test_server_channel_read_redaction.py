"""Regression: regular-user server channel reads redact stored free text.

``src.api.routes.servers.helpers._channel_to_response`` builds
``ChannelResponse`` for the non-admin ``GET /servers/{server_id}/channels``
(list), ``PATCH``-adjacent detail responses and channel-create responses.
The stored ``name`` and ``topic`` free-text columns were echoed verbatim;
write-time validation only protects newly written rows, so a legacy row can
still carry a pasted credential. Pin read-time ``redact_secrets`` so a canary
never reaches a regular user's response.
"""

from __future__ import annotations

import inspect
import json
from types import SimpleNamespace

import pytest

from src.api.routes.servers import helpers as server_helpers

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-channel-name-topic"
# ``key=value`` is the shape redact_secrets' inline rule matches, so the
# fixture is genuinely leaky rather than relying on a bare random string.
_CANARY = f"Community channel token={_SECRET}"


def _channel(name=_CANARY, topic=_CANARY):
    return SimpleNamespace(
        id=10,
        server_id=20,
        name=name,
        channel_type="text",
        topic=topic,
        position=0,
        category_id=None,
        nsfw=False,
        slowmode_seconds=0,
        read_receipts_enabled=True,
        created_at=12345,
        recipient_id=None,
        recipient=None,
    )


def test_server_channel_read_redacts_stored_free_text():
    result = server_helpers._channel_to_response(_channel())
    dumped = result.model_dump(mode="json")
    # Non-vacuity: the row really came back and both fields were populated.
    assert "Community channel" in (dumped["topic"] or "")
    assert "Community channel" in (dumped["name"] or "")
    assert _SECRET not in json.dumps(dumped), dumped


def test_server_channel_read_keeps_benign_text():
    result = server_helpers._channel_to_response(
        _channel(name="general", topic="Chat here")
    )
    assert result.name == "general"
    assert result.topic == "Chat here"


def test_server_channel_serializer_invokes_redact_secrets():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    source = inspect.getsource(server_helpers._channel_to_response)
    assert "redact_secrets" in source
