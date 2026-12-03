"""Regression: non-admin channel-detail reads redact stored free text (SEC-ZB260).

``src.api.routes.channels.helpers._channel_to_response`` backs the non-admin
``GET /api/v1/channels/{channel_id}`` response. Unlike the server-channels
serializer (covered by test_server_channel_read_redaction.py), this path only
stripped control characters, so a legacy group-DM name / channel topic with a
pasted credential was echoed verbatim to a regular user. Pin read-time
``redact_secrets`` so a canary never reaches the response.
"""

from __future__ import annotations

import inspect
import json
from types import SimpleNamespace

import pytest

from src.api.routes.channels import helpers as channel_helpers

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-dm-group-name"
# key=value is the shape redact_secrets' inline rule matches, so the canary is
# genuinely leaky rather than relying on a bare random string.
_CANARY = f"Group planning token={_SECRET}"


def _channel(name=_CANARY, topic=_CANARY):
    return SimpleNamespace(
        id=10,
        server_id=20,
        name=name,
        channel_type="group_dm",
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


def test_channel_detail_read_redacts_stored_free_text():
    result = channel_helpers._channel_to_response(_channel())
    dumped = result.model_dump(mode="json")
    # Non-vacuity: the row really came back and both fields were populated.
    assert "Group planning" in (dumped["name"] or "")
    assert "Group planning" in (dumped["topic"] or "")
    assert _SECRET not in json.dumps(dumped), dumped


def test_channel_detail_read_keeps_benign_text():
    result = channel_helpers._channel_to_response(
        _channel(name="weekly sync", topic="Agenda here")
    )
    assert result.name == "weekly sync"
    assert result.topic == "Agenda here"


def test_channel_detail_serializer_invokes_redact_secrets():
    source = inspect.getsource(channel_helpers._channel_to_response)
    assert "redact_secrets" in source
