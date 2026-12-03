"""Regression: regular-user server list/detail reads redact stored free text.

``src.api.routes.servers.helpers._server_to_response`` builds ``ServerResponse``
for the non-admin ``GET /servers`` (list) and ``GET /servers/{server_id}``
(detail) endpoints. The stored ``name`` and ``description`` free-text columns
were echoed verbatim; write-time validation only protects newly written rows,
so a legacy row can still carry a pasted credential. Pin read-time
``redact_secrets`` so a canary never reaches a regular user's response.
"""

from __future__ import annotations

import inspect
import json
from types import SimpleNamespace

import pytest

from src.api.routes.servers import helpers as server_helpers

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-server-description"
# ``key=value`` is the shape redact_secrets' inline rule matches, so the fixture
# is genuinely leaky rather than relying on a bare random string.
_CANARY = f"Community server token={_SECRET}"


def _server(name=_CANARY, description=_CANARY):
    return SimpleNamespace(
        id=1,
        name=name,
        description=description,
        icon_url=None,
        owner_id=2,
        member_count=3,
        default_channel_id=None,
        verification_level=0,
        default_message_notifications=0,
        max_reactions_per_message=20,
        created_at=12345,
    )


def test_server_read_redacts_stored_free_text():
    result = server_helpers._server_to_response(_server())
    dumped = result.model_dump(mode="json")
    # Non-vacuity: the row really came back and both fields were populated.
    assert "Community server" in (dumped["description"] or "")
    assert "Community server" in (dumped["name"] or "")
    assert _SECRET not in json.dumps(dumped), dumped


def test_server_read_keeps_benign_text():
    result = server_helpers._server_to_response(
        _server(name="PlexiChat Community", description="A friendly place to chat")
    )
    assert result.name == "PlexiChat Community"
    assert result.description == "A friendly place to chat"


def test_server_serializer_invokes_redact_secrets():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    source = inspect.getsource(server_helpers._server_to_response)
    assert "redact_secrets" in source
