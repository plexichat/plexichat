"""Regression: non-admin notification reads redact stored free text.

``GET /users/@me/notifications`` is a user-scoped, non-admin read. It serializes
each stored notification through ``_notif_to_response``, which emitted the
free-text ``content_preview`` straight from the row as both ``content`` and
``content_preview``. Write-time guards only protect new rows, so a legacy row
carrying a pasted credential reaches the owner on every read. Pin read-time
``redact_secrets`` on that field so a canary never leaks through the feed.
"""

from __future__ import annotations

import inspect
from enum import Enum
from types import SimpleNamespace

import pytest

from src.api.routes import notifications

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-notification-preview"
_CANARY_PREVIEW = f"hey there api_key={_SECRET}"


class _MentionType(Enum):
    USER = "user"


def _notif():
    return SimpleNamespace(
        id=10,
        user_id=1,
        author_id=2,
        message_id=30,
        conversation_id=40,
        server_id=None,
        channel_id=None,
        thread_id=None,
        mention_type=_MentionType.USER,
        content_preview=_CANARY_PREVIEW,
        read=False,
        created_at=1,
    )


def test_notification_read_redacts_stored_secret_at_read_time():
    assert _SECRET in _notif().content_preview  # non-vacuity
    resp = notifications._notif_to_response(_notif())
    assert "hey there" in resp.content
    assert _SECRET not in resp.content, (
        "stored credential leaked via notification content"
    )
    assert "[REDACTED]" in resp.content
    assert _SECRET not in (resp.content_preview or ""), "leaked via content_preview"
    assert resp.content != _CANARY_PREVIEW


def test_notification_read_keeps_benign_text():
    n = _notif()
    n.content_preview = "You were mentioned in #general"
    resp = notifications._notif_to_response(n)
    assert resp.content == "You were mentioned in #general"
    assert resp.content_preview == "You were mentioned in #general"


def test_notification_serializer_routes_preview_through_redact_secrets():
    src = inspect.getsource(notifications._notif_to_response)
    assert "redact_secrets" in src
