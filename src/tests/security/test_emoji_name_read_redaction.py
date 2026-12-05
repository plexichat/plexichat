"""Regression: non-admin emoji reads redact stored free text.

``GET /servers/{server_id}/emojis`` (list) and
``GET /servers/{server_id}/emojis/{emoji_id}`` (detail) are regular
member-facing reads (membership gate only, no admin gate). Both serialize the
stored custom emoji through ``_emoji_to_response``, which emitted the free-text
``name`` straight from the row. Write-time validation only guards new rows, so
a legacy row carrying a pasted credential reaches every server member on read.
Pin read-time ``redact_secrets`` on that field so a canary never leaks through
either emoji read surface.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

from src.api.routes import emojis

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-emoji-name"
_CANARY_NAME = f"Q3 triage api_key={_SECRET}"


def _emoji():
    return SimpleNamespace(
        id=10,
        server_id=20,
        name=_CANARY_NAME,
        animated=False,
        url="https://cdn.example.com/e.png",
        available=True,
        created_by=1,
        uploader_username="alice",
        created_at=1,
    )


def test_emoji_name_read_redacts_stored_secret_at_read_time():
    assert _SECRET in _emoji().name  # non-vacuity
    resp = emojis._emoji_to_response(_emoji())
    assert "Q3 triage" in resp.name
    assert _SECRET not in resp.name, "stored credential leaked via emoji name read"
    assert "[REDACTED]" in resp.name
    assert resp.name != _CANARY_NAME


def test_emoji_name_read_keeps_benign_text():
    e = _emoji()
    e.name = "Party Parrot"
    assert emojis._emoji_to_response(e).name == "Party Parrot"


def test_emoji_serializer_routes_name_through_redact_secrets():
    src = inspect.getsource(emojis._emoji_to_response)
    assert "redact_secrets(emoji.name)" in src
