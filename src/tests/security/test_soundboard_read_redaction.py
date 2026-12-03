"""Regression: non-admin soundboard reads redact stored free text.

``GET /{server_id}/soundboard`` (members only), ``GET /{server_id}/soundboard/{sound_id}``
and the playback payload serialize stored sound names (and the related emoji)
through ``SoundResponse``. Write-time ``UIText`` guards only reject UI
metacharacters and control characters, so a legacy row carrying a pasted
credential is echoed verbatim to every server member on every read. Pin
read-time ``redact_secrets`` on those fields.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

from src.api.schemas.soundboard import SoundResponse

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-sound-name"
_CANARY_NAME = f"Party sound api_key={_SECRET}"
_CANARY_EMOJI = f"party token={_SECRET}"


def _sound():
    return SimpleNamespace(
        id=1,
        server_id=10,
        name=_CANARY_NAME,
        format="mp3",
        emoji=_CANARY_EMOJI,
        url="https://example.test/party.mp3",
        size=1024,
        duration_seconds=2.5,
        volume=1.0,
        cooldown_seconds=0,
        created_by=99,
        created_at=1,
        usage_count=0,
    )


def test_soundboard_read_redacts_stored_secret_at_read_time():
    assert _SECRET in _sound().name  # non-vacuity
    resp = SoundResponse.model_validate(_sound())
    assert "Party sound" in resp.name
    assert _SECRET not in resp.name, "stored credential leaked via sound name"
    assert "[REDACTED]" in resp.name
    assert _SECRET not in (resp.emoji or ""), "leaked via sound emoji"
    assert "[REDACTED]" in (resp.emoji or "")
    assert resp.name != _CANARY_NAME


def test_soundboard_read_keeps_benign_text():
    s = _sound()
    s.name = "Party Sound"
    s.emoji = "🎉"
    resp = SoundResponse.model_validate(s)
    assert resp.name == "Party Sound"
    assert resp.emoji == "🎉"


def test_sound_response_routes_through_redact_secrets():
    src = inspect.getsource(SoundResponse)
    assert "redact_secrets" in src
