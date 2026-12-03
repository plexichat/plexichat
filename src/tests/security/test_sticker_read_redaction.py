"""Regression: non-admin sticker reads redact stored free text.

``GET /servers/{server_id}/stickers``, ``GET /stickers/suggestions`` and the
``GUILD_STICKERS_UPDATE`` payload serialize stored sticker/pack names,
descriptions and tags through ``StickerResponse`` / ``StickerPackResponse``.
Write-time guards only reject UI metacharacters and control characters, so a
legacy row carrying a pasted credential is echoed verbatim on every read.
Pin read-time ``redact_secrets`` on those response fields.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

from src.api.schemas import stickers as sticker_schemas

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-sticker-name"
_CANARY_NAME = f"Party sticker api_key={_SECRET}"
_CANARY_DESCRIPTION = f"launch notes token={_SECRET}"
_CANARY_TAG = f"secret={_SECRET}"


def _sticker():
    return SimpleNamespace(
        id=1,
        pack_id=10,
        name=_CANARY_NAME,
        format="png",
        description=_CANARY_DESCRIPTION,
        tags=["fun", _CANARY_TAG],
        related_emoji="🎉",
        url="https://example.test/sticker.png",
        size=1024,
        width=64,
        height=64,
        available=True,
    )


def _pack():
    return SimpleNamespace(
        id=10,
        name=_CANARY_NAME,
        description=_CANARY_DESCRIPTION,
        pack_type="server",
        server_id=99,
        sticker_count=1,
        stickers=[_sticker()],
    )


def test_sticker_read_redacts_stored_secret_at_read_time():
    assert _SECRET in _CANARY_NAME  # non-vacuity
    resp = sticker_schemas.StickerResponse.model_validate(_sticker())
    assert "Party sticker" in resp.name
    assert _SECRET not in resp.name, "stored credential leaked via sticker name"
    assert "[REDACTED]" in resp.name
    assert _SECRET not in (resp.description or ""), "leaked via sticker description"
    assert "[REDACTED]" in (resp.description or "")
    assert _SECRET not in " ".join(resp.tags), "leaked via sticker tags"
    assert "[REDACTED]" in " ".join(resp.tags)
    assert resp.name != _CANARY_NAME


def test_sticker_pack_read_redacts_stored_secret_at_read_time():
    resp = sticker_schemas.StickerPackResponse.model_validate(_pack())
    assert "Party sticker" in resp.name
    assert _SECRET not in resp.name, "stored credential leaked via pack name"
    assert "[REDACTED]" in resp.name
    assert _SECRET not in (resp.description or ""), "leaked via pack description"
    assert "[REDACTED]" in (resp.description or "")
    # Nested stickers must be scrubbed too (server library / update payload).
    assert _SECRET not in resp.stickers[0].name


def test_sticker_read_keeps_benign_text():
    s = _sticker()
    s.name = "Weekly sticker"
    s.description = "Party pack"
    s.tags = ["fun", "celebration"]
    resp = sticker_schemas.StickerResponse.model_validate(s)
    assert resp.name == "Weekly sticker"
    assert resp.description == "Party pack"
    assert resp.tags == ["fun", "celebration"]


def test_sticker_response_schemas_route_through_redact_secrets():
    src = inspect.getsource(sticker_schemas)
    assert "redact_secrets" in src
