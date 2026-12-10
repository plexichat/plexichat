"""Multipart attachment caps: the declared part size is a hint, never the cap.

The attachment route rejects a declared size above the account tier before
spooling, but multipart clients control that declaration (and may omit it).
These tests pin the omitted-size case and the inclusive boundary, wiring the
route to a real ``MediaManager`` so the sink's actual-byte enforcement is what
decides.
"""

import io
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException, UploadFile

import src.api as api_module
import src.api.routes.channels.attachments as attachments_mod
from src.api.routes.channels.attachments import ChannelAttachmentsMixin
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.asyncio]

_USER_ID = 4246
_CAP = 4096


def _token_info(user_id: int) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=user_id,
        user_id=user_id,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=f"user{user_id}",
        account_type=AccountType.USER,
    )


class _StreamUploadFile:
    """UploadFile stand-in with real body bytes and a client-declared size."""

    def __init__(self, payload, declared_size):
        self.size = declared_size
        self.filename = "payload.dat"
        self.content_type = "application/octet-stream"
        self.file = io.BytesIO(payload)


class _AccessServers:
    """Servers module stub that grants channel access (no backing server)."""

    def get_channel(self, channel_id, user_id):
        return SimpleNamespace(server_id=None)

    def channel_exists(self, channel_id):
        return True


class _RealMedia:
    """Media module shim forwarding every argument to a real MediaManager."""

    def __init__(self, manager):
        self._manager = manager

    def upload_stream(self, **kwargs):
        return self._manager.upload_stream(**kwargs)


def _mixin(monkeypatch, media_manager, cap=_CAP):
    monkeypatch.setattr(attachments_mod, "_get_upload_limit", lambda uid: cap)
    monkeypatch.setattr(api_module, "get_media", lambda: _RealMedia(media_manager))
    monkeypatch.setattr(api_module, "_servers", _AccessServers())
    monkeypatch.setattr(api_module, "_messaging", None)
    monkeypatch.setattr(api_module, "get_db", lambda: None)
    return ChannelAttachmentsMixin()


async def test_omitted_declared_size_enforced_on_actual_bytes(
    monkeypatch, media_manager
):
    """``file.size is None`` skips the declared pre-check, not the cap."""
    mixin = _mixin(monkeypatch, media_manager)
    over = _StreamUploadFile(payload=b"x" * (_CAP * 2), declared_size=None)

    with pytest.raises(HTTPException) as exc_info:
        await mixin._upload_attachment(
            "123",
            cast(UploadFile, over),
            current_user=_token_info(_USER_ID),
        )

    assert exc_info.value.status_code == 413


async def test_tier_cap_boundary_on_multipart_body(monkeypatch, media_manager):
    mixin = _mixin(monkeypatch, media_manager)

    at_cap = _StreamUploadFile(payload=b"x" * _CAP, declared_size=_CAP)
    result = await mixin._upload_attachment(
        "123",
        cast(UploadFile, at_cap),
        current_user=_token_info(_USER_ID),
    )
    assert result.size == _CAP

    one_over = _StreamUploadFile(payload=b"x" * (_CAP + 1), declared_size=0)
    with pytest.raises(HTTPException) as exc_info:
        await mixin._upload_attachment(
            "123",
            cast(UploadFile, one_over),
            current_user=_token_info(_USER_ID),
        )
    assert exc_info.value.status_code == 413
