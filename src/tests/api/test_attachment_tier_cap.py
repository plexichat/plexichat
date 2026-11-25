"""Regression tests: the attachment-upload route enforces the per-user tier
upload cap server-side.

The client pre-checks the tier cap at file selection (app.js), but that is
advisory only — a crafted client can POST raw multipart and skip it entirely.
The route must apply ``_get_upload_limit(user_id)`` itself and answer 413
before spooling the body, or low-tier accounts can bypass their quota.
"""

import io
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import UploadFile

import src.api as api_module
import src.api.routes.channels.attachments as attachments_mod
from src.api.routes.channels.attachments import ChannelAttachmentsMixin
from src.api.routes.channels.helpers import _get_upload_limit
from src.core.auth.models import AccountType, TokenInfo

from fastapi import HTTPException

pytestmark = [pytest.mark.asyncio]


def _token_info(user_id, username):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=user_id,
        user_id=user_id,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=username,
        account_type=AccountType.USER,
    )


class _FakeUploadFile:
    """Minimal UploadFile stand-in carrying an oversized declared size."""

    def __init__(self, size):
        self.size = size
        self.filename = "big.bin"
        self.content_type = "application/octet-stream"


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


def _wired_media(manager):
    """Media module stand-in delegating to a real MediaManager.

    The route calls ``media.upload_stream(...)``; this shim forwards every
    argument verbatim so the real tier-cap enforcement runs instead of a
    test double that merely pretends to enforce it.
    """

    class _Shim:
        @staticmethod
        def upload_stream(
            *, user_id, stream, filename, content_type, size, tier_limit=None
        ):
            return manager.upload_stream(
                user_id=user_id,
                stream=stream,
                filename=filename,
                content_type=content_type,
                size=size,
                tier_limit=tier_limit,
            )

    return _Shim()


class TestAttachmentTierCap:
    async def test_oversized_upload_rejected_413_before_spool(self, monkeypatch):
        """A declared size above the user's tier cap must 413 without
        touching media storage."""
        user_id = 4242

        # Tier cap for this user: 10 MiB (config default branch).
        def fake_get_media():
            return object()  # must be non-None to pass the module guard

        monkeypatch.setattr(api_module, "get_media", fake_get_media)
        monkeypatch.setattr(api_module, "_servers", None)
        monkeypatch.setattr(api_module, "_messaging", None)

        limit = _get_upload_limit(user_id)
        assert limit > 0

        mixin = ChannelAttachmentsMixin()
        big_file = cast(UploadFile, _FakeUploadFile(size=limit + 1))

        with pytest.raises(HTTPException) as exc_info:
            await mixin._upload_attachment(
                "123",  # channel id is never reached: cap check fires first
                big_file,
                current_user=_token_info(user_id, "bigfile"),
            )

        assert exc_info.value.status_code == 413

    async def test_within_limit_passes_cap_check(self, monkeypatch):
        """A file at or below the cap must NOT fail with 413 (it may fail
        later on channel resolution, which this wiring stubs out)."""
        user_id = 4243

        def fake_get_media():
            return object()

        monkeypatch.setattr(api_module, "get_media", fake_get_media)
        # No servers, no messaging: the route 404s on unknown channel AFTER
        # the cap check — that is the observable ordering we pin.
        monkeypatch.setattr(api_module, "_servers", None)
        monkeypatch.setattr(api_module, "_messaging", None)

        limit = _get_upload_limit(user_id)
        mixin = ChannelAttachmentsMixin()
        ok_file = cast(UploadFile, _FakeUploadFile(size=limit))

        with pytest.raises(HTTPException) as exc_info:
            await mixin._upload_attachment(
                "999999",
                ok_file,
                current_user=_token_info(user_id, "okfile"),
            )

        # Cap accepted the file; the failure is channel resolution (404),
        # never the 413 tier rejection.
        assert exc_info.value.status_code == 404

    async def _upload_with_wired_media(self, monkeypatch, media_manager, user_id, cap):
        """Wire the route to a real MediaManager with a small tier cap."""
        monkeypatch.setattr(attachments_mod, "_get_upload_limit", lambda uid: cap)
        monkeypatch.setattr(
            api_module, "get_media", lambda: _wired_media(media_manager)
        )
        monkeypatch.setattr(api_module, "_servers", _AccessServers())
        monkeypatch.setattr(api_module, "_messaging", None)
        monkeypatch.setattr(api_module, "get_db", lambda: None)
        return ChannelAttachmentsMixin()

    async def test_understated_size_over_tier_cap_denied_413(
        self, monkeypatch, media_manager
    ):
        """Omitting/understating file.size must not bypass the tier cap.

        The declared size is 0 (as if omitted) while the actual streamed
        body is twice the tier cap but well inside the global per-type
        limit. The authoritative cap is enforced on the bytes read.
        """
        user_id, cap = 4244, 2048
        mixin = await self._upload_with_wired_media(
            monkeypatch, media_manager, user_id, cap
        )
        over = _StreamUploadFile(payload=b"x" * (cap * 2), declared_size=0)

        with pytest.raises(HTTPException) as exc_info:
            await mixin._upload_attachment(
                "123",
                cast(UploadFile, over),
                current_user=_token_info(user_id, "overcap"),
            )

        assert exc_info.value.status_code == 413

    async def test_within_tier_cap_succeeds_with_understated_size(
        self, monkeypatch, media_manager
    ):
        """A legitimate upload below the tier cap still succeeds even when
        the client understates file.size."""
        user_id, cap = 4245, 4096
        mixin = await self._upload_with_wired_media(
            monkeypatch, media_manager, user_id, cap
        )
        payload = b"x" * (cap // 2)
        ok = _StreamUploadFile(payload=payload, declared_size=0)

        result = await mixin._upload_attachment(
            "123",
            cast(UploadFile, ok),
            current_user=_token_info(user_id, "within"),
        )

        assert result.size == len(payload)
