"""SECURITY: convert-upload must enforce the artifact cap against authoritative media size.

``msg_attachments.size`` is copied from the client's message attachment
request, so a caller can declare a tiny size for a large server-side media
object. ``_convert_upload_impl`` must cross-check the media row referenced by
``metadata["file_id"]`` and reject a conversion whose real byte count exceeds
``max_artifact_size_mb``.

Run with: pytest -n 0 src/tests/security/test_convert_upload_authoritative_size.py
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.api.routes.artifacts.routes import uploads as upload_routes

pytestmark = [pytest.mark.unit, pytest.mark.security]

_CAP_MB = 1
_MAX_BYTES = _CAP_MB * 1024 * 1024
_MEDIA_SIZE = 50 * 1024 * 1024


class _ReachedManager(BaseException):
    """Raised when the conversion reaches the manager (proof the gate passed)."""


def _body():
    return SimpleNamespace(
        attachment_id="42",
        conversation_id=None,
        channel_id=None,
        server_id=None,
        title=None,
    )


def _patch(monkeypatch, declared_size, media_size, metadata):
    monkeypatch.setattr(upload_routes, "require_user_token", lambda user: None)
    monkeypatch.setattr(
        upload_routes.config,
        "get",
        lambda section, default=None: (
            {"max_artifact_size_mb": _CAP_MB}
            if section == "artifacts"
            else default or {}
        ),
    )

    class _FakeDB:
        def fetch_one(self, sql, params=()):
            if "msg_attachments" in sql:
                return {
                    "id": 42,
                    "message_id": 10,
                    "size": declared_size,
                    "filename": "huge.bin",
                    "content_type": "application/octet-stream",
                    "url": "/api/v1/media/attachments/huge.bin",
                    "metadata": json.dumps(metadata),
                }
            if "media_files" in sql:
                return (
                    {"id": 900, "size": media_size, "deleted": 0}
                    if media_size is not None
                    else None
                )
            if "msg_messages" in sql:
                return {"conversation_id": 100, "author_id": 7}
            if "msg_conversations" in sql:
                return {"metadata": json.dumps({"server_id": 1, "channel_id": 2})}
            raise AssertionError(f"unexpected SQL: {sql}")

    monkeypatch.setattr(upload_routes.api, "get_db", lambda: _FakeDB())
    monkeypatch.setattr(upload_routes, "_is_conversation_member", lambda *a, **k: True)
    monkeypatch.setattr(upload_routes, "_authorize_scope", lambda *a, **k: None)
    monkeypatch.setattr(
        upload_routes,
        "_validate_artifact_scope",
        lambda conv, chan, srv, cache: (conv, chan, srv),
    )
    monkeypatch.setattr(
        upload_routes, "_require_artifact_capability", lambda *a, **k: None
    )
    monkeypatch.setattr(upload_routes, "_emit_artifact_message", lambda *a, **k: None)
    monkeypatch.setattr(
        upload_routes, "_artifact_response", lambda uid, artifact, **k: artifact
    )

    class _FakeManager:
        def convert_upload_to_artifact(self, **kwargs):
            raise _ReachedManager("conversion reached manager")

    monkeypatch.setattr(upload_routes, "_get_manager", lambda: _FakeManager())


def _call():
    user = SimpleNamespace(user_id=7, username="u", token_type="user")
    return asyncio.run(upload_routes._convert_upload_impl(_body(), current_user=user))


def test_small_declared_size_cannot_hide_large_media_file(monkeypatch):
    """A 1-byte hint must not convert a 50 MiB server-side media object."""
    _patch(monkeypatch, 1, _MEDIA_SIZE, {"file_id": 900})
    with pytest.raises(HTTPException) as exc:
        _call()
    assert exc.value.status_code == 400


def test_large_declared_size_still_rejected(monkeypatch):
    """The original declared-size gate remains in force."""
    _patch(monkeypatch, _MAX_BYTES + 1, _MEDIA_SIZE, {"file_id": 900})
    with pytest.raises(HTTPException) as exc:
        _call()
    assert exc.value.status_code == 400


def test_no_media_reference_uses_declared_size(monkeypatch):
    """Control: an external attachment with no media row still converts."""
    _patch(monkeypatch, 1, None, {})
    with pytest.raises(_ReachedManager):
        _call()
