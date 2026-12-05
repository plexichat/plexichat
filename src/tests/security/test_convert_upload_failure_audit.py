"""SECURITY: refused upload conversions must leave a bounded operator trail.

``_convert_upload_impl`` wrote a forced audit row only on success. A rejected
conversion -- quota exceeded, an unavailable artifact capability, or a failed
manager call -- raised a bare HTTPException with no operator trail, so an
attacker could probe the endpoint undetected. Each refusal now emits one
fixed-reason line through the existing ``safe_log_line`` helper; no submitted
id, title, filename, size or exception text is ever included.

Run with: pytest -n 0 src/tests/security/test_convert_upload_failure_audit.py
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


class _CaptureLogger:
    def __init__(self):
        self.warnings = []
        self.errors = []

    def warning(self, msg, *a, **k):
        self.warnings.append(str(msg))

    def error(self, msg, *a, **k):
        self.errors.append(str(msg))


def _body():
    return SimpleNamespace(
        attachment_id="42",
        conversation_id=None,
        channel_id=None,
        server_id=None,
        title="top-secret-title",
    )


def _patch(
    monkeypatch,
    *,
    declared_size=1,
    media_size=None,
    metadata=None,
    manager_exc=None,
    capability_exc=None,
):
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
    capture = _CaptureLogger()
    monkeypatch.setattr(upload_routes, "logger", capture)

    class _FakeDB:
        def fetch_one(self, sql, params=()):
            if "msg_attachments" in sql:
                return {
                    "id": 42,
                    "message_id": 10,
                    "size": declared_size,
                    "filename": "huge-private.bin",
                    "content_type": "application/octet-stream",
                    "url": "/api/v1/media/attachments/huge-private.bin",
                    "metadata": json.dumps(metadata) if metadata is not None else None,
                }
            if "media_files" in sql:
                return (
                    {"id": 900, "size": media_size} if media_size is not None else None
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
    if capability_exc is not None:

        def _cap(*a, **k):
            raise capability_exc

        monkeypatch.setattr(upload_routes, "_require_artifact_capability", _cap)
    else:
        monkeypatch.setattr(
            upload_routes, "_require_artifact_capability", lambda *a, **k: None
        )
    monkeypatch.setattr(upload_routes, "_emit_artifact_message", lambda *a, **k: None)
    monkeypatch.setattr(
        upload_routes, "_artifact_response", lambda uid, artifact, **k: artifact
    )

    class _FakeManager:
        def convert_upload_to_artifact(self, **kwargs):
            if manager_exc is not None:
                raise manager_exc
            return SimpleNamespace(id=123)

    monkeypatch.setattr(upload_routes, "_get_manager", lambda: _FakeManager())
    return capture


def _call():
    user = SimpleNamespace(user_id=7, username="u", token_type="user")
    return asyncio.run(upload_routes._convert_upload_impl(_body(), current_user=user))


def _reasons(capture):
    return [w for w in capture.warnings if "artifact.upload.rejected" in w]


def test_declared_quota_rejection_is_audited_without_raw_input(monkeypatch):
    capture = _patch(monkeypatch, declared_size=_MAX_BYTES + 1)
    with pytest.raises(HTTPException) as exc:
        _call()
    assert exc.value.status_code == 400
    lines = _reasons(capture)
    assert len(lines) == 1
    assert "quota_exceeded" in lines[0]
    assert "huge-private.bin" not in lines[0]
    assert "top-secret-title" not in lines[0]
    assert str(_MAX_BYTES + 1) not in lines[0]


def test_authoritative_quota_rejection_is_audited(monkeypatch):
    capture = _patch(
        monkeypatch,
        declared_size=1,
        media_size=50 * 1024 * 1024,
        metadata={"file_id": 900},
    )
    with pytest.raises(HTTPException) as exc:
        _call()
    assert exc.value.status_code == 400
    lines = _reasons(capture)
    assert len(lines) == 1
    assert "quota_exceeded" in lines[0]


def test_disallowed_capability_rejection_is_audited(monkeypatch):
    capture = _patch(monkeypatch, capability_exc=HTTPException(status_code=403))
    with pytest.raises(HTTPException) as exc:
        _call()
    assert exc.value.status_code == 403
    lines = _reasons(capture)
    assert len(lines) == 1
    assert "artifact_capability_unavailable" in lines[0]


def test_failed_conversion_is_audited_without_exception_text(monkeypatch):
    secret_error = "secret-credential-ABC123"
    capture = _patch(monkeypatch, manager_exc=RuntimeError(secret_error))
    with pytest.raises(HTTPException) as exc:
        _call()
    assert exc.value.status_code == 500
    lines = _reasons(capture)
    assert len(lines) == 1
    assert "conversion_failed" in lines[0]
    assert secret_error not in lines[0]


def test_audit_sink_failure_does_not_change_rejection(monkeypatch):
    _patch(monkeypatch, declared_size=_MAX_BYTES + 1)

    class _Broken:
        def warning(self, *a, **k):
            raise RuntimeError("sink down")

        def error(self, *a, **k):
            pass

    monkeypatch.setattr(upload_routes, "logger", _Broken())
    with pytest.raises(HTTPException) as exc:
        _call()
    assert exc.value.status_code == 400
