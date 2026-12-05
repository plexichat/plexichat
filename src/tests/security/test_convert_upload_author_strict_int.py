"""SECURITY: convert-upload author gate must reject a coercible author id.

``_convert_upload_impl`` gates the privileged "convert somebody's upload into
an artifact" action on a loose ``current_user.user_id != msg_data["author_id"]``
comparison against the authoritative ``msg_messages.author_id`` column. A
malformed-but-coercible value there (float ``7.0`` for caller 7, or ``True``
for caller 1) compares equal to a *non-author's* genuine integer id, so a
stranger is treated as the message author and can convert another user's
upload into an artifact. Require a genuine int author id and fail closed;
``type()`` (not ``isinstance``) also rejects ``bool``, an int subclass.

Run with: pytest -n 0 src/tests/security/test_convert_upload_author_strict_int.py
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.api.routes.artifacts.routes import uploads as upload_routes

pytestmark = [pytest.mark.unit, pytest.mark.security]


class _PastAuthorGate(BaseException):
    """Raised by the patched participation probe to prove the gate was passed."""


def _body():
    return SimpleNamespace(
        attachment_id="42",
        conversation_id=None,
        channel_id=None,
        server_id=None,
        title=None,
    )


def _patch(monkeypatch, author_value):
    monkeypatch.setattr(upload_routes, "require_user_token", lambda user: None)

    class _FakeDB:
        def fetch_one(self, sql, params=()):
            if "msg_attachments" in sql:
                return {"id": 42, "message_id": 10, "size": 100, "deleted": 0}
            if "msg_messages" in sql:
                return {"conversation_id": 100, "author_id": author_value}
            if "msg_conversations" in sql:
                return {"metadata": json.dumps({"server_id": 1, "channel_id": 2})}
            raise AssertionError(f"unexpected SQL: {sql}")

    monkeypatch.setattr(upload_routes.api, "get_db", lambda: _FakeDB())

    def _reached(*args, **kwargs):
        raise _PastAuthorGate()

    monkeypatch.setattr(upload_routes, "_is_conversation_member", _reached)


def _call(user_id):
    user = SimpleNamespace(user_id=user_id, username="u", token_type="user")
    return asyncio.run(upload_routes._convert_upload_impl(_body(), current_user=user))


@pytest.mark.parametrize("author_id, actor_id", [(7.0, 7), (True, 1)])
def test_coerced_author_id_cannot_convert_upload(monkeypatch, author_id, actor_id):
    """A coercible row author id must not let a non-author convert the upload."""
    _patch(monkeypatch, author_id)
    with pytest.raises(HTTPException) as exc:
        _call(actor_id)
    assert exc.value.status_code == 403


def test_genuine_author_still_passes_gate(monkeypatch):
    """Control: a genuine int author id reaches the next authorization step."""
    _patch(monkeypatch, 7)
    with pytest.raises(_PastAuthorGate):
        _call(7)


def test_genuine_non_author_still_denied(monkeypatch):
    """Control: a genuine int row for another author is refused."""
    _patch(monkeypatch, 999)
    with pytest.raises(HTTPException) as exc:
        _call(7)
    assert exc.value.status_code == 403
