"""convert-upload scope ids must pass the strict snowflake gate, not bare ``int()``.

``POST /artifacts/convert-upload`` converted the caller-supplied scope ids with
bare ``int()``::

    conversation_id = int(body.conversation_id) if ... else None
    channel_id      = int(body.channel_id)      if ... else None
    server_id       = int(body.server_id)       if ... else None

This is the same laundering boundary already closed on ``POST /artifacts``
(crud.py): ``int()`` turns non-canonical tokens into a *different* id --
``True``->1, ``5.9``->5, ``"٤٢"``->42, ``"1_2"``->12, a 25-digit token into an
out-of-range int. The ``SnowflakeID`` schema rejects those on the normal HTTP
path, but a directly constructed body (or an internal caller) bypasses that
validation; the laundered ``server_id`` then reached
``_require_server_permission`` -- an authorization decision on a different
server -- and the other two flowed into ``_validate_artifact_scope``. The
shared ``parse_id`` gate is the one every other id boundary uses.

Non-vacuous: the positive control proves the harness reaches the permission
decision, and every hostile id must be refused with 400 *before* it.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.api.routes.artifacts.routes import uploads as upload_routes

pytestmark = [pytest.mark.unit, pytest.mark.security]

USER = SimpleNamespace(user_id=123, username="u", token_type="user")

HOSTILE_IDS = [
    True,  # bool -> 1
    5.9,  # float truncates to 5
    "٤٢",  # Arabic-Indic homoglyph -> 42
    "1_2",  # PEP 515 separator -> 12
    "-5",  # negative -> another row
    "9" * 25,  # past 2**63-1
]


class _ReachedDecision(BaseException):
    """Sentinel raised by the patched permission gate to stop the handler."""


def _body(server_id):
    # Directly constructed body: bypasses Pydantic SnowflakeID validation, the
    # exact scenario that made the old bare int() a laundering boundary.
    return SimpleNamespace(
        attachment_id="42",
        conversation_id=None,
        channel_id=None,
        server_id=server_id,
        title=None,
    )


def _patch(monkeypatch, seen):
    monkeypatch.setattr(upload_routes, "require_user_token", lambda user: None)

    class _FakeDB:
        def fetch_one(self, sql, params=()):
            if "msg_attachments" in sql:
                return {"id": 42, "message_id": 10, "size": 100, "deleted": 0}
            if "msg_messages" in sql:
                return {"conversation_id": 100, "author_id": USER.user_id}
            if "msg_conversations" in sql:
                return {"metadata": json.dumps({"server_id": 1, "channel_id": 2})}
            raise AssertionError(f"unexpected SQL: {sql}")

    monkeypatch.setattr(upload_routes.api, "get_db", lambda: _FakeDB())
    # Force the non-member branch so the laundered server_id reaches the
    # server-level permission decision at the heart of this boundary.
    monkeypatch.setattr(upload_routes, "_is_conversation_member", lambda *a, **k: False)

    def _record(user_id, server_id, permission, cache):
        seen.append(server_id)
        raise _ReachedDecision()

    monkeypatch.setattr(upload_routes, "_require_server_permission", _record)


def _call(body):
    return asyncio.run(upload_routes._convert_upload_impl(body, current_user=USER))


def test_harness_reaches_permission_decision(monkeypatch):
    """Positive control: a genuine id reaches the server permission gate."""
    seen = []
    _patch(monkeypatch, seen)
    with pytest.raises(_ReachedDecision):
        _call(_body("42"))
    assert seen == [42]


@pytest.mark.parametrize("bad", HOSTILE_IDS, ids=repr)
def test_hostile_scope_id_rejected_before_permission_decision(monkeypatch, bad):
    seen = []
    _patch(monkeypatch, seen)
    with pytest.raises(HTTPException) as exc:
        _call(_body(bad))
    assert exc.value.status_code == 400
    assert seen == [], "a laundered id must never reach the permission decision"
