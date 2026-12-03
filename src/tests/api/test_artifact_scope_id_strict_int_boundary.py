"""Artifact scope ids must pass the strict snowflake gate, not bare ``int()``.

``POST /artifacts`` converted the caller-supplied scope ids with ``int()``:

    conversation_id = int(body.conversation_id) if ... else None
    channel_id      = int(body.channel_id)      if ... else None
    server_id       = int(body.server_id)       if ... else None

``int()`` launders non-canonical tokens into a *different* id: ``True``->1,
``5.9``->5, ``"٤٢"``->42, ``"1_2"``->12, a 25-digit token into an out-of-range
int. The ``SnowflakeID`` schema rejects those on the normal HTTP path, but a
directly constructed body (or an internal caller) bypasses that validation;
the laundered id then reached ``_validate_artifact_scope`` and
``_authorize_scope`` -- an authorization decision on a different resource.
The shared ``parse_id`` gate is the one every other id boundary uses.

These tests are non-vacuous: the positive control proves the harness reaches
scope validation, and every hostile id must be refused with 400 *before* it.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.api.routes.artifacts.routes import crud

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


def _body(value):
    # Directly constructed body: bypasses Pydantic SnowflakeID validation, the
    # exact scenario that made the old bare int() a laundering boundary.
    return SimpleNamespace(conversation_id=None, channel_id=value, server_id=None)


def _patch(monkeypatch, seen):
    monkeypatch.setattr(crud, "require_user_token", lambda user: None)

    def _record(*args, **kwargs):
        seen.append(args)
        raise HTTPException(status_code=599, detail="reached scope validation")

    monkeypatch.setattr(crud, "_validate_artifact_scope", _record)


def test_harness_reaches_scope_validation(monkeypatch):
    """Positive control: a genuine id reaches the scope validator."""
    seen = []
    _patch(monkeypatch, seen)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(crud.create_artifact(_body("42"), current_user=USER))
    assert exc.value.status_code == 599
    assert len(seen) == 1
    assert seen[0][1] == 42


@pytest.mark.parametrize("bad", HOSTILE_IDS, ids=repr)
def test_hostile_scope_id_rejected_before_validation(monkeypatch, bad):
    seen = []
    _patch(monkeypatch, seen)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(crud.create_artifact(_body(bad), current_user=USER))
    assert exc.value.status_code == 400
    assert seen == [], "a laundered id must never reach scope authorization"
