"""Convert-upload derives the source conversation metadata once per request.

The route parsed the source conversation's ``metadata`` JSON in its build stage
to derive server/channel scope, then ``_validate_artifact_scope`` parsed the very
same stored blob again while validating that scope. The parsed dict now travels
through the per-request auth cache, so one request pays a single derivation.
The live-row gate and the validated scope are unchanged.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from src.api.routes import artifacts_helpers as helpers
from src.api.routes.artifacts.routes import uploads as upload_routes

pytestmark = [pytest.mark.unit, pytest.mark.api]

CONV = 100
SERVER = 10
CHANNEL = 20
USER = 123
RAW_METADATA = json.dumps({"server_id": SERVER, "channel_id": CHANNEL})


class _Stop(BaseException):
    """Raised after validation, before the artifact write."""


class _FakeDB:
    def fetch_one(self, sql, params=()):
        if "msg_attachments" in sql:
            return {"id": 42, "message_id": 10, "size": 100, "deleted": 0}
        if "msg_messages" in sql:
            return {"conversation_id": CONV, "author_id": USER}
        if "msg_conversations" in sql:
            return {"metadata": RAW_METADATA}
        if "srv_servers" in sql:
            return {"id": SERVER}
        if "srv_channels" in sql:
            return {"server_id": SERVER}
        raise AssertionError(f"unexpected SQL: {sql}")


def _body():
    return SimpleNamespace(
        attachment_id="42",
        conversation_id=None,
        channel_id=None,
        server_id=None,
        title=None,
    )


def _count_loads(monkeypatch, calls):
    real_loads = json.loads

    def counting_loads(value, *args, **kwargs):
        if value == RAW_METADATA:
            calls.append(value)
        return real_loads(value, *args, **kwargs)

    monkeypatch.setattr(json, "loads", counting_loads)


def test_conversation_metadata_parsed_once_per_convert_upload(monkeypatch):
    parsed_calls, validated = [], []
    monkeypatch.setattr(upload_routes, "require_user_token", lambda user: None)
    db = _FakeDB()
    monkeypatch.setattr(upload_routes.api, "get_db", lambda: db)
    monkeypatch.setattr(upload_routes, "_is_conversation_member", lambda *a, **k: True)
    monkeypatch.setattr(
        upload_routes, "_require_server_permission", lambda *a, **k: True
    )
    monkeypatch.setattr(helpers, "_require_server_permission", lambda *a, **k: True)

    real_validate = upload_routes._validate_artifact_scope

    def recording_validate(*args, **kwargs):
        result = real_validate(*args, **kwargs)
        validated.append(result)
        return result

    monkeypatch.setattr(upload_routes, "_validate_artifact_scope", recording_validate)
    monkeypatch.setattr(
        upload_routes, "_get_manager", lambda: (_ for _ in ()).throw(_Stop())
    )
    _count_loads(monkeypatch, parsed_calls)

    with pytest.raises(_Stop):
        asyncio.run(
            upload_routes._convert_upload_impl(
                _body(),
                current_user=SimpleNamespace(user_id=USER, username="u"),
            )
        )

    # One derivation across the build stage and the scope-validation stage.
    assert parsed_calls == [RAW_METADATA]
    # Reuse does not change the validated scope.
    assert validated == [(CONV, CHANNEL, SERVER)]


def test_validator_parses_once_when_no_caller_reused_the_blob(monkeypatch):
    """Control: an uncached caller keeps exactly one parse and identical scope."""
    parsed_calls = []
    monkeypatch.setattr(helpers.api, "get_db", lambda: _FakeDB())
    _count_loads(monkeypatch, parsed_calls)

    result = helpers._validate_artifact_scope(
        CONV, None, None, cache=helpers._AuthCache()
    )

    assert parsed_calls == [RAW_METADATA]
    assert result == (CONV, CHANNEL, SERVER)
