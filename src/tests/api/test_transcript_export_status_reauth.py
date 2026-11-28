"""REGRESSION: transcript export status needs a live per-channel view re-check.

``GET /channels/{channel_id}/messages/export/{export_id}`` returns message
metadata (``message_count``, ``file_url``) for a stored export. Its only
authorization used to be ownership of the stored record -- a point-in-time
snapshot captured when the export was requested. A member kicked from the
server or denied ``channels.view`` afterwards could keep reading that metadata
for the rest of the export TTL, exactly the gap the download route already
closes with ``_require_export_download_access``. Pin the same fail-closed
live gate on the status read while leaving still-authorized owners intact.

Run with: pytest -n 0 -q src/tests/api/test_transcript_export_status_reauth.py
"""

import time as _time

import pytest
from fastapi import HTTPException

import src.api as api
import src.api.routes.messages.export as export_route
import src.core.messaging.services.export as export_service
from src.api.middleware.authentication import TokenInfo
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit, pytest.mark.security]

EXPORT_ID = "export_status_reauth_probe_1234567890"


def _token(uid, name):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=name,
        account_type=AccountType.USER,
    )


class _NoCloseDB:
    """Delegate reads to the shared test db but make close() a no-op."""

    def __init__(self, db):
        self._db = db

    def fetch_one(self, sql, params=()):
        return self._db.fetch_one(sql, params)

    def fetch_all(self, sql, params=()):
        return self._db.fetch_all(sql, params)

    def execute(self, sql, params=()):
        return self._db.execute(sql, params)

    def close(self):
        pass


@pytest.fixture
def status_env(db, messaging_manager, server_manager, two_users, monkeypatch):
    owner, member = two_users
    server = server_manager.create_server(
        owner.id, f"xport-status-{id(server_manager)}"
    )
    channel = server_manager.create_channel(owner.id, server.id, "secret", "text")
    # Joining after the channel exists seeds the member as a participant of
    # the channel conversation, independent of channels.view.
    server_manager.add_member(server.id, member.id)
    messaging_manager.send_message(owner.id, channel.conversation_id, "private")

    record = {
        "export_id": EXPORT_ID,
        "user_id": str(member.id),
        "status": "ready",
        "message_count": 1,
        "file_path": "/tmp/transcript.json",
        "file_url": (
            f"/channels/{channel.conversation_id}/messages/export/{EXPORT_ID}/download"
        ),
        "expires_at": int(_time.time()) + 3600,
        "created_at": _time.time(),
        "mime_type": "application/json",
        "format": "json",
    }
    monkeypatch.setattr(
        export_service.TranscriptExportService, "_exports", {EXPORT_ID: record}
    )
    monkeypatch.setattr(export_service.TranscriptExportService, "_hydrated", True)
    monkeypatch.setattr(api, "_servers", server_manager)
    monkeypatch.setattr(api, "_messaging", messaging_manager)
    monkeypatch.setattr(api, "get_db", lambda: _NoCloseDB(db))
    return {"owner": owner, "member": member, "channel": channel}


async def _status(uid, name, conv_id):
    return await export_route.get_export_status(
        str(conv_id), EXPORT_ID, _token(uid, name)
    )


@pytest.mark.asyncio
async def test_live_owner_can_read_status(status_env):
    env = status_env
    resp = await _status(env["member"].id, "m", env["channel"].conversation_id)
    assert resp.message_count == 1
    assert EXPORT_ID in resp.file_url


@pytest.mark.asyncio
async def test_member_denied_view_after_request_cannot_read_status(status_env):
    env = status_env
    # Sanity: the owner of the export still has live access at this point.
    ok = await _status(env["member"].id, "m", env["channel"].conversation_id)
    assert ok.message_count == 1

    # Revoke channels.view after the export was generated. Record ownership is
    # only a snapshot; the status read must re-authorize against current access.
    server_manager = api.get_servers()
    server_manager.set_channel_override(
        user_id=env["owner"].id,
        channel_id=env["channel"].id,
        target_type="member",
        target_id=env["member"].id,
        deny={"channels.view": True},
    )
    assert server_manager.get_channel(env["channel"].id, env["member"].id) is None

    with pytest.raises(HTTPException) as exc:
        await _status(env["member"].id, "m", env["channel"].conversation_id)
    assert exc.value.status_code in (403, 404)


@pytest.mark.asyncio
async def test_unwired_servers_fail_closed(status_env, monkeypatch):
    env = status_env
    monkeypatch.setattr(api, "get_servers", lambda: None)
    with pytest.raises(HTTPException) as exc:
        await _status(env["member"].id, "m", env["channel"].conversation_id)
    assert exc.value.status_code in (403, 404)
