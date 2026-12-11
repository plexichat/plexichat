"""Transcript download must re-check LIVE channel/membership access.

A transcript export is authorized when it is requested. That is a point-in-time
membership snapshot: without a download-time re-check, a member kicked from the
server or denied ``channels.view`` after requesting the export keeps downloading
the stored transcript for the rest of its TTL. These regressions assert that a
revoked member can no longer download, while a still-authorized owner can.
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

EXPORT_ID = "export_reauth_probe_1234567890"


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
def export_env(db, messaging_manager, server_manager, two_users, monkeypatch, tmp_path):
    owner, member = two_users
    server = server_manager.create_server(
        owner.id, f"xport-reauth-{id(server_manager)}"
    )
    channel = server_manager.create_channel(owner.id, server.id, "secret", "text")
    # Joining after the channel exists seeds the member as a participant of
    # the channel's conversation, independent of channels.view.
    server_manager.add_member(server.id, member.id)
    messaging_manager.send_message(owner.id, channel.conversation_id, "private")

    # get_export_file_path binds the resolved artifact's stem to the export
    # id, so the stored artifact must carry the service's own name shape.
    path = tmp_path / f"{EXPORT_ID}.json"
    path.write_text("[]", encoding="utf-8")
    record = {
        "export_id": EXPORT_ID,
        "user_id": str(member.id),
        "status": "ready",
        "message_count": 1,
        "file_path": str(path),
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
    # get_export_file_path confines artifacts to the service storage root.
    # Point that root at this fixture's tmpdir so the probe file is a genuine
    # stored artifact; this test pins download-time authorization, not the
    # separate path-traversal confinement of the artifact itself.
    monkeypatch.setattr(
        export_service.TranscriptExportService,
        "_storage_parent",
        staticmethod(lambda: tmp_path),
    )
    monkeypatch.setattr(api, "_servers", server_manager)
    monkeypatch.setattr(api, "_messaging", messaging_manager)
    monkeypatch.setattr(api, "get_db", lambda: _NoCloseDB(db))
    return {"owner": owner, "member": member, "channel": channel, "path": path}


async def _download(uid, name, conv_id):
    return await export_route.download_transcript_export(
        str(conv_id), EXPORT_ID, _token(uid, name)
    )


@pytest.mark.asyncio
async def test_still_authorized_owner_can_download(export_env):
    env = export_env
    response = await _download(env["member"].id, "m", env["channel"].conversation_id)
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_member_denied_view_after_request_cannot_download(export_env):
    env = export_env
    # Owner of the export still holds live access at this point (sanity).
    ok = await _download(env["member"].id, "m", env["channel"].conversation_id)
    assert ok.status_code == 200

    # Revoke live membership after the export was generated. The stored
    # record still names this member as its owner, so without the download
    # re-check the point-in-time grant would keep authorizing the artifact.
    server_manager = api.get_servers()
    server_manager.remove_member(env["member"].id, env["channel"].server_id)
    assert server_manager.get_channel(env["channel"].id, env["member"].id) is None

    with pytest.raises(HTTPException) as exc:
        await _download(env["member"].id, "m", env["channel"].conversation_id)
    assert exc.value.status_code in (403, 404)
