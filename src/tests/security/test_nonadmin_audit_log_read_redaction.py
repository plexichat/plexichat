"""Regression: non-admin audit-log reads must redact stored free text.

``GET /users/@me/audit-logs`` and ``GET /servers/{id}/audit-logs`` are regular
user-facing surfaces (permission-gated by ``server.view_audit_log``, not by an
admin host).  Both return the ``changes`` / ``reason`` columns of
``srv_audit_log`` verbatim.  Those columns are moderator-supplied free text and
are stored without scrubbing, so a credential pasted into a reason (or into a
change value) reaches any viewer with the audit permission.  Admin audit reads
already scrub the equivalent fields on read; these user-facing reads must do
the same.
"""

from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException

from src.core.auth.models import TokenInfo

UID = 111111111
SID = 424242
SECRET = "sk_live_51Hx9Q2eZvKYlo2CplaintextSECRET"

# Free text carrying a credential in two shapes: a JSON string (what the
# self audit route stores in ``changes``) and an inline ``token=`` line (what
# a moderator may paste into ``reason``).
STORED_CHANGES_JSON = '{"token": "%s", "name": "renamed"}' % SECRET
STORED_REASON = "ban issued; api_key=%s" % SECRET


class _FakeDB:
    def fetch_all(self, query, params=None):
        return [
            {
                "id": 9001,
                "server_id": SID,
                "user_id": UID,
                "action": "MEMBER_BAN",
                "target_type": "user",
                "target_id": 7,
                "changes": STORED_CHANGES_JSON,
                "reason": STORED_REASON,
                "created_at": 1700000000000,
            }
        ]


class _SelfServers:
    def get_servers(self, user_id):
        return [SimpleNamespace(id=SID)]

    def get_permissions_bulk(self, user_id, server_ids):
        return {sid: {"server.view_audit_log": True} for sid in server_ids}

    def get_permissions(self, user_id, server_id):
        return {"server.view_audit_log": True}


def _assert_redacted(changes, reason):
    blob = "%s %s" % (changes, reason)
    assert SECRET not in blob, "stored credential leaked to a non-admin audit read"
    assert "[REDACTED]" in blob


@pytest.mark.asyncio
async def test_self_audit_log_read_redacts_stored_free_text(monkeypatch):
    """GET /users/@me/audit-logs must not echo a pasted credential."""
    import src.api.routes.features.audit_logs as mod

    monkeypatch.setattr(mod.api, "get_servers", lambda: _SelfServers())
    monkeypatch.setattr(mod.api, "get_db", lambda: _FakeDB())

    result = await mod.get_user_audit_logs(
        limit=25,
        current_user=cast(TokenInfo, SimpleNamespace(user_id=UID)),
    )
    entry = result["entries"][0]
    _assert_redacted(entry["changes"], entry["reason"])


@pytest.mark.asyncio
async def test_server_audit_log_read_redacts_stored_free_text(monkeypatch):
    """GET /servers/{id}/audit-logs must not echo a pasted credential."""
    import src.api.routes.servers.audit_log as mod

    class _Entry:
        id = 9001
        server_id = SID
        user_id = UID
        action_type = SimpleNamespace(value="MEMBER_BAN")
        target_type = None
        target_id = None
        changes = {"api_key": SECRET, "name": "renamed"}
        reason = STORED_REASON
        created_at = 1700000000000

    class _ServerServers:
        def get_audit_log(self, user_id, server_id, limit=50):
            return [_Entry()]

        def get_roles(self, user_id, server_id):
            return []

        def get_channels(self, user_id, server_id):
            return []

    monkeypatch.setattr(mod.api, "get_servers", lambda: _ServerServers())
    monkeypatch.setattr(mod.api, "get_auth", lambda: None)

    result = await mod.get_audit_log(
        str(SID),
        limit=25,
        current_user=cast(TokenInfo, SimpleNamespace(user_id=UID)),
    )
    entry = result[0]
    assert isinstance(entry, object)
    _assert_redacted(entry.changes, entry.reason)


@pytest.mark.asyncio
async def test_self_audit_log_read_keeps_benign_text(monkeypatch):
    """Redaction must not blanket-erase ordinary audit metadata."""
    import src.api.routes.features.audit_logs as mod

    class _BenignDB(_FakeDB):
        def fetch_all(self, query, params=None):
            rows = super().fetch_all(query, params)
            rows[0]["changes"] = '{"name": "renamed", "count": 3}'
            rows[0]["reason"] = "spam cleanup"
            return rows

    monkeypatch.setattr(mod.api, "get_servers", lambda: _SelfServers())
    monkeypatch.setattr(mod.api, "get_db", lambda: _BenignDB())

    result = await mod.get_user_audit_logs(
        limit=25,
        current_user=cast(TokenInfo, SimpleNamespace(user_id=UID)),
    )
    entry = result["entries"][0]
    assert "renamed" in entry["changes"]
    assert entry["reason"] == "spam cleanup"
