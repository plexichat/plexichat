"""Regression: admin password rotation must close the linked account's gateway sockets.

``_sync_password_to_auth_users`` revokes every ``auth_sessions`` row of the
admin's linked main-app account (and its OAuth grants/codes/email tokens) and
clears the verify cache, but the gateway authenticates only at IDENTIFY/RESUME.
An already-open socket on this worker -- and on every sibling worker -- stays
authenticated and usable after the rotation unless it is closed server-side.
This pins both the local close and the cross-worker revocation signal.
"""

import pytest

from src.core.admin.auth import helpers

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    rowcount = 1


class _FakeDB:
    def __init__(self, auth_user_id=7):
        self.auth_user_id = auth_user_id
        self.executed = []

    def fetch_one(self, sql, params):
        if "FROM auth_users WHERE username" in sql:
            return {"id": self.auth_user_id}
        return None

    def execute(self, sql, params):
        self.executed.append((" ".join(sql.split()), tuple(params)))
        return _Cursor()


def test_admin_password_sync_closes_gateway_sockets(monkeypatch):
    closes = []
    alerts = []
    monkeypatch.setattr(
        "src.core.auth.gateway_revocation.close_user_gateway_connections",
        lambda uid, reason="": closes.append((int(uid), reason)),
    )
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_security_alert",
        lambda uid, action, detail=None: alerts.append((int(uid), action, detail)),
    )
    monkeypatch.setattr("src.core.database.invalidate_pattern", lambda _p: None)

    helpers._sync_password_to_auth_users(_FakeDB(), "admin", "newhash")

    assert any(uid == 7 for uid, _reason in closes), (
        "admin password rotation must close the revoked account's live "
        "gateway sockets server-side"
    )
    assert any(
        uid == 7
        and action == "password_change"
        and (detail or {}).get("revoke") is True
        for uid, action, detail in alerts
    ), "admin password rotation must publish a cross-worker revocation"
