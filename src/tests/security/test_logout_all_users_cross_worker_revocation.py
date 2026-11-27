"""Site-wide admin session purge must publish cross-worker revocations.

``logout_all_users`` revokes every ``auth_sessions`` row, but the DB write and
the gateway close on the handling worker are worker-local. The gateway
authenticates only at IDENTIFY/RESUME, so an already-open socket on a sibling
worker stays authenticated and usable after the global purge. Mirror the
per-user revocation paths: publish one ``session_revoked`` alert per affected
user, bound to that user's exact revoked session ids, so every worker closes
only the sockets whose sessions were actually revoked.
"""

import time
import uuid

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _make_live_session(db, user_id, tag):
    sid = int(uuid.uuid4().hex[:15], 16) or (user_id + 900_000)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_sessions "
        "(id, user_id, token_hash, created_at, expires_at, last_activity, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, 0)",
        (sid, user_id, tag, now, now + 3_600_000, now),
    )
    return sid


def test_logout_all_users_publishes_cross_worker_revocation(
    db, auth_manager, monkeypatch
):
    alerts = []

    def _capture(user_id, action, detail=None):
        alerts.append((user_id, action, detail or {}))

    monkeypatch.setattr("src.core.events.gateway_emit.emit_security_alert", _capture)

    user1 = auth_manager.register(
        username="site_purge_u1",
        email="site_purge_u1@example.com",
        password="TestPass123!",
    )
    user2 = auth_manager.register(
        username="site_purge_u2",
        email="site_purge_u2@example.com",
        password="TestPass123!",
    )
    u1, u2 = int(user1.id), int(user2.id)
    s1 = _make_live_session(db, u1, "site-purge-u1-s1")
    s2 = _make_live_session(db, u1, "site-purge-u1-s2")
    s3 = _make_live_session(db, u2, "site-purge-u2-s1")

    assert auth_manager.logout_all_users() == 1

    revs = [a for a in alerts if a[1] == "session_revoked"]
    assert revs, (
        "site-wide purge published no cross-worker session_revoked alert; "
        "sibling-worker gateway sockets stay authenticated after the purge"
    )
    by_user = {}
    for uid, _action, detail in revs:
        assert uid in (u1, u2), f"unexpected alert subject {uid}"
        assert detail["revoke"] is True, "alert must carry the revoke marker"
        assert isinstance(detail["session_ids"], list)
        by_user.setdefault(uid, []).extend(detail["session_ids"])
    assert {s1, s2}.issubset(set(by_user.get(u1, []))), (
        "alert must target the exact revoked session ids of the first user"
    )
    assert s3 in by_user.get(u2, []), (
        "a second affected user must get its own cross-worker revocation"
    )
