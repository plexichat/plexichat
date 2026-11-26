"""Regression: removing a trusted device must publish a cross-worker revocation.

``untrust_device`` revokes every 2FA-skip auth session minted from a trusted
device (fingerprint) and closes this worker's sockets. With only the local
close, an already-open gateway socket on a sibling worker for one of those
sessions stays authenticated after the trust is removed. This pins the
cross-worker revocation signal with the exact revoked session ids.
"""

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]


def test_untrust_device_publishes_cross_worker_revocation(
    auth_manager, test_user, monkeypatch
):
    from src.core.auth._lazy import _get_auth_manager

    mgr = _get_auth_manager().get_instance()
    uid = int(test_user.id)
    did = mgr._generate_id()
    now = mgr._get_timestamp()
    mgr._db.execute(
        "INSERT INTO auth_devices "
        "(id, user_id, fingerprint, trusted, first_seen_at, last_seen_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (did, uid, "fp-cross-worker", 1, now, now),
    )
    sx = mgr._create_session(uid, did, None, None)

    alerts = []
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_security_alert",
        lambda uid_, action, detail=None: alerts.append(
            (int(uid_), action, detail)
        ),
    )

    assert mgr.untrust_device(uid, "fp-cross-worker") is True
    row = mgr._db.fetch_one(
        "SELECT revoked FROM auth_sessions WHERE id = ?", (sx.id,)
    )
    assert row and row["revoked"], "untrust must revoke the device's sessions"
    assert any(
        u == uid
        and a == "session_revoked"
        and (d or {}).get("revoke") is True
        and int(sx.id) in [int(x) for x in (d or {}).get("session_ids", [])]
        for u, a, d in alerts
    ), "untrust_device must publish a cross-worker revocation for the revoked sessions"
