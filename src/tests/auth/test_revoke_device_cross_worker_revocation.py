"""Regression: revoking a device must publish a cross-worker revocation.

``revoke_device`` revokes every auth session created from a device and closes
this worker's sockets. With only the local close, an already-open gateway
socket on a sibling worker for one of those sessions stays authenticated after
the device is revoked. This pins the cross-worker revocation signal with the
exact revoked session ids.
"""

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]


def test_revoke_device_publishes_cross_worker_revocation(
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
        (did, uid, "fp-revoke-cross-worker", 0, now, now),
    )
    sx = mgr._create_session(uid, did, None, None)

    alerts = []
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_security_alert",
        lambda uid_, action, detail=None: alerts.append(
            (int(uid_), action, detail)
        ),
    )

    assert mgr.revoke_device(uid, did) is True
    row = mgr._db.fetch_one(
        "SELECT revoked FROM auth_sessions WHERE id = ?", (sx.id,)
    )
    assert row and row["revoked"], "revoke must revoke the device's sessions"
    assert any(
        u == uid
        and a == "session_revoked"
        and (d or {}).get("revoke") is True
        and int(sx.id) in [int(x) for x in (d or {}).get("session_ids", [])]
        for u, a, d in alerts
    ), "revoke_device must publish a cross-worker revocation for the revoked sessions"
