"""Session-revocation paths must publish a cross-worker revocation.

Closing a gateway socket is worker-local: the dispatcher only knows the
connections in its own process. A session revoked on one worker therefore has
to be announced to every sibling worker, otherwise an already-open socket for
that session stays authenticated server-side on the other workers.

These tests drive the real revocation helpers and assert the payload that
would be published to sibling workers.
"""

from types import SimpleNamespace

import pytest

import src.core.auth.managers.twofactor as twofactor
from src.core.auth.managers.twofactor import TwoFactorMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]


def test_logout_publishes_cross_worker_revocation(auth_manager, test_user, monkeypatch):
    from src.core.auth._lazy import _get_auth_manager
    import src.core.events.gateway_emit as gateway_emit

    captured = []
    monkeypatch.setattr(
        gateway_emit,
        "emit_security_alert",
        lambda uid, action, detail=None: captured.append((uid, action, detail)),
    )

    mgr = _get_auth_manager().get_instance()
    uid = int(test_user.id)
    session = mgr._create_session(uid, None, None, None)

    assert mgr.logout(session.token) is True

    assert captured == [
        (uid, "session_revoked", {"revoke": True, "session_ids": [session.id]})
    ]


def test_max_session_eviction_publishes_cross_worker_revocation(
    auth_manager, test_user, monkeypatch
):
    from src.core.auth._lazy import _get_auth_manager
    import src.core.events.gateway_emit as gateway_emit

    captured = []
    monkeypatch.setattr(
        gateway_emit,
        "emit_security_alert",
        lambda uid, action, detail=None: captured.append((uid, action, detail)),
    )
    mgr = _get_auth_manager().get_instance()
    uid = int(test_user.id)
    monkeypatch.setattr(
        mgr,
        "_config",
        {
            **mgr._config,
            "sessions": {**mgr._config.get("sessions", {}), "max_per_user": 1},
        },
    )

    first = mgr._create_session(uid, None, None, None)
    captured.clear()
    mgr._create_session(uid, None, None, None)

    assert captured == [
        (uid, "session_revoked", {"revoke": True, "session_ids": [first.id]})
    ]


def test_2fa_challenge_replay_publishes_user_wide_revocation(monkeypatch):
    captured = []
    monkeypatch.setattr(twofactor, "invalidate_pattern", lambda *a, **k: None)
    monkeypatch.setattr(
        twofactor, "close_user_gateway_connections", lambda *a, **k: None
    )
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_security_alert",
        lambda uid, action, detail=None: captured.append((uid, action, detail)),
    )

    obj = object.__new__(TwoFactorMixin)
    obj._db = SimpleNamespace(execute=lambda sql, params: None)
    obj._log_audit = lambda *a, **k: None

    obj._revoke_sessions_on_challenge_replay(42)

    # Every session of the account was revoked, so the event carries no
    # session ids: the documented form for "close all of the user's sockets".
    assert captured == [(42, "session_revoked", {"revoke": True})]
