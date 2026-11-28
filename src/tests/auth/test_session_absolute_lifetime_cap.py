"""Regression: a warm session cannot escape its absolute lifetime ceiling.

The rolling idle window (``expires_at``) is extended by both verification and
refresh. Without a ceiling measured from ``created_at``, a bearer that is used
often enough stays valid forever -- a session/cookie lifecycle gap independent
of cookie flags. These tests age only ``created_at`` while keeping the idle
window fresh, so the ONLY thing that can deny the credential is the cap.
"""

import time
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import TokenExpiredError
from src.core.auth.session_lifetime import absolute_session_expired
from src.core.database import invalidate_pattern

_HOUR_MS = 3600 * 1000
_CAP_HOURS = 720


def _login(auth, name):
    from src.utils import encryption

    with patch.object(encryption, "verify_password", return_value=True):
        user = auth.register(
            username=name, email=f"{name}@example.com", password="TestPass123!"
        )
        return user, auth.login(name, "TestPass123!")


def _age_created_at_only(db, session_id, age_hours):
    """Keep the idle window fresh; only the absolute age crosses the cap."""
    now = int(time.time() * 1000)
    db.execute(
        "UPDATE auth_sessions SET created_at = ?, expires_at = ?, last_activity = ? "
        "WHERE id = ?",
        (now - age_hours * _HOUR_MS, now + 24 * _HOUR_MS, now, session_id),
    )


def _set_cap(auth_manager):
    cfg = auth_manager._config.setdefault("sessions", {})
    old = cfg.get("absolute_timeout_hours")
    cfg["absolute_timeout_hours"] = _CAP_HOURS
    return cfg, old


def _restore_cap(cfg, old):
    if old is None:
        cfg.pop("absolute_timeout_hours", None)
    else:
        cfg["absolute_timeout_hours"] = old


def test_verification_denies_warm_session_past_absolute_lifetime(db, auth_manager):
    _user, login = _login(auth_manager, "abs_lifetime_verify")
    _age_created_at_only(db, login.session.id, _CAP_HOURS + 8)
    cfg, old = _set_cap(auth_manager)
    invalidate_pattern("token_verify:*")
    try:
        with pytest.raises(TokenExpiredError):
            auth_manager.verify_token(login.token)
    finally:
        _restore_cap(cfg, old)


def test_refresh_cannot_mint_new_credential_past_absolute_lifetime(db, auth_manager):
    _user, login = _login(auth_manager, "abs_lifetime_refresh")
    _age_created_at_only(db, login.session.id, _CAP_HOURS + 8)
    cfg, old = _set_cap(auth_manager)
    try:
        assert auth_manager.refresh_session(login.token) is None
    finally:
        _restore_cap(cfg, old)


def test_fresh_session_still_verifies_under_cap(db, auth_manager):
    """Non-vacuity: a newly minted session is not denied by the cap."""
    _user, login = _login(auth_manager, "abs_lifetime_fresh")
    cfg, old = _set_cap(auth_manager)
    invalidate_pattern("token_verify:*")
    try:
        assert auth_manager.verify_token(login.token).valid is True
    finally:
        _restore_cap(cfg, old)


def test_absolute_session_expired_boundary_and_disabled():
    now = 1_700_000_000_000
    created = now - _CAP_HOURS * _HOUR_MS
    assert absolute_session_expired(created, _CAP_HOURS, now) is True
    assert absolute_session_expired(created + 1, _CAP_HOURS, now) is False
    assert absolute_session_expired(created, None, now) is False
    assert absolute_session_expired(created, 0, now) is False
    assert absolute_session_expired(None, _CAP_HOURS, now) is False
