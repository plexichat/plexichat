"""Regression: a warm session cannot escape its absolute lifetime ceiling.

``expires_at`` is a rolling idle window: both verification and refresh push it
forward. A bearer used often enough therefore never expires -- a session
lifecycle gap independent of cookie flags. These tests age only ``created_at``
while keeping the idle window fresh, so the ONLY thing that can deny the
credential is the absolute ceiling.
"""

import time
from unittest.mock import patch

import pytest
import utils.config as config

from src.core.auth.exceptions import TokenExpiredError
from src.core.auth.session_lifetime import absolute_session_expired
from src.core.database import invalidate_pattern

_HOUR_MS = 3600 * 1000
_CAP_HOURS = 720


@pytest.fixture
def capped_auth(db):
    """AuthManager with a patched absolute-lifetime ceiling and a real db."""
    old = config.get("authentication", {})
    new = dict(old)
    new["sessions"] = dict(old.get("sessions", {}))
    new["sessions"]["absolute_timeout_hours"] = _CAP_HOURS
    config.set("authentication", new)
    from src.core.auth.manager import AuthManager

    try:
        yield AuthManager(db)
    finally:
        config.set("authentication", old)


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


def test_verification_denies_warm_session_past_absolute_lifetime(db, capped_auth):
    _user, login = _login(capped_auth, "abs_lifetime_verify")
    _age_created_at_only(db, login.session.id, _CAP_HOURS + 8)
    invalidate_pattern("token_verify:*")
    with pytest.raises(TokenExpiredError):
        capped_auth.verify_token(login.token)


def test_refresh_cannot_mint_new_credential_past_absolute_lifetime(db, capped_auth):
    _user, login = _login(capped_auth, "abs_lifetime_refresh")
    _age_created_at_only(db, login.session.id, _CAP_HOURS + 8)
    assert capped_auth.refresh_session(login.token) is None


def test_fresh_session_still_verifies_under_cap(db, capped_auth):
    """Non-vacuity: a newly minted session is not denied by the cap."""
    _user, login = _login(capped_auth, "abs_lifetime_fresh")
    invalidate_pattern("token_verify:*")
    assert capped_auth.verify_token(login.token).valid is True


def test_absolute_session_expired_boundary_and_disabled():
    now = 1_700_000_000_000
    created = now - _CAP_HOURS * _HOUR_MS
    assert absolute_session_expired(created, _CAP_HOURS, now) is True
    assert absolute_session_expired(created + 1, _CAP_HOURS, now) is False
    assert absolute_session_expired(created, None, now) is False
    assert absolute_session_expired(created, 0, now) is False
    assert absolute_session_expired(None, _CAP_HOURS, now) is False
