"""Regression: a gateway ticket must not launder a session past its absolute cap.

The live session verifier, ``refresh_session`` and ``rotate_session_id`` all
apply the absolute lifetime ceiling derived from ``created_at``. Both
``_verify_ws_ticket`` mirrors only checked the rolling ``expires_at``, so a
single-use ticket minted just before the ceiling could still be exchanged
after it: the underlying bearer would be denied, but the derived credential
authenticated a gateway socket. These tests age only ``created_at`` while a
fresh idle window remains, so the ONLY gate that can deny the ticket is the
absolute ceiling. The LifecycleMixin mirror is called unbound so the check
cannot be masked by MRO dispatch.
"""

import time

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.auth.tokens import parse_token
from src.core.database import invalidate_pattern

pytestmark = [pytest.mark.security, pytest.mark.unit]

_HOUR_MS = 3600 * 1000
_CAP_HOURS = 720
IP = "203.0.113.10"
UA = "sec209-browser/1.0"


@pytest.fixture(autouse=True)
def _clear_verify_cache():
    invalidate_pattern("token_verify:*")
    yield
    invalidate_pattern("token_verify:*")


@pytest.fixture
def capped_auth(auth_manager, monkeypatch):
    """AuthManager with an absolute-lifetime ceiling installed on its config."""
    manager = auth_manager._manager
    cfg = dict(manager._config)
    cfg["sessions"] = dict(cfg.get("sessions", {}))
    cfg["sessions"]["absolute_timeout_hours"] = _CAP_HOURS
    monkeypatch.setattr(manager, "_config", cfg)
    return auth_manager


def _mint(auth_manager, test_user):
    result = auth_manager.login(
        test_user.username, "TestPass123!", ip_address=IP, user_agent=UA
    )
    ticket, _ = auth_manager.create_ws_ticket_for_session(
        result.user.id, result.session.id
    )
    return result, ticket, parse_token(ticket)


def _age_created_at_only(db, session_id):
    """Keep the idle window fresh; only the absolute age crosses the ceiling."""
    now = int(time.time() * 1000)
    db.execute(
        "UPDATE auth_sessions SET created_at = ?, expires_at = ?, last_activity = ? "
        "WHERE id = ?",
        (now - (_CAP_HOURS + 8) * _HOUR_MS, now + 24 * _HOUR_MS, now, session_id),
    )


def _verify(auth_manager, mirror, ticket, parsed):
    if mirror == "active":
        # verify_token dispatches (via MRO) to TicketMixin._verify_ws_ticket.
        return auth_manager.verify_token(ticket)
    return LifecycleMixin._verify_ws_ticket(
        auth_manager._manager, parsed, IP, user_agent=UA
    )


@pytest.mark.parametrize("mirror", ["active", "lifecycle"])
def test_ticket_from_session_past_cap_is_rejected(capped_auth, test_user, db, mirror):
    result, ticket, parsed = _mint(capped_auth, test_user)
    _age_created_at_only(db, result.session.id)

    with pytest.raises(TokenInvalidError, match="lifetime"):
        _verify(capped_auth, mirror, ticket, parsed)


@pytest.mark.parametrize("mirror", ["active", "lifecycle"])
def test_cap_rejection_does_not_burn_ticket(capped_auth, test_user, db, mirror):
    result, ticket, parsed = _mint(capped_auth, test_user)
    sid = result.session.id
    _age_created_at_only(db, sid)

    with pytest.raises(TokenInvalidError, match="lifetime"):
        _verify(capped_auth, mirror, ticket, parsed)

    # Rejection must precede single-use consumption: once the parent session
    # is back under the ceiling, the SAME ticket is still exchangeable.
    db.execute(
        "UPDATE auth_sessions SET created_at = ? WHERE id = ?",
        (int(time.time() * 1000), sid),
    )
    info = _verify(capped_auth, mirror, ticket, parsed)
    assert info.valid is True
    assert info.session_id == sid


@pytest.mark.parametrize("mirror", ["active", "lifecycle"])
def test_fresh_session_ticket_still_verifies_under_cap(capped_auth, test_user, mirror):
    """Non-vacuity: the cap does not deny a ticket from a live session."""
    result, ticket, parsed = _mint(capped_auth, test_user)
    info = _verify(capped_auth, mirror, ticket, parsed)
    assert info.valid is True
    assert info.session_id == result.session.id


def test_disabled_cap_preserves_stale_ticket(auth_manager, monkeypatch, test_user, db):
    """absolute_timeout_hours <= 0 keeps the documented rolling-only opt-out."""
    manager = auth_manager._manager
    cfg = dict(manager._config)
    cfg["sessions"] = dict(cfg.get("sessions", {}))
    cfg["sessions"]["absolute_timeout_hours"] = 0
    monkeypatch.setattr(manager, "_config", cfg)

    result, ticket, parsed = _mint(auth_manager, test_user)
    _age_created_at_only(db, result.session.id)

    assert auth_manager.verify_token(ticket).valid is True
    # A ticket is single-use: mint a second one for the mirror on the same
    # stale parent session so both verifier mirrors are exercised.
    mirror_ticket, _ = auth_manager.create_ws_ticket_for_session(
        result.user.id, result.session.id
    )
    info = LifecycleMixin._verify_ws_ticket(
        manager, parse_token(mirror_ticket), IP, user_agent=UA
    )
    assert info.valid is True
