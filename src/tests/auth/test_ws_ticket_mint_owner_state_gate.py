"""WS ticket minting must not mint fresh credentials for a dead owner.

``create_ws_ticket_for_session`` mints a brand-new single-use bearer secret.
``_verify_ws_ticket`` already gates the credential on the owner's LIVE
account state (``account_locked = 1`` or a non-active ``deletion_status``
denies redemption on every worker), because an admin lock/suspend and a
deletion schedule write that state into ``auth_users`` without touching
``auth_ws_tickets`` or ``auth_sessions``. The mint itself was not gated: a
locked or being-deleted owner could be handed a fresh ticket that revives
the moment a lockout lapses or a deletion is cancelled. Mirror the
verifier's owner-state gate at mint time in both the effective
``TicketMixin`` copy and the ``LifecycleMixin`` mirror, as the bot/API-token
mint gates do for their credentials.

The rejection keeps the verifier's ``TokenInvalidError`` contract
(``"Ticket owner disabled"``) so the route surfaces it as an authorization
refusal rather than a server fault.
"""

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.database import invalidate_pattern

pytestmark = [pytest.mark.security, pytest.mark.auth]


@pytest.fixture(autouse=True)
def _clear_verify_cache():
    invalidate_pattern("token_verify:*")
    yield
    invalidate_pattern("token_verify:*")


def _login(auth_manager, test_user):
    return auth_manager.login(test_user.username, "TestPass123!")


def _ticket_count(db, user_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS cnt FROM auth_ws_tickets WHERE user_id = ?", (user_id,)
    )
    return int(row["cnt"])


def _disable(db, user_id, sql):
    db.execute(sql, (user_id,))


def test_mint_rejects_locked_owner(auth_manager, test_user, db):
    result = _login(auth_manager, test_user)
    _disable(
        db, result.user.id, "UPDATE auth_users SET account_locked = 1 WHERE id = ?"
    )
    before = _ticket_count(db, result.user.id)

    with pytest.raises(TokenInvalidError, match="Ticket owner disabled"):
        auth_manager.create_ws_ticket_for_session(result.user.id, result.session.id)

    assert _ticket_count(db, result.user.id) == before


def test_mint_rejects_frozen_owner(auth_manager, test_user, db):
    result = _login(auth_manager, test_user)
    _disable(
        db,
        result.user.id,
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
    )
    before = _ticket_count(db, result.user.id)

    with pytest.raises(TokenInvalidError, match="Ticket owner disabled"):
        auth_manager.create_ws_ticket_for_session(result.user.id, result.session.id)

    assert _ticket_count(db, result.user.id) == before


def test_mint_rejects_unknown_deletion_state_owner(auth_manager, test_user, db):
    result = _login(auth_manager, test_user)
    _disable(
        db,
        result.user.id,
        "UPDATE auth_users SET deletion_status = 'pending' WHERE id = ?",
    )
    before = _ticket_count(db, result.user.id)

    with pytest.raises(TokenInvalidError, match="Ticket owner disabled"):
        auth_manager.create_ws_ticket_for_session(result.user.id, result.session.id)

    assert _ticket_count(db, result.user.id) == before


def test_mint_rejects_missing_owner(auth_manager, db):
    with pytest.raises(TokenInvalidError, match="Ticket owner disabled"):
        auth_manager.create_ws_ticket_for_session(999999999, 999999999)


def test_mint_still_mints_for_active_owner(auth_manager, test_user, db):
    """Non-vacuity: a live owner's ticket mint and redemption are unaffected."""
    result = _login(auth_manager, test_user)

    ticket, expires_in = auth_manager.create_ws_ticket_for_session(
        result.user.id, result.session.id
    )

    assert ticket.startswith("wst.")
    assert expires_in == 60
    info = auth_manager.verify_token(ticket)
    assert info.valid is True
    assert info.user_id == result.user.id
    assert info.session_id == result.session.id


def test_lifecycle_mirror_mint_rejects_locked_owner(auth_manager, test_user, db):
    """The LifecycleMixin mirror must apply the same mint-time gate.

    Called unbound so the MRO-first TicketMixin copy cannot mask the mirror.
    """
    result = _login(auth_manager, test_user)
    _disable(
        db, result.user.id, "UPDATE auth_users SET account_locked = 1 WHERE id = ?"
    )
    before = _ticket_count(db, result.user.id)

    with pytest.raises(TokenInvalidError, match="Ticket owner disabled"):
        LifecycleMixin.create_ws_ticket_for_session(
            auth_manager._manager, result.user.id, result.session.id
        )

    assert _ticket_count(db, result.user.id) == before


def test_lifecycle_mirror_mint_accepts_active_owner(auth_manager, test_user, db):
    result = _login(auth_manager, test_user)

    ticket, _ = LifecycleMixin.create_ws_ticket_for_session(
        auth_manager._manager, result.user.id, result.session.id
    )

    assert ticket.startswith("wst.")
    assert _ticket_count(db, result.user.id) == 1
