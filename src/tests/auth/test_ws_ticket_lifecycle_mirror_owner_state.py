"""Regression: the LifecycleMixin mirror of the gateway-ticket verifier must
gate the ticket on the owner's LIVE account state, not just the session row.

``TicketMixin._verify_ws_ticket`` (MRO-first) rejects a minted ticket when its
owner is disabled (``account_locked = 1`` via the admin status toggle, which
does NOT revoke the auth session) or is in a non-active deletion state. The
historical ``LifecycleMixin`` mirror only checked ``revoked`` / ``frozen`` /
expiry, so a disabled or deleting owner could still exchange a ticket through
the mirror (reachable by a future MRO reorder or a direct unbound caller).
These tests call the mirror directly so the check cannot be masked by the
active mixin, and assert the rejection happens before single-use consumption.
"""

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.auth.tokens import parse_token
from src.core.database import invalidate_pattern

pytestmark = [pytest.mark.security, pytest.mark.unit]

IP = "203.0.113.10"
UA = "regression-browser/1.0"


@pytest.fixture(autouse=True)
def _clear_verify_cache():
    invalidate_pattern("token_verify:*")
    yield
    invalidate_pattern("token_verify:*")


def _mint_ticket(auth_manager, test_user):
    result = auth_manager.login(
        test_user.username, "TestPass123!", ip_address=IP, user_agent=UA
    )
    ticket, _ = auth_manager.create_ws_ticket_for_session(
        result.user.id, result.session.id
    )
    return result, parse_token(ticket)


def _verify_mirror(auth_manager, parsed):
    # Direct unbound call picks LifecycleMixin's copy regardless of MRO, so the
    # test is non-vacuous: it fails while that mirror ignores owner state.
    return LifecycleMixin._verify_ws_ticket(
        auth_manager._manager, parsed, IP, user_agent=UA
    )


@pytest.mark.parametrize(
    "deny_sql",
    [
        "UPDATE auth_users SET account_locked = 1 WHERE id = ?",
        "UPDATE auth_users SET deletion_status = 'pending' WHERE id = ?",
    ],
)
def test_mirror_rejects_disabled_or_deleting_owner(
    auth_manager, test_user, db, deny_sql
):
    result, parsed = _mint_ticket(auth_manager, test_user)
    db.execute(deny_sql, (result.user.id,))

    with pytest.raises(TokenInvalidError, match="owner disabled"):
        _verify_mirror(auth_manager, parsed)

    # Rejection must precede single-use consumption: once the owner is live
    # again, the very same ticket can still be exchanged by its holder.
    db.execute(
        "UPDATE auth_users SET account_locked = 0, deletion_status = 'active' "
        "WHERE id = ?",
        (result.user.id,),
    )
    info = _verify_mirror(auth_manager, parsed)
    assert info.valid is True
    assert info.session_id == result.session.id


def test_mirror_accepts_live_owner(auth_manager, test_user):
    result, parsed = _mint_ticket(auth_manager, test_user)
    info = _verify_mirror(auth_manager, parsed)
    assert info.valid is True
    assert info.session_id == result.session.id
