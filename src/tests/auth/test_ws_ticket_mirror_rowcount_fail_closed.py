"""Regression: the LifecycleMixin mirror of the gateway-ticket verifier must
fail closed when the single-use consume UPDATE's affected-row count is unknown.

The active TicketMixin verifier denies a DB-API ``None``/``-1`` rowcount, but
the historical LifecycleMixin mirror used ``getattr(cursor, "rowcount", 0) == 0``.
On a driver that cannot report affected rows, two concurrent exchanges of one
captured ticket both passed that gate, so a single ticket could open two
authenticated gateway connections through the mirror. The mirror is reachable
directly (and after any MRO reorder), so it must carry the same claim check.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.auth.tokens import parse_token

pytestmark = [pytest.mark.security, pytest.mark.unit]

IP = "203.0.113.10"
UA = "regression-browser/1.0"


def _mint_ticket(auth_manager, test_user):
    result = auth_manager.login(
        test_user.username, "TestPass123!", ip_address=IP, user_agent=UA
    )
    ticket, _ = auth_manager.create_ws_ticket_for_session(
        result.user.id, result.session.id
    )
    return parse_token(ticket)


def _verify_mirror(auth_manager, parsed):
    return LifecycleMixin._verify_ws_ticket(
        auth_manager._manager, parsed, IP, user_agent=UA
    )


def _patched_execute(db, reported_rowcount):
    original = db.execute

    def execute(*args, **kwargs):
        sql = args[0] if args else kwargs.get("query", "")
        if "auth_ws_tickets" in str(sql) and "used = 1" in str(sql):
            return SimpleNamespace(rowcount=reported_rowcount)
        return original(*args, **kwargs)

    return execute


@pytest.mark.parametrize("unknown_rowcount", [None, -1])
def test_mirror_unknown_consume_rowcount_fails_closed(
    auth_manager, test_user, unknown_rowcount
):
    parsed = _mint_ticket(auth_manager, test_user)
    db = auth_manager._manager._db

    with patch.object(db, "execute", _patched_execute(db, unknown_rowcount)):
        with pytest.raises(TokenInvalidError, match="already used"):
            _verify_mirror(auth_manager, parsed)

    # A denied claim must not burn the ticket for the legitimate holder.
    info = _verify_mirror(auth_manager, parsed)
    assert info.valid is True
    assert info.session_id is not None


def test_mirror_successful_consume_rowcount_still_accepted(auth_manager, test_user):
    parsed = _mint_ticket(auth_manager, test_user)
    db = auth_manager._manager._db

    with patch.object(db, "execute", _patched_execute(db, 1)):
        info = _verify_mirror(auth_manager, parsed)
    assert info.valid is True
