"""A disabled account must not keep a usable WebSocket gateway ticket.

``_verify_ws_ticket`` validates the ticket row and the *session* it was minted
for (revoked / expiry / ``deletion_status == 'frozen'``) but never reads the
owner's live ``auth_users.account_locked``. The admin status-toggle disable
(``POST /admin/users/{id}/toggle-status``) writes ``account_locked = 1``
directly to ``auth_users`` and deletes ``admin_sessions`` -- it does NOT revoke
the target's ``auth_sessions`` (unlike ``lock_user`` / force-logout). A gateway
ticket minted while the account was active therefore keeps authenticating on
every worker after the disable: the authoritative rows simply do not carry an
owner-state check.

This test drives the real ticket verifier through a second, independent DB
handle pointed at the same database (what a sibling worker sees), so a
process-local cache trick cannot satisfy it.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from src.core.database import Database
from src.utils import encryption

pytestmark = pytest.mark.auth


def test_locked_owner_ws_ticket_denied_from_sibling_worker(
    auth_manager, db, test_user
) -> None:
    manager = auth_manager._manager
    uid = int(test_user.id)

    # Mint a real session for the user, then two real single-use gateway
    # tickets: one proves pre-disable usability, the other is presented after
    # the disable (a fresh ticket, since redemption consumes a ticket).
    with patch.object(encryption, "verify_password", return_value=True):
        auth_manager.login(test_user.username, "TestPass123!")
    session = db.fetch_one(
        "SELECT id FROM auth_sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 1",
        (uid,),
    )
    assert session is not None
    ticket_before, _ = auth_manager.create_ws_ticket_for_session(uid, session["id"])
    ticket_after, _ = auth_manager.create_ws_ticket_for_session(uid, session["id"])

    # --- A sibling worker with its own DB handle on the same database. ---
    sibling_db = Database()
    original_db = manager._db
    try:
        manager._db = sibling_db

        # Non-vacuity: the ticket is genuinely usable from the sibling worker
        # BEFORE the disable, and the owner row is in the expected live state.
        before = auth_manager.verify_token(ticket_before)
        assert before.valid is True
        assert before.user_id == uid
        owner_before = sibling_db.fetch_one(
            "SELECT account_locked FROM auth_users WHERE id = ?", (uid,)
        )
        assert owner_before and not owner_before["account_locked"]

        # A second worker disables the account the way the admin status-toggle
        # does: account_locked = 1, sessions left intact. No ticket row changes.
        sibling_db.execute(
            "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (uid,)
        )

        try:
            after = auth_manager.verify_token(ticket_after)
        except Exception:
            # TokenInvalidError / TokenExpiredError are the verifier's
            # fail-closed denial shape.
            after = None
        assert after is None or after.valid is False, (
            "disabled owner's WS ticket still authenticated cross-worker: "
            "the verifier never checks the owner's account state"
        )
    finally:
        manager._db = original_db
