"""A cross-owner bot-token rotation attempt must reach the encrypted audit sink.

``BotMixin.regenerate_bot_token`` rejected a caller who did not own the bot with
``PermissionDeniedError`` but emitted no audit row.  Rotating another user's bot
token is a credential-boundary failure, so the refusal must be traceable in
``auth_audit_log``.  This regression drives the manager directly and checks for
exactly one failed row carrying sanitized details.

Run with::

    pytest src/tests/auth/test_bot_token_regen_owner_denial_audit.py -q -n 0
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import PermissionDeniedError
from src.utils import encryption


def _bot_name(tag):
    return f"regenaudit_{tag}_{uuid.uuid4().hex[:8]}"


def _audit_rows(db, user_id):
    return [
        dict(row)
        for row in db.fetch_all(
            "SELECT * FROM auth_audit_log WHERE user_id = ?", (user_id,)
        )
    ]


def _register(auth_manager, pii_gen, tag):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(
            username=f"{tag}_{uuid.uuid4().hex[:8]}",
            email=pii_gen.email(),
            password="TestPass123!",
        )


def test_cross_owner_token_regen_emits_failed_audit_row(
    db, auth_manager, test_user, pii_gen
):
    bot = auth_manager.create_bot(test_user.id, _bot_name("victim"), "Victim Bot")
    attacker = _register(auth_manager, pii_gen, "regenattacker")
    original_hash = db.fetch_one(
        "SELECT token_hash FROM auth_bots WHERE id = ?", (bot.id,)
    )["token_hash"]

    before = {row["id"] for row in _audit_rows(db, attacker.id)}
    with pytest.raises(PermissionDeniedError):
        auth_manager.regenerate_bot_token(attacker.id, bot.id)

    new_rows = [
        row for row in _audit_rows(db, attacker.id) if row["id"] not in before
    ]
    denied = [
        row
        for row in new_rows
        if row["event_type"] == "bot_token_regenerated" and row["success"] == 0
    ]
    assert len(denied) == 1, (
        "a refused cross-owner token rotation must emit exactly one failed "
        f"audit row, got {new_rows!r}"
    )

    # The audit sink stays sanitized: no bearer token, no permission payload.
    serialised = repr(new_rows)
    assert bot.token not in serialised
    assert "permissions" not in serialised

    # The refusal fails closed: the victim's stored token hash is untouched.
    stored_hash = db.fetch_one(
        "SELECT token_hash FROM auth_bots WHERE id = ?", (bot.id,)
    )["token_hash"]
    assert stored_hash == original_hash


def test_owner_token_regen_still_emits_success_audit(db, auth_manager, test_user):
    """Control: the legitimate owner path keeps its existing success row."""
    bot = auth_manager.create_bot(test_user.id, _bot_name("owner"), "Owner Bot")
    before = {row["id"] for row in _audit_rows(db, test_user.id)}
    auth_manager.regenerate_bot_token(test_user.id, bot.id)
    new_rows = [
        row for row in _audit_rows(db, test_user.id) if row["id"] not in before
    ]
    assert any(
        row["event_type"] == "bot_token_regenerated" and row["success"] == 1
        for row in new_rows
    )
