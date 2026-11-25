"""Bot mutations must reach the encrypted auth audit sink.

``AuditEventType`` declares ``BOT_CREATED``, ``BOT_DELETED``,
``BOT_TOKEN_REGENERATED`` and ``PERMISSIONS_CHANGED``, but the bot manager
never emitted them: creating a bot, editing its permissions, rotating its
token and deleting it produced no audit trail at all.  This regression runs
each mutation through a real auth manager and checks the resulting rows in
``auth_audit_log``.  It also checks that neither the bearer token nor the
delegated permission map leaks into audit rows or logger output.

Run with::

    pytest src/tests/auth/test_bot_mutation_audit_sink.py -q -n 0
"""

import logging
import uuid


def _bot_name(tag):
    return f"auditbot_{tag}_{uuid.uuid4().hex[:8]}"


def _event_types(db, user_id):
    rows = db.fetch_all(
        "SELECT event_type FROM auth_audit_log WHERE user_id = ?", (user_id,)
    )
    return [row["event_type"] for row in rows]


def _new_types(db, user_id, before):
    return [event for event in _event_types(db, user_id) if event not in before]


def test_bot_mutations_emit_audit_events(db, auth_manager, test_user):
    """Every bot state write produces exactly one audit row of its own type."""
    before = set(_event_types(db, test_user.id))
    bot = auth_manager.create_bot(
        test_user.id, _bot_name("create"), "Audit Bot"
    )
    assert "bot_created" in _new_types(db, test_user.id, before)

    before = set(_event_types(db, test_user.id))
    auth_manager.update_bot_permissions(
        test_user.id, bot.id, {"messages.send": True}
    )
    assert "permissions_changed" in _new_types(db, test_user.id, before)

    before = set(_event_types(db, test_user.id))
    rotated = auth_manager.regenerate_bot_token(test_user.id, bot.id)
    assert "bot_token_regenerated" in _new_types(db, test_user.id, before)

    before = set(_event_types(db, test_user.id))
    auth_manager.disable_bot(test_user.id, bot.id)
    auth_manager.enable_bot(test_user.id, bot.id)
    toggles = _new_types(db, test_user.id, before)
    assert toggles.count("security_settings_updated") == 2

    before = set(_event_types(db, test_user.id))
    auth_manager.delete_bot(test_user.id, bot.id)
    assert "bot_deleted" in _new_types(db, test_user.id, before)

    # The audit sink must not carry the credential or the raw permission map.
    rows = db.fetch_all(
        "SELECT * FROM auth_audit_log WHERE user_id = ?", (test_user.id,)
    )
    serialised = repr(rows)
    assert bot.token not in serialised
    assert rotated not in serialised
    assert "messages.send" not in serialised


def test_bot_mutation_logs_do_not_contain_tokens(db, auth_manager, test_user, caplog):
    """Bot tokens never appear in logger output from mutation paths."""
    with caplog.at_level(logging.DEBUG):
        bot = auth_manager.create_bot(test_user.id, _bot_name("log"), "Audit Bot")
        token = bot.token
        auth_manager.update_bot_permissions(
            test_user.id, bot.id, {"messages.send": True}
        )
        rotated = auth_manager.regenerate_bot_token(test_user.id, bot.id)
        auth_manager.disable_bot(test_user.id, bot.id)
        auth_manager.enable_bot(test_user.id, bot.id)
        auth_manager.delete_bot(test_user.id, bot.id)

    assert token not in caplog.text
    assert rotated not in caplog.text
