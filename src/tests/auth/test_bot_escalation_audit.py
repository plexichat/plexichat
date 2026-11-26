"""A denied bot permission escalation must reach the encrypted audit sink.

``AuditEventType.PERMISSIONS_CHANGED`` was emitted only on the success path of
``BotMixin.update_bot_permissions``. When a user tried to grant a bot a scope
they did not hold themselves (e.g. ``moderation.ban``), the manager raised
``PermissionDeniedError`` with no audit row at all, so the escalation attempt
was invisible in ``auth_audit_log``. The ``success`` column exists precisely
to record refused privileged actions (cf. ``LOGIN_FAILED``).

Run with::

    pytest src/tests/auth/test_bot_escalation_audit.py -q -n 0
"""

import uuid

import pytest

from src.core.auth.exceptions import PermissionDeniedError


def _bot_name(tag):
    return f"escalatebot_{tag}_{uuid.uuid4().hex[:8]}"


def _audit_rows(db, user_id):
    return [
        dict(row)
        for row in db.fetch_all(
            "SELECT * FROM auth_audit_log WHERE user_id = ?", (user_id,)
        )
    ]


def test_denied_escalation_emits_failed_audit_row(db, auth_manager, test_user):
    bot = auth_manager.create_bot(test_user.id, _bot_name("deny"), "Escalation Bot")
    before = {row["id"] for row in _audit_rows(db, test_user.id)}

    with pytest.raises(PermissionDeniedError):
        auth_manager.update_bot_permissions(
            test_user.id,
            bot.id,
            {"messages.send": True, "moderation.ban": True},
        )

    new_rows = [
        row for row in _audit_rows(db, test_user.id) if row["id"] not in before
    ]
    denied = [
        row
        for row in new_rows
        if row["event_type"] == "permissions_changed" and row["success"] == 0
    ]
    assert len(denied) == 1, (
        "a refused bot-permission escalation must emit exactly one failed "
        f"audit row, got {new_rows!r}"
    )

    # Audit metadata must stay sanitized: no requested permission name, no
    # delegated permission map and no bearer token may reach the sink.
    serialised = repr(new_rows)
    assert "moderation.ban" not in serialised
    assert "messages.send" not in serialised
    assert bot.token not in serialised

    # The denial must still fail closed: the bot's stored permissions are
    # unchanged by the refused escalation.
    stored = db.fetch_one(
        "SELECT permissions FROM auth_bots WHERE id = ?", (bot.id,)
    )["permissions"]
    assert "moderation.ban" not in stored


def test_successful_permission_update_still_emits_success_audit(
    db, auth_manager, test_user
):
    """Control: the success path keeps its existing success=True audit row."""
    bot = auth_manager.create_bot(test_user.id, _bot_name("ok"), "Control Bot")
    before = {row["id"] for row in _audit_rows(db, test_user.id)}
    auth_manager.update_bot_permissions(
        test_user.id, bot.id, {"messages.send": True}
    )
    new_rows = [
        row for row in _audit_rows(db, test_user.id) if row["id"] not in before
    ]
    assert any(
        row["event_type"] == "permissions_changed" and row["success"] == 1
        for row in new_rows
    ), "the success path must keep emitting a successful audit row"
