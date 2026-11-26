"""A failed application-bot link must not leave an orphan bot credential.

``create_bot_for_application`` calls ``auth.create_bot`` -- which commits the
``auth_users`` / ``auth_bots`` credential rows carrying a long-lived token hash
and the granted permission map -- and then writes ``app_applications.bot_id``
as a separate autocommit statement (SQLite runs with isolation_level=None).
When that second write fails (a DB error, or a guarded-write miss), the caller
is told creation failed, yet a live bot credential remains with NO application
link: its token was never returned, it consumes the owner's bot quota, and it
will not be retired when the application is deleted. Both writes must land in
ONE transaction so a failed link rolls the credential back.
"""

import sqlite3
import uuid
import pytest
from unittest.mock import patch

pytestmark = [pytest.mark.security, pytest.mark.applications]


def _fresh_owner(auth_manager):
    from src.utils import encryption

    name = f"atomicbot_{uuid.uuid4().hex[:10]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(name, f"{name}@example.com", "TestPass123!")


def test_bot_create_app_link_commits_when_both_writes_succeed(
    app_manager, auth_manager
):
    owner = _fresh_owner(auth_manager)
    app = app_manager.create_application(owner.id, "Atomic Link App")
    app_manager._auth = auth_manager

    result = app_manager.create_bot_for_application(owner.id, app.id)
    db = app_manager._db

    assert result["bot_id"] is not None
    assert (
        db.fetch_one("SELECT 1 FROM auth_bots WHERE id = ?", (result["bot_id"],))
        is not None
    )
    linked = db.fetch_one("SELECT bot_id FROM app_applications WHERE id = ?", (app.id,))
    assert linked["bot_id"] == result["bot_id"]


def test_failed_app_link_does_not_leave_orphan_bot_credential(
    app_manager, auth_manager, monkeypatch
):
    owner = _fresh_owner(auth_manager)
    app = app_manager.create_application(owner.id, "Atomic Link Fail App")
    app_manager._auth = auth_manager

    db = app_manager._db
    real_execute = db.execute

    def fail_on_link(sql, params=None, **kwargs):
        if "UPDATE app_applications SET bot_id" in " ".join(sql.split()):
            raise sqlite3.OperationalError("simulated application-link failure")
        return real_execute(sql, params, **kwargs)

    monkeypatch.setattr(db, "execute", fail_on_link)

    with pytest.raises(sqlite3.OperationalError, match="application-link"):
        app_manager.create_bot_for_application(owner.id, app.id)

    # A failed link must not leave a live bot credential behind.
    assert (
        db.fetch_one("SELECT 1 FROM auth_bots WHERE owner_id = ?", (owner.id,))
        is None
    )
    assert (
        db.fetch_one(
            "SELECT 1 FROM auth_users WHERE account_type = 'bot' AND id IN "
            "(SELECT id FROM auth_bots WHERE owner_id = ?)",
            (owner.id,),
        )
        is None
    )
    # And the application was never linked to a bot.
    linked = db.fetch_one("SELECT bot_id FROM app_applications WHERE id = ?", (app.id,))
    assert linked["bot_id"] is None
