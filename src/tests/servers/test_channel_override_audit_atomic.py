"""Regression: a channel permission override and its audit trail must land in
one transaction.

``RoleOverrideMixin.set_channel_override`` wrote ``srv_channel_overrides``
first and only then called ``_log_audit`` (a separate ``INSERT INTO
srv_audit_log``). ``Database.execute`` auto-commits outside an explicit
transaction, so a failed audit INSERT left a granted/revoked privilege with no
audit row -- a privilege/state inconsistency. The override write and its audit
row must be committed atomically.
"""

import sqlite3

import pytest

pytestmark = [pytest.mark.security, pytest.mark.servers]


class _AuditInsertFailure(RuntimeError):
    pass


def _fail_on_audit_insert(real_execute):
    def execute(sql, params=None, **kwargs):
        query = sql if isinstance(sql, str) else " ".join(str(part) for part in sql)
        if "INSERT INTO srv_audit_log" in query:
            raise _AuditInsertFailure("injected audit insert failure")
        return real_execute(sql, params, **kwargs)

    return execute


def test_set_override_rolls_back_when_audit_insert_fails(
    fresh_server, test_db, monkeypatch
):
    server, owner, servers = fresh_server
    channel = servers.create_channel(
        owner.id, server.id, "audit-override", channel_type=servers.ChannelType.TEXT
    )

    monkeypatch.setattr(
        test_db, "execute", _fail_on_audit_insert(test_db.execute)
    )

    with pytest.raises(_AuditInsertFailure):
        servers.set_channel_override(
            owner.id,
            channel.id,
            "member",
            owner.id,
            allow={"messages.send": True},
        )

    row = test_db.fetch_one(
        "SELECT id FROM srv_channel_overrides WHERE channel_id = ?",
        (channel.id,),
    )
    assert row is None, "override row survived a failed audit insert"


def test_delete_override_rolls_back_when_audit_insert_fails(
    fresh_server, test_db, monkeypatch
):
    server, owner, servers = fresh_server
    channel = servers.create_channel(
        owner.id, server.id, "audit-del", channel_type=servers.ChannelType.TEXT
    )
    servers.set_channel_override(
        owner.id, channel.id, "member", owner.id, allow={"messages.send": True}
    )
    assert (
        test_db.fetch_one(
            "SELECT id FROM srv_channel_overrides WHERE channel_id = ?",
            (channel.id,),
        )
        is not None
    )

    monkeypatch.setattr(
        test_db, "execute", _fail_on_audit_insert(test_db.execute)
    )

    with pytest.raises(_AuditInsertFailure):
        servers.delete_channel_override(owner.id, channel.id, "member", owner.id)

    row = test_db.fetch_one(
        "SELECT id FROM srv_channel_overrides WHERE channel_id = ?",
        (channel.id,),
    )
    assert row is not None, "override was deleted despite a failed audit insert"


def test_set_override_still_commits_when_audit_succeeds(fresh_server, test_db):
    server, owner, servers = fresh_server
    channel = servers.create_channel(
        owner.id, server.id, "audit-ok", channel_type=servers.ChannelType.TEXT
    )

    servers.set_channel_override(
        owner.id,
        channel.id,
        "member",
        owner.id,
        allow={"messages.send": True},
    )

    row = test_db.fetch_one(
        "SELECT id, allow FROM srv_channel_overrides WHERE channel_id = ?",
        (channel.id,),
    )
    assert row is not None
    assert "messages.send" in row["allow"]
    audit = test_db.fetch_one(
        "SELECT id FROM srv_audit_log WHERE target_type = 'override' AND target_id = ?",
        (row["id"],),
    )
    assert audit is not None
