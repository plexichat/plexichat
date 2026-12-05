"""Regression: adding a member must not commit the membership when the
default-role grant fails. ``Database.execute`` auto-commits outside an
explicit transaction, so the two related rows have to be written together.
"""

import pytest


class _RoleInsertFailure(RuntimeError):
    pass


def test_add_member_rolls_back_when_default_role_insert_fails(
    fresh_server, base_users, modules, monkeypatch
):
    server, _owner, servers = fresh_server
    _u1, _u2, _u3, outsider, _u4, _u5, _u6 = base_users
    db = modules._db

    real_execute = db.execute

    def fail_on_role_insert(*args, **kwargs):
        query = args[0] if args else kwargs.get("query", kwargs.get("sql", ""))
        if isinstance(query, str) and "INSERT INTO srv_member_roles" in query:
            raise _RoleInsertFailure("injected default-role insert failure")
        return real_execute(*args, **kwargs)

    monkeypatch.setattr(db, "execute", fail_on_role_insert)

    with pytest.raises(_RoleInsertFailure):
        servers.add_member(server.id, outsider.id)

    row = db.fetch_one(
        "SELECT id FROM srv_members WHERE server_id = ? AND user_id = ?",
        (server.id, outsider.id),
    )
    assert row is None, "member row survived a failed default-role insert"
