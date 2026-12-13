"""Temporary-invite membership enforcement (Agent 16 F9).

The ``temporary`` invite flag used to be stored (and echoed back) but never
acted on, so a "temporary" invite granted permanent membership. A
temporary membership is now revoked when the member's last connection
closes, unless the member earned a role in the meantime.
"""

from __future__ import annotations

import time
import uuid


def _temp_invite(servers, owner, channel):
    return servers.create_invite(
        user_id=owner.id, channel_id=channel.id, temporary=True
    )


def test_temporary_membership_is_revoked_on_disconnect(server_with_channels):
    server, owner, _, _, outsider, general, _, _, _, servers = server_with_channels

    invite = _temp_invite(servers, owner, general)
    member = servers.use_invite(outsider.id, invite.code)
    assert member.is_temporary is True, "join via a temporary invite must be flagged"
    assert servers.get_member(server.id, outsider.id) is not None

    revoked = servers.purge_temporary_members(outsider.id)

    assert server.id in revoked, "the temporary membership's server must be reported"
    assert servers.get_member(server.id, outsider.id) is None, (
        "a temporary member with no roles must be removed on last disconnect"
    )


def test_temporary_member_kept_when_granted_a_role(server_with_channels):
    server, owner, _, _, outsider, general, _, _, _, servers = server_with_channels

    invite = _temp_invite(servers, owner, general)
    servers.use_invite(outsider.id, invite.code)

    # A non-default role makes the membership permanent.
    role = servers.create_role(
        user_id=owner.id,
        server_id=server.id,
        name=f"Temp {uuid.uuid4().hex[:6]}",
        permissions={"channels.view": True},
    )
    servers.assign_role(owner.id, server.id, outsider.id, role.id)

    revoked = servers.purge_temporary_members(outsider.id)

    assert revoked == [], "a member who earned a role must not be revoked"
    kept = servers.get_member(server.id, outsider.id)
    assert kept is not None
    assert kept.is_temporary is False, "the temporary flag must be cleared"


def test_permanent_membership_is_never_purged(server_with_channels):
    server, owner, _, member_user, _, _, _, _, _, servers = server_with_channels

    # member_user joined normally (not via a temporary invite).
    assert servers.get_member(server.id, member_user.id).is_temporary is False
    assert servers.purge_temporary_members(member_user.id) == []
    assert servers.get_member(server.id, member_user.id) is not None


def test_non_temporary_invite_join_stays_permanent(server_with_channels):
    server, owner, _, _, outsider, general, _, _, _, servers = server_with_channels

    invite = servers.create_invite(
        user_id=owner.id, channel_id=general.id, temporary=False
    )
    member = servers.use_invite(outsider.id, invite.code)
    assert member.is_temporary is False

    assert servers.purge_temporary_members(outsider.id) == []
    assert servers.get_member(server.id, outsider.id) is not None


class _SiblingGrantDB:
    """Delegate to the real db, firing a one-shot sibling write mid-purge."""

    def __init__(self, real, hook):
        self._real = real
        self._hook = hook

    def __getattr__(self, name):
        return getattr(self._real, name)

    def execute(self, sql, params=()):
        if self._hook is not None and sql.lstrip().upper().startswith(
            "DELETE FROM SRV_MEMBER_ROLES"
        ):
            hook, self._hook = self._hook, None
            hook()
        return self._real.execute(sql, params)


def _row_value(row, key, index):
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return row[index]


def test_sibling_role_grant_after_probe_keeps_temporary_member(
    server_with_channels,
):
    """A role granted after the earned-probe must survive the purge.

    ``purge_temporary_members`` probes "did this member earn a role?" and
    then deletes the member's role rows and membership in batched DELETEs.
    A sibling grant landing between that probe and the deletes used to lose
    both: the child delete removed the just-granted role and the parent
    delete revoked the now-permanent membership. Both deletes now restate
    the temporary/no-earned-role guard in SQL, so the sibling grant wins
    and the membership (and its new role) survive; the spared membership
    is also not reported/audited as revoked.
    """
    server, owner, _, _, outsider, general, _, _, _, servers = server_with_channels

    invite = _temp_invite(servers, owner, general)
    servers.use_invite(outsider.id, invite.code)

    role = servers.create_role(
        user_id=owner.id,
        server_id=server.id,
        name=f"Temp {uuid.uuid4().hex[:6]}",
        permissions={"channels.view": True},
    )

    handler = servers.member_handler
    real_db = handler.db
    member_row = real_db.fetch_one(
        "SELECT id FROM srv_members WHERE server_id = ? AND user_id = ?",
        (server.id, outsider.id),
    )
    member_id = int(_row_value(member_row, "id", 0))

    def sibling_grant():
        # A sibling node grants the non-default role after this purge's
        # earned-role probe has already classified the member as unearned,
        # but before the batched role delete runs.
        real_db.execute(
            "INSERT INTO srv_member_roles "
            "(id, member_id, role_id, assigned_at, assigned_by) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                handler.manager._generate_id(),
                member_id,
                role.id,
                int(time.time() * 1000),
                owner.id,
            ),
        )

    handler.db = _SiblingGrantDB(real_db, sibling_grant)
    try:
        revoked = servers.purge_temporary_members(outsider.id)
    finally:
        handler.db = real_db

    assert servers.get_member(server.id, outsider.id) is not None, (
        "a membership that earned a role mid-purge must survive the purge"
    )
    grant = real_db.fetch_one(
        "SELECT id FROM srv_member_roles WHERE member_id = ? AND role_id = ?",
        (member_id, role.id),
    )
    assert grant is not None, "the sibling-granted role row must survive"
    assert server.id not in revoked, (
        "a membership spared by the guard must not be reported revoked"
    )


class _SiblingGrantBeforeParentDB:
    """Delegate to the real db, firing a one-shot sibling write mid-purge.

    Unlike ``_SiblingGrantDB`` (which fires before the child role delete),
    this hook fires before the parent ``srv_members`` delete -- i.e. after
    the child delete has already removed the member's pre-existing (default)
    role rows.
    """

    def __init__(self, real, hook):
        self._real = real
        self._hook = hook

    def __getattr__(self, name):
        return getattr(self._real, name)

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split()).upper()
        if self._hook is not None and normalized.startswith("DELETE FROM SRV_MEMBERS"):
            hook, self._hook = self._hook, None
            hook()
        return self._real.execute(sql, params)


def test_sibling_grant_between_child_and_parent_deletes_keeps_default_role(
    server_with_channels,
):
    """A grant landing after the child delete must not cost the default role.

    The batched purge deletes ``srv_member_roles`` rows first (FK order) and
    ``srv_members`` second, each restating the no-earned-role guard. A sibling
    grant landing between those two statements makes the parent guard spare
    the membership -- but the child delete already removed the member's
    default-role row, leaving a live member with no baseline role. The purge
    must restore the pre-purge role rows of any membership the parent guard
    spared, so the member keeps both the sibling grant and its default role.
    """
    server, owner, _, _, outsider, general, _, _, _, servers = server_with_channels

    invite = _temp_invite(servers, owner, general)
    servers.use_invite(outsider.id, invite.code)

    role = servers.create_role(
        user_id=owner.id,
        server_id=server.id,
        name=f"Temp {uuid.uuid4().hex[:6]}",
        permissions={"channels.view": True},
    )

    handler = servers.member_handler
    real_db = handler.db
    member_row = real_db.fetch_one(
        "SELECT id FROM srv_members WHERE server_id = ? AND user_id = ?",
        (server.id, outsider.id),
    )
    member_id = int(_row_value(member_row, "id", 0))
    default_row = real_db.fetch_one(
        "SELECT mr.role_id AS role_id FROM srv_member_roles mr "
        "JOIN srv_roles r ON r.id = mr.role_id "
        "WHERE mr.member_id = ? AND r.is_default = 1",
        (member_id,),
    )
    assert default_row is not None, "joining must grant the default role"
    default_role_id = int(_row_value(default_row, "role_id", 0))

    def sibling_grant():
        # A sibling node grants the non-default role after this purge's
        # child role delete has already run, but before the parent
        # membership delete evaluates its guard.
        real_db.execute(
            "INSERT INTO srv_member_roles "
            "(id, member_id, role_id, assigned_at, assigned_by) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                handler.manager._generate_id(),
                member_id,
                role.id,
                int(time.time() * 1000),
                owner.id,
            ),
        )

    handler.db = _SiblingGrantBeforeParentDB(real_db, sibling_grant)
    try:
        revoked = servers.purge_temporary_members(outsider.id)
    finally:
        handler.db = real_db

    assert servers.get_member(server.id, outsider.id) is not None, (
        "a membership that earned a role mid-purge must survive the purge"
    )
    grant = real_db.fetch_one(
        "SELECT id FROM srv_member_roles WHERE member_id = ? AND role_id = ?",
        (member_id, role.id),
    )
    assert grant is not None, "the sibling-granted role row must survive"
    default_grant = real_db.fetch_one(
        "SELECT id FROM srv_member_roles WHERE member_id = ? AND role_id = ?",
        (member_id, default_role_id),
    )
    assert default_grant is not None, (
        "the default-role row removed by the child delete must be restored "
        "for a membership the parent guard spared"
    )
    assert server.id not in revoked, (
        "a membership spared by the guard must not be reported revoked"
    )
