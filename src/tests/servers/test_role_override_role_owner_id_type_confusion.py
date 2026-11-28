"""Regression: a coerced server owner id must not grant role-override authority.

``RoleOverrideMixin._guard_override_target`` derives ``is_owner`` from a loose
``server.owner_id == user_id`` on the authoritative ``srv_servers`` row and
feeds it into ``override_target_decision`` for ROLE targets. A
malformed-but-coercible owner value (float ``7.0`` or bool ``True``) compares
equal to a non-owner's integer id, so a ``channels.manage`` holder is treated
as the owner and skips the role-rank ceiling -- they can set a channel override
on a role above their own rank. The sibling member-target branch already
requires a genuine int owner; the role-target branch must apply the same rule.
``type()`` (not ``isinstance``) also rejects bool, an int subclass.
"""

from types import SimpleNamespace

import pytest

from src.core.servers.exceptions import RoleHierarchyError
from src.core.servers.handlers.roles.overrides import RoleOverrideMixin

SERVER_ID = 42
TARGET_ROLE_ID = 99
TARGET_POSITION = 10


def _handler(owner_id, actor_id):
    server = SimpleNamespace(owner_id=owner_id)

    def _get_member_role_rows(server_id, user_id):
        # Low-ranked actor; the target role sits far above them.
        return [{"position": 1}]

    db = SimpleNamespace(
        fetch_one=lambda sql, params=(): {
            "position": TARGET_POSITION,
            "server_id": SERVER_ID,
        }
    )
    manager = SimpleNamespace(
        get_server=lambda server_id, user_id, member=None: server,
        _get_member_role_rows=_get_member_role_rows,
    )
    return SimpleNamespace(
        manager=manager,
        db=db,
        get_permissions=lambda uid, sid: {"channels.manage": True},
    )


@pytest.mark.parametrize("owner_id, actor_id", [(7.0, 7), (True, 1)])
def test_coerced_owner_cannot_override_high_role(owner_id, actor_id):
    """A coerced row owner id must not bypass the role-override rank ceiling."""
    handler = _handler(owner_id, actor_id)
    # Pre-fix: `7.0 == 7` / `True == 1` -> is_owner True -> Policy.decide
    # returns ALLOWED -> no exception (fail open).
    with pytest.raises(RoleHierarchyError):
        RoleOverrideMixin._guard_override_target(
            handler, actor_id, SERVER_ID, "role", TARGET_ROLE_ID
        )


def test_genuine_non_owner_cannot_override_high_role():
    """Control: a genuine non-owner is still refused by the rank ceiling."""
    handler = _handler(8, 7)
    with pytest.raises(RoleHierarchyError):
        RoleOverrideMixin._guard_override_target(
            handler, 7, SERVER_ID, "role", TARGET_ROLE_ID
        )


def test_genuine_owner_can_override_high_role():
    """Control: a genuine int owner legitimately bypasses the rank ceiling."""
    handler = _handler(7, 7)
    RoleOverrideMixin._guard_override_target(
        handler, 7, SERVER_ID, "role", TARGET_ROLE_ID
    )
