"""Batched channel-view resolution must not grant on a malformed owner row.

``PermissionOpsMixin.get_channel_view_user_ids`` reads the authoritative
``srv_servers.owner_id`` and derives ``is_owner = uid == owner_id``. An owner
gets the full base permission set (including ``channels.view``) without a
membership row, so a non-owner that the row check wrongly promotes is added to
every channel's viewer audience.

It used to coerce the projected value with ``int()``. A malformed-but-coercible
row -- ``"05"``, a padded string, ``5.9`` or ``True`` -- silently becomes the
caller's id, leaking the recipient into notification fan-out and presence
audiences. Only a genuine integer id from the authoritative row may satisfy
the check.
"""

import pytest

from src.core.servers.manager.permission_ops import PermissionOpsMixin

pytestmark = pytest.mark.unit

_SERVER_ID = 777
_CHANNEL_ID = 42


class _DB:
    """Crafted owner row; no roles/overrides, so only owner or member grants."""

    def __init__(self, owner_value, member_uids=()):
        self.owner_value = owner_value
        self.member_uids = set(member_uids)

    def fetch_one(self, query, params=None):
        if "srv_servers" in query:
            return {"owner_id": self.owner_value}
        return None

    def fetch_all(self, query, params=None):
        q = " ".join(query.split())
        if "FROM srv_members" in q:
            return [
                {"id": 1000 + uid, "user_id": uid}
                for uid in (params or ())[1:]
                if uid in self.member_uids
            ]
        if "srv_roles r" in q:
            return [
                {
                    "id": 900 + mid,
                    "permissions": {"channels.view": True},
                    "position": 0,
                    "member_id": mid,
                }
                for mid in (params or ())
            ]
        if "srv_channel_overrides" in q:
            return []
        return []


class _Mgr(PermissionOpsMixin):
    def __init__(self, db):
        self._db = db


def _viewers(owner_value, uid, member_uids=()):
    return _Mgr(_DB(owner_value, member_uids)).get_channel_view_user_ids(
        [uid], _SERVER_ID, _CHANNEL_ID
    )


_MALFORMED = [
    ("05", 5),  # leading-zero string: int() -> 5
    (" 5 ", 5),  # padded string
    ("5", 5),  # plain numeric string
    (5.9, 5),  # float truncates to 5
    (True, 1),  # bool coerces to 1
]


@pytest.mark.parametrize("owner_value, coerced_id", _MALFORMED)
def test_malformed_owner_row_does_not_add_viewer(owner_value, coerced_id):
    assert _viewers(owner_value, coerced_id) == set(), (
        f"malformed owner_id {owner_value!r} was coerced into a viewer grant "
        f"for user {coerced_id}"
    )


def test_genuine_integer_owner_still_added():
    """Non-vacuity: the real owner is still in the viewer set (no member row)."""
    assert _viewers(5, 5) == {5}


def test_non_owner_integer_row_fails_closed():
    assert _viewers(7, 5) == set()


def test_genuine_member_still_added():
    """The non-owner path remains live, so the malformed cases are meaningful."""
    assert _viewers(7, 5, member_uids={5}) == {5}
