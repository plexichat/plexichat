"""Batched channel-read fan-out must not coerce a malformed owner row.

``_bulk_channel_read_user_ids`` (the batched reaction/read-receipt audience
resolver) derived ``owner_id = int(server_row["owner_id"])`` from the
authoritative ``srv_servers.owner_id`` column, then granted that id the full
owner base permission set -- including ``messages.read`` -- even when it had
no membership row. A malformed-but-coercible value (``100.0``, ``True``,
``"100"``, ``5.9``, ``"05"``) silently becomes a *different* user's id, so a
non-owner is promoted to server owner on the batched fast path and can read
channel messages they were denied. The canonical per-user gate in
``PermissionOpsMixin`` already requires a genuine integer; this batched
mirror used to diverge from it.

Run with::

    pytest -n 0 src/tests/reactions/test_reaction_bulk_owner_row_type_confusion.py
"""

import pytest

from src.core.reactions.manager.permissions import _bulk_channel_read_user_ids

pytestmark = pytest.mark.unit

SERVER_ID = 777
CHANNEL_ID = 42


class _DB:
    """Authoritative owner row plus empty membership/role/override tables."""

    def __init__(self, owner_value):
        self.owner_value = owner_value

    def fetch_one(self, sql, params=()):
        if "srv_servers" in sql:
            return {"owner_id": self.owner_value}
        return None

    def fetch_all(self, sql, params=()):
        q = " ".join(sql.split())
        if "FROM srv_members" in q:
            return []
        if "srv_roles r" in q:
            return []
        if "srv_channel_overrides" in q:
            return []
        return []


def _readers(owner_value, uid):
    return _bulk_channel_read_user_ids(
        _DB(owner_value), [uid], SERVER_ID, CHANNEL_ID
    )


# (coercible value in srv_servers.owner_id, non-owner id it coerces to)
_MALFORMED = [
    (100.0, 100),   # REAL-affinity float
    (True, 1),      # bool is an int subclass
    ("100", 100),   # TEXT-affinity numeric string
    (" 100 ", 100), # padded numeric string
    (5.9, 5),       # truncating float
    ("05", 5),      # leading-zero string
]


@pytest.mark.parametrize("owner_value, coerced_id", _MALFORMED)
def test_malformed_owner_row_does_not_grant_channel_read(owner_value, coerced_id):
    assert _readers(owner_value, coerced_id) == set(), (
        f"malformed owner_id {owner_value!r} was coerced into an owner grant "
        f"for non-member {coerced_id}"
    )


def test_genuine_int_owner_still_grants_channel_read():
    assert _readers(999, 999) == {999}


def test_unrelated_non_member_still_denied():
    assert _readers(999, 5) == set()
