"""PERF-153: bulk owner gate must not re-cast an already-int caller id per row.

``PermissionOpsMixin.get_permissions_bulk`` builds the per-server owner flag
inside a loop over the joined owner/member rows. The caller id is a
``SnowflakeID`` (an int) validated at the route boundary, so calling ``int()``
on it once per row is a redundant conversion on a bulk hot path. The strict
``type(row["owner_id"]) is int`` check on the authoritative row value stays:
only a genuine integer owner id may grant owner permissions.

The call count is observed with an int subclass whose ``__int__`` records each
re-cast; this avoids patching ``int`` itself (which would break the strict
``type(...) is int`` gate being verified).

Run: pytest -n 0 -q src/tests/servers/test_perf_153_bulk_owner_no_recast.py
"""

import pytest

from src.core.servers.manager.permission_ops import PermissionOpsMixin

pytestmark = pytest.mark.unit

U1 = 777  # deliberately distinct from every server id used below
VIEW = "server.view_audit_log"


class _CallCountingId(int):
    """An int caller id that records every ``int()`` re-cast applied to it."""

    casts = 0

    def __int__(self):
        type(self).casts += 1
        return int.__int__(self)


class _DB:
    def __init__(self, rows):
        self.rows = rows

    def fetch_all(self, query, params=None):
        q = " ".join(query.split())
        if "srv_servers s" in q and "srv_members m" in q:
            return self.rows
        if "srv_member_roles mr" in q:
            return []
        raise AssertionError("unexpected query: %s" % q)


def _rows():
    return [
        {"server_id": 10, "owner_id": U1, "member_id": 100},
        {"server_id": 11, "owner_id": 999, "member_id": 101},
        {"server_id": 12, "owner_id": "0777", "member_id": 102},
    ]


def _perms(user_id, rows=None):
    class _Mgr(PermissionOpsMixin):
        _db = _DB(rows if rows is not None else _rows())

    return _Mgr().get_permissions_bulk(user_id, [10, 11, 12])


def test_counter_detects_a_recast():
    """Control: the counting id really records an int() call (non-vacuous)."""
    _CallCountingId.casts = 0
    assert int(_CallCountingId(U1)) == U1
    assert _CallCountingId.casts == 1


def test_caller_id_is_not_recoerced_per_row():
    """The already-int caller id must never be re-cast by int() in the loop."""
    _CallCountingId.casts = 0
    uid = _CallCountingId(U1)
    perms = _perms(uid)

    assert _CallCountingId.casts == 0, (
        "caller id re-cast via int() %d time(s)" % _CallCountingId.casts
    )

    # Value assertions: owner verdicts are unchanged, including fail-closed
    # behaviour for the malformed string owner row.
    assert perms[10].get(VIEW, False) is True
    assert perms[11].get(VIEW, False) is False
    assert perms[12].get(VIEW, False) is False


def test_owner_verdict_values_unchanged():
    """Control: genuine/non-owner/malformed owner verdicts keep their values."""
    perms = _perms(U1)
    assert perms[10].get(VIEW, False) is True
    assert perms[11].get(VIEW, False) is False
    assert perms[12].get(VIEW, False) is False
