"""Regression: per-role member-count hydration in mention validation is batched.

Before the fix, ``validate_mentions`` resolved the "does this role cover every
other server member" verdict once per distinct ROLE mention (via
``_is_everyone_role``/``_is_all_member_role``). Each resolution called
``role_covers_all_members``, which issues two statements::

    SELECT COUNT(*) AS n FROM srv_members WHERE server_id = ? AND user_id != ?
    SELECT COUNT(DISTINCT m.user_id) AS n FROM srv_member_roles mr
      JOIN srv_members m ON mr.member_id = m.id
      WHERE mr.role_id = ? AND m.server_id = ? AND m.user_id != ?

So a message naming N distinct roles paid N identical joins, with only the
bound role id changing -- the same table/join N+1 that
``get_role_members_bulk`` removed from the notification fan-out, on a
different surface (validation rather than fan-out). The validator now resolves
every distinct role id in one bounded pass, keyed by strict-int role id, with
the same fail-closed verdict and a per-role fallback for legacy DB handles.
"""

import pytest

from src.core.notifications.manager.mention_validator import MentionValidationMixin
from src.core.notifications.models import Mention, MentionType

SERVER = 100
AUTHOR = 1
TOTAL_OTHER_MEMBERS = 10


def _role_mentions(*role_ids):
    return [
        Mention(
            mention_type=MentionType.ROLE,
            target_id=rid,
            raw_text=f"<@&{rid}>",
            start_pos=0,
            end_pos=len(f"<@&{rid}>"),
        )
        for rid in role_ids
    ]


class _CountingDB:
    """Counts per-role vs batched member-count statements.

    The batch form uses ``IN (...)`` and returns grouped rows from fetch_all;
    the legacy form binds a single role id and returns a scalar from fetch_one.
    """

    def __init__(self, roles, covered_by_role=None, total=TOTAL_OTHER_MEMBERS):
        self._roles = roles
        self._covered = covered_by_role or {}
        self._total = total
        self.role_selects = []
        self.total_selects = 0
        self.per_role_member_counts = []
        self.bulk_member_counts = []
        self.fail_bulk = False

    def fetch_one(self, sql, params=()):
        s = " ".join(sql.split())
        if "FROM srv_roles" in s:
            self.role_selects.append(tuple(params))
            return self._roles.get(params[0])
        if "COUNT(*) AS n FROM srv_members" in s and "srv_member_roles" not in s:
            self.total_selects += 1
            return {"n": self._total}
        if "COUNT(DISTINCT m.user_id)" in s and "srv_member_roles" in s:
            # Legacy per-role form: WHERE mr.role_id = ?
            self.per_role_member_counts.append(tuple(params))
            return {"n": self._covered.get(int(params[0]), 0)}
        return None

    def fetch_all(self, sql, params=()):
        s = " ".join(sql.split())
        if "COUNT(DISTINCT" in s and "srv_member_roles" in s:
            self.bulk_member_counts.append(tuple(params))
            if self.fail_bulk:
                raise RuntimeError("stub DB has no set-based count")
            # params = (*role_ids, server_id, exclude_user_id)
            role_ids = params[:-2]
            return [
                {"role_id": rid, "n": self._covered.get(int(rid), 0)}
                for rid in role_ids
            ]
        return []


class _Harness(MentionValidationMixin):
    def __init__(self, db, servers=None):
        self._db = db
        self._servers = servers

    def _user_exists(self, user_id):
        return True


def _roles(n):
    return {
        1000 + i: {
            "id": 1000 + i,
            "server_id": SERVER,
            "mentionable": True,
            "is_default": 0,
        }
        for i in range(n)
    }


@pytest.mark.notifications
def test_distinct_role_member_counts_are_resolved_in_one_bounded_pass():
    """Five distinct role mentions must not cost five member-count joins."""
    ids = [1000 + i for i in range(5)]
    db = _CountingDB(_roles(5), covered_by_role={rid: 0 for rid in ids})
    _Harness(db).validate_mentions(
        AUTHOR, _role_mentions(*ids), server_id=SERVER, channel_id=5
    )

    # Before the fix this is 5 (one COUNT(DISTINCT ...) per distinct role).
    assert len(db.per_role_member_counts) == 0
    assert len(db.bulk_member_counts) == 1
    assert set(db.bulk_member_counts[0][:-2]) == set(ids)


@pytest.mark.notifications
def test_all_member_roles_cover_many_ids_are_chunked():
    """A huge whitelist stays under the bind cap and keeps bounded chunks."""
    from src.core.notifications.manager import helpers as helpers_mod

    ids = list(range(2000, 2000 + 1200))
    db = _CountingDB(
        {rid: {"id": rid, "server_id": SERVER, "mentionable": True} for rid in ids}
    )
    verdicts = helpers_mod.role_covers_all_members_bulk(db, ids, SERVER, AUTHOR)
    assert len(db.bulk_member_counts) == 3  # 500 + 500 + 200
    assert len(verdicts) == len(ids)
    for call in db.bulk_member_counts:
        assert len(call) - 2 <= helpers_mod._ROLE_MEMBER_COUNT_CHUNK


@pytest.mark.notifications
def test_bulk_verdicts_match_legacy_per_role_helper():
    """Batching widens nothing: each verdict equals the scalar resolver's."""
    from src.core.notifications.manager import helpers as helpers_mod

    ids = [11, 12, 13, 14]
    # 11 covers every other member, 12 covers none, 13 covers some, 14 is
    # unknown. A missing group must read as coverage 0 (the scalar COUNT's 0).
    covered = {11: TOTAL_OTHER_MEMBERS, 12: 0, 13: 4}
    db = _CountingDB({}, covered_by_role=covered)
    bulk = helpers_mod.role_covers_all_members_bulk(db, ids, SERVER, AUTHOR)
    for rid in ids:
        assert bulk[rid] == helpers_mod.role_covers_all_members(
            db, rid, SERVER, AUTHOR
        )


@pytest.mark.notifications
def test_bulk_failure_falls_back_to_fail_closed_per_role_path():
    """An unsupported backend keeps the exact legacy verdict, not a grant."""
    ids = [21, 22]
    db = _CountingDB(
        {rid: {"id": rid, "server_id": SERVER, "mentionable": True} for rid in ids},
        covered_by_role={21: TOTAL_OTHER_MEMBERS, 22: 0},
    )
    db.fail_bulk = True
    result = _Harness(db).validate_mentions(
        AUTHOR, _role_mentions(*ids), server_id=SERVER, channel_id=5
    )
    # 21 covers everyone and cannot clear the mass-mention gate (servers are
    # not wired), so its mention is rejected; 22 covers nobody and stays valid.
    assert result[0].valid is False
    assert result[1].valid is True
    # The legacy per-role count path actually ran (no dropped verdict).
    assert len(db.per_role_member_counts) == 2


@pytest.mark.notifications
def test_bulk_helper_skips_non_integer_ids_without_cross_talk():
    """A bool or malformed id is never bound; valid ids keep their verdict."""
    from src.core.notifications.manager import helpers as helpers_mod

    db = _CountingDB({}, covered_by_role={31: TOTAL_OTHER_MEMBERS})
    bulk = helpers_mod.role_covers_all_members_bulk(
        db, [31, "31", True, "not-an-int", None], SERVER, AUTHOR
    )
    assert bulk == {31: True}
    assert set(db.bulk_member_counts[0][:-2]) == {31}
