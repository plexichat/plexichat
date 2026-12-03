"""The hot ``_is_member`` probe must be coalesced and correctly invalidated.

Every server-scoped authorization gate (``get_channel`` with its
``channels.view`` check, ``get_channels``, ``get_members``, ``get_server`` and
the role/onboarding handlers) calls ``MemberOpsMixin._is_member``.  It used to
issue a fresh ``SELECT 1 FROM srv_members`` on every call, unlike every other
``srv_members``-derived read which already has a bounded epoch-keyed L0.

The memo must never widen access: a membership write clears it through the
shared funnel, and a role/override/ownership change bumps the epoch its key is
built from, so a revoked member is denied on the very next gate.
"""

import pytest

from src.core.servers.channel_access_cache import get_channel_access_cache
from src.core.servers.manager import member_presence_cache as mpc
from src.core.servers.manager.member_count_cache import invalidate_member_count_cache
from src.core.servers.manager.member_ops import MemberOpsMixin

pytestmark = pytest.mark.unit


class _DB:
    """Minimal DB double: counts membership probes and can flip the answer."""

    def __init__(self, member: bool = True):
        self.calls = 0
        self.member = member

    def fetch_one(self, sql, params=()):
        assert "FROM srv_members" in sql
        self.calls += 1
        return {"one": 1} if self.member else None


def _manager(db):
    manager = object.__new__(MemberOpsMixin)
    manager._db = db
    return manager


@pytest.fixture(autouse=True)
def _isolated_caches():
    mpc.invalidate_member_presence_cache()
    get_channel_access_cache().clear()
    yield
    mpc.invalidate_member_presence_cache()
    get_channel_access_cache().clear()


def test_is_member_probe_is_coalesced_within_a_request():
    db = _DB(True)
    manager = _manager(db)

    assert manager._is_member(101, 102) is True
    assert manager._is_member(101, 102) is True
    assert db.calls == 1, "repeated gates must not re-read srv_members"


def test_is_member_cache_is_keyed_by_server_and_user():
    db = _DB(True)
    manager = _manager(db)

    assert manager._is_member(201, 202) is True
    assert manager._is_member(201, 203) is True
    assert manager._is_member(204, 202) is True
    assert db.calls == 3, "one member's verdict must never answer another's gate"


def test_is_member_non_member_verdict_is_cached():
    db = _DB(False)
    manager = _manager(db)

    assert manager._is_member(301, 302) is False
    db.member = True  # a RAW row flip without invalidation must not grant access
    assert manager._is_member(301, 302) is False
    assert db.calls == 1


def test_membership_mutation_clears_the_probe_cache():
    db = _DB(True)
    manager = _manager(db)
    assert manager._is_member(401, 402) is True

    db.member = False
    invalidate_member_count_cache()  # the shared kick/ban/leave funnel

    assert manager._is_member(401, 402) is False
    assert db.calls == 2


def test_role_change_epoch_retires_the_probe_cache():
    db = _DB(True)
    manager = _manager(db)
    assert manager._is_member(501, 502) is True

    db.member = False
    # Role assignment / removal, override and ownership changes all bump the
    # (server, user) epoch that partitions this cache.
    get_channel_access_cache().bump(501, 502)

    assert manager._is_member(501, 502) is False
    assert db.calls == 2
