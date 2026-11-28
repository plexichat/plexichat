"""PERF-142: automod exemption checks reuse the cached server owner id.

``ExemptionMixin._is_exempt`` sits on the per-message automod hot path and used
to re-read ``srv_servers.owner_id`` on every message just to decide whether the
author is the server owner (exempt from every rule). The codebase already has a
bounded, db-scoped, epoch-keyed accessor for that server-level fact, with
invalidation on ownership transfers. The gate now routes through it. These
tests count reads (scalar assertions, no timing) and verify that invalidation
restores authoritative behaviour.
"""

import pytest

from src.core.automod.manager.exemptions import ExemptionMixin
from src.core.servers.manager import server_owner_cache

pytestmark = pytest.mark.unit

_SERVER = 14_242_001
_OWNER = 14_242
_OTHER = 14_243
_CHANNEL = 14_242_100


class _DB:
    """DB double that counts only the authoritative server-owner read."""

    def __init__(self, owner_id):
        self.owner_id = owner_id
        self.owner_reads = 0

    def fetch_one(self, sql, params=()):
        if "srv_servers" in sql:
            self.owner_reads += 1
            return {"owner_id": self.owner_id}
        return None

    def fetch_all(self, sql, params=()):
        return []


class _Service(ExemptionMixin):
    def __init__(self, db):
        self._db = db


@pytest.fixture(autouse=True)
def _reset_owner_cache():
    server_owner_cache.invalidate_server_owner_cache()
    yield
    server_owner_cache.invalidate_server_owner_cache()


def test_repeated_owner_exemption_reads_owner_once():
    db = _DB(_OWNER)
    svc = _Service(db)
    for _ in range(6):
        assert svc._is_exempt(_SERVER, _OWNER, _CHANNEL, user_role_ids=[]) is True
    assert db.owner_reads == 1


def test_invalidated_owner_cache_re_reads_new_owner():
    db = _DB(_OWNER)
    svc = _Service(db)
    assert svc._is_exempt(_SERVER, _OWNER, _CHANNEL, user_role_ids=[]) is True
    assert db.owner_reads == 1

    # An ownership transfer bumps the epoch (and the cache is explicitly
    # invalidated); the next decision must consult the authoritative row.
    db.owner_id = _OTHER
    server_owner_cache.invalidate_server_owner_cache()
    assert svc._is_exempt(_SERVER, _OWNER, _CHANNEL, user_role_ids=[]) is False
    assert svc._is_exempt(_SERVER, _OTHER, _CHANNEL, user_role_ids=[]) is True
    assert db.owner_reads == 2
