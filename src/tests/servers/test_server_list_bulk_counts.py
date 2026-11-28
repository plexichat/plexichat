"""PERF-79: the server-list page resolves channel/role counts in bulk.

``ServerOpsMixin.get_servers`` used to embed one correlated ``COUNT(*)`` per
row for ``channel_count`` and ``role_count``. Those now come from a single
grouped aggregate over the page's ids, chunked to stay under bind-variable
limits, with authoritative per-id reads when the fast path cannot be trusted.

The assertions below are scalar/attribute only -- no wall-clock timing. Query
*counts* are deterministic and grow with an unbatched implementation.
"""

from __future__ import annotations

import uuid

import pytest

from src.core.database import invalidate_pattern
from src.core.database.cache.base import mem_cache_clear_pattern
from src.core.servers.manager.list_counts import (
    _BULK_CHUNK,
    prime_server_list_counts,
)

pytestmark = pytest.mark.performance


def _unique(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


class _BulkDB:
    """Fake DB that emulates the grouped query and records its call shape."""

    def __init__(self, counts, fail_bulk=False):
        self.counts = {int(k): dict(v) for k, v in counts.items()}
        self.fail_bulk = fail_bulk
        self.bulk_calls = []
        self.per_id_calls = []

    def fetch_all(self, query, params=None):
        self.bulk_calls.append((str(query), tuple(params or ())))
        if self.fail_bulk:
            raise RuntimeError("bulk aggregate unavailable")
        ids = tuple(params or ())
        chunk = ids[: len(ids) // 2]  # params are [channel ids] + [role ids]
        rows = []
        for sid in chunk:
            c = self.counts.get(int(sid), {})
            cc, rc = c.get("channel_count", 0), c.get("role_count", 0)
            # A GROUP BY emits no row for an id with no channels and no roles.
            if cc or rc:
                rows.append(
                    {"server_id": sid, "channel_count": cc, "role_count": rc}
                )
        return rows

    def fetch_one(self, query, params=None):
        self.per_id_calls.append((str(query), tuple(params or ())))
        sid = int((params or ())[0])
        c = self.counts.get(sid, {})
        if "srv_channels" in query:
            return {"c": c.get("channel_count", 0)}
        return {"c": c.get("role_count", 0)}


class _SQLSpy:
    """Record statements issued through ``fetch_all`` on the live DB."""

    def __init__(self, db):
        self.db = db
        self.statements = []

    def __enter__(self):
        self._orig = self.db.fetch_all

        def wrapped(query, params=None, *args, **kwargs):
            self.statements.append(str(query))
            return self._orig(query, params, *args, **kwargs)

        self.db.fetch_all = wrapped
        return self

    def __exit__(self, *exc):
        self.db.fetch_all = self._orig

    def bulk_statements(self):
        return [s for s in self.statements if "page_counts" in s]


class TestBulkCountHydration:
    def test_one_statement_per_bounded_chunk_with_dedup(self):
        counts = {
            i: {"channel_count": i % 4, "role_count": i % 3}
            for i in range(1, 1201)
        }
        db = _BulkDB(counts)

        # Duplicates are collapsed; 1200 unique ids stay within the chunk cap.
        result = prime_server_list_counts(db, list(range(1, 1201)) * 2)

        assert len(db.bulk_calls) == 3  # 500 + 500 + 200, never 1200
        assert not db.per_id_calls
        for query, params in db.bulk_calls:
            assert "UNION ALL" in query
            assert "GROUP BY" in query
            assert len(params) <= 2 * _BULK_CHUNK
            assert query.count("?") == len(params)
        assert result == counts

    def test_bulk_failure_fails_closed_to_per_id_reads(self):
        counts = {
            1: {"channel_count": 2, "role_count": 3},
            2: {"channel_count": 0, "role_count": 4},
        }
        db = _BulkDB(counts, fail_bulk=True)

        result = prime_server_list_counts(db, [1, 2])

        assert len(db.bulk_calls) == 1
        # Two ids x two authoritative COUNT(*) reads, not silent zeros.
        assert len(db.per_id_calls) == 4
        assert result == counts

    def test_empty_page_issues_no_queries(self):
        db = _BulkDB({})
        assert prime_server_list_counts(db, []) == {}
        assert not db.bulk_calls
        assert not db.per_id_calls


class TestServerListSurface:
    def test_list_counts_are_correct_and_order_is_preserved(
        self, db, server_manager, auth_manager, test_server
    ):
        """Multi-server page: bulk query count stays constant; values/order hold."""
        server, owner = test_server
        targets = [server]
        for i in range(3):
            targets.append(
                server_manager.create_server(owner.id, _unique(f"bulk-srv-{i}"))
            )

        for idx, s in enumerate(targets):
            for _ in range(idx + 1):
                server_manager.create_channel(
                    owner.id, s.id, _unique("bulk-ch")
                )
                role = server_manager.create_role(
                    user_id=owner.id,
                    server_id=s.id,
                    name=_unique("bulk-role"),
                    permissions={"channels.view": True},
                )
                server_manager.assign_role(owner.id, s.id, owner.id, role.id)

        # Authoritative ground truth straight from the tables the aggregate
        # reads, rather than assuming how many default rows create_server adds.
        expected = {}
        for s in targets:
            channels = db.fetch_one(
                "SELECT COUNT(*) AS c FROM srv_channels "
                "WHERE server_id = ? AND deleted = 0",
                (s.id,),
            )["c"]
            roles = db.fetch_one(
                "SELECT COUNT(*) AS c FROM srv_roles "
                "WHERE server_id = ? AND deleted = 0",
                (s.id,),
            )["c"]
            expected[s.id] = (int(channels), int(roles))

        def listing():
            mem_cache_clear_pattern("*")
            invalidate_pattern("user_servers:*")
            with db._query_cache_lock:
                db._query_cache.clear()
            return server_manager.get_servers(owner.id)

        with _SQLSpy(db) as spy:
            listed = listing()

        # Exactly one grouped aggregate for the whole page, regardless of size.
        assert len(spy.bulk_statements()) == 1
        for s in listed:
            if s.id in expected:
                assert (s.channel_count, s.role_count) == expected[s.id]

        names = [s.name for s in listed]
        assert names == sorted(names)
