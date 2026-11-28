"""DSAR expiry cleanup must be single-winner across nodes.

The old sweep read ``status = 'ready' AND expires_at < now`` as a hint,
scrubbed every returned PII export and then flipped status with an
unguarded ``UPDATE ... WHERE id IN (...)``. Two harvesters sharing a
database could both delete the same export and both count the expiry.

The fix claims rows with a conditional UPDATE (ready -> expiring) guarded
by an affected-row count, and returns claims whose bounded lease lapsed so
a crashed node cannot strand an export forever. These tests use one shared
DB stub backing two service instances ("nodes") and assert scalar /
attribute outcomes only -- no sleeps, no timing assertions.

Run with: pytest src/tests/dsar/test_expiry_claim_single_winner.py -q -n 0
"""

import time

import pytest

from src.core.dsar.harvester import DSARHarvester

REQUEST_ID = 8712345001
NOW = int(time.time())
_UNSET = object()


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _SharedDB:
    """One shared DB backing two nodes; both read the same due-row snapshot."""

    def __init__(self, rows, *, claim_rowcount=_UNSET):
        self.rows = {row["id"]: dict(row) for row in rows}
        self.claims = {}
        self.executed = []
        self._claim_rowcount = claim_rowcount

    def fetch_all(self, query, params=()):
        if "dsar_requests" in query and "status = 'ready'" in query:
            due = []
            for row in self.rows.values():
                r = dict(row)
                if r["status"] == "ready" and r["expires_at"] < params[0]:
                    due.append(r)
            return due
        if "claim_token" in query and "SELECT id" in query:
            token = params[0]
            return [{"id": rid} for rid, tok in self.claims.items() if tok == token]
        return []

    def execute(self, query, params=(), auto_commit=True):
        self.executed.append((query, params))
        if "SET status = 'expiring'" in query:
            if self._claim_rowcount is not _UNSET:
                # Simulate a driver that cannot report an affected count: the
                # claim still reached the DB, but must not be trusted.
                return _Cursor(self._claim_rowcount)
            now, token, *ids = params
            won = 0
            for rid in ids:
                row = self.rows.get(rid)
                if row is not None and row["status"] == "ready":
                    row["status"] = "expiring"
                    row["claimed_at"] = now
                    row["claim_token"] = token
                    self.claims[rid] = token
                    won += 1
            return _Cursor(won)
        if "SET status = 'ready'" in query and "claimed_at" in query:
            cutoff = params[0]
            freed = 0
            for rid, tok in list(self.claims.items()):
                row = self.rows.get(rid)
                if (
                    row is not None
                    and row["status"] == "expiring"
                    and row["claimed_at"] <= cutoff
                ):
                    row["status"] = "ready"
                    row["claimed_at"] = None
                    row["claim_token"] = None
                    del self.claims[rid]
                    freed += 1
            return _Cursor(freed)
        if "SET status = 'expired'" in query:
            *ids, token = params
            changed = 0
            for rid in ids:
                row = self.rows.get(rid)
                if (
                    row is not None
                    and row["status"] == "expiring"
                    and row.get("claim_token") == token
                ):
                    row["status"] = "expired"
                    row["claimed_at"] = None
                    row["claim_token"] = None
                    self.claims.pop(rid, None)
                    changed += 1
            return _Cursor(changed)
        return _Cursor(1)


def _due_row():
    return {
        "id": REQUEST_ID,
        "user_id": 42,
        "status": "ready",
        "requested_at": NOW - 100,
        "expires_at": NOW - 10,
        "format": "json",
        "storage_backend": "local",
        "storage_path": None,
        "claimed_at": None,
        "claim_token": None,
    }


class TestDSARExpirySingleWinner:
    def test_claim_is_single_winner_across_nodes(self, monkeypatch):
        db = _SharedDB([_due_row()])
        node_a = DSARHarvester(db)
        node_b = DSARHarvester(db)

        # Both nodes see the same due row (check phase).
        assert (
            len(
                db.fetch_all(
                    "SELECT * FROM dsar_requests WHERE status = 'ready'", (NOW,)
                )
            )
            == 1
        )

        token_a, won_a = node_a._claim_expired_rows([REQUEST_ID], NOW)
        token_b, won_b = node_b._claim_expired_rows([REQUEST_ID], NOW)

        assert won_a == [REQUEST_ID]
        assert won_b == []
        assert token_a != token_b
        assert db.rows[REQUEST_ID]["status"] == "expiring"

    def test_two_nodes_scrub_expired_export_only_once(self, monkeypatch):
        scrubbed = []

        def _fake_scrub(manager_self, row):
            scrubbed.append(row["id"])
            return True

        monkeypatch.setattr(
            "src.core.dsar.manager.DSARManager._scrub_export_files", _fake_scrub
        )
        monkeypatch.setattr(DSARHarvester, "_sweep_orphaned_files", lambda self: None)
        db = _SharedDB([_due_row()])

        node_a = DSARHarvester(db)
        node_b = DSARHarvester(db)
        node_a._cleanup_expired()
        node_b._cleanup_expired()

        assert scrubbed == [REQUEST_ID]
        assert db.rows[REQUEST_ID]["status"] == "expired"
        assert db.rows[REQUEST_ID]["claim_token"] is None

    def test_bounded_lease_reclaims_stale_claim(self):
        row = _due_row()
        row["status"] = "expiring"
        row["claimed_at"] = NOW - DSARHarvester.EXPIRY_LEASE_MS // 1000 - 1
        row["claim_token"] = "old-token"
        db = _SharedDB([row])
        db.claims[REQUEST_ID] = "old-token"

        DSARHarvester(db)._reclaim_expired_expiry_claims(NOW)

        assert db.rows[REQUEST_ID]["status"] == "ready"
        assert db.rows[REQUEST_ID]["claim_token"] is None
        assert len(db.claims) == 0

    def test_unknown_rowcount_fails_closed(self):
        db = _SharedDB([_due_row()], claim_rowcount=None)
        node = DSARHarvester(db)

        token, won = node._claim_expired_rows([REQUEST_ID], NOW)

        assert won == []
        assert db.rows[REQUEST_ID]["status"] == "ready"
        assert isinstance(token, str)
