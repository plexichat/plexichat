"""DatabaseStorage must fuse token spend + secondary quotas in one CAS pass.

DatabaseStorage was the last backend on the composing fallback: a
relative-update token spend (several statements) followed by a separate
``update_bucket`` CAS pass for the hourly/daily counters in the ``data``
blob. The fused pass computes refill/spend, runs the secondary callback
on the same snapshot, and lands one guarded UPDATE. These tests pin
parity with the composing fallback, fail-closed behaviour, and exact
admission under concurrency (no lost spend, no doubled quota).
"""

import sqlite3
import threading
import time
from typing import Any, Dict

import pytest

from src.core.ratelimit.manager.algorithms import apply_secondary_limits
from src.core.ratelimit.models import RateLimitConfig
from src.core.ratelimit.storage import RateLimitStorage
from src.core.ratelimit.storage.database import DatabaseStorage

pytestmark = pytest.mark.unit

_UNIX_NOW = 1_700_000_000.0


class _CommitOnConsumeCursor:
    """Sqlite cursor that commits a RETURNING write once its rows are read.

    Mirrors the Database layer: SQLite refuses to commit while a RETURNING
    statement is still in progress, so the commit waits for the rows.
    """

    def __init__(self, cursor, conn):
        self._cursor = cursor
        self._conn = conn
        self._committed = False

    def _commit(self):
        if not self._committed:
            self._committed = True
            self._conn.commit()

    def fetchall(self):
        try:
            return self._cursor.fetchall()
        finally:
            self._commit()

    def fetchone(self):
        row = self._cursor.fetchone()
        if row is None:
            self._commit()
        return row

    def close(self):
        try:
            self._cursor.close()
        finally:
            self._commit()

    def __getattr__(self, name):
        return getattr(self._cursor, name)


class _SqliteDbAdapter:
    """Thin real-SQLite adapter with the full surface DatabaseStorage uses."""

    type = "sqlite"

    def __init__(self):
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row

    def execute(self, sql, params=()):
        cursor = self._conn.execute(sql, tuple(params))
        if "RETURNING" in sql.upper():
            return _CommitOnConsumeCursor(cursor, self._conn)
        self._conn.commit()
        return cursor

    def fetch_all(self, sql, params=()):
        return [dict(row) for row in self._conn.execute(sql, tuple(params))]

    def fetch_one(self, sql, params=()):
        row = self._conn.execute(sql, tuple(params)).fetchone()
        return dict(row) if row is not None else None

    def insert_or_ignore(self, table, columns, values):
        cols = ", ".join(columns)
        placeholders = ", ".join("?" for _ in columns)
        cursor = self._conn.execute(
            f"INSERT OR IGNORE INTO {table} ({cols}) VALUES ({placeholders})",
            tuple(values),
        )
        self._conn.commit()
        # Mirror the Database protocol: True only when the row landed.
        return cursor.rowcount > 0

    def rollback(self):
        self._conn.rollback()

    def upsert(self, table, columns, values, conflict_columns):
        cols = ", ".join(columns)
        placeholders = ", ".join("?" for _ in columns)
        updates = ", ".join(
            f"{col} = excluded.{col}" for col in columns if col not in conflict_columns
        )
        conflict = ", ".join(conflict_columns)
        self._conn.execute(
            f"INSERT INTO {table} ({cols}) VALUES ({placeholders}) "
            f"ON CONFLICT ({conflict}) DO UPDATE SET {updates}",
            tuple(values),
        )
        self._conn.commit()


class _ComposingDatabaseStorage(DatabaseStorage):
    """DatabaseStorage forced back onto the base composing fallback."""

    eval_token_bucket_with_secondary = RateLimitStorage.eval_token_bucket_with_secondary
    aeval_token_bucket_with_secondary = (
        RateLimitStorage.aeval_token_bucket_with_secondary
    )


@pytest.fixture
def fused() -> DatabaseStorage:
    return DatabaseStorage(_SqliteDbAdapter())


@pytest.fixture
def composing() -> DatabaseStorage:
    return _ComposingDatabaseStorage(_SqliteDbAdapter())


def _config(**overrides: Any) -> RateLimitConfig:
    params: Dict[str, Any] = {"requests": 10, "window_seconds": 60.0, "burst": 0}
    params.update(overrides)
    return RateLimitConfig(**params)


def _run(storage: DatabaseStorage, cfg: RateLimitConfig, n: int = 4) -> Any:
    outcomes = []
    for _ in range(n):
        outcomes.append(
            storage.eval_token_bucket_with_secondary(
                "u:1",
                cfg.effective_limit,
                0.0,
                1,
                cfg.hourly_limit,
                cfg.daily_limit,
                _UNIX_NOW,
                cfg.effective_limit,
                apply_secondary=lambda s: apply_secondary_limits(s, cfg, 1, _UNIX_NOW),
            )
        )
    return outcomes, storage.get_bucket("u:1")


class TestDatabaseFusedParity:
    def test_outcomes_and_state_match_composing(self, fused, composing) -> None:
        cfg = _config(hourly_limit=2)
        fused_outcomes, fused_state = _run(fused, cfg)
        comp_outcomes, comp_state = _run(composing, cfg)

        # reset_after derives from the wall-clock high-water mark, so it
        # matches only approximately between the two runs.
        assert [(o[0], o[1], o[3]) for o in fused_outcomes] == [
            (o[0], o[1], o[3]) for o in comp_outcomes
        ]
        assert [o[2] for o in fused_outcomes] == pytest.approx(
            [o[2] for o in comp_outcomes], abs=1.0
        )
        assert [o[0] for o in fused_outcomes] == [True, True, False, False]
        # remaining is reported before the secondary refund.
        assert [o[1] for o in fused_outcomes] == [9, 8, 7, 7]
        assert all(o[3] is True for o in fused_outcomes)
        assert fused_state["hourly_count"] == comp_state["hourly_count"] == 2
        assert fused_state["tokens"] == comp_state["tokens"] == 8.0

    def test_token_denial_skips_secondary(self, fused) -> None:
        cfg = _config(hourly_limit=10)
        outcomes, state = _run(fused, cfg, n=12)
        assert [o[0] for o in outcomes] == [True] * 10 + [False] * 2
        assert all(o[3] is True for o in outcomes)
        # Quota counted exactly the 10 admitted spends, never the denials.
        assert state["hourly_count"] == 10
        assert state["tokens"] == 0.0

    def test_fails_closed_without_secondary_callback(self, fused) -> None:
        allowed, remaining, _, applied = fused.eval_token_bucket_with_secondary(
            "u:1",
            10,
            0.0,
            1,
            5,
            None,
            _UNIX_NOW,
            10,
        )
        assert allowed is True  # token spend itself succeeded
        assert remaining == 9
        assert applied is False  # ...but the quota verdict is unprovable
        # Spend is installed (composing parity); quota counters untouched.
        state = fused.get_bucket("u:1")
        assert state is not None
        assert state["tokens"] == 9.0
        assert "hourly_count" not in state

    def test_raising_callback_installs_nothing(self, fused) -> None:
        fused.set_bucket("u:1", {"tokens": 5.0, "last_update": 100.0, "keep": 1})

        def _boom(state: Dict[str, Any]) -> None:
            state["hourly_count"] = 99
            raise RuntimeError("quota store down")

        with pytest.raises(RuntimeError):
            fused.eval_token_bucket_with_secondary(
                "u:1",
                10,
                0.0,
                1,
                5,
                None,
                _UNIX_NOW,
                10,
                apply_secondary=_boom,
            )
        state = fused.get_bucket("u:1")
        assert state is not None
        assert state["tokens"] == 5.0
        assert state["keep"] == 1
        assert "hourly_count" not in state

    @pytest.mark.asyncio
    async def test_async_matches_sync(self, fused) -> None:
        cfg = _config(hourly_limit=2)
        outcome = await fused.aeval_token_bucket_with_secondary(
            "u:1",
            cfg.effective_limit,
            0.0,
            1,
            cfg.hourly_limit,
            cfg.daily_limit,
            _UNIX_NOW,
            cfg.effective_limit,
            apply_secondary=lambda s: apply_secondary_limits(s, cfg, 1, _UNIX_NOW),
        )
        assert outcome[0] is True
        assert outcome[3] is True
        state = fused.get_bucket("u:1")
        assert state is not None and state["hourly_count"] == 1


class _FileDbAdapter(_SqliteDbAdapter):
    """Per-thread sqlite connections to one file (genuine CAS contention)."""

    def __init__(self, path):
        self._path = str(path)
        self._local = threading.local()
        self.type = "sqlite"
        conn = self._conn()
        conn.execute("PRAGMA journal_mode=WAL")
        conn.commit()

    def _conn(self):
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self._path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=5000")
            self._local.conn = conn
        return conn

    # Override the in-memory connection the base adapter would use.
    def execute(self, sql, params=()):
        cursor = self._conn().execute(sql, tuple(params))
        if "RETURNING" in sql.upper():
            return _CommitOnConsumeCursor(cursor, self._conn())
        self._conn().commit()
        return cursor

    def fetch_all(self, sql, params=()):
        return [dict(row) for row in self._conn().execute(sql, tuple(params))]

    def fetch_one(self, sql, params=()):
        row = self._conn().execute(sql, tuple(params)).fetchone()
        return dict(row) if row is not None else None

    def insert_or_ignore(self, table, columns, values):
        cols = ", ".join(columns)
        placeholders = ", ".join("?" for _ in columns)
        cursor = self._conn().execute(
            f"INSERT OR IGNORE INTO {table} ({cols}) VALUES ({placeholders})",
            tuple(values),
        )
        self._conn().commit()
        return cursor.rowcount > 0

    def rollback(self):
        self._conn().rollback()

    def upsert(self, table, columns, values, conflict_columns):
        cols = ", ".join(columns)
        placeholders = ", ".join("?" for _ in columns)
        updates = ", ".join(
            f"{col} = excluded.{col}" for col in columns if col not in conflict_columns
        )
        conflict = ", ".join(conflict_columns)
        self._conn().execute(
            f"INSERT INTO {table} ({cols}) VALUES ({placeholders}) "
            f"ON CONFLICT ({conflict}) DO UPDATE SET {updates}",
            tuple(values),
        )
        self._conn().commit()


class TestDatabaseFusedConcurrency:
    def test_parallel_spends_never_over_admit(self, tmp_path) -> None:
        storage = DatabaseStorage(_FileDbAdapter(tmp_path / "buckets.db"))
        cfg = _config(hourly_limit=500, daily_limit=5000)
        n_threads = 10
        barrier = threading.Barrier(n_threads)
        out: list = [None] * n_threads

        def worker(idx: int) -> None:
            barrier.wait()
            out[idx] = storage.eval_token_bucket_with_secondary(
                "fused-race:bucket",
                5,
                0.0,
                1,
                cfg.hourly_limit,
                cfg.daily_limit,
                _UNIX_NOW,
                5,
                apply_secondary=lambda s: apply_secondary_limits(s, cfg, 1, _UNIX_NOW),
            )

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        assert all(not thread.is_alive() for thread in threads)
        assert all(result is not None for result in out)

        allowed = sum(1 for result in out if result[0] is True)
        assert allowed == 5
        state = storage.get_bucket("fused-race:bucket")
        assert state is not None
        assert state["tokens"] == 0.0
        assert state["hourly_count"] == 5
        assert state["daily_count"] == 5


class _CountingAdapter(_SqliteDbAdapter):
    """Count every statement the storage layer issues."""

    def __init__(self):
        super().__init__()
        self.statements = 0
        self.inserts = 0

    def execute(self, sql, params=()):
        self.statements += 1
        return super().execute(sql, params)

    def fetch_one(self, sql, params=()):
        self.statements += 1
        return super().fetch_one(sql, params)

    def fetch_all(self, sql, params=()):
        self.statements += 1
        return super().fetch_all(sql, params)

    def insert_or_ignore(self, table, columns, values):
        self.statements += 1
        self.inserts += 1
        return super().insert_or_ignore(table, columns, values)


class TestSteadyStateSkipsInsert:
    """Existing rows must not pay a guaranteed-no-op INSERT OR IGNORE."""

    def _fused(self, storage: DatabaseStorage, cfg: RateLimitConfig) -> Any:
        return storage.eval_token_bucket_with_secondary(
            "u:1",
            cfg.effective_limit,
            0.0,
            1,
            cfg.hourly_limit,
            cfg.daily_limit,
            _UNIX_NOW,
            cfg.effective_limit,
            apply_secondary=lambda s: apply_secondary_limits(s, cfg, 1, _UNIX_NOW),
        )

    def test_fused_steady_state_never_inserts(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        cfg = _config(requests=1000, hourly_limit=100, daily_limit=1000)
        # First check on a fresh key still creates the full bucket.
        allowed, remaining, _, applied = self._fused(storage, cfg)
        assert allowed is True and applied is True
        assert remaining == cfg.effective_limit - 1
        assert adapter.inserts == 1

        adapter.statements = 0
        adapter.inserts = 0
        for _ in range(20):
            allowed, _, _, applied = self._fused(storage, cfg)
            assert allowed is True and applied is True
        # SELECT + CAS UPDATE per check (+ amortised cap prune only).
        assert adapter.inserts == 0
        assert adapter.statements <= 20 * 2 + 4
        state = storage.get_bucket("u:1")
        assert state is not None
        assert state["hourly_count"] == 21

    def test_token_bucket_steady_state_never_inserts(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        # First check on a fresh key still creates the full bucket.
        allowed, remaining, _ = storage.eval_token_bucket("u:1", 1000, 0.0, 1)
        assert allowed is True and remaining == 999
        assert adapter.inserts == 1

        adapter.statements = 0
        adapter.inserts = 0
        for _ in range(20):
            allowed, _, _ = storage.eval_token_bucket("u:1", 1000, 0.0, 1)
            assert allowed is True
        # Folded refill/spend UPDATE ... RETURNING per check (+ cap prune).
        assert adapter.inserts == 0
        assert adapter.statements <= 20 + 4
        state = storage.get_bucket("u:1")
        assert state is not None
        assert state["tokens"] == 1000 - 21

    def test_token_bucket_refill_spend_is_one_update(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        # High refill rate: every steady-state check accrues refill, which
        # used to cost SELECT + refill UPDATE + re-SELECT + spend UPDATE.
        allowed, remaining, _ = storage.eval_token_bucket("u:1", 100000, 1000.0, 1)
        assert allowed is True and remaining == 99999
        assert adapter.inserts == 1

        adapter.statements = 0
        adapter.inserts = 0
        for _ in range(20):
            allowed, _, _ = storage.eval_token_bucket("u:1", 100000, 1000.0, 1)
            assert allowed is True
        # One UPDATE ... RETURNING probe per check (+ amortised cap prune):
        # the SELECT-first read is gone on the allowed path.
        assert adapter.inserts == 0
        assert adapter.statements <= 20 + 4
        state = storage.get_bucket("u:1")
        assert state is not None
        # 21 spends landed; accrued refill can only add tokens back.
        assert 100000 - 21 <= state["tokens"] <= 100000

    def test_token_bucket_denied_writes_nothing(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        allowed, _, _ = storage.eval_token_bucket("u:1", 10, 1.0, 10)
        assert allowed is True  # drained to zero

        adapter.statements = 0
        adapter.inserts = 0
        for _ in range(20):
            allowed, remaining, _ = storage.eval_token_bucket("u:1", 10, 1.0, 1)
            assert allowed is False and remaining == 0
        # Failed UPDATE probe (0 rows: nothing written) + SELECT per
        # denied check (+ amortised cap prune): the probe-first allowed
        # path trades one extra zero-row statement on denials for
        # dropping the SELECT on every allowed check. Formula refill
        # loses nothing by not persisting accrual on denial.
        assert adapter.inserts == 0
        assert adapter.statements <= 20 * 2 + 4
        state = storage.get_bucket("u:1")
        assert state is not None and state["tokens"] == 0.0

    def test_token_bucket_returning_reports_exact_balance(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        # No-refill spends report the exact post-spend balance written
        # by the RETURNING probe, draining to exactly zero.
        for expected in (7, 4, 1):
            allowed, remaining, _ = storage.eval_token_bucket("u:1", 10, 0.0, 3)
            assert allowed is True and remaining == expected
        allowed, remaining, _ = storage.eval_token_bucket("u:1", 10, 0.0, 3)
        assert allowed is False and remaining == 1
        state = storage.get_bucket("u:1")
        assert state is not None and state["tokens"] == 1.0

    def test_token_bucket_cost_above_capacity_denied(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        # Fresh key + cost > capacity: the creating insert lands the
        # full bucket, denial reports it untouched.
        allowed, remaining, _ = storage.eval_token_bucket("u:1", 5, 0.0, 10)
        assert allowed is False and remaining == 5
        state = storage.get_bucket("u:1")
        assert state is not None and state["tokens"] == 5.0
        allowed, remaining, _ = storage.eval_token_bucket("u:1", 5, 0.0, 5)
        assert allowed is True and remaining == 0

    def test_token_bucket_legacy_null_clock_spends(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        adapter.execute(
            "INSERT INTO ratelimit_buckets (key, tokens, last_update, expires_at)"
            " VALUES (?, ?, NULL, ?)",
            ("u:1", 3.0, _UNIX_NOW + 86400),
        )
        allowed, remaining, _ = storage.eval_token_bucket("u:1", 10, 0.0, 1)
        assert allowed is True and remaining == 2
        state = storage.get_bucket("u:1")
        assert state is not None
        assert state["tokens"] == 2.0 and state["last_update"] is not None

    def test_token_bucket_fresh_key_skips_reread(self) -> None:
        # Bucket creation must not re-SELECT the fresh row only to loop
        # back to the probe: probe (miss) + SELECT (miss) + INSERT of
        # the already-spent balance (insert_or_ignore's bool proves
        # this call created it, so the spend lands in the INSERT
        # itself) = 3 statements, and the spend lands exactly once.
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        adapter.statements = 0
        allowed, remaining, _ = storage.eval_token_bucket("u:fresh", 10, 0.0, 1)
        assert allowed is True and remaining == 9
        assert adapter.statements == 3
        state = storage.get_bucket("u:fresh")
        assert state is not None and state["tokens"] == 9.0

        # Fresh key with cost > capacity: the clamped balance can never
        # reach cost, so the guaranteed-miss probe is skipped and the
        # creating INSERT first -- its protocol bool proves this call
        # created the full bucket, so the untouched bucket is the exact
        # denial in 1 statement. The steady cost > capacity denial that
        # follows stays at probe+SELECT's old count (ignored INSERT +
        # SELECT = 2) and still writes nothing.
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        adapter.statements = 0
        allowed, remaining, _ = storage.eval_token_bucket("u:fresh", 5, 0.0, 10)
        assert allowed is False and remaining == 5
        assert adapter.statements == 1
        state = storage.get_bucket("u:fresh")
        assert state is not None and state["tokens"] == 5.0

        adapter.statements = 0
        allowed, remaining, _ = storage.eval_token_bucket("u:fresh", 5, 0.0, 10)
        assert allowed is False and remaining == 5
        assert adapter.statements == 2
        state = storage.get_bucket("u:fresh")
        assert state is not None and state["tokens"] == 5.0

    def test_token_bucket_steady_impossible_with_refill(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        adapter.execute(
            "INSERT INTO ratelimit_buckets (key, tokens, last_update, expires_at)"
            " VALUES (?, ?, ?, ?)",
            ("k", 1.0, time.time() - 2, time.time() + 9999),
        )
        adapter.statements = 0
        allowed, remaining, reset = storage.eval_token_bucket("k", 5, 1.0, 10)
        assert allowed is False and remaining == 3
        assert reset == pytest.approx(7.0, abs=0.1)
        assert adapter.statements == 2

    def test_token_bucket_null_clock_impossible_denies_and_normalises(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        adapter.execute(
            "INSERT INTO ratelimit_buckets (key, tokens, last_update, expires_at)"
            " VALUES (?, ?, NULL, ?)",
            ("k2", 3.0, time.time() + 9999),
        )
        allowed, remaining, _ = storage.eval_token_bucket("k2", 5, 0.0, 10)
        assert allowed is False and remaining == 3
        row = storage.get_bucket("k2")
        assert row is not None and row["last_update"] is not None

    def test_fused_fresh_key_skips_reread(self) -> None:
        # Bucket creation must not re-SELECT the fresh row only to CAS
        # against it: SELECT (miss) + INSERT of the already-spent
        # balance and quota (insert_or_ignore's bool proves this call
        # created it, so spend+quota land exactly once in the INSERT)
        # = 2 statements for a fresh fused spend.
        cfg = _config(hourly_limit=100)
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        adapter.statements = 0
        allowed, remaining, _, applied = self._fused(storage, cfg)
        assert allowed is True and applied is True and remaining == 9
        assert adapter.statements == 2
        state = storage.get_bucket("u:1")
        assert state is not None
        assert state["tokens"] == 9.0 and state["hourly_count"] == 1

        # Fresh key with cost > capacity: denial is computed from the
        # synthesized full bucket (SELECT + INSERT = 2 statements); the
        # created bucket stays untouched and no quota is consumed.
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        adapter.statements = 0
        allowed, remaining, _, applied = storage.eval_token_bucket_with_secondary(
            "u:1",
            5,
            0.0,
            10,
            cfg.hourly_limit,
            cfg.daily_limit,
            _UNIX_NOW,
            5,
            apply_secondary=lambda s: apply_secondary_limits(s, cfg, 10, _UNIX_NOW),
        )
        assert allowed is False and applied is True and remaining == 5
        assert adapter.statements == 2
        state = storage.get_bucket("u:1")
        assert state is not None and state["tokens"] == 5.0
        assert "hourly_count" not in state

    def test_fused_denied_writes_nothing(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        allowed, _, _ = storage.eval_token_bucket("u:1", 10, 1.0, 10)
        assert allowed is True  # drained to zero

        adapter.statements = 0
        adapter.inserts = 0
        for _ in range(20):
            allowed, remaining, _, applied = storage.eval_token_bucket_with_secondary(
                "u:1",
                10,
                1.0,
                1,
                5,
                None,
                _UNIX_NOW,
                10,
                apply_secondary=lambda s: apply_secondary_limits(
                    s, _config(hourly_limit=5), 1, _UNIX_NOW
                ),
            )
            assert allowed is False and remaining == 0 and applied is True
        assert adapter.inserts == 0
        assert adapter.statements <= 20 + 4

    def test_update_bucket_steady_state_never_inserts(self) -> None:
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)

        def bump(state: Dict[str, Any]) -> None:
            state["hourly_count"] = int(state.get("hourly_count", 0)) + 1

        storage.update_bucket("u:1", bump)
        assert adapter.inserts == 1
        adapter.statements = 0
        adapter.inserts = 0
        for _ in range(20):
            storage.update_bucket("u:1", bump)
        assert adapter.inserts == 0
        assert adapter.statements <= 20 * 2 + 4
        state = storage.get_bucket("u:1")
        assert state is not None
        assert state["hourly_count"] == 21

    def test_update_bucket_fresh_key_skips_reread(self) -> None:
        # Bucket creation must not re-SELECT the fresh row only to CAS
        # against it (mirrors the fused path): SELECT (miss) + INSERT +
        # CAS UPDATE = 3 statements for a fresh key, mutation lands once.
        adapter = _CountingAdapter()
        storage = DatabaseStorage(adapter)
        adapter.statements = 0
        adapter.inserts = 0

        def bump(state: Dict[str, Any]) -> None:
            state["hourly_count"] = int(state.get("hourly_count", 0)) + 1

        storage.update_bucket("u:fresh", bump)
        assert adapter.inserts == 1
        assert adapter.statements == 3
        state = storage.get_bucket("u:fresh")
        assert state is not None
        assert state["hourly_count"] == 1
        assert state["tokens"] == 0.0 and state["last_update"] is not None
