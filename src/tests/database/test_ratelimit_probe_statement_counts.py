"""Statement-count regression for the probe-first token-bucket spend.

The live rate limiter's database backend used to pay a SELECT followed by a
refill UPDATE and a spend UPDATE on every allowed check.  ``_eval_token_bucket_once``
now folds refill accrual and the spend into ONE statement whose ``RETURNING
tokens`` reports the balance that statement wrote, and runs it FIRST: an allowed
check is a single round trip, and only a zero-row probe (missing row, NULL
numerics, or a clamped balance below ``cost``) falls through to the SELECT that
creates/clocks the row or computes the denial.

That is an accounting contract, not an implementation detail: a caller-supplied
``remaining`` must be the balance THIS spend wrote, refill must be applied
exactly once, and a denied check must persist nothing.  A well-meaning "fix"
that re-reads after the UPDATE, or that re-introduces a separate refill write,
silently doubles the statement count and reopens the lost-update race the folded
statement closed.  Counting statements is how that regression is caught without
a flaky timing assertion.

SQLite runs in CI on every commit.  The same measurements run against a real
PostgreSQL when ``PLEXICHAT_TEST_POSTGRES_DSN`` (or ``PLEXICHAT_TEST_PG_DSN``)
is set, because the probe is dialect-sensitive: ``RETURNING``, the ``REAL``
column's float32 rounding in the CAS predicate, and the ``?`` -> ``%s``
placeholder conversion all only get exercised there.  Without a DSN those
cases skip with a reason rather than passing vacuously.
"""

from __future__ import annotations

import os
import sqlite3
import time
from typing import Any, Iterable, Optional
from urllib.parse import unquote, urlparse

import pytest

from src.core.ratelimit.storage.database import DatabaseStorage

pytestmark = pytest.mark.ratelimit


# --- backends ------------------------------------------------------------


class _CountedBackend:
    """The slice of ``Database`` that ``DatabaseStorage`` actually calls.

    Every call is recorded before it reaches the driver, so the count is the
    number of round trips the storage issues -- not the number of statements the
    driver internally prepares.  ``insert_or_ignore`` is emulated per dialect
    (the counted paths below pre-seed their rows, so it only matters for the
    create path).
    """

    type = "sqlite"

    def __init__(self, conn: Any) -> None:
        self._conn = conn
        self.statements: list[str] = []

    # -- accounting -----------------------------------------------------
    def reset(self) -> None:
        self.statements.clear()

    @property
    def count(self) -> int:
        return len(self.statements)

    # -- dialect hooks ---------------------------------------------------
    def _convert(self, sql: str) -> str:
        return sql

    def _insert_or_ignore_sql(self, table: str, columns: Iterable[str]) -> str:
        names = ", ".join(columns)
        placeholders = ", ".join("?" for _ in columns)
        return f"INSERT OR IGNORE INTO {table} ({names}) VALUES ({placeholders})"

    def _upsert_sql(self, table: str, columns: list, conflict_columns: list) -> str:
        names = ", ".join(columns)
        placeholders = ", ".join("?" for _ in columns)
        assignments = ", ".join(f"{name} = excluded.{name}" for name in columns)
        return (
            f"INSERT INTO {table} ({names}) VALUES ({placeholders}) "
            f"ON CONFLICT ({', '.join(conflict_columns)}) DO UPDATE SET {assignments}"
        )

    @staticmethod
    def _as_row(cursor: Any) -> Optional[dict]:
        row = cursor.fetchone()
        if row is None:
            return None
        names = [column[0] for column in (cursor.description or [])]
        return dict(zip(names, row))

    # -- Database surface ------------------------------------------------
    def execute(self, sql: str, params: tuple = ()) -> Any:
        self.statements.append(sql)
        cursor = self._conn.cursor()
        cursor.execute(self._convert(sql), params)
        return cursor

    def fetch_one(self, sql: str, params: tuple = ()) -> Optional[dict]:
        self.statements.append(sql)
        cursor = self._conn.cursor()
        try:
            cursor.execute(self._convert(sql), params)
            return self._as_row(cursor)
        finally:
            cursor.close()

    def fetch_all(self, sql: str, params: tuple = ()) -> list:
        self.statements.append(sql)
        cursor = self._conn.cursor()
        try:
            cursor.execute(self._convert(sql), params)
            names = [column[0] for column in (cursor.description or [])]
            return [dict(zip(names, row)) for row in cursor.fetchall()]
        finally:
            cursor.close()

    def insert_or_ignore(self, table: str, columns: list, values: tuple) -> bool:
        self.statements.append(f"INSERT OR IGNORE INTO {table}")
        cursor = self._conn.cursor()
        try:
            cursor.execute(self._insert_or_ignore_sql(table, columns), values)
            # Mirror the Database protocol: True only when the row landed.
            return cursor.rowcount > 0
        finally:
            cursor.close()

    def upsert(
        self, table: str, columns: list, values: tuple, conflict_columns: list
    ) -> None:
        self.statements.append(f"UPSERT {table}")
        cursor = self._conn.cursor()
        try:
            cursor.execute(
                self._convert(self._upsert_sql(table, columns, conflict_columns)),
                values,
            )
        finally:
            cursor.close()

    def rollback(self) -> None:
        self._conn.rollback()


class _PostgresBackend(_CountedBackend):
    """Same shim over pg8000: real ``%s`` placeholders and real ``RETURNING``."""

    type = "postgres"

    def _convert(self, sql: str) -> str:
        return sql.replace("?", "%s")

    def _insert_or_ignore_sql(self, table: str, columns: Iterable[str]) -> str:
        names = ", ".join(columns)
        placeholders = ", ".join("%s" for _ in columns)
        return f"INSERT INTO {table} ({names}) VALUES ({placeholders}) ON CONFLICT DO NOTHING"

    def _upsert_sql(self, table: str, columns: list, conflict_columns: list) -> str:
        names = ", ".join(columns)
        placeholders = ", ".join("%s" for _ in columns)
        assignments = ", ".join(f"{name} = excluded.{name}" for name in columns)
        return (
            f"INSERT INTO {table} ({names}) VALUES ({placeholders}) "
            f"ON CONFLICT ({', '.join(conflict_columns)}) DO UPDATE SET {assignments}"
        )


def _dsn() -> str:
    return os.environ.get("PLEXICHAT_TEST_POSTGRES_DSN") or os.environ.get(
        "PLEXICHAT_TEST_PG_DSN", ""
    )


def _connect_postgres(dsn: str) -> Any:
    import pg8000.dbapi  # local import: SQLite-only runs never need it

    parsed = urlparse(dsn)
    return pg8000.dbapi.connect(
        user=unquote(parsed.username or ""),
        password=unquote(parsed.password or ""),
        host=parsed.hostname or "127.0.0.1",
        port=parsed.port or 5432,
        database=(parsed.path or "/postgres").lstrip("/"),
    )


def _storage(
    backend: _CountedBackend, monkeypatch: pytest.MonkeyPatch
) -> DatabaseStorage:
    storage = DatabaseStorage(backend)
    # The cap prune is a separate, throttled write-path maintenance pass; it
    # would add two statements every tenth write and blur the per-check count
    # this module is about. It has its own coverage.
    monkeypatch.setattr(storage, "_maybe_enforce_cap", lambda: None)
    return storage


def _seed(
    backend: _CountedBackend, storage: DatabaseStorage, key: str, tokens: float
) -> float:
    """Install a row with a KNOWN clock, then reset the counter."""
    now = time.time() - 1.0
    backend.reset()
    storage.set_bucket(key, {"tokens": tokens, "last_update": now})
    backend.reset()
    return now


def _stored(backend: _CountedBackend, key: str) -> tuple:
    backend.reset()
    row = backend.fetch_one(
        "SELECT tokens, last_update FROM ratelimit_buckets WHERE key = ?", (key,)
    )
    backend.reset()
    assert row is not None
    return float(row["tokens"]), float(row["last_update"])


# --- SQLite: the accounting contract ------------------------------------


def test_allowed_check_is_one_statement(monkeypatch: pytest.MonkeyPatch) -> None:
    """An allowed spend is one round trip and reports the balance it wrote."""
    conn = sqlite3.connect(":memory:")
    backend = _CountedBackend(conn)
    storage = _storage(backend, monkeypatch)

    _seed(backend, storage, "allow", tokens=100.0)
    balances = []
    for _ in range(20):
        allowed, remaining, reset_after = storage.eval_token_bucket(
            "allow", 100, 0.0, 1
        )
        assert allowed is True
        assert reset_after == 0.0
        balances.append(remaining)

    assert backend.count == 20, (
        "an allowed check must be exactly one statement (the folded "
        f"refill+spend UPDATE with RETURNING), saw {backend.count} for 20 checks: "
        f"{backend.statements}"
    )
    assert balances == list(range(99, 79, -1))
    assert _stored(backend, "allow")[0] == 80.0


def test_denied_check_is_two_statements_and_writes_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A denied check pays the failed probe plus one SELECT -- and no write."""
    conn = sqlite3.connect(":memory:")
    backend = _CountedBackend(conn)
    storage = _storage(backend, monkeypatch)

    seeded_at = _seed(backend, storage, "deny", tokens=0.0)
    for _ in range(20):
        # No refill: the empty bucket stays unaffordable for every check, so
        # each one takes the zero-row probe -> SELECT denial path.
        allowed, remaining, reset_after = storage.eval_token_bucket("deny", 100, 0.0, 1)
        assert allowed is False
        assert remaining == 0
        assert reset_after == 86400.0

    assert backend.count == 40, (
        "a denied check must be the zero-row probe plus one diagnostic SELECT "
        f"(no refill write), saw {backend.count} for 20 checks: {backend.statements}"
    )
    tokens, last_update = _stored(backend, "deny")
    assert tokens == 0.0
    assert last_update == pytest.approx(seeded_at), (
        "a denied check must persist nothing: refill accrues from last_update by "
        "formula, so writing the clock here would be a write per denied request"
    )


def test_fused_allowed_check_is_two_statements(monkeypatch: pytest.MonkeyPatch) -> None:
    """Spend + hourly/daily quotas land in ONE CAS pass: read and write only."""
    conn = sqlite3.connect(":memory:")
    backend = _CountedBackend(conn)
    storage = _storage(backend, monkeypatch)

    _seed(backend, storage, "fused-allow", tokens=100.0)

    def quota(state: dict) -> Optional[float]:
        state["hour_count"] = state.get("hour_count", 0) + 1
        return None

    now = time.time()
    for _ in range(20):
        allowed, remaining, reset_after, applied = (
            storage.eval_token_bucket_with_secondary(
                "fused-allow",
                capacity=100,
                refill_rate=0.0,
                cost=1,
                hourly_limit=1000,
                daily_limit=0,
                unix_now=now,
                effective_limit=100,
                ttl=86400,
                apply_secondary=quota,
            )
        )
        assert (allowed, applied, reset_after) == (True, True, 0.0)

    assert backend.count == 40, (
        "the fused path must be one read plus one guarded write per allowed "
        f"check (no separate quota write), saw {backend.count} for 20 checks: "
        f"{backend.statements}"
    )
    assert _stored(backend, "fused-allow")[0] == 80.0


def test_fused_denied_check_is_one_statement(monkeypatch: pytest.MonkeyPatch) -> None:
    """A denied fused check is the single read; quotas are not consulted."""
    conn = sqlite3.connect(":memory:")
    backend = _CountedBackend(conn)
    storage = _storage(backend, monkeypatch)

    _seed(backend, storage, "fused-deny", tokens=0.0)
    calls: list = []

    def quota(state: dict) -> Optional[float]:
        calls.append(dict(state))
        return None

    for _ in range(20):
        allowed, remaining, reset_after, applied = (
            storage.eval_token_bucket_with_secondary(
                "fused-deny",
                capacity=100,
                refill_rate=0.0,
                cost=1,
                hourly_limit=1000,
                daily_limit=0,
                unix_now=time.time(),
                effective_limit=100,
                ttl=86400,
                apply_secondary=quota,
            )
        )
        assert (allowed, applied) == (False, True)
        assert remaining == 0

    assert backend.count == 20, (
        "a denied fused check must stop at the read (no probe, no write), saw "
        f"{backend.count} for 20 checks: {backend.statements}"
    )
    assert calls == [], "the quota callback must not run on a denied check"


# --- PostgreSQL: the same contract on the dialect the probe targets ------


@pytest.fixture()
def postgres_backend() -> Any:
    dsn = _dsn()
    if not dsn:
        pytest.skip(
            "set PLEXICHAT_TEST_POSTGRES_DSN=postgresql://user:pass@host:5432/db to "
            "run the PostgreSQL statement-count cases"
        )
    try:
        conn = _connect_postgres(dsn)
    except Exception as error:  # pragma: no cover - environment dependent
        pytest.skip(f"PostgreSQL unavailable at {_dsn()}: {error}")
    backend = _PostgresBackend(conn)
    yield backend
    conn.close()


def test_postgres_allowed_and_denied_counts_match_sqlite(
    postgres_backend: _PostgresBackend, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The folded probe is dialect-independent: same counts, same balances.

    This is the case that would catch a PostgreSQL-only regression in
    ``RETURNING`` handling or in the ``REAL`` CAS predicate, where the write
    lands but its row cannot be read back and the storage falls into the
    re-read branch (an extra statement per check).
    """
    storage = _storage(postgres_backend, monkeypatch)
    table = "ratelimit_buckets"

    # Fresh table: the fixture owns a database other tests may share.
    postgres_backend.reset()
    storage._db.execute(f"DELETE FROM {table}")

    _seed(postgres_backend, storage, "pg-allow", tokens=100.0)
    balances = []
    for _ in range(20):
        allowed, remaining, reset_after = storage.eval_token_bucket(
            "pg-allow", 100, 0.0, 1
        )
        assert (allowed, reset_after) == (True, 0.0)
        balances.append(remaining)
    allowed_statements = postgres_backend.count

    _seed(postgres_backend, storage, "pg-deny", tokens=0.0)
    for _ in range(20):
        allowed, remaining, _ = storage.eval_token_bucket("pg-deny", 100, 0.0, 1)
        assert allowed is False
        assert remaining == 0
    denied_statements = postgres_backend.count

    _seed(postgres_backend, storage, "pg-fused", tokens=100.0)

    def quota(state: dict) -> Optional[float]:
        state["hour_count"] = state.get("hour_count", 0) + 1
        return None

    for _ in range(20):
        allowed, _remaining, _reset, applied = storage.eval_token_bucket_with_secondary(
            "pg-fused",
            capacity=100,
            refill_rate=0.0,
            cost=1,
            hourly_limit=1000,
            daily_limit=0,
            unix_now=time.time(),
            effective_limit=100,
            ttl=86400,
            apply_secondary=quota,
        )
        assert (allowed, applied) == (True, True)
    fused_statements = postgres_backend.count

    assert allowed_statements == 20, (
        f"allowed={allowed_statements}: {postgres_backend.statements}"
    )
    assert denied_statements == 40, (
        f"denied={denied_statements}: {postgres_backend.statements}"
    )
    assert fused_statements == 40, (
        f"fused={fused_statements}: {postgres_backend.statements}"
    )
    assert balances == list(range(99, 79, -1))
    assert _stored(postgres_backend, "pg-allow")[0] == 80.0
    assert _stored(postgres_backend, "pg-fused")[0] == 80.0
