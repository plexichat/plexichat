"""SEC-194: the OAuth pending-state flood cap keys on a canonical IP bucket.

``OAuthStateManager.create_state`` enforces ``max_states_per_ip`` with an
atomic guarded INSERT. Before this fix the guard counted rows by the raw
``ip_address`` string supplied by the trusted-proxy resolver. A client behind
a trusted proxy controls that spelling via ``X-Forwarded-For``, so IPv6 case /
zero-compression, the IPv4-mapped alias, padding whitespace, or arbitrary junk
each minted a fresh ten-state budget. The cap now charges
``canonical_rate_limit_ip``: equivalent spellings share one budget, junk folds
onto the shared ``UNKNOWN_IP_PRINCIPAL`` bucket, and distinct hosts stay
independent.
"""

from __future__ import annotations

import sqlite3

from src.core.auth.oauth.state import OAuthStateManager
from src.core.auth.rate_limit_ip_principal import (
    UNKNOWN_IP_PRINCIPAL,
    canonical_rate_limit_ip,
)


class _DB:
    """Minimal SQLite-backed Database stand-in (type=sqlite skips advisory locks)."""

    type = "sqlite"

    def __init__(self) -> None:
        self._conn = sqlite3.connect(":memory:")
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(
            """CREATE TABLE auth_oauth_states (
                id INTEGER PRIMARY KEY,
                state_hash TEXT NOT NULL UNIQUE,
                provider TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                used INTEGER DEFAULT 0,
                nonce_hash TEXT,
                pkce_challenge TEXT,
                ip_address TEXT,
                cookie_issued INTEGER DEFAULT 0
            )"""
        )
        self._conn.commit()

    def convert_schema(self, schema: str) -> str:
        return schema

    def begin_transaction(self) -> None:
        pass

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def execute(self, sql, params=()):
        return self._conn.execute(sql, params)

    def fetch_one(self, sql, params=()):
        row = self._conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def count_for(self, principal: str) -> int:
        return int(
            self._conn.execute(
                "SELECT COUNT(*) AS n FROM auth_oauth_states WHERE ip_address = ?",
                (principal,),
            ).fetchone()["n"]
        )


def _manager(db: _DB, cap: int) -> OAuthStateManager:
    return OAuthStateManager(db, {"max_states_per_ip": cap, "state_ttl_seconds": 600})


def test_equivalent_spellings_share_one_budget() -> None:
    # IPv4-mapped alias, padding whitespace and the plain address are one host.
    spellings = [
        "203.0.113.7",
        " ::ffff:203.0.113.7 ",
        "::ffff:203.0.113.7",
        "203.0.113.7 ",
    ]
    assert {canonical_rate_limit_ip(s) for s in spellings} == {"203.0.113.7"}

    db = _DB()
    manager = _manager(db, cap=2)
    admitted = [
        manager.create_state("google", "https://example.com/cb", ip_address=s)
        for s in spellings
    ]
    assert [s is not None for s in admitted] == [True, True, False, False]
    assert db.count_for("203.0.113.7") == 2
    for spelling in spellings:
        if canonical_rate_limit_ip(spelling) != spelling:
            assert db.count_for(spelling) == 0


def test_ipv6_case_and_zero_compression_share_one_budget() -> None:
    spellings = ["2001:0DB8:0000::0001", "2001:db8::1", " 2001:db8:0:0::1 "]
    assert {canonical_rate_limit_ip(s) for s in spellings} == {"2001:db8::1"}

    db = _DB()
    manager = _manager(db, cap=1)
    assert (
        manager.create_state(
            "google", "https://example.com/cb", ip_address=spellings[0]
        )
        is not None
    )
    assert (
        manager.create_state(
            "google", "https://example.com/cb", ip_address=spellings[1]
        )
        is None
    )
    assert db.count_for("2001:db8::1") == 1


def test_junk_spellings_collapse_to_shared_unknown_bucket() -> None:
    junk = ["not-an-ip", "garbage-2", "  :: bananas  ", "???"]
    assert {canonical_rate_limit_ip(s) for s in junk} == {UNKNOWN_IP_PRINCIPAL}

    db = _DB()
    manager = _manager(db, cap=1)
    results = [
        manager.create_state("google", "https://example.com/cb", ip_address=s)
        for s in junk
    ]
    assert [r is not None for r in results] == [True, False, False, False]
    assert db.count_for(UNKNOWN_IP_PRINCIPAL) == 1


def test_distinct_hosts_keep_independent_budgets() -> None:
    hosts = ["203.0.113.7", "203.0.113.8", "2001:db8::1"]
    assert len({canonical_rate_limit_ip(h) for h in hosts}) == 3

    db = _DB()
    manager = _manager(db, cap=1)
    for host in hosts:
        assert (
            manager.create_state("google", "https://example.com/cb", ip_address=host)
            is not None
        )
    for host in hosts:
        assert db.count_for(canonical_rate_limit_ip(host)) == 1
