"""Rotated forwarding-header spellings must not mint fresh OAuth state buckets.

``get_client_ip`` deliberately returns the *wire* spelling of an X-Forwarded-For
hop verbatim; it does not canonicalize. ``OAuthStateManager.create_state`` used
that raw value both as the stored ``auth_oauth_states.ip_address`` and in the
``WHERE ip_address = ?`` pending-state count (advisory check and guarded
INSERT). A caller behind a trusted proxy can rotate equivalent spellings of one
host (IPv6 compressed/expanded/upper-case) and receive a fresh
``max_states_per_ip`` budget for every spelling.

Non-vacuity: the test first proves the rotated headers really do produce three
different raw resolver outputs, then drives the real manager with those values.
With a cap of 2 and three spellings of one host, the unfixed tree mints three
states (three buckets); the fixed tree mints exactly two and rejects the third.
Malformed sources fold onto one shared bucket, and a genuinely different IP
still gets its own bucket.

Run with::

    pytest src/tests/security/test_oauth_state_ip_bucket_rotation.py -q -n 0
"""

from __future__ import annotations

import sqlite3

import pytest

import utils.config as config

pytestmark = pytest.mark.security

TRUSTED_PROXY = "10.0.0.1"

# Three wire spellings of ONE host (2001:db8::1). All are accepted by
# ``ipaddress`` and all canonicalize to the same address.
SPELLINGS = (
    "2001:db8::1",
    "2001:0db8::1",
    "2001:DB8:0:0:0:0:0:1",
)
# A different /64, because the rate-limit principal folds IPv6 to its /64:
# two interface identifiers inside one delegated prefix deliberately share a
# bucket (that is what stops identifier rotation minting fresh budgets).
OTHER_HOST = "2001:db8:1::2"
CAP = 2
REDIRECT = "https://example.com/oauth/callback"


def _scope(spelling: str) -> dict:
    return {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/auth/oauth/login",
        "headers": [(b"x-forwarded-for", spelling.encode("ascii"))],
        "client": (TRUSTED_PROXY, 4000),
        "scheme": "http",
        "server": ("testserver", 80),
    }


class _DB:
    """Small sqlite stand-in so the pending-state rows can be inspected."""

    type = "sqlite"

    def __init__(self) -> None:
        self._conn = sqlite3.connect(":memory:")
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(
            """CREATE TABLE auth_oauth_states (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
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

    def convert_schema(self, schema: str) -> str:
        return schema

    def execute(self, sql, params=()):
        return self._conn.execute(sql, params)

    def fetch_one(self, sql, params=()):
        row = self._conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def stored_ips(self) -> list[str]:
        return [
            row[0]
            for row in self._conn.execute(
                "SELECT ip_address FROM auth_oauth_states ORDER BY id"
            )
        ]


def _manager(db: _DB):
    from src.core.auth.oauth.state import OAuthStateManager

    return OAuthStateManager(db, {"max_states_per_ip": CAP, "state_ttl_seconds": 600})


def _trust_proxy(monkeypatch) -> None:
    monkeypatch.setattr(
        config,
        "get",
        lambda key, default=None: (
            {"trusted_proxies": ["10.0.0.0/8"]}
            if key == "api"
            else (default if default is not None else {})
        ),
    )


def test_rotated_xff_spellings_share_one_oauth_state_bucket(monkeypatch) -> None:
    from src.utils.net import get_client_ip

    _trust_proxy(monkeypatch)
    resolved = [get_client_ip(_scope(spelling)) for spelling in SPELLINGS]
    # Non-vacuity: hostile header rotation genuinely changes the raw identity
    # handed to the state manager; the three outputs are not the same string.
    assert len(set(resolved)) == len(SPELLINGS), resolved

    db = _DB()
    manager = _manager(db)
    created = [
        manager.create_state(provider="google", redirect_uri=REDIRECT, ip_address=ip)
        for ip in resolved
    ]
    succeeded = sum(state is not None for state in created)
    assert succeeded == CAP, (
        f"rotated XFF spellings minted {succeeded} independent pending-state "
        f"buckets for one host (cap={CAP}): {resolved}"
    )
    assert len(set(db.stored_ips())) == 1, db.stored_ips()


def test_genuinely_distinct_ip_keeps_its_own_bucket(monkeypatch) -> None:
    from src.utils.net import get_client_ip

    _trust_proxy(monkeypatch)
    first = get_client_ip(_scope(SPELLINGS[0]))
    other = get_client_ip(_scope(OTHER_HOST))
    assert first != other

    db = _DB()
    manager = _manager(db)
    # CAP states from one host exhaust its bucket; a different host still has
    # its own full budget and must be admitted.
    for _ in range(CAP):
        assert (
            manager.create_state(
                provider="google", redirect_uri=REDIRECT, ip_address=first
            )
            is not None
        )
    assert (
        manager.create_state(provider="google", redirect_uri=REDIRECT, ip_address=other)
        is not None
    )
    assert len(set(db.stored_ips())) == 2, db.stored_ips()


def test_malformed_ip_sources_share_one_invalid_bucket() -> None:
    from src.core.auth.rate_limit_ip_principal import UNKNOWN_IP_PRINCIPAL

    db = _DB()
    manager = _manager(db)
    created = [
        manager.create_state(provider="google", redirect_uri=REDIRECT, ip_address=bad)
        for bad in ("not an ip A", "not an ip B", "not an ip C")
    ]
    succeeded = sum(state is not None for state in created)
    assert succeeded == CAP, (
        f"rotated malformed sources minted {succeeded} independent buckets"
    )
    assert set(db.stored_ips()) == {UNKNOWN_IP_PRINCIPAL}, db.stored_ips()
