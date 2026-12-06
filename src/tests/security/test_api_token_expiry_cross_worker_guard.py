"""API-token expiry changes must be re-read on a warm cache hit (fail closed).

``verify_api_access_token`` memoises a read-only verdict in a *process-local*
``BoundedLRU``. The cache-hit authoritative re-check
(``_api_token_verdict_still_authoritative``) re-reads the revoked flag, the owner
account state and the network scope, but it used to leave
``verdict['expires_at']`` untouched. The use-time expiry check then compared
that stale cached timestamp, so an expiry change committed by a peer worker
(``update_api_access_token``) could not reach this worker: a token whose
authoritative expiry had been moved into the past kept authenticating until the
local TTL expired.

Run with::

    pytest -n 0 src/tests/security/test_api_token_expiry_cross_worker_guard.py
"""

from __future__ import annotations

import time

import pytest

from src.core.auth._lazy import _get_auth_manager
import src.core.auth.managers.api_token as api_token_mod
from src.core.bounded_lru import BoundedLRU

pytestmark = [pytest.mark.auth, pytest.mark.security]

_IP = "203.0.113.21"
_UA = "expiry-cross-worker-guard/1.0"


def _fresh_worker_cache() -> BoundedLRU:
    """A distinct process-local verification cache (one per simulated worker)."""
    return BoundedLRU(
        max_entries=api_token_mod._API_TOKEN_VERIFY_MAX_ENTRIES,
        max_bytes=api_token_mod._API_TOKEN_VERIFY_MAX_BYTES,
        ttl_seconds=api_token_mod._API_TOKEN_VERIFY_TTL_SECONDS,
    )


def test_expiry_shortened_on_peer_denies_warm_verdict(auth_manager, monkeypatch):
    """A peer's new (past) expiry must not be masked by our cached timestamp."""
    mgr = _get_auth_manager().get_instance()
    token = mgr.create_api_access_token("expiry-cross-worker", created_by=1)

    worker_b = _fresh_worker_cache()
    monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", worker_b)
    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP, user_agent=_UA) is True
    )
    assert len(worker_b) == 1, "worker B must hold a warm cached verdict"

    # A peer worker shortens the expiry to the past (expiry-based disable).
    # It clears its own local cache, not worker B's.
    past = int(time.time() * 1000) - 60_000
    monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", _fresh_worker_cache())
    updated = mgr.update_api_access_token(token.id, updated_by=1, expires_at=past)
    assert updated is not None and updated.expires_at == past
    assert len(worker_b) == 1, "the peer update must not clear worker B's cache"

    monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", worker_b)
    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP, user_agent=_UA)
        is False
    ), "token with an expired authoritative expiry was replayed from a cached timestamp"


def test_live_expiry_still_passes_on_warm_verdict(auth_manager, monkeypatch):
    """Non-vacuity: the re-check must not deny a token whose expiry is live."""
    mgr = _get_auth_manager().get_instance()
    token = mgr.create_api_access_token(
        "expiry-cross-worker-live",
        created_by=1,
        expires_at=int(time.time() * 1000) + 600_000,
    )
    worker_b = _fresh_worker_cache()
    monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", worker_b)
    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP, user_agent=_UA) is True
    )
    assert len(worker_b) == 1
    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP, user_agent=_UA) is True
    ), "a still-live token must survive the authoritative expiry re-check"
