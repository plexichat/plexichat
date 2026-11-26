"""API access-token network scope must propagate across workers (fail closed).

``verify_api_access_token`` memoises its read-only verdict in a *process-local*
``BoundedLRU``. The cache-hit authoritative re-check re-reads the revoked flag
and the owner's account state, but it did not re-read the token's ``scope_mode``
or its IP/CIDR scopes. An administrator who tightens that policy on worker A
(switching mode to ``enforce`` or adding a restrictive scope) cannot clear
worker B's process-local cache: for the rest of the TTL a warm verdict keeps
granting access from a now-disallowed network -- the credential grants more
than its currently configured scope.

These guards prove the gap with a two-worker test (two distinct cache
instances, one shared authoritative DB) and pin the fail-closed re-check.
"""

from __future__ import annotations

import pytest

from src.core.auth._lazy import _get_auth_manager
import src.core.auth.managers.api_token as api_token_mod
from src.core.bounded_lru import BoundedLRU

pytestmark = [pytest.mark.auth, pytest.mark.security]

_IP = "203.0.113.10"
_ALLOWED_IP = "198.51.100.5"
_UA = "scope-cross-worker/1.0"


@pytest.fixture(autouse=True)
def _isolate_verify_cache():
    api_token_mod._invalidate_api_token_verify_cache()
    yield
    api_token_mod._invalidate_api_token_verify_cache()


def _worker_cache() -> BoundedLRU:
    """A distinct process-local verification cache (one per simulated worker)."""
    return BoundedLRU(
        max_entries=api_token_mod._API_TOKEN_VERIFY_MAX_ENTRIES,
        max_bytes=api_token_mod._API_TOKEN_VERIFY_MAX_BYTES,
        ttl_seconds=api_token_mod._API_TOKEN_VERIFY_TTL_SECONDS,
    )


def test_adding_scope_on_one_worker_denies_warm_verdict_on_another(
    auth_manager, monkeypatch
):
    """An added IP/CIDR scope must reach a warm verdict on another worker."""
    mgr = _get_auth_manager().get_instance()
    # Enforce-mode token with no scopes currently allows every source IP.
    token = mgr.create_api_access_token(
        "scope-cross-worker-add", created_by=1, scope_mode="enforce"
    )

    worker_b = _worker_cache()
    monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", worker_b)
    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP, user_agent=_UA) is True
    )
    assert len(worker_b) == 1, "worker B must hold a warm positive verdict"

    # A peer worker adds a CIDR scope that does not include _IP. That worker's
    # local cache is cleared, but worker B's process-local cache is not.
    monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", _worker_cache())
    added = mgr.add_api_access_token_scope(token.id, "cidr", "198.51.100.0/24", 1)
    assert added is not None

    monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", worker_b)
    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP, user_agent=_UA)
        is False
    ), "a warm verdict outlived a scope tightening on another worker"
    # An IP inside the new scope is still allowed: the re-check recomputes the
    # real binding, it does not blanket-deny every cached verdict.
    assert (
        mgr.verify_api_access_token(
            token.token, ip_address=_ALLOWED_IP, user_agent=_UA
        )
        is True
    )


def test_scope_mode_tightening_on_one_worker_denies_warm_verdict_on_another(
    auth_manager, monkeypatch
):
    """A mode-only switch to "enforce" must reach a warm verdict elsewhere."""
    mgr = _get_auth_manager().get_instance()
    # Mode "none" ignores the restrictive scope, so _IP is allowed.
    token = mgr.create_api_access_token(
        "scope-cross-worker-mode", created_by=1, scope_mode="none"
    )
    mgr.add_api_access_token_scope(token.id, "ip", _ALLOWED_IP, 1)

    worker_b = _worker_cache()
    monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", worker_b)
    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP, user_agent=_UA) is True
    )
    assert len(worker_b) == 1

    monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", _worker_cache())
    updated = mgr.update_api_access_token(token.id, updated_by=1, scope_mode="enforce")
    assert updated is not None and updated.scope_mode == "enforce"

    monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", worker_b)
    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP, user_agent=_UA)
        is False
    ), "a mode-only tightening did not reach the warm verdict on another worker"
