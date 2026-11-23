"""A locked/disabled account must not keep a usable API access token.

This is a different credential from the OAuth grants (and a different trigger
from password change): a personal ``auth_api_access_tokens`` bearer is verified
by ``verify_api_access_token`` against only its own row (revoked flag, exact
secret, expiry). Admin lock/suspend sets ``account_locked = 1`` and revokes
session rows, but never touches API token rows, so the token keeps working.

It also survives across workers: the verdict cache is a *process-local*
``BoundedLRU``. A worker that verified the token before the ban keeps a warm
``authentic=True`` verdict; the cross-worker re-check on a cache hit reads only
the token's ``revoked`` flag, so a disabled owner's credential keeps
authenticating on that worker until cache expiry. The disable must be enforced
at the authoritative DB layer, which every worker reads.
"""

from __future__ import annotations

import uuid
from unittest.mock import patch

import pytest

import src.core.auth.managers.api_token as api_token_mod
from src.core.auth._lazy import _get_auth_manager
from src.core.bounded_lru import BoundedLRU
from src.utils import encryption

pytestmark = pytest.mark.auth

_IP = "203.0.113.77"
_UA = "disabled-owner-api-token/1.0"


def _worker_cache() -> BoundedLRU:
    """A distinct process-local verdict cache (one per simulated worker)."""
    return BoundedLRU(
        max_entries=api_token_mod._API_TOKEN_VERIFY_MAX_ENTRIES,
        max_bytes=api_token_mod._API_TOKEN_VERIFY_MAX_BYTES,
        ttl_seconds=api_token_mod._API_TOKEN_VERIFY_TTL_SECONDS,
    )


class TestDisabledAccountApiToken:
    def test_locked_account_api_token_denied_on_warm_and_cold_workers(
        self, db, auth_manager, pii_gen, monkeypatch
    ) -> None:
        from src.core.admin.users import lock_user

        mgr = _get_auth_manager().get_instance()
        unique = uuid.uuid4().hex[:8]
        with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
            user = auth_manager.register(
                username=f"locked_api_{unique}",
                email=pii_gen.email(),
                password="TestPass123!",
            )
        user_id = int(user.id)
        token = mgr.create_api_access_token("locked-owner", created_by=user_id)

        # Worker B verifies while the account is live: its local verdict cache
        # becomes warm with authentic=True.
        worker_b = _worker_cache()
        monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", worker_b)
        assert (
            mgr.verify_api_access_token(
                token.token, ip_address=_IP, user_agent=_UA
            )
            is True
        )
        assert len(worker_b) == 1, "non-vacuity: worker B must hold a warm verdict"

        # --- The admin bans/suspends the account. ---
        assert lock_user(db, user_id, 3600, auth_manager) is True
        row = db.fetch_one(
            "SELECT account_locked FROM auth_users WHERE id = ?", (user_id,)
        )
        assert row and row["account_locked"] == 1, "account must really be disabled"
        assert len(worker_b) == 1, "disable must not eagerly clear a sibling worker's cache"

        # A warm verdict on the sibling worker must fail closed: the ban is a
        # DB fact every worker must observe, not a local cache eviction.
        assert (
            mgr.verify_api_access_token(
                token.token, ip_address=_IP, user_agent=_UA
            )
            is False
        )

        # A cold verifier (another worker with an empty cache) must deny too.
        monkeypatch.setattr(api_token_mod, "_API_TOKEN_VERIFY_CACHE", _worker_cache())
        assert (
            mgr.verify_api_access_token(
                token.token, ip_address=_IP, user_agent=_UA
            )
            is False
        )
