"""Share-link password-guess cap must not be keyed by a rotatable token.

``resolve_share_link`` / ``share_link_download`` take the bearer token from the
request body. Charging the password-guess budget to a SHA-256 fingerprint of
that token hands every caller a fresh budget simply by changing ``body.token``,
so the cap never bounds a rotation flood. Hashing a freely rotatable value does
not make it an authoritative principal. These tests drive both routes with a
stream of distinct tokens and require the cap to accumulate across them.
"""

from __future__ import annotations

import itertools

import pytest
from fastapi import HTTPException

from src.api.routes.suite.stash import share_links as routes

pytestmark = [pytest.mark.unit, pytest.mark.security]


class _CountingLimiter:
    """Minimal counter so the test sees the exact bucket keys used."""

    def __init__(self):
        self.keys = []
        self.counts = {}

    def __call__(self, key, limit, window_seconds):
        self.keys.append(key)
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key] <= limit, max(0, limit - self.counts[key])


_USER = type("_User", (), {"user_id": 42})()


def _install(monkeypatch):
    counter = _CountingLimiter()
    monkeypatch.setattr(routes, "check_rate_limit", counter)
    # The gate must charge before the manager's password verification; the
    # manager stub is irrelevant to the assertion and may safely fail.
    monkeypatch.setattr(routes, "_manager", lambda: None)
    return counter


@pytest.mark.asyncio
async def test_rotating_share_link_token_cannot_reset_guess_budget(monkeypatch):
    counter = _install(monkeypatch)

    throttled = False
    # One extra attempt past the cap: with a per-token bucket every call is
    # the first for its own key and the cap is never reached.
    for i in range(routes._SHARE_LINK_VERIFY_LIMIT + 1):
        body = routes.StashShareLinkResolveRequest(
            token=f"share.{i}.unrelated-rotated-secret", password="guess"
        )
        try:
            # No Request is supplied: the only caller-supplied value is the
            # token, which must never select the bucket. Once fixed, the
            # trusted-source path folds to the shared fallback.
            await routes.resolve_share_link(body, current_user=_USER)
        except HTTPException as exc:
            if exc.status_code == 429:
                throttled = True
                break
        except Exception:
            pass

    assert throttled, (
        "rotating the caller-supplied share-link token minted a fresh "
        "password-guess bucket and evaded the 429 cap"
    )
    assert len(set(counter.keys)) == 1, (
        "the guess budget must accumulate on the trusted principal, not on "
        f"the rotated token; saw {sorted(set(counter.keys))}"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "handler_name", ["resolve_share_link", "share_link_download"]
)
async def test_both_verify_routes_accumulate_across_rotated_tokens(
    monkeypatch, handler_name
):
    counter = _install(monkeypatch)
    handler = getattr(routes, handler_name)
    throttled = False
    for i in range(routes._SHARE_LINK_VERIFY_LIMIT + 1):
        token = f"share.{i}.rotated-secret"
        body = (
            routes.StashShareLinkResolveRequest(token=token, password="guess")
            if handler_name == "resolve_share_link"
            else routes.StashShareDownloadRequest(token=token, password="guess")
        )
        try:
            await handler(body, current_user=_USER)
        except HTTPException as exc:
            if exc.status_code == 429:
                throttled = True
                break
        except Exception:
            pass

    assert throttled, f"{handler_name} let a rotated token reset the guess budget"
    assert len(set(counter.keys)) == 1, sorted(set(counter.keys))


def test_missing_and_unparseable_sources_share_one_fallback_bucket():
    """Fail-closed shared floors: absent/invalid sources must not mint buckets."""
    assert routes._share_link_verify_key(None) == routes._share_link_verify_key("")
    invalid = routes._share_link_verify_key("not-an-ip")
    assert invalid == routes._share_link_verify_key("another-garbage-source")
    assert invalid != routes._share_link_verify_key("203.0.113.7")


@pytest.mark.asyncio
async def test_rotating_malformed_source_cannot_mint_fresh_bucket(monkeypatch):
    """Unparseable source rotations fold to one floor instead of new buckets."""
    counter = _install(monkeypatch)
    sources = itertools.cycle(["garbage-A", "garbage-B", "garbage-C"])
    monkeypatch.setattr(routes, "get_client_ip", lambda _request: next(sources))

    throttled = False
    for i in range(routes._SHARE_LINK_VERIFY_LIMIT + 1):
        body = routes.StashShareLinkResolveRequest(
            token=f"share.{i}.rotated-secret", password="guess"
        )
        try:
            await routes.resolve_share_link(body, request=object(), current_user=_USER)
        except HTTPException as exc:
            if exc.status_code == 429:
                throttled = True
                break
        except Exception:
            pass

    assert throttled, "rotating a malformed source reset the guess budget"
    assert len(set(counter.keys)) == 1, sorted(set(counter.keys))
