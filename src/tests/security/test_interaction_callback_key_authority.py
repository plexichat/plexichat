"""Interaction-callback spam cap must not be keyed by a rotatable token.

``respond_to_interaction`` is anonymous: the only thing the caller presents is
the interaction token in the URL path. Charging the callback budget to a
fingerprint of that token hands every caller a fresh budget simply by changing
the path segment. This test drives the route with a stream of distinct tokens
and requires the cap to accumulate across them.
"""

import itertools

import pytest
from fastapi import HTTPException

from src.api.routes import applications as routes
from src.core.applications.models import InteractionResponseType

pytestmark = [pytest.mark.unit, pytest.mark.security]


class _CountingLimiter:
    """Minimal atomic-ish counter so the test sees the exact bucket keys."""

    def __init__(self):
        self.keys = []
        self.counts = {}

    def __call__(self, key, limit, window_seconds):
        self.keys.append(key)
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key] <= limit, max(0, limit - self.counts[key])


@pytest.mark.asyncio
async def test_rotating_interaction_token_cannot_reset_callback_budget(monkeypatch):
    counter = _CountingLimiter()
    monkeypatch.setattr(routes, "check_rate_limit", counter)
    # The anonymous route has no session; its only authoritative principal is
    # the trusted client source, so every rotation of the token must land on
    # the same bucket.
    monkeypatch.setattr(
        routes, "get_client_ip", lambda _request: "203.0.113.7", raising=False
    )
    monkeypatch.setattr(
        routes.applications,
        "create_interaction_response",
        lambda **_kwargs: True,
    )

    body = routes.InteractionCallbackRequest(
        application_id=42, type=InteractionResponseType.PONG
    )

    throttled = False
    # One extra attempt past the cap: with a per-token bucket every call is
    # the first for its own key and the cap is never reached.
    for i in range(routes._INTERACTION_CALLBACK_LIMIT + 1):
        try:
            await routes.respond_to_interaction(
                f"int.{i}.unrelated-rotated-secret", body
            )
        except HTTPException as exc:
            assert exc.status_code == 429
            throttled = True
            break

    assert throttled, (
        "rotating the caller-supplied interaction_token minted a fresh "
        "callback bucket and evaded the 429 cap"
    )
    assert len(set(counter.keys)) == 1, (
        "callback budget must accumulate on the trusted principal, not on "
        f"the rotated token; saw {sorted(set(counter.keys))}"
    )


@pytest.mark.asyncio
async def test_malformed_source_cannot_mint_fresh_callback_bucket(monkeypatch):
    """Unparseable source strings fold to one floor instead of new buckets."""
    counter = _CountingLimiter()
    monkeypatch.setattr(routes, "check_rate_limit", counter)
    sources = itertools.cycle(["garbage-A", "garbage-B", "garbage-C"])
    monkeypatch.setattr(routes, "get_client_ip", lambda _request: next(sources))
    monkeypatch.setattr(
        routes.applications,
        "create_interaction_response",
        lambda **_kwargs: True,
    )

    body = routes.InteractionCallbackRequest(
        application_id=42, type=InteractionResponseType.PONG
    )
    throttled = False
    for i in range(routes._INTERACTION_CALLBACK_LIMIT + 1):
        try:
            await routes.respond_to_interaction(
                f"int.{i}.rotated-secret", body, request=object()
            )
        except HTTPException as exc:
            assert exc.status_code == 429
            throttled = True
            break

    assert throttled, "rotating a malformed source reset the callback budget"
    assert len(set(counter.keys)) == 1, sorted(set(counter.keys))
