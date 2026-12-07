"""SECURITY: exact-username discovery must not resolve a two-way blocked user.

``GET /users/search`` calls ``auth.get_user_by_username`` directly, so unlike
``/search/users`` (the core user search) it never applied the two-way block
boundary: a blocked counterparty stayed resolvable by exact username. The
block must be indistinguishable from a missing account (generic 404), matching
the friend-request route's block-oracle convention.

These tests call the handler directly with fake auth/relationship objects.
"""

import asyncio

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.users import discovery as discovery_route

pytestmark = [pytest.mark.unit, pytest.mark.security]

VIEWER = 7001
BLOCKED = 8001
OTHER = 8002


class _Token:
    token_type = "user"
    user_id = VIEWER


class _User:
    def __init__(self, user_id):
        self.id = user_id
        self.username = f"user-{user_id}"


class _Auth:
    def get_user_by_username(self, username):
        if username == "blocked-user":
            return _User(BLOCKED)
        if username == "other-user":
            return _User(OTHER)
        return None


class _Relationships:
    """Minimal relationship source mirroring the manager's two-way contract."""

    def __init__(self, blocked_pairs=(), *, raise_on_check=False):
        self.blocked_pairs = set(blocked_pairs)
        self.raise_on_check = raise_on_check

    def is_blocked_by_either(self, a, b):
        if self.raise_on_check:
            raise RuntimeError("relationships store unavailable")
        return (int(a), int(b)) in self.blocked_pairs or (
            int(b),
            int(a),
        ) in self.blocked_pairs

    def get_all_blocked_ids(self, user_id):
        if self.raise_on_check:
            raise RuntimeError("relationships store unavailable")
        blocked = set()
        for blocker, blocked in self.blocked_pairs:
            if blocker == int(user_id):
                blocked.add(blocked)
            if blocked == int(user_id):
                blocked.add(blocker)
        return sorted(blocked)


class _SetsOnly:
    """Alternate relationship object exposing only the block sets."""

    def __init__(self, relationships):
        self._relationships = relationships

    def get_all_blocked_ids(self, user_id):
        return self._relationships.get_all_blocked_ids(user_id)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    import src.core.database.cache.rate_limit as rate_limit

    monkeypatch.setattr(rate_limit, "check_rate_limit", lambda *a, **k: (True, 10))
    monkeypatch.setattr(api, "get_auth", lambda: _Auth())
    monkeypatch.setattr(
        discovery_route,
        "_user_to_public_response",
        lambda user: {"id": int(user.id)},
    )


def _call(monkeypatch, relationships, username="blocked-user"):
    monkeypatch.setattr(api, "get_relationships", lambda: relationships)
    handler = discovery_route.DiscoveryMixin().search_user_by_username
    return asyncio.run(handler(username=username, current_user=_Token()))


def _expect_not_found(monkeypatch, relationships):
    with pytest.raises(HTTPException) as exc:
        _call(monkeypatch, relationships)
    assert exc.value.status_code == 404
    assert exc.value.detail["error"]["message"] == "User not found"


def test_blocked_user_is_not_resolvable(monkeypatch):
    """A user who blocked the caller must not be found by exact username."""
    _expect_not_found(monkeypatch, _Relationships([(BLOCKED, VIEWER)]))


def test_caller_blocked_user_is_not_resolvable(monkeypatch):
    """The reverse direction (caller blocked the user) is hidden too."""
    _expect_not_found(monkeypatch, _Relationships([(VIEWER, BLOCKED)]))


def test_block_lookup_failure_fails_closed(monkeypatch):
    """An unavailable block lookup must deny, never fall back to allowed."""
    _expect_not_found(monkeypatch, _Relationships(raise_on_check=True))


def test_block_set_only_relationship_source_is_honoured(monkeypatch):
    """Alternate relationship objects exposing only block sets still deny."""
    _expect_not_found(
        monkeypatch, _SetsOnly(_Relationships([(BLOCKED, VIEWER)]))
    )


def test_unblocked_user_still_resolves(monkeypatch):
    """Positive control: no block relationship keeps discovery working."""
    result = _call(monkeypatch, _Relationships(), username="other-user")
    assert result == {"id": OTHER}


def test_unconfigured_block_source_does_not_hide_users(monkeypatch):
    """An importable but unconfigured relationships facade is not a deny."""

    class _Unconfigured:
        def is_setup(self):
            return False

        def is_blocked_by_either(self, a, b):
            raise AssertionError("unconfigured source must not be queried")

    result = _call(monkeypatch, _Unconfigured(), username="other-user")
    assert result == {"id": OTHER}
