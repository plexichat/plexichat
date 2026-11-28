"""Per-user API access-token creation is bounded at the manager choke point.

Before this guard, ``create_api_access_token`` had no quota at all: any caller
holding ``admin.security.tokens`` (or any internal caller of the exported
manager/token helper) could INSERT permanent bearer credentials forever. The
listing route is paginated, but the table itself grew without bound, and a
single compromised admin could flood it with live keys that all authenticate.

The cap counts active (non-revoked, unexpired) rows from the authoritative
table, so revocation frees capacity and rotation replaces its own credential
rather than consuming an extra slot.
"""

import pytest

from src.core.auth.managers import api_token as api_token_module
from src.core.auth.managers.api_token import (
    _MAX_ACTIVE_ACCESS_TOKENS_PER_USER,
    ApiTokenMixin,
)

pytestmark = [pytest.mark.security, pytest.mark.auth]


def test_production_cap_is_a_bounded_positive_integer() -> None:
    """The shipped constant must stay a real, finite quota."""
    assert isinstance(_MAX_ACTIVE_ACCESS_TOKENS_PER_USER, int)
    assert not isinstance(_MAX_ACTIVE_ACCESS_TOKENS_PER_USER, bool)
    assert 1 <= _MAX_ACTIVE_ACCESS_TOKENS_PER_USER <= 1000
    assert hasattr(ApiTokenMixin, "_assert_api_access_token_capacity")


def test_creation_stops_at_cap_and_revocation_frees_capacity(
    auth_manager, monkeypatch
) -> None:
    cap = 3
    monkeypatch.setattr(api_token_module, "_MAX_ACTIVE_ACCESS_TOKENS_PER_USER", cap)
    owner = 991

    created = [
        auth_manager.create_api_access_token(f"cap-{i}", created_by=owner)
        for i in range(cap)
    ]
    assert all(t.token for t in created)

    def _active_for_owner():
        return [
            t
            for t in auth_manager.list_api_access_tokens(limit=500)
            if t.created_by == owner and not t.revoked
        ]

    assert len(_active_for_owner()) == cap

    # Non-vacuous: without the capacity assertion the N+1th INSERT succeeds.
    with pytest.raises(ValueError, match="Too many active API access tokens"):
        auth_manager.create_api_access_token("cap-overflow", created_by=owner)
    assert len(_active_for_owner()) == cap
    assert all(t.name != "cap-overflow" for t in _active_for_owner())

    # A revoked token must not permanently consume the creator's quota.
    assert auth_manager.revoke_api_access_token(created[0].id, revoked_by=992) is True
    assert len(_active_for_owner()) == cap - 1
    replacement = auth_manager.create_api_access_token(
        "cap-replacement", created_by=owner
    )
    assert replacement.token
    assert len(_active_for_owner()) == cap


def test_rotation_at_cap_replaces_without_consuming_a_slot(
    auth_manager, monkeypatch
) -> None:
    cap = 2
    monkeypatch.setattr(api_token_module, "_MAX_ACTIVE_ACCESS_TOKENS_PER_USER", cap)
    owner = 993

    original = auth_manager.create_api_access_token("rotate-1", created_by=owner)
    auth_manager.create_api_access_token("rotate-2", created_by=owner)

    # Rotator is the owner, so the old row would otherwise count against the
    # very cap the replacement is checking. The exemption must let it through.
    rotated = auth_manager.rotate_api_access_token(original.id, rotated_by=owner)
    assert rotated is not None
    assert rotated.id != original.id
    assert auth_manager.get_api_access_token(original.id).revoked is True
    assert (
        sum(
            1
            for t in auth_manager.list_api_access_tokens(limit=500)
            if t.created_by == owner and not t.revoked
        )
        == cap
    )
