"""Regression: onboarding whitelist rank gate must not be bypassed by id type confusion.

``OnboardingManager._validate_step_options`` decides whether the whitelist
author outranks each offered role via ``is_owner = server.owner_id == user_id``.
``owner_id`` comes from the authoritative ``srv_servers`` row (or its cache),
while ``user_id`` is the actor id. A malformed-but-coercible owner value that
compares equal to a non-owner's id (``5.0`` for actor 5, ``True`` for actor 1)
makes ``is_owner`` True, so ``can_manage_role`` returns True unconditionally and
a low-ranked moderator holding ``onboarding.manage`` can whitelist a role above
their own rank and self-assign it on completion. The sibling member-target
gates already fail closed on a non-int owner row; this gate must do the same.
"""

from types import SimpleNamespace

import pytest

from src.core.servers.exceptions import OnboardingError
from src.core.servers.manager.onboarding_ops import OnboardingManager
from src.core.servers.models import OnboardingStepType

SERVER_ID = 1
ROLE_ID = 77


def _manager(owner_id):
    """Minimal manager: actor sits at position 1, whitelist role at position 50."""
    server = SimpleNamespace(owner_id=owner_id)
    role_row = {
        "id": ROLE_ID,
        "server_id": SERVER_ID,
        "position": 50,
        "permissions": '{"messages.send": true}',
    }
    db = SimpleNamespace(fetch_all=lambda sql, params: [role_row])
    servers = SimpleNamespace(
        get_server=lambda sid, uid: server,
        _get_member_role_rows=lambda sid, uid: [{"position": 1}],
        get_permissions=lambda uid, sid: {"messages.send": True},
        _is_member=lambda sid, uid: True,
    )
    return SimpleNamespace(
        _config={"max_step_options": 25},
        _server_manager=servers,
        _db=db,
    )


def _whitelist_options():
    return {"role_ids": [ROLE_ID]}


@pytest.mark.parametrize(
    "owner_id,actor_id",
    [
        (5.0, 5),  # REAL-affinity row: float 5.0 == int 5
        (True, 1),  # bool is an int subclass: True == 1
    ],
)
def test_malformed_owner_row_cannot_grant_owner_rank_bypass(owner_id, actor_id):
    """A non-int owner id must never attest that the actor owns the server."""
    mgr = _manager(owner_id)
    # Pre-fix: `5.0 == 5` / `True == 1` is True -> is_owner True ->
    # can_manage_role() returns True despite the actor's position 1 being far
    # below the offered role's position 50 -> no exception (fail open).
    with pytest.raises(OnboardingError):
        OnboardingManager._validate_step_options(
            mgr,
            actor_id,
            SERVER_ID,
            OnboardingStepType.SELECT_ROLES,
            _whitelist_options(),
        )


def test_genuine_owner_still_allowed():
    """Control: a genuine int owner id proving ownership still passes the gate."""
    mgr = _manager(5)
    OnboardingManager._validate_step_options(
        mgr, 5, SERVER_ID, OnboardingStepType.SELECT_ROLES, _whitelist_options()
    )


def test_genuine_non_owner_still_blocked():
    """Control: a genuine int owner id belonging to another user still blocks."""
    mgr = _manager(999)
    with pytest.raises(OnboardingError):
        OnboardingManager._validate_step_options(
            mgr, 5, SERVER_ID, OnboardingStepType.SELECT_ROLES, _whitelist_options()
        )
