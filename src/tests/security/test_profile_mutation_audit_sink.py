"""Self-service profile/deletion mutations must leave an audit row with the
server-authenticated actor.

``PATCH /users/@me`` (email/privacy/credential fields) and
``DELETE /users/@me`` (deletion state) changed security-relevant account state
but never reached the shared ``log_admin_mutation`` sink, so an investigator
could not attribute the change. Both now emit one row using the verified
token's user id; refused mutations emit none.
"""

from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes.users import profile as profile_route
from src.api.schemas.common import SnowflakeID
from src.api.schemas.users import UserDeletionRequest, UserUpdateRequest
from src.core.auth.models import AccountType

pytestmark = pytest.mark.unit


def _token(uid=100, token_type="user"):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=SnowflakeID(str(uid)),
        user_id=SnowflakeID(str(uid)),
        session_id=SnowflakeID("1"),
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


class _User:
    id = 100
    username = "alice"
    email = "alice@example.test"
    avatar_url = None
    created_at = 1
    email_verified = True
    totp_enabled = False
    age_verified = False
    badges = []
    deletion_status = "active"
    deletion_at = None


def _sink(seen):
    def record(request, actor, action, target_type, target_id=None, details=None):
        seen.append((actor, action, target_type, target_id, details))
        return True
    return record


def test_profile_email_change_is_audited_with_server_actor(monkeypatch):
    seen = []
    monkeypatch.setattr(profile_route, "log_admin_mutation", _sink(seen))
    auth = MagicMock()
    auth.verify_user_password.return_value = True
    auth.update_user.return_value = _User()
    auth.get_user.return_value = _User()
    monkeypatch.setattr(profile_route.api, "get_auth", lambda: auth)

    profile_route.ProfileMixin().update_current_user(
        body=UserUpdateRequest(email="new@example.test", current_password="pw"),
        current_user=_token(),
    )

    assert len(seen) == 1, "successful profile mutation must reach the audit sink"
    actor, action, target_type, target_id, details = seen[0]
    assert actor == 100                       # server-authenticated actor
    assert action == "user.profile.update"
    assert target_type == "user"
    assert target_id == 100
    assert "email" in details["fields"]


def test_deletion_schedule_is_audited_with_server_actor(monkeypatch):
    seen = []
    monkeypatch.setattr(profile_route, "log_admin_mutation", _sink(seen))
    auth = MagicMock()
    auth.schedule_account_deletion.return_value = True
    monkeypatch.setattr(profile_route.api, "get_auth", lambda: auth)

    result = profile_route.ProfileMixin().schedule_account_deletion(
        body=UserDeletionRequest(password="pw"),
        current_user=_token(),
    )

    assert result.success is True
    assert len(seen) == 1
    actor, action, target_type, target_id, details = seen[0]
    assert actor == 100                       # server-authenticated actor
    assert action == "account.deletion.schedule"
    assert target_type == "user"
    assert target_id == 100
    assert details["action"] == "SCHEDULED"


def test_refused_profile_mutation_is_not_audited(monkeypatch):
    seen = []
    monkeypatch.setattr(profile_route, "log_admin_mutation", _sink(seen))
    monkeypatch.setattr(profile_route.api, "get_auth", lambda: MagicMock())

    with pytest.raises(HTTPException) as exc:
        profile_route.ProfileMixin().update_current_user(
            body=UserUpdateRequest(email="new@example.test"),
            current_user=_token(token_type="bot"),
        )
    assert exc.value.status_code == 403
    assert seen == [], "a refused mutation must not be recorded as a success"


def test_profile_audit_uses_server_actor_not_body_id(monkeypatch):
    """A caller-supplied id in the body cannot become the audit actor."""
    seen = []
    monkeypatch.setattr(profile_route, "log_admin_mutation", _sink(seen))
    auth = MagicMock()
    auth.verify_user_password.return_value = True
    auth.update_user.return_value = _User()
    auth.get_user.return_value = _User()
    monkeypatch.setattr(profile_route.api, "get_auth", lambda: auth)

    profile_route.ProfileMixin().update_current_user(
        body=UserUpdateRequest.model_construct(
            email="x@example.test", user_id=999999, current_password="pw"
        ),
        current_user=_token(),
    )
    assert seen and seen[0][0] == 100
