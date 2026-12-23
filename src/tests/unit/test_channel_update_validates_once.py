"""Channel settings PATCH validates the update body once per request.

``validate_channel_fields`` is a pure request-boundary check: it rejects
unknown fields and runs the control-character/UI-policy scan plus the length
ceilings over the caller's name/topic. ``_update_channel`` used to invoke it
three times on the same ``model_dump`` dict, repeating every scan with an
identical outcome. Pin the single invocation with a call-count assertion (no
wall-clock timing). Non-vacuous: the triplicated handler counts 3.
"""

import asyncio

import pytest

import src.api as api
from src.api.routes.channels import crud as channel_crud
from src.api.schemas.servers import ChannelUpdateRequest
from src.core.auth.models import AccountType, TokenInfo

pytestmark = pytest.mark.unit


class _Channel:
    id = 11
    server_id = 5
    name = "general"
    topic = None
    channel_type = "text"
    created_at = 1


def _token(uid: int = 7) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username=f"user{uid}",
        account_type=AccountType.USER,
    )


def test_update_channel_validates_body_once(monkeypatch):
    calls = []
    real_validate = channel_crud.validate_channel_fields

    def counting_validate(update_data):
        calls.append(dict(update_data))
        return real_validate(update_data)

    monkeypatch.setattr(channel_crud, "validate_channel_fields", counting_validate)

    channel = _Channel()

    class _Servers:
        def channel_exists(self, cid, include_deleted=True):
            return True

        def get_channel(self, cid, uid):
            return channel

        def update_channel(self, uid, cid, **kwargs):
            return channel

    monkeypatch.setattr(api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(api, "get_db", lambda: None)

    # The CHANNEL_UPDATE broadcast is fire-and-forget; close its coroutine so
    # asyncio.run has nothing left to cancel at loop shutdown.
    def _discard(coro):
        coro.close()
        return None

    monkeypatch.setattr(channel_crud.asyncio, "create_task", _discard)

    asyncio.run(
        channel_crud.ChannelCRUDMixin()._update_channel(
            "11", ChannelUpdateRequest(name="renamed"), _token()
        )
    )

    assert len(calls) == 1
    assert calls[0] == {"name": "renamed"}
