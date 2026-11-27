"""Bulk reaction removals must leave an audit row with the server-authenticated actor.

The clear-all (``DELETE .../reactions``) and moderator emoji-wipe
(``DELETE .../reactions/{emoji}/all``) handlers removed state through the core
manager but only wrote to the transient in-process logger, so the actor and
target were unrecoverable after a restart. Each successful bulk removal now
emits a ``log_admin_mutation`` row with the token-authenticated actor and the
affected message; a failed removal emits none.

Run with::

    pytest -n 0 -q src/tests/security/test_reaction_bulk_mutations_audit.py
"""

import asyncio
import inspect
from types import SimpleNamespace

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.routes import reactions as routes
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = pytest.mark.unit

CHANNEL_ID = 42
MESSAGE_ID = 99
USER_ID = 4242
EMOJI = "👍"


def _user():
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(USER_ID)),
        user_id=SnowflakeID(str(USER_ID)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="actor",
        account_type=AccountType.USER,
    )


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


def _request():
    # The rate-limit gate reads request.state.is_internal; a request double is
    # enough for the direct handler calls below.
    return SimpleNamespace(state=SimpleNamespace(is_internal=False))


class _FakeReactions:
    def __init__(self, *, fail=False):
        self.fail = fail
        self.calls = []

    def resolve_message_channel(self, message_id):
        return {"channel_id": CHANNEL_ID, "is_server_channel": True}

    def get_conversation_id_from_message(self, message_id):
        return 77

    def remove_all_reactions(self, user_id, message_id):
        self.calls.append(("all", user_id, message_id))
        if self.fail:
            raise RuntimeError("core write failed")

    def remove_all_reactions_for_emoji(self, user_id, message_id, emoji):
        self.calls.append(("emoji", user_id, message_id, emoji))
        if self.fail:
            raise RuntimeError("core write failed")
        return 3


@pytest.fixture
def env(monkeypatch):
    seen = []
    holder = {}

    async def _allow(**kwargs):
        return SimpleNamespace(allowed=True, retry_after=0)

    async def _noop_event(*args, **kwargs):
        return None

    monkeypatch.setattr(routes.ratelimit, "acheck_rate_limit", _allow)
    monkeypatch.setattr(routes.api, "get_reactions", lambda: holder["reactions"])
    # A servers module without the reverse-lookup API defers to the manager's
    # own fail-closed checks (the pre-existing wired control).
    monkeypatch.setattr(routes.api, "get_servers", lambda: object())
    monkeypatch.setattr(routes, "require_user_token", lambda u: None)
    monkeypatch.setattr(routes, "_validated_emoji", lambda emoji: emoji)
    monkeypatch.setattr(routes, "_invalidate_reaction_read_cache", lambda: None)
    monkeypatch.setattr(routes, "_dispatch_reaction_event", _noop_event)
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_message_reaction_remove_all",
        lambda **kwargs: None,
    )
    monkeypatch.setattr(
        routes, "log_admin_mutation", lambda *a, **k: seen.append((a, k)) or True
    )

    def make(*, fail=False):
        holder["reactions"] = _FakeReactions(fail=fail)
        return seen, holder["reactions"]

    return make


@pytest.mark.parametrize(
    "handler,extra,action,expected_call",
    [
        (
            "clear_reactions",
            {},
            "reactions.clear_all",
            ("all", str(USER_ID), MESSAGE_ID),
        ),
        (
            "clear_reactions_for_emoji",
            {"emoji": EMOJI},
            "reactions.remove_all_for_emoji",
            ("emoji", str(USER_ID), MESSAGE_ID, EMOJI),
        ),
    ],
)
def test_bulk_removal_is_audited_with_authenticated_actor(
    env, handler, extra, action, expected_call
):
    seen, fake = env()
    req = _request()

    _call(
        getattr(routes, handler),
        channel_id=str(CHANNEL_ID),
        message_id=str(MESSAGE_ID),
        request=req,
        current_user=_user(),
        **extra,
    )

    assert fake.calls == [expected_call]
    assert len(seen) == 1, "successful bulk removal must reach the audit sink"
    args, kw = seen[0]
    assert args[0] is req                  # request passed through unchanged
    assert args[1] == USER_ID              # server-authenticated actor (int)
    assert args[2] == action
    assert args[3] == "message"
    assert kw["target_id"] == MESSAGE_ID
    assert kw["details"]["channel_id"] == CHANNEL_ID
    if handler == "clear_reactions_for_emoji":
        assert kw["details"]["emoji"] == EMOJI
        assert kw["details"]["removed"] == 3


@pytest.mark.parametrize("handler", ["clear_reactions", "clear_reactions_for_emoji"])
def test_failed_bulk_removal_is_not_audited(env, handler):
    seen, fake = env(fail=True)

    extra = {"emoji": EMOJI} if handler == "clear_reactions_for_emoji" else {}
    with pytest.raises(Exception) as exc:
        _call(
            getattr(routes, handler),
            channel_id=str(CHANNEL_ID),
            message_id=str(MESSAGE_ID),
            request=_request(),
            current_user=_user(),
            **extra,
        )

    assert getattr(exc.value, "status_code", None) == 500
    assert seen == [], "a failed mutation must not be recorded as a success"
