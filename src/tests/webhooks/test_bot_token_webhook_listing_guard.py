"""Bot credentials must not drive owner-scoped webhook listing routes.

A bot token's ``user_id`` is its human owner (the bot account lives in
``account_id``).  ``GET /servers/{server_id}/webhooks`` and
``GET /channels/{channel_id}/webhooks`` authorize off ``current_user.user_id``
against the owner's server roles (``webhooks.manage`` / channel access).  Every
handler in ``routes/webhooks.py`` already rejects bot credentials up front;
these two sibling listing routes did not, so a leaked, narrowly-scoped bot
credential inherited its owner's authority and could enumerate the owner's
server/channel webhooks.  Pin that boundary and fail if a future edit removes
the guard.
"""

import asyncio
import importlib
import inspect

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType


def _token(user_id, *, token_type="user", account_id=None):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=SnowflakeID(str(account_id if account_id is not None else user_id)),
        user_id=SnowflakeID(str(user_id)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if token_type == "bot" else AccountType.USER,
    )


def _call(method, **kwargs):
    result = method(**kwargs)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


# A bot token whose user_id is the owner's id.
_BOT = _token(100, token_type="bot", account_id=500)
_OWNER = _token(100)


def _server_handler():
    return importlib.import_module(
        "src.api.routes.servers.webhooks"
    ).get_server_webhooks


def _channel_handler():
    import functools

    mod = importlib.import_module("src.api.routes.channels.webhooks")
    # The guard is the first statement, so a None ``self`` never reaches real
    # work; bind it so the unbound mixin method can be called like the plain
    # function of the server route.
    return functools.partial(mod.ChannelWebhooksMixin._get_channel_webhooks, None)


@pytest.mark.parametrize(
    "handler_fn, kwargs",
    [
        (_server_handler, {"server_id": "1"}),
        (_channel_handler, {"channel_id": "1"}),
    ],
)
def test_bot_token_rejected_on_owner_scoped_webhook_listing(handler_fn, kwargs):
    with pytest.raises(HTTPException) as exc:
        _call(handler_fn(), current_user=_BOT, **kwargs)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403


def test_guard_allows_a_real_user_token():
    from src.api.routes.users.helpers import require_user_token

    # The guard rejects only bot credentials, never a genuine user session.
    assert require_user_token(_OWNER) is None


def test_guard_is_present_in_both_listing_handlers():
    """Structural pin: the guard must be the first live statement."""
    import ast
    import textwrap

    from src.api.routes.channels import webhooks as chan_mod
    from src.api.routes.servers import webhooks as srv_mod

    pairs = [
        (srv_mod.get_server_webhooks, "get_server_webhooks"),
        (chan_mod.ChannelWebhooksMixin._get_channel_webhooks, "_get_channel_webhooks"),
    ]
    for func, name in pairs:
        tree = ast.parse(textwrap.dedent(inspect.getsource(func)))
        node = next(
            n
            for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name
        )
        first = next(
            n
            for n in node.body
            if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))
        )
        assert isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
        assert getattr(first.value.func, "id", None) == "require_user_token", name
