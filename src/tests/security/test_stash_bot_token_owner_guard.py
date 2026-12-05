"""Bot credentials must never drive owner-scoped PlexiStash routes.

A bot token's ``user_id`` is its OWNER (the bot id lives in ``account_id``).
Every PlexiStash route uses ``current_user.user_id`` as the actor for personal
items (grants, share links, versions, deletion).  Without ``require_user_token``
``StashManager._authorize`` sees the owner id and lets a restricted bot credential
read, reshare or delete the owner's personal items -- overriding the owner's own
access decisions.  This pins the same guard the rest of the owner-scoped HTTP
surface already enforces.
"""

import ast
import asyncio
import importlib
import inspect
from pathlib import Path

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


_BOT = _token(100, token_type="bot", account_id=500)
_OWNER = _token(100)


def _call(method, **kwargs):
    result = method(**kwargs)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


@pytest.mark.parametrize(
    "module, handler, kwargs",
    [
        ("grants", "grant_item", {"item_id": "1", "body": None}),
        ("grants", "revoke_grant", {"grant_id": "1"}),
        ("item_detail", "delete_item", {"item_id": "1"}),
        ("item_detail", "update_item", {"item_id": "1", "body": None}),
        ("item_detail", "pin_item", {"item_id": "1", "body": None}),
        ("share_links", "create_share_link", {"item_id": "1", "body": None}),
        ("share_links", "revoke_share_link", {"link_id": "1"}),
        ("collections", "grant_collection", {"collection_id": "1", "body": None}),
    ],
)
def test_bot_token_rejected_on_owner_scoped_stash_routes(module, handler, kwargs):
    route = importlib.import_module(f"src.api.routes.suite.stash.{module}")
    with pytest.raises(HTTPException) as exc:
        _call(getattr(route, handler), current_user=_BOT, **kwargs)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403
    # Distinguish the owner-token guard from an unrelated 403 (e.g. the
    # capability gate). Only require_user_token emits this exact message.
    assert (
        exc.value.detail["error"]["message"]
        == "A user token is required for this endpoint"
    )


def test_guard_allows_a_real_user_token():
    from src.api.routes.users.helpers import require_user_token

    assert require_user_token(_OWNER) is None


_STASH_DIR = Path(__file__).resolve().parents[2] / "api" / "routes" / "suite" / "stash"


def _uses_caller_identity(node):
    return any(
        isinstance(child, ast.Attribute)
        and isinstance(child.value, ast.Name)
        and child.value.id == "current_user"
        and child.attr == "user_id"
        for child in ast.walk(node)
    )


def _calls_require_user_token(node):
    stack = [node]
    while stack:
        parent = stack.pop()
        for child in ast.iter_child_nodes(parent):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if (
                isinstance(child, ast.Call)
                and getattr(child.func, "id", None) == "require_user_token"
            ):
                return True
            stack.append(child)
    return False


def test_every_caller_scoped_stash_handler_rejects_bot_tokens():
    omissions = []
    for path in sorted(_STASH_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not _uses_caller_identity(node):
                continue
            if not any(a.arg == "current_user" for a in node.args.args):
                continue
            if not _calls_require_user_token(node):
                omissions.append(f"{path.name}:{node.name}")
    assert not omissions, (
        "owner-scoped stash handlers without require_user_token:\n  "
        + "\n  ".join(omissions)
    )
