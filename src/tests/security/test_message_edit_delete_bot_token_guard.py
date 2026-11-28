"""Bot credentials must not edit or delete their owner's messages via REST.

A bot token's ``user_id`` is its human owner (the bot account lives in
``account_id``). The message edit/delete handlers key every read and write off
``current_user.user_id``; without a ``require_user_token`` guard a bot token
can edit and delete the owner's messages exactly as the owner could. Every
other owner-scoped messaging handler (transcript export, read receipts)
already rejects bot credentials up front; these handlers must do the same.
"""

import ast
import asyncio
import inspect
from pathlib import Path

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.security, pytest.mark.unit]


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


# Bot token whose user_id is the owner's id.
_BOT = _token(100, token_type="bot", account_id=500)
_OWNER = _token(100)


def test_guard_allows_real_user_token():
    assert require_user_token(_OWNER) is None


def _handlers():
    from src.api.routes.messages.messages_crud.delete import DeleteMixin
    from src.api.routes.messages.messages_crud.edit import EditMixin

    return [
        (
            EditMixin,
            "edit_message",
            {"channel_id": "1", "message_id": "2", "body": None},
        ),
        (DeleteMixin, "delete_message", {"channel_id": "1", "message_id": "2"}),
        (DeleteMixin, "bulk_delete_messages", {"channel_id": "1", "body": None}),
    ]


@pytest.mark.parametrize("cls,handler,kwargs", _handlers())
def test_bot_token_rejected_on_message_edit_delete(cls, handler, kwargs):
    # The guard is the first statement, so no service stubs are needed.
    with pytest.raises(HTTPException) as exc:
        _call(getattr(cls(), handler), current_user=_BOT, **kwargs)
    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["code"] == 403


# ---------------------------------------------------------------------------
# Completeness: no owner-scoped edit/delete handler may silently omit the guard.
# ---------------------------------------------------------------------------
_ROUTES_DIR = (
    Path(__file__).resolve().parents[2]
    / "api"
    / "routes"
    / "messages"
    / "messages_crud"
)
_SCAN_FILES = ("edit.py", "delete.py")


def _uses_caller_identity(node):
    return any(
        isinstance(child, ast.Attribute)
        and isinstance(child.value, ast.Name)
        and child.value.id == "current_user"
        and child.attr == "user_id"
        for child in ast.walk(node)
    )


def _has_user_token_dependency(node):
    has_annotation = any(
        (isinstance(arg.annotation, ast.Name) and arg.annotation.id == "TokenInfo")
        or (
            isinstance(arg.annotation, ast.Subscript)
            and getattr(arg.annotation.value, "id", None) == "TokenInfo"
        )
        for arg in node.args.args
    )
    if not has_annotation:
        return False
    return any(
        isinstance(default, ast.Call)
        and getattr(default.func, "id", None) in ("Depends", "Security")
        and any(
            isinstance(a, ast.Name) and a.id == "get_current_user" for a in default.args
        )
        for default in node.args.defaults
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


def test_every_owner_scoped_edit_delete_handler_rejects_bot_tokens():
    omissions = []
    for name in _SCAN_FILES:
        tree = ast.parse((_ROUTES_DIR / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not _uses_caller_identity(node) or not _has_user_token_dependency(node):
                continue
            if not _calls_require_user_token(node):
                omissions.append(f"{name}:{node.name}")
    assert not omissions, (
        "owner-scoped edit/delete handlers without require_user_token:\n  "
        + "\n  ".join(omissions)
    )
