"""Bot tokens must not read the owner's invisible status from the roster.

``GET /servers/{id}/members`` hydrates every member (including the caller)
via ``get_visible_presences_bulk``. That bulk reader returns the caller's
own entry unscrubbed, so for a bot token -- whose ``user_id`` is its human
owner -- the owner's entry rendered as ``invisible`` while every other
viewer sees ``offline``. The roster is a legitimate bot surface (bots list
members), so the fix projects only the bot's self-entry the way a
non-self viewer sees it, instead of refusing the whole read.
"""

import sys
import types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

_SRC_API = Path(__file__).resolve().parents[2] / "api"
_routes_pkg = types.ModuleType("src.api.routes")
_routes_pkg.__path__ = [str(_SRC_API / "routes")]
_routes_pkg.create_api_router = lambda *a, **k: object()
_routes_pkg.create_docs_router = lambda *a, **k: object()
_routes_pkg.is_docs_enabled = lambda *a, **k: False
_servers_pkg = types.ModuleType("src.api.routes.servers")
_servers_pkg.__path__ = [str(_SRC_API / "routes" / "servers")]
_servers_pkg.router = None

_PKG_STUBS = {
    "src.api.routes": _routes_pkg,
    "src.api.routes.servers": _servers_pkg,
}
with patch.dict(sys.modules, _PKG_STUBS):
    from src.api.routes.servers import members  # noqa: E402

from src.core.database import invalidate_pattern  # noqa: E402
from src.core.database.cache.base import mem_cache_clear_pattern  # noqa: E402

import importlib as _importlib  # noqa: E402

_real_routes = _importlib.import_module("src.api.routes")
import src.api.app as _app_mod  # noqa: E402

_app_mod.create_api_router = _real_routes.create_api_router
_app_mod.create_docs_router = _real_routes.create_docs_router
_app_mod.is_docs_enabled = _real_routes.is_docs_enabled


OWNER_ID = 100
BOT_ID = 500
OTHER_ID = 9101001


class TokenInfo:
    def __init__(self, user_id, *, token_type="user", account_id=None):
        self.user_id = user_id
        self.token_type = token_type
        self.account_id = account_id


def _member(idx, user_id):
    return {
        "id": 50_000 + idx,
        "user_id": user_id,
        "nickname": None,
        "joined_at": 1,
        "roles": [],
        "timeout_until": None,
        "timeout_reason": None,
    }


class _FakeServers:
    def __init__(self, rows):
        self.rows = rows

    def get_members(self, viewer, sid, limit, after):
        return list(self.rows[:limit])


class _FakeAuth:
    def get_user_profiles_bulk(self, ids):
        return {
            str(uid): {
                "id": uid,
                "username": f"user_{uid}",
                "avatar_url": None,
                "badges": [],
            }
            for uid in ids
        }


class _FakePresence:
    """Bulk reader mirroring the real self-view rule: caller-on-self raw."""

    def __init__(self, statuses):
        self.statuses = statuses

    def get_visible_presences_bulk(self, viewer_id, user_ids):
        result = {}
        for uid in user_ids:
            if int(uid) == int(viewer_id):
                status = self.statuses[uid]
            elif self.statuses[uid] == "invisible":
                status = "offline"
            else:
                status = self.statuses[uid]
            result[uid] = SimpleNamespace(
                status=SimpleNamespace(value=status)
            )
        return result


def _wire(monkeypatch, presence):
    rows = [_member(0, OWNER_ID), _member(1, OTHER_ID)]
    monkeypatch.setattr(members.api, "get_servers", lambda: _FakeServers(rows))
    monkeypatch.setattr(members.api, "get_auth", lambda: _FakeAuth())
    monkeypatch.setattr(members.api, "get_presence", lambda: presence)
    invalidate_pattern("server_members_api:*")
    mem_cache_clear_pattern("*")


def _statuses(payload):
    return {int(item.user_id): item.presence.status for item in payload.items}


def test_bot_token_roster_hides_owner_invisible_status(monkeypatch):
    _wire(
        monkeypatch,
        _FakePresence({OWNER_ID: "invisible", OTHER_ID: "online"}),
    )
    bot = TokenInfo(OWNER_ID, token_type="bot", account_id=BOT_ID)

    payload = members.get_server_members("71001", 100, None, bot)

    statuses = _statuses(payload)
    assert statuses[OWNER_ID] == "offline"
    assert statuses[OTHER_ID] == "online"


def test_user_token_roster_still_shows_own_invisible_status(monkeypatch):
    """Control: a human session keeps its own invisible entry (non-vacuous)."""
    _wire(
        monkeypatch,
        _FakePresence({OWNER_ID: "invisible", OTHER_ID: "online"}),
    )

    payload = members.get_server_members("71002", 100, None, TokenInfo(OWNER_ID))

    statuses = _statuses(payload)
    assert statuses[OWNER_ID] == "invisible"
    assert statuses[OTHER_ID] == "online"


def test_bot_token_roster_keeps_owner_visible_status(monkeypatch):
    """Visible self-status is what any member sees; only invisible is hidden."""
    _wire(
        monkeypatch,
        _FakePresence({OWNER_ID: "online", OTHER_ID: "idle"}),
    )
    bot = TokenInfo(OWNER_ID, token_type="bot", account_id=BOT_ID)

    payload = members.get_server_members("71003", 100, None, bot)

    statuses = _statuses(payload)
    assert statuses[OWNER_ID] == "online"
    assert statuses[OTHER_ID] == "idle"
