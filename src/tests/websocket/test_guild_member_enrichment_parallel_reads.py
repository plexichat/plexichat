"""Guild member enrichment reads must overlap without changing their fields.

The two bulk reads behind ``GUILD_MEMBERS_CHUNK`` -- identity profiles via
``auth.get_users_bulk`` and viewer-scoped presence via
``presence.get_visible_presences_bulk`` -- are keyed only by the distinct
member ids the membership gate already authorized.  They populate disjoint
maps, so ``asyncio.gather`` can resolve them concurrently.  These tests pin
that overlap with a barrier (no elapsed-time assertions) and check that each
read runs exactly once, every serialized field is unchanged, and the
GUILD_PRESENCES intent gate still controls the privileged read.
"""

import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.api.websocket.handlers.guild import GuildHandler
from src.core.events.types import GatewayIntent

pytestmark = [pytest.mark.websocket, pytest.mark.performance]

VIEWER = 42
GUILD = 7
MEMBER_IDS = (1, 2, 3)


class _User:
    def __init__(self, uid):
        self.id = uid
        self.username = f"user-{uid}"
        self.avatar_url = f"/avatars/{uid}"


class _BulkAuth:
    def __init__(self, barrier, calls, fail=False):
        self._barrier = barrier
        self._calls = calls
        self._fail = fail

    def get_users_bulk(self, user_ids):
        self._calls.append(("users", tuple(user_ids)))
        # Both reads must be in flight together; a serialized implementation
        # breaks this barrier and degrades its own field.
        self._barrier.wait()
        if self._fail:
            raise RuntimeError("auth bulk store unavailable")
        return {uid: _User(uid) for uid in user_ids}


class _BulkPresence:
    def __init__(self, barrier, calls):
        self._barrier = barrier
        self._calls = calls

    def get_visible_presences_bulk(self, viewer_id, user_ids):
        self._calls.append(("presence", viewer_id, tuple(user_ids)))
        self._barrier.wait()
        online = SimpleNamespace(status=SimpleNamespace(value="online"))
        return {uid: online for uid in user_ids}


def _members(user_ids):
    return [
        SimpleNamespace(
            id=1000 + uid,
            user_id=uid,
            nickname=f"nick-{uid}",
            avatar_url=None,
            joined_at=1,
            roles=[10, 20],
        )
        for uid in user_ids
    ]


async def _run(monkeypatch, intents, *, fail_users=False, parties=2):
    barrier = threading.Barrier(parties, timeout=2)
    calls = []
    auth = _BulkAuth(barrier, calls, fail=fail_users)
    presence = _BulkPresence(barrier, calls)

    servers = MagicMock()
    servers.get_server.return_value = SimpleNamespace(id=GUILD)
    pages = iter([list(_members(MEMBER_IDS)), []])
    servers.get_members.side_effect = lambda *args: next(pages)

    dispatcher = MagicMock()
    dispatcher.dispatch_to_connection = AsyncMock(return_value=True)
    monkeypatch.setattr(
        "src.api.websocket.get_dispatcher", lambda: dispatcher, raising=True
    )
    monkeypatch.setattr("src.api.get_auth", lambda: auth, raising=True)
    monkeypatch.setattr("src.api.get_presence", lambda: presence, raising=True)

    conn = SimpleNamespace(is_authenticated=True, user_id=VIEWER, intents=intents)
    await GuildHandler(servers).handle_request_guild_members(conn, {"guild_id": GUILD})
    payloads = [
        c.args[1].data for c in dispatcher.dispatch_to_connection.await_args_list
    ]
    flat = [m for p in payloads for m in p.get("members", [])]
    return flat, calls


@pytest.mark.asyncio
async def test_enrichment_reads_overlap_once_with_unchanged_fields(monkeypatch):
    mask = int(GatewayIntent.GUILD_MEMBERS | GatewayIntent.GUILD_PRESENCES)
    flat, calls = await _run(monkeypatch, mask)

    # The barrier passed: neither read waited for the other to finish.
    assert len(calls) == 2
    assert ("users", MEMBER_IDS) in calls
    assert ("presence", VIEWER, MEMBER_IDS) in calls
    assert [m["user_id"] for m in flat] == ["1", "2", "3"]
    assert [m["username"] for m in flat] == ["user-1", "user-2", "user-3"]
    assert [m["avatar_url"] for m in flat] == ["/avatars/1", "/avatars/2", "/avatars/3"]
    assert [m["nickname"] for m in flat] == ["nick-1", "nick-2", "nick-3"]
    assert [m["roles"] for m in flat] == [["10", "20"]] * 3
    assert [m["presence"]["status"] for m in flat] == ["online"] * 3


@pytest.mark.asyncio
async def test_user_read_failure_degrades_only_its_own_field(monkeypatch):
    mask = int(GatewayIntent.GUILD_MEMBERS | GatewayIntent.GUILD_PRESENCES)
    flat, calls = await _run(monkeypatch, mask, fail_users=True)

    assert len(calls) == 2
    assert [m["username"] for m in flat] == ["User 1", "User 2", "User 3"]
    assert [m["presence"]["status"] for m in flat] == ["online"] * 3
    assert [m["roles"] for m in flat] == [["10", "20"]] * 3


@pytest.mark.asyncio
async def test_presence_intent_gate_still_suppresses_privileged_read(monkeypatch):
    flat, calls = await _run(monkeypatch, int(GatewayIntent.GUILD_MEMBERS), parties=1)

    assert calls == [("users", MEMBER_IDS)]
    assert [m["username"] for m in flat] == ["user-1", "user-2", "user-3"]
    assert [m["presence"]["status"] for m in flat] == ["offline"] * 3
