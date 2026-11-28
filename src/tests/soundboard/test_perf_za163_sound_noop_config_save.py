"""PERF-ZA163: an identical sound config PATCH must not evict the library cache.

The admin PATCH resubmits the editable sound metadata. A save that leaves the
fields untouched used to emit an identical UPDATE and evict the cached server
library, so the next list read rebuilt every Sound from the database. These
tests pin the bounded-work contract with scalar counters only.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import src.api.routes.soundboard as soundboard_route
import src.core.soundboard.manager as manager_mod
from src.api.schemas.soundboard import SoundUpdateRequest
from src.core.soundboard.manager import SoundboardManager
from src.core.soundboard.models import Sound, SoundFormat

pytestmark = pytest.mark.performance


class _Cursor:
    rowcount = 1


class _CountingDB:
    def __init__(self, row):
        self.row = dict(row)
        self.calls = []

    def fetch_one(self, sql, params=()):
        self.calls.append(("fetch_one", tuple(params), sql))
        return dict(self.row)

    def execute(self, sql, params=()):
        self.calls.append(("execute", tuple(params), sql))
        return _Cursor()


def _row():
    return {
        "id": 1,
        "server_id": 10,
        "name": "ding",
        "format": "mp3",
        "emoji": "🔔",
        "url": "https://cdn.example/ding.mp3",
        "size": 100,
        "duration_seconds": 1.0,
        "volume": 0.5,
        "cooldown_seconds": 3,
        "created_by": 7,
        "created_at": 1,
        "usage_count": 0,
    }


def _manager(monkeypatch, db):
    mgr = SoundboardManager(db=db)
    monkeypatch.setattr(mgr, "_is_server_member", lambda *a, **k: True)
    monkeypatch.setattr(mgr, "_check_server_permission", lambda *a, **k: True)
    invalidations = []
    monkeypatch.setattr(
        manager_mod,
        "invalidate_pattern",
        lambda pattern, **k: invalidations.append(pattern),
        raising=False,
    )
    return mgr, invalidations


def test_identical_sound_config_save_skips_write_and_eviction(monkeypatch):
    db = _CountingDB(_row())
    mgr, invalidations = _manager(monkeypatch, db)

    warm = len(db.calls)
    writes = sum(1 for c in db.calls if c[0] == "execute")

    mgr.update_sound(
        7,
        1,
        name="ding",
        emoji="🔔",
        volume=0.5,
        url="https://cdn.example/ding.mp3",
    )

    assert sum(1 for c in db.calls if c[0] == "execute") == writes
    assert invalidations == []


def test_genuine_sound_config_save_still_writes_and_evicts(monkeypatch):
    db = _CountingDB(_row())
    mgr, invalidations = _manager(monkeypatch, db)

    mgr.update_sound(7, 1, name="renamed")

    assert (
        sum(
            1
            for c in db.calls
            if c[0] == "execute" and "UPDATE soundboard_sounds" in c[2]
        )
        == 1
    )
    assert invalidations == ["server_sounds_api:*"]


class _FakeBoard:
    """Route-level fake: mirrors the committed PATCH guard test's shape."""

    def __init__(self, sound):
        self.sound = sound
        self.update_calls = []

    def _get_manager(self):
        class _DB:
            def fetch_one(self, sql, params=()):
                return {"server_id": 10}

        class _Mgr:
            _db = _DB()

        return _Mgr()

    def update_sound(self, user_id, sound_id, **kwargs):
        self.update_calls.append((user_id, sound_id, kwargs))
        return self.sound


@pytest.mark.asyncio
async def test_noop_patch_route_does_not_evict_library(monkeypatch):
    sound = Sound(
        id=1,
        server_id=10,
        name="ding",
        format=SoundFormat.MP3,
        emoji="🔔",
        url="https://cdn.example/ding.mp3",
        volume=0.5,
        cooldown=3,
    )
    board = _FakeBoard(sound)
    monkeypatch.setattr(soundboard_route.api, "get_soundboard", lambda: board)
    evictions = []
    monkeypatch.setattr(
        soundboard_route,
        "invalidate_pattern",
        lambda pattern, **k: evictions.append(pattern),
    )

    result = await soundboard_route.update_sound(
        "10",
        "1",
        SoundUpdateRequest(name="ding"),  # pyright: ignore[reportCallIssue]
        current_user=SimpleNamespace(user_id=7),  # pyright: ignore[reportArgumentType]
    )

    assert result.name == "ding"
    assert evictions == []
