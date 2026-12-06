"""Route tests for per-channel notification mute overrides.

Pins the notification-settings contract: closed duration set
(0 = until unmuted, 15/60/480/1440 minutes), only channels the caller
can read, and an effective mute state + expiry in the response.
"""

import asyncio
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

import src.api as api
from src.api.routes.notifications import set_channel_mute, get_channel_mute
from src.api.routes.servers.helpers import _channel_to_response, _effective_channel_mute
from src.api.schemas.notifications import (
    ChannelMuteRequest,
    ALLOWED_CHANNEL_MUTE_DURATIONS_MINUTES,
)
from src.core.notifications.models import NotificationLevel


class _User:
    def __init__(self, user_id):
        self.user_id = user_id


class _FakeNotifMod:
    def __init__(self, override=None):
        self.override = override
        self.set_calls = []
        self.delete_calls = []

    def set_channel_override(self, user_id, channel_id, level, muted_until=None):
        self.set_calls.append((user_id, channel_id, level, muted_until))
        self.override = SimpleNamespace(
            user_id=user_id,
            channel_id=channel_id,
            level=level,
            muted_until=muted_until,
        )
        return self.override

    def delete_channel_override(self, user_id, channel_id):
        self.delete_calls.append((user_id, channel_id))
        self.override = None
        return True

    def get_channel_override(self, user_id, channel_id):
        return self.override


class _FakeServers:
    def __init__(self, readable=True):
        self.readable = readable
        self.calls = []

    def get_channel(self, channel_id, user_id):
        self.calls.append((channel_id, user_id))
        if not self.readable:
            return None
        return SimpleNamespace(id=channel_id, server_id=555)


def _patch(monkeypatch, notif_mod, servers_mod):
    monkeypatch.setattr(api, "get_notifications", lambda: notif_mod)
    monkeypatch.setattr(api, "get_servers", lambda: servers_mod)


def test_closed_duration_set_values():
    assert ALLOWED_CHANNEL_MUTE_DURATIONS_MINUTES == (0, 15, 60, 480, 1440)


@pytest.mark.parametrize("minutes", [15, 60, 480, 1440])
def test_schema_accepts_allowed_durations(minutes):
    req = ChannelMuteRequest(muted=True, duration_minutes=minutes)
    assert req.duration_minutes == minutes


def test_schema_muted_without_duration_means_until_unmuted():
    req = ChannelMuteRequest(muted=True)
    assert req.duration_minutes == 0


@pytest.mark.parametrize("minutes", [1, 30, 90, -15, 2880])
def test_schema_rejects_closed_set_violations(minutes):
    with pytest.raises(ValidationError):
        ChannelMuteRequest(muted=True, duration_minutes=minutes)


def test_schema_rejects_duration_when_unmuting():
    with pytest.raises(ValidationError):
        ChannelMuteRequest(muted=False, duration_minutes=60)


def test_set_timed_mute_returns_effective_expiry(monkeypatch):
    notif = _FakeNotifMod()
    _patch(monkeypatch, notif, _FakeServers())
    before = int(time.time() * 1000)
    result = asyncio.run(
        set_channel_mute(
            "456",
            ChannelMuteRequest(muted=True, duration_minutes=60),
            _User(7),
        )
    )
    after = int(time.time() * 1000)
    assert result.channel_id == "456"
    assert result.muted is True
    assert result.muted_until is not None
    assert before + 3_600_000 <= result.muted_until <= after + 3_600_000
    assert result.level == "muted"
    assert notif.set_calls[0][0:2] == (7, 456)
    assert notif.set_calls[0][2] == NotificationLevel.MUTED
    assert notif.set_calls[0][3] == result.muted_until


def test_set_indefinite_mute_has_no_expiry(monkeypatch):
    notif = _FakeNotifMod()
    _patch(monkeypatch, notif, _FakeServers())
    result = asyncio.run(
        set_channel_mute(
            "456",
            ChannelMuteRequest(muted=True, duration_minutes=0),
            _User(7),
        )
    )
    assert result.muted is True
    assert result.muted_until is None


def test_unmute_deletes_override(monkeypatch):
    notif = _FakeNotifMod(
        override=SimpleNamespace(level=NotificationLevel.MUTED, muted_until=None)
    )
    _patch(monkeypatch, notif, _FakeServers())
    result = asyncio.run(
        set_channel_mute("456", ChannelMuteRequest(muted=False), _User(7))
    )
    assert result.muted is False
    assert result.muted_until is None
    assert notif.delete_calls == [(7, 456)]
    assert notif.set_calls == []


def test_route_rejects_duration_outside_closed_set(monkeypatch):
    """Direct handler calls bypassing pydantic still fail closed (400)."""
    notif = _FakeNotifMod()
    _patch(monkeypatch, notif, _FakeServers())
    body = SimpleNamespace(muted=True, duration_minutes=7)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(set_channel_mute("456", body, _User(7)))
    assert exc.value.status_code == 400
    assert notif.set_calls == []


def test_unreadable_channel_is_404_and_not_stored(monkeypatch):
    notif = _FakeNotifMod()
    _patch(monkeypatch, notif, _FakeServers(readable=False))
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            set_channel_mute(
                "456",
                ChannelMuteRequest(muted=True, duration_minutes=15),
                _User(7),
            )
        )
    assert exc.value.status_code == 404
    assert notif.set_calls == []


def test_malformed_channel_id_is_400(monkeypatch):
    _patch(monkeypatch, _FakeNotifMod(), _FakeServers())
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            set_channel_mute("not-a-number", ChannelMuteRequest(muted=True), _User(7))
        )
    assert exc.value.status_code == 400


def test_get_expired_mute_reads_unmuted(monkeypatch):
    past = int(time.time() * 1000) - 1000
    notif = _FakeNotifMod(
        override=SimpleNamespace(level=NotificationLevel.MUTED, muted_until=past)
    )
    _patch(monkeypatch, notif, _FakeServers())
    result = asyncio.run(get_channel_mute("456", _User(7)))
    assert result.muted is False
    assert result.muted_until is None


def test_get_indefinite_mute_reads_muted(monkeypatch):
    notif = _FakeNotifMod(
        override=SimpleNamespace(level=NotificationLevel.MUTED, muted_until=None)
    )
    _patch(monkeypatch, notif, _FakeServers())
    result = asyncio.run(get_channel_mute("456", _User(7)))
    assert result.muted is True
    assert result.muted_until is None


def _channel_stub():
    return SimpleNamespace(
        id=456,
        server_id=555,
        name="general",
        channel_type="text",
        topic=None,
        position=0,
        category_id=None,
        nsfw=False,
        slowmode_seconds=0,
        read_receipts_enabled=True,
        created_at=123,
    )


def test_channel_response_defaults_unmuted():
    resp = _channel_to_response(_channel_stub())
    assert resp.notification_muted is False
    assert resp.notification_muted_until is None


def test_channel_response_stamps_active_mute_and_ignores_expired():
    now = int(time.time() * 1000)
    active = SimpleNamespace(level=NotificationLevel.MUTED, muted_until=now + 900_000)
    resp = _channel_to_response(
        _channel_stub(), notification_override=active, now_ms=now
    )
    assert resp.notification_muted is True
    assert resp.notification_muted_until == now + 900_000

    expired = SimpleNamespace(level=NotificationLevel.MUTED, muted_until=now - 1)
    assert _effective_channel_mute(expired, now_ms=now) == (False, None)
    resp = _channel_to_response(
        _channel_stub(), notification_override=expired, now_ms=now
    )
    assert resp.notification_muted is False
    assert resp.notification_muted_until is None
