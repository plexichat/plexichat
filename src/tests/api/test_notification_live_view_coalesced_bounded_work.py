"""Bounded work: a notifications page resolves each channel view verdict once.

``GET /users/@me/notifications`` re-authorizes every channel-scoped row with a
LIVE ``has_permission(user, server, 'channels.view', channel)``. The viewer is
fixed for the request and every row from the same server/channel asks the exact
same question, yet the gate used to pay one permission lookup per row. The
verdict is now coalesced in the request-local cache, keyed by the full check
identity, so a page of N rows from one channel pays one lookup.

The memo cannot cross a request (or a user): it lives in the ASGI request cache
and its key carries the viewer id, so a revoked grant is still observed on the
next request and no row can borrow another viewer's verdict.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import src.api.routes.notifications as notif_route
from src.core.database.cache.request_local import (
    clear_request_cache,
    request_cache_scope,
)

pytestmark = pytest.mark.unit

_USER = 4242
_SERVER = 700
_CHANNEL = 70
_OTHER_CHANNEL = 71


class _CountingServers:
    """Permission authority that records every live check it is asked to make."""

    def __init__(self, allowed):
        self.allowed = set(allowed)
        self.calls = []

    def has_permission(self, uid, sid, permission, cid=None):
        self.calls.append((uid, sid, permission, cid))
        return (
            uid == _USER
            and sid == _SERVER
            and permission == "channels.view"
            and cid in self.allowed
        )


def _rows(n, *, channel=_CHANNEL, server=_SERVER):
    return [
        SimpleNamespace(
            id=i, server_id=server, channel_id=channel, content_preview=f"p{i}"
        )
        for i in range(n)
    ]


def _dm_rows(n):
    return [
        SimpleNamespace(id=i, server_id=None, channel_id=None, content_preview=f"d{i}")
        for i in range(n)
    ]


def _filter(monkeypatch, servers, rows):
    monkeypatch.setattr(notif_route.api, "get_servers", lambda: servers)
    with request_cache_scope():
        clear_request_cache()
        return notif_route._filter_notifications_by_live_view(rows, _USER)


def test_same_channel_rows_pay_one_permission_lookup(monkeypatch):
    """N notifications from one channel collapse to one live verdict."""
    servers = _CountingServers({_CHANNEL})

    kept = _filter(monkeypatch, servers, _rows(12))

    assert len(kept) == 12
    assert len(servers.calls) == 1, (
        f"expected one view verdict for 12 same-channel rows, got {servers.calls}"
    )


def test_distinct_channels_pay_one_lookup_each(monkeypatch):
    """Coalescing is keyed by channel: different channels still re-check."""
    servers = _CountingServers({_CHANNEL, _OTHER_CHANNEL})
    rows = _rows(6) + _rows(6, channel=_OTHER_CHANNEL)

    kept = _filter(monkeypatch, servers, rows)

    assert len(kept) == 12
    assert len(servers.calls) == 2, servers.calls
    assert {call[3] for call in servers.calls} == {_CHANNEL, _OTHER_CHANNEL}


def test_denied_channel_is_dropped_and_negative_verdict_is_reused(monkeypatch):
    """A denied verdict stays fail closed and is not re-fetched per row."""
    servers = _CountingServers(set())

    kept = _filter(monkeypatch, servers, _rows(9))

    assert kept == []
    assert len(servers.calls) == 1, servers.calls


def test_dm_rows_without_channel_are_untouched(monkeypatch):
    """Rows with no channel scope never consult the permission authority."""
    servers = _CountingServers(set())

    kept = _filter(monkeypatch, servers, _dm_rows(5))

    assert len(kept) == 5
    assert servers.calls == []
