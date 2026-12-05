"""PERF: the notifications live-view gate must batch its channel verdicts.

``GET /users/@me/notifications`` re-authorizes every channel-scoped row with
a LIVE ``channels.view`` verdict before serializing its content preview. The
coalesced gate pays one ``has_permission`` walk (owner/member/roles/channel
overrides) per *distinct* channel on the page, so a 100-row page spanning 100
channels still issues up to 100 permission resolutions.

The fix resolves every distinct (server, channel) on the page with ONE
bounded ``role_handler.get_permissions_batch`` call per server -- the same
set-based source the automod-violation, bookmark and recent-chat gates use --
and lets the same fail-closed gate read its verdict from that map. A missing
or failing bulk resolver, or a channel the batch did not prove, keeps the
original coalesced per-channel ``has_permission`` path unchanged.

Run with: pytest src/tests/api/test_perf_notification_live_view_batch.py -q -n 0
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
_OTHER_SERVER = 701
_BASE_CHANNEL = 7000


class _BatchServers:
    """Counts the old per-channel gate and the new bulk verdict resolution."""

    def __init__(self, allowed, *, no_batch=False, raises_batch=False, omit=()):
        self.allowed = set(allowed)
        self.no_batch = no_batch
        self.raises_batch = raises_batch
        self.omit = set(omit)
        self.has_permission_calls = []
        self.batch_calls = []
        self.role_handler = (
            None
            if no_batch
            else SimpleNamespace(get_permissions_batch=self._get_permissions_batch)
        )

    def has_permission(self, uid, sid, permission, cid=None):
        self.has_permission_calls.append((uid, sid, permission, cid))
        return permission == "channels.view" and (sid, cid) in self.allowed

    def _get_permissions_batch(self, user_id, server_id, channel_ids):
        self.batch_calls.append((user_id, server_id, tuple(channel_ids)))
        if self.raises_batch:
            raise RuntimeError("bulk permission store unavailable")
        return {
            int(cid): {"channels.view": (server_id, int(cid)) in self.allowed}
            for cid in channel_ids
            if (server_id, int(cid)) not in self.omit
        }


def _row(nid, *, server=_SERVER, channel):
    return SimpleNamespace(
        id=nid, server_id=server, channel_id=channel, content_preview=f"p{nid}"
    )


def _filter(monkeypatch, servers, rows):
    monkeypatch.setattr(notif_route.api, "get_servers", lambda: servers)
    with request_cache_scope():
        clear_request_cache()
        return notif_route._filter_notifications_by_live_view(rows, _USER)


def test_live_view_batch_call_count_is_flat_as_distinct_channels_grow(monkeypatch):
    has_permission_counts = {}
    for n in (2, 20, 80):
        channels = [_BASE_CHANNEL + i for i in range(n)]
        allowed = {(_SERVER, cid) for cid in channels}
        servers = _BatchServers(allowed)
        # Two rows per distinct channel: coalescing alone would still pay
        # one walk per channel.
        rows = [
            _row(i * 2 + j, channel=cid)
            for i, cid in enumerate(channels)
            for j in range(2)
        ]

        kept = _filter(monkeypatch, servers, rows)

        assert len(kept) == 2 * n
        # After: one bulk verdict call for the whole page.
        assert len(servers.batch_calls) == 1, servers.batch_calls
        assert set(servers.batch_calls[0][2]) == set(channels)
        has_permission_counts[n] = len(servers.has_permission_calls)

    # Before the fix this grew per distinct channel (2, 20, 80 walks).
    assert has_permission_counts == {2: 0, 20: 0, 80: 0}, has_permission_counts


def test_batch_verdicts_still_drop_only_denied_channels(monkeypatch):
    allowed = {(_SERVER, _BASE_CHANNEL), (_OTHER_SERVER, _BASE_CHANNEL + 9)}
    servers = _BatchServers(allowed)
    rows = [
        _row(1, channel=_BASE_CHANNEL),
        _row(2, channel=_BASE_CHANNEL + 1),  # denied on _SERVER
        SimpleNamespace(id=3, server_id=None, channel_id=None, content_preview="dm"),
        _row(4, server=_OTHER_SERVER, channel=_BASE_CHANNEL + 9),
        _row(5, server=_OTHER_SERVER, channel=_BASE_CHANNEL + 1),  # denied there too
    ]

    kept = _filter(monkeypatch, servers, rows)

    assert [n.id for n in kept] == [1, 3, 4]
    # One bounded batch per server, zero per-channel walks.
    assert {call[1] for call in servers.batch_calls} == {_SERVER, _OTHER_SERVER}
    assert servers.has_permission_calls == []


def test_missing_batch_resolver_falls_back_to_coalesced_gate(monkeypatch):
    """Alternate servers modules without the bulk API keep the exact old gate."""
    allowed = {(_SERVER, _BASE_CHANNEL), (_SERVER, _BASE_CHANNEL + 1)}
    servers = _BatchServers(allowed, no_batch=True)
    rows = [_row(i, channel=_BASE_CHANNEL) for i in range(3)] + [
        _row(10 + i, channel=_BASE_CHANNEL + 1) for i in range(2)
    ]

    kept = _filter(monkeypatch, servers, rows)

    assert len(kept) == 5
    # Old behaviour: one coalesced verdict per distinct channel.
    assert len(servers.has_permission_calls) == 2
    assert {call[3] for call in servers.has_permission_calls} == {
        _BASE_CHANNEL,
        _BASE_CHANNEL + 1,
    }


def test_batch_failure_falls_back_to_authoritative_per_channel_gate(monkeypatch):
    allowed = {(_SERVER, _BASE_CHANNEL)}
    servers = _BatchServers(allowed, raises_batch=True)
    rows = [
        _row(1, channel=_BASE_CHANNEL),
        _row(2, channel=_BASE_CHANNEL + 1),
    ]

    kept = _filter(monkeypatch, servers, rows)

    # The singular gate still decides, fail closed on the denied channel.
    assert [n.id for n in kept] == [1]
    assert len(servers.has_permission_calls) == 2


def test_unproven_channel_falls_back_to_singular_check(monkeypatch):
    """A channel absent from the batch map is re-checked, never trusted."""
    unproven = _BASE_CHANNEL + 1
    allowed = {(_SERVER, _BASE_CHANNEL), (_SERVER, unproven)}
    servers = _BatchServers(allowed, omit={(_SERVER, unproven)})
    rows = [
        _row(1, channel=_BASE_CHANNEL),
        _row(2, channel=unproven),
    ]

    kept = _filter(monkeypatch, servers, rows)

    assert [n.id for n in kept] == [1, 2]
    assert servers.has_permission_calls == [
        (_USER, _SERVER, "channels.view", unproven)
    ]


def test_malformed_channel_ids_are_never_bound_or_trusted(monkeypatch):
    servers = _BatchServers({(_SERVER, _BASE_CHANNEL)})
    rows = [
        _row(1, channel=_BASE_CHANNEL),
        _row(2, channel=True),
        _row(3, channel="not-an-int"),
    ]

    kept = _filter(monkeypatch, servers, rows)

    assert [n.id for n in kept] == [1]
    assert servers.batch_calls[0][2] == (_BASE_CHANNEL,)
