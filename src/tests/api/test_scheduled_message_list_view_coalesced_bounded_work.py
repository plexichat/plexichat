"""Bounded work: a scheduled-messages page resolves each channel verdict once.

``GET /scheduled-messages`` re-authorizes every channel-backed row with a LIVE
``get_channel_by_conversation`` lookup plus a ``has_permission(user, server,
'channels.view', channel)`` gate. The viewer and target conversation are fixed
for the request, and every row targeting one conversation asks the exact same
question, yet the gate used to pay one lookup and one permission walk per row.
Both now coalesce in the request-local cache, keyed by the full check identity,
so a page of N rows from one channel pays one lookup and one live verdict.

The memo cannot cross a request (or a viewer): it lives in the ASGI request
cache and its key carries the viewer id, so a revoked grant is still observed
on the next request and no row can borrow another viewer's verdict.
"""

from __future__ import annotations

import pytest

import src.api.routes.features.scheduled_messages as sched_route
from src.core.database.cache.request_local import (
    clear_request_cache,
    request_cache_scope,
)

pytestmark = pytest.mark.unit

_USER = 3147
_SERVER = 14700
_CHANNEL = 147
_OTHER_CHANNEL = 148
_CONV = 1471
_OTHER_CONV = 1472
_DM_CONV = 1473

_CONV_MAP = {
    _CONV: {"id": _CHANNEL, "server_id": _SERVER},
    _OTHER_CONV: {"id": _OTHER_CHANNEL, "server_id": _SERVER},
}


class _CountingServers:
    """Authority that records every backing lookup and live check it is asked."""

    def __init__(self, allowed):
        self.allowed = set(allowed)
        self.lookup_calls = []
        self.permission_calls = []

    def get_channel_by_conversation(self, conv):
        self.lookup_calls.append(int(conv))
        return _CONV_MAP.get(int(conv))

    def has_permission(self, uid, sid, permission, cid=None):
        self.permission_calls.append((uid, sid, permission, cid))
        return (
            uid == _USER
            and sid == _SERVER
            and permission == "channels.view"
            and cid in self.allowed
        )


def _rows(n, conv):
    return [
        {"id": i, "conversation_id": conv, "content": f"body-{i}"} for i in range(n)
    ]


def _filter(monkeypatch, servers, rows):
    monkeypatch.setattr(sched_route.api, "get_servers", lambda: servers)
    with request_cache_scope():
        clear_request_cache()
        return sched_route._filter_scheduled_by_live_view(rows, _USER)


def test_same_conversation_rows_pay_one_lookup_and_one_verdict(monkeypatch):
    """N rows from one conversation collapse to one lookup + one verdict."""
    servers = _CountingServers({_CHANNEL})

    kept = _filter(monkeypatch, servers, _rows(64, _CONV))

    assert len(kept) == 64
    assert len(servers.lookup_calls) == 1, servers.lookup_calls
    assert len(servers.permission_calls) == 1, servers.permission_calls


def test_distinct_conversations_pay_one_verdict_each(monkeypatch):
    """Coalescing is keyed by channel: different channels still re-check."""
    servers = _CountingServers({_CHANNEL, _OTHER_CHANNEL})
    rows = _rows(8, _CONV) + _rows(8, _OTHER_CONV)

    kept = _filter(monkeypatch, servers, rows)

    assert len(kept) == 16
    assert len(servers.lookup_calls) == 2, servers.lookup_calls
    assert len(servers.permission_calls) == 2, servers.permission_calls
    assert {call[3] for call in servers.permission_calls} == {
        _CHANNEL,
        _OTHER_CHANNEL,
    }


def test_denied_verdict_is_reused_and_fails_closed(monkeypatch):
    """A denied verdict stays fail closed and is not re-fetched per row."""
    servers = _CountingServers(set())

    kept = _filter(monkeypatch, servers, _rows(32, _CONV))

    assert kept == []
    assert len(servers.permission_calls) == 1, servers.permission_calls


def test_dm_rows_without_channel_are_untouched(monkeypatch):
    """Rows with no backing channel never consult the permission authority."""
    servers = _CountingServers(set())

    kept = _filter(monkeypatch, servers, _rows(5, _DM_CONV))

    assert len(kept) == 5
    assert servers.lookup_calls == [_DM_CONV], servers.lookup_calls
    assert servers.permission_calls == []


class _BulkCountingServers(_CountingServers):
    """Authority that also answers the page-wide reverse lookup."""

    def __init__(self, allowed, bulk_error=None):
        super().__init__(allowed)
        self.bulk_calls = []
        self.bulk_error = bulk_error

    def get_channels_by_conversations(self, conversation_ids):
        ids = [int(cid) for cid in conversation_ids]
        self.bulk_calls.append(ids)
        if self.bulk_error is not None:
            raise self.bulk_error
        return {cid: _CONV_MAP.get(cid) for cid in ids}


def test_page_of_distinct_conversations_pays_one_bulk_lookup(monkeypatch):
    """N distinct conversations resolve with one bulk query, not N point reads."""
    servers = _BulkCountingServers({_CHANNEL, _OTHER_CHANNEL})
    rows = _rows(8, _CONV) + _rows(8, _OTHER_CONV)

    kept = _filter(monkeypatch, servers, rows)

    assert len(kept) == 16
    assert servers.bulk_calls == [[_CONV, _OTHER_CONV]], servers.bulk_calls
    assert servers.lookup_calls == [], "per-row reverse lookups must be skipped"
    assert len(servers.permission_calls) == 2


def test_bulk_lookup_failure_falls_back_to_per_row_path(monkeypatch):
    """A failed bulk resolver must not drop the gate: fall back and still check."""
    servers = _BulkCountingServers({_CHANNEL}, bulk_error=RuntimeError("down"))

    kept = _filter(monkeypatch, servers, _rows(4, _CONV))

    assert len(kept) == 4
    assert servers.lookup_calls == [_CONV], servers.lookup_calls
    assert len(servers.permission_calls) == 1


def test_partial_bulk_answer_falls_back_instead_of_allowing_channel(monkeypatch):
    """An id missing from the bulk answer must not be treated as a DM allow."""

    class _PartialBulk(_BulkCountingServers):
        def get_channels_by_conversations(self, conversation_ids):
            return {}

    servers = _PartialBulk(set())

    kept = _filter(monkeypatch, servers, _rows(3, _CONV))

    # Per-row lookup resolved the channel; the missing viewer grant drops it.
    assert servers.lookup_calls == [_CONV], servers.lookup_calls
    assert kept == []


def test_bulk_dm_rows_skip_the_permission_walk(monkeypatch):
    """Bulk-resolved DM rows stay allowed without a live permission check."""
    servers = _BulkCountingServers(set())

    kept = _filter(monkeypatch, servers, _rows(5, _DM_CONV))

    assert len(kept) == 5
    assert servers.permission_calls == []
