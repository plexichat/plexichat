"""Batched read-receipt settings for the message status summary.

``get_batch_status_info`` (the read-state summary used by message list/search)
used to call ``servers.get_channel(conv, user)`` once per distinct conversation
just to read ``read_receipts_enabled``. That helper re-checks membership and
``channels.view`` on every call, so a page spanning many channels paid one
such query per channel. These tests pin the single bounded settings lookup,
the unchanged per-message verdicts/order, and the legacy viewer-scoped fallback.
"""

from types import SimpleNamespace

import pytest

from src.core.database.cache.base import _mem_cache, _mem_cache_lock
from src.core.messaging.models import MessageStatusType
from src.core.messaging.repositories.message_status import (
    MessageStatusRepository,
    _MAX_BULK_CHUNK,
)
from src.core.messaging.services.message_status import MessageStatusService

USER = 61001
MIDS = [101, 102, 103, 104, 105, 106]
CONV_OF = {101: 701, 102: 701, 103: 702, 104: 702, 105: 703, 106: 999}
DISABLED = {702}


@pytest.fixture(autouse=True)
def _clear_status_cache():
    with _mem_cache_lock:
        _mem_cache.clear()
    yield
    with _mem_cache_lock:
        _mem_cache.clear()


def _conv_of(mid):
    return CONV_OF.get(mid, 800_000 + (mid % 7))


class _StatusRepo:
    def __init__(self, with_bulk=True):
        self.with_bulk = with_bulk
        if not with_bulk:
            # A deployment/stub without the aggregate entry point.
            self.get_read_receipts_enabled = None
        self.settings_calls = []
        self.count_calls = []
        self.user_calls = []

    def get_batch_for_user(self, uid, mids):
        self.user_calls.append((uid, list(mids)))
        return {}

    def get_batch_counts(self, mids):
        self.count_calls.append(list(mids))
        return {mid: {"delivery_count": 1, "read_count": 1} for mid in mids}

    def get_read_receipts_enabled(self, convs):
        convs = list(convs)
        assert len(convs) <= _MAX_BULK_CHUNK, "IN fan-out must stay bounded"
        self.settings_calls.append(convs)
        # 999 is a DM conversation: no srv_channels row, like the real repo.
        return {c: c not in DISABLED for c in convs if c != 999}


class _MessageRepo:
    def get_batch_by_ids(self, mids):
        return [{"id": mid, "conversation_id": _conv_of(mid)} for mid in mids]


class _Servers:
    def __init__(self, viewable=None):
        # Default: no backing channel is viewable (all DMs from the gate's POV).
        self.viewable = set(viewable or ())
        self.get_channel_calls = []

    def get_channel(self, conv_id, user_id):
        self.get_channel_calls.append((conv_id, user_id))
        if conv_id not in self.viewable:
            return None
        return SimpleNamespace(read_receipts_enabled=conv_id not in DISABLED)


def _service(repo, servers, message_repo=None):
    svc = MessageStatusService(object(), SimpleNamespace(), SimpleNamespace())
    svc._repo = repo
    svc._message_repo = message_repo or _MessageRepo()
    svc._get_servers_module = lambda: servers
    return svc


@pytest.mark.messaging
def test_status_summary_resolves_receipt_flags_in_one_bounded_call():
    repo = _StatusRepo()
    servers = _Servers(viewable=CONV_OF.values())

    result = _service(repo, servers).get_batch_status_info(USER, MIDS)

    # One bounded settings lookup for the whole page; zero per-conversation
    # viewer probes. Conversation ids are deduplicated, message order kept.
    assert len(repo.settings_calls) == 1
    assert repo.settings_calls[0] == [701, 702, 703, 999]
    assert servers.get_channel_calls == []
    assert list(result) == MIDS
    assert repo.count_calls == [MIDS]

    # Enabled channels and the DM keep their counts; the disabled channel is
    # zeroed exactly as before. Overall status follows the visible counts.
    for mid in (101, 102, 105, 106):
        assert result[mid]["delivery_count"] == 1
        assert result[mid]["read_count"] == 1
        assert result[mid]["status"] is MessageStatusType.READ
    for mid in (103, 104):
        assert result[mid]["delivery_count"] == 0
        assert result[mid]["read_count"] == 0
        assert result[mid]["status"] is MessageStatusType.SENT


@pytest.mark.messaging
def test_setting_probes_stay_flat_as_page_width_grows():
    def _probes(n):
        mids = list(range(20_000, 20_000 + n))
        repo = _StatusRepo()
        servers = _Servers()
        _service(repo, servers).get_batch_status_info(USER, mids)
        return len(repo.settings_calls), len(servers.get_channel_calls)

    assert _probes(4) == (1, 0)
    assert _probes(60) == (1, 0)


@pytest.mark.messaging
def test_legacy_repo_keeps_viewer_scoped_probes_and_order():
    repo = _StatusRepo(with_bulk=False)
    servers = _Servers(viewable={701})  # conv 702 has no view grant for USER

    result = _service(repo, servers).get_batch_status_info(USER, [101, 103, 102])

    assert repo.settings_calls == []
    assert servers.get_channel_calls == [(701, USER), (702, USER)]
    assert list(result) == [101, 103, 102]
    # A conversation the viewer cannot see keeps the old default (True), so
    # no receipt counts are withheld by the batched path's fallback.
    assert result[101]["read_count"] == 1
    assert result[103]["read_count"] == 1
    assert result[102]["read_count"] == 1


@pytest.mark.messaging
def test_bulk_settings_query_is_one_bounded_grouped_lookup():
    db_rows = [
        {"id": c, "read_receipts_enabled": 0 if c in DISABLED else 1}
        for c in (701, 702, 703)
    ]
    calls = []

    class _DB:
        def fetch_all(self, query, params):
            calls.append((query, params))
            return [r for r in db_rows if r["id"] in params]

    repo = MessageStatusRepository(_DB())
    flags = repo.get_read_receipts_enabled([701, 702, 703, 701])

    assert flags == {701: True, 702: False, 703: True}
    assert len(calls) == 1
    sql, params = calls[0]
    assert "srv_channels" in sql and "read_receipts_enabled" in sql
    assert params == (701, 702, 703)
