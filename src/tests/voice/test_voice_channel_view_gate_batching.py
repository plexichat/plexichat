"""Query-count coverage for batched ``channels.view`` gating in voice lists.

``get_voice_channels`` used to call ``servers.has_permission(user, server,
"channels.view", channel_id)`` once per channel row, so an N-channel list paid
N permission resolutions (each expanding membership, roles and overrides). It
now resolves every channel on the page with one bounded ``get_permissions_batch``
call and applies the same fail-closed verdict per row. These tests pin the
query-count reduction and the safety invariants of that adapter:

* the whole page is resolved in one bounded batch (never N per-row gates);
* ids the batch did not prove are dropped, never granted (fail closed);
* a verdict for an id that was not requested is ignored (no widening);
* malformed ids never reach the bind list (strict int);
* a missing/failing batch resolver keeps the original per-row gate.
"""

from src.core.voice.manager.channels import (
    _VOICE_VIEW_BATCH_CHUNK,
    _batch_voice_view_verdicts,
)

SERVER_ID = 10
USER_ID = 1


def _settings(channel_id):
    return {
        "channel_id": channel_id,
        "user_limit": 0,
        "bitrate": 64000,
        "region_id": None,
    }


class _FakeDB:
    """Minimal DB double that records every query and its bind parameters."""

    type = "sqlite"

    def __init__(self, channels, settings):
        self.channels = channels
        self.settings = settings
        self.fetch_all_calls = []
        self.fetch_one_calls = []

    def fetch_all(self, sql, params):
        params = tuple(params)
        self.fetch_all_calls.append((sql, params))
        if "FROM srv_channels" in sql:
            return [dict(c) for c in self.channels if c["server_id"] == params[0]]
        if "FROM voice_states" in sql:
            return []
        if "FROM voice_channel_settings" in sql:
            return [dict(self.settings[cid]) for cid in params if cid in self.settings]
        raise AssertionError(f"unexpected fetch_all SQL: {sql}")

    def fetch_one(self, sql, params):
        self.fetch_one_calls.append((sql, tuple(params)))
        raise AssertionError(f"unexpected fetch_one SQL: {sql}")


class _CountingServers:
    """Permission source that records gate/batch calls and controls verdicts."""

    def __init__(self, deny_ids=(), verdicts=None, extra=None, fail=False):
        self.role_handler = self
        self.deny_ids = set(deny_ids)
        self.verdicts = verdicts
        self.extra = extra or {}
        self.fail = fail
        self.has_permission_calls = []
        self.batch_calls = []

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.has_permission_calls.append((user_id, server_id, permission, channel_id))
        return channel_id not in self.deny_ids

    def get_permissions_batch(self, user_id, server_id, channel_ids):
        self.batch_calls.append((user_id, server_id, tuple(channel_ids)))
        if self.fail:
            raise RuntimeError("permission store unavailable")
        if self.verdicts is not None:
            result = dict(self.verdicts)
            result.update(self.extra)
            return result
        return {cid: {"channels.view": cid not in self.deny_ids} for cid in channel_ids}


def _make_channel(channel_id, kind="voice"):
    return {
        "id": channel_id,
        "server_id": SERVER_ID,
        "name": f"chan-{channel_id}",
        "channel_type": kind,
        "position": channel_id,
        "category_id": None,
        "created_at": 0,
        "updated_at": 0,
        "deleted": 0,
    }


def _make_manager(channels, servers):
    from src.core.voice.manager import VoiceManager

    db = _FakeDB(channels, {c["id"]: _settings(c["id"]) for c in channels})
    manager = object.__new__(VoiceManager)
    manager._db = db
    manager._servers = servers
    return manager, db


def test_view_gate_is_batched_not_per_row():
    """Twelve channels cost ONE bounded batch, not twelve gate lookups."""
    channels = [_make_channel(3000 + i) for i in range(12)]
    servers = _CountingServers()
    manager, _ = _make_manager(channels, servers)

    result = manager.get_voice_channels(USER_ID, SERVER_ID)

    assert [c.id for c in result] == [c["id"] for c in channels]
    assert len(servers.batch_calls) == 1
    assert servers.batch_calls[0][0:2] == (USER_ID, SERVER_ID)
    assert servers.batch_calls[0][2] == tuple(c["id"] for c in channels)
    assert servers.has_permission_calls == []


def test_view_gate_batch_fails_closed_for_unproven_channels():
    """A channel whose verdict the batch did not prove is dropped."""
    channels = [_make_channel(4000 + i) for i in range(4)]
    ids = [c["id"] for c in channels]
    verdicts = {
        ids[0]: {"channels.view": True},
        ids[2]: {"channels.view": True},
    }
    manager, _ = _make_manager(channels, _CountingServers(verdicts=verdicts))

    result = manager.get_voice_channels(USER_ID, SERVER_ID)

    assert [c.id for c in result] == [ids[0], ids[2]]


def test_view_gate_batch_ignores_unrequested_verdicts():
    """A verdict for an id outside the requested set cannot widen the page."""
    channels = [_make_channel(5000), _make_channel(5001)]
    servers = _CountingServers(
        verdicts={
            5000: {"channels.view": True},
            5001: {"channels.view": False},
        },
        extra={999999: {"channels.view": True}},
    )
    manager, _ = _make_manager(channels, servers)

    result = manager.get_voice_channels(USER_ID, SERVER_ID)

    assert [c.id for c in result] == [5000]
    direct = _batch_voice_view_verdicts(servers, USER_ID, SERVER_ID, [5000, 5001])
    assert 999999 not in direct
    assert direct == {5000: True, 5001: False}


def test_view_gate_batch_binds_strict_int_ids_only():
    """Non-canonical ids are excluded and duplicates de-duplicated."""
    servers = _CountingServers()
    verdicts = _batch_voice_view_verdicts(
        servers,
        USER_ID,
        SERVER_ID,
        [
            6000,
            " 6001 ",
            True,
            "６００２",  # full-width homoglyph
            "6_003",  # PEP 515 separator
            -1,
            0,
            6000,  # duplicate
        ],
    )

    assert servers.batch_calls[0][2] == (6000, 6001)
    assert verdicts == {6000: True, 6001: True}


def test_view_gate_batch_failure_falls_back_to_per_row_gate():
    """A failing batch resolver keeps the original per-row gate and verdicts."""
    channels = [_make_channel(7000 + i) for i in range(5)]
    denied = {channels[1]["id"], channels[3]["id"]}

    failing = _CountingServers(deny_ids=denied, fail=True)
    manager, _ = _make_manager(channels, failing)
    result = manager.get_voice_channels(USER_ID, SERVER_ID)

    expected = [c["id"] for c in channels if c["id"] not in denied]
    assert [c.id for c in result] == expected
    assert len(failing.batch_calls) == 1
    assert len(failing.has_permission_calls) == len(channels)

    # A servers module with no batched resolver takes the same fallback path
    # and yields identical results.
    legacy = _CountingServers(deny_ids=denied)
    legacy.role_handler = None
    legacy_manager, _ = _make_manager(channels, legacy)
    assert [
        c.id for c in legacy_manager.get_voice_channels(USER_ID, SERVER_ID)
    ] == expected
    assert legacy.batch_calls == []
    assert len(legacy.has_permission_calls) == len(channels)


def test_view_gate_batch_is_bounded_for_large_lists():
    """Large channel pages are resolved in bounded chunks, never one huge IN."""
    total = (2 * _VOICE_VIEW_BATCH_CHUNK) + 3
    channels = [_make_channel(8000 + i) for i in range(total)]
    manager, _ = _make_manager(channels, _CountingServers())

    result = manager.get_voice_channels(USER_ID, SERVER_ID)

    assert len(result) == total
    servers = manager._servers
    assert len(servers.batch_calls) == 3
    bound = []
    for _user, _server, ids in servers.batch_calls:
        assert 1 <= len(ids) <= _VOICE_VIEW_BATCH_CHUNK
        bound.extend(ids)
    assert len(bound) == total
    assert len(set(bound)) == total
