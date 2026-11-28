"""PERF-128: aggregate unread listing batches viewer-independent bindings.

``GET /users/@me/unread`` used to resolve the srv_channels binding of every
conversation separately (``channel_exists`` plus, on a miss,
``get_channel_by_conversation``). Those two reads are membership-agnostic, so
a whole page is now proven with bounded chunked ``IN`` queries. The
viewer-specific ``get_channel`` / ``messages.read`` verdict stays per row and
every unproven binding keeps the original fail-closed resolver.

Run with: pytest -n 0 -q src/tests/api/test_unread_counts_channel_binding_batch.py
"""

from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes.messages import read_receipts

pytestmark = [pytest.mark.unit, pytest.mark.performance, pytest.mark.security]

USER = 42
PRIVATE_CHANNEL = 6000
PRIVATE_CONV = 7000
READABLE_CHANNEL = 6100
READABLE_CONV = 7100
DM_CONV = 8000
SERVER = 7


def _token():
    return SimpleNamespace(token_type="user", user_id=USER)


class _Messaging:
    def __init__(self, counts=None):
        self.counts = counts or {PRIVATE_CONV: 3, READABLE_CONV: 1, DM_CONV: 2}

    def get_unread_count(self, user_id):
        return dict(self.counts)


class _DB:
    def __init__(self, rows=(), fail=False):
        self.rows = [dict(row) for row in rows]
        self.fail = fail
        self.calls = []

    def fetch_all(self, sql, params=()):
        self.calls.append((sql, tuple(params)))
        if self.fail:
            raise RuntimeError("store down")
        return [dict(row) for row in self.rows]


class _Servers:
    """Membership grants participation; the read grant is per channel."""

    def __init__(
        self,
        db=None,
        *,
        private_read=False,
        readable_read=True,
        raise_on_read=False,
        fail_manager=False,
    ):
        self._db = db
        self._setup_complete = True
        self._fail_manager = fail_manager
        self.private_read = private_read
        self.readable_read = readable_read
        self.raise_on_read = raise_on_read
        self.existence_calls = []
        self.reverse_calls = []
        self.get_channel_calls = []
        self.checked = []
        self.reverse_map = {
            PRIVATE_CONV: {"id": PRIVATE_CHANNEL, "server_id": SERVER},
            READABLE_CONV: {"id": READABLE_CHANNEL, "server_id": SERVER},
        }
        self.channel_ids = {PRIVATE_CHANNEL, READABLE_CHANNEL}

    def _get_manager(self):
        if self._fail_manager:
            raise RuntimeError("no manager")
        return SimpleNamespace(_db=self._db)

    def channel_exists(self, channel_id):
        self.existence_calls.append(channel_id)
        return channel_id in self.channel_ids

    def get_channel_by_conversation(self, conversation_id):
        self.reverse_calls.append(conversation_id)
        return self.reverse_map.get(conversation_id)

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append((channel_id, user_id))
        return SimpleNamespace(server_id=SERVER)

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.checked.append((user_id, server_id, permission, channel_id))
        if self.raise_on_read and channel_id in (PRIVATE_CHANNEL, READABLE_CHANNEL):
            raise RuntimeError("permission store down")
        if permission != "messages.read":
            return True
        if channel_id == PRIVATE_CHANNEL:
            return self.private_read
        if channel_id == READABLE_CHANNEL:
            return self.readable_read
        return False


def _rows():
    return [
        {
            "id": PRIVATE_CHANNEL,
            "server_id": SERVER,
            "conversation_id": PRIVATE_CONV,
            "deleted": 0,
        },
        {
            "id": READABLE_CHANNEL,
            "server_id": SERVER,
            "conversation_id": READABLE_CONV,
            "deleted": 0,
        },
    ]


@pytest.fixture(autouse=True)
def _wire(monkeypatch):
    holder = {"servers": None, "messaging": _Messaging()}
    monkeypatch.setattr(api, "get_messaging", lambda: holder["messaging"])
    monkeypatch.setattr(api, "get_servers", lambda: holder["servers"])
    return holder


def _call(holder, servers):
    holder["servers"] = servers
    # Bypass the @cached wrapper: each case must exercise the handler body.
    return read_receipts.get_all_unread_counts.__wrapped__(current_user=_token())


def _counts(response):
    return response.unread_counts


class TestAggregateUnreadBindingBatch:
    def test_one_bounded_query_and_no_per_row_binding_probes(self, _wire):
        db = _DB(_rows())
        servers = _Servers(db, private_read=False, readable_read=True)
        counts = _counts(_call(_wire, servers))

        # Denial is unchanged: the private channel's count is still dropped.
        assert counts == {str(READABLE_CONV): 1, str(DM_CONV): 2}
        # Viewer-specific verdict still evaluated, per channel.
        assert set(servers.get_channel_calls) == {
            (PRIVATE_CHANNEL, USER),
            (READABLE_CHANNEL, USER),
        }
        assert (USER, SERVER, "messages.read", PRIVATE_CHANNEL) in servers.checked
        assert (USER, SERVER, "messages.read", READABLE_CHANNEL) in servers.checked

        # The two membership-agnostic probes were NOT issued per row; exactly
        # one bounded IN query carried all three conversation ids twice.
        assert servers.existence_calls == []
        assert servers.reverse_calls == []
        assert len(db.calls) == 1
        sql, params = db.calls[0]
        assert "srv_channels" in sql
        assert "conversation_id IN (" in sql
        assert "id IN (" in sql
        assert "deleted" in sql
        assert len(params) == 6
        assert set(params) == {PRIVATE_CONV, READABLE_CONV, DM_CONV}
        assert params[:3] == params[3:]

    def test_readable_values_preserved_and_private_kept_when_granted(self, _wire):
        db = _DB(_rows())
        servers = _Servers(db, private_read=True, readable_read=True)
        counts = _counts(_call(_wire, servers))
        assert counts == {
            str(PRIVATE_CONV): 3,
            str(READABLE_CONV): 1,
            str(DM_CONV): 2,
        }
        assert len(db.calls) == 1

    def test_viewer_permission_error_still_fails_closed(self, _wire):
        db = _DB(_rows())
        servers = _Servers(
            db, private_read=True, readable_read=True, raise_on_read=True
        )
        counts = _counts(_call(_wire, servers))
        assert counts == {str(DM_CONV): 2}

    def test_bulk_failure_falls_back_to_fail_closed_per_row(self, _wire):
        # A store outage must not widen access: the per-row resolver runs and
        # still drops the unreadable private channel.
        db = _DB(_rows(), fail=True)
        servers = _Servers(db, private_read=False, readable_read=True)
        counts = _counts(_call(_wire, servers))
        assert counts == {str(READABLE_CONV): 1, str(DM_CONV): 2}
        assert PRIVATE_CONV in servers.existence_calls
        assert READABLE_CONV in servers.existence_calls
        assert DM_CONV in servers.existence_calls
        assert PRIVATE_CONV in servers.reverse_calls

    def test_managerless_stub_falls_back_per_row(self, _wire):
        servers = _Servers(None, private_read=False, readable_read=True)
        servers._fail_manager = True
        servers._db = None
        counts = _counts(_call(_wire, servers))
        assert counts == {str(READABLE_CONV): 1, str(DM_CONV): 2}
        assert PRIVATE_CONV in servers.existence_calls

    def test_channel_id_alias_keeps_viewer_scoped_per_row_probe(self, _wire):
        # When the id is itself a channel id, channel_exists reports it even
        # for a tombstone and its server id comes from get_channel on the raw
        # id: that spelling must stay on the original per-row path.
        rows = _rows() + [
            {
                "id": PRIVATE_CHANNEL,
                "server_id": SERVER,
                "conversation_id": None,
                "deleted": 1,
            }
        ]
        db = _DB(rows)
        _wire["messaging"] = _Messaging(
            {PRIVATE_CHANNEL: 5, READABLE_CONV: 1, DM_CONV: 2}
        )
        servers = _Servers(db, private_read=False, readable_read=True)
        counts = _counts(_call(_wire, servers))
        assert counts == {str(READABLE_CONV): 1, str(DM_CONV): 2}
        assert PRIVATE_CHANNEL in servers.existence_calls
        assert (PRIVATE_CHANNEL, USER) in servers.get_channel_calls

    def test_chunk_bounds_are_hard_capped(self, _wire):
        ids = list(range(9000, 9000 + 801))
        db = _DB()
        _wire["messaging"] = _Messaging({cid: 1 for cid in ids})
        servers = _Servers(db)
        counts = _counts(_call(_wire, servers))
        assert len(counts) == len(ids)
        assert len(db.calls) == 3
        for _sql, params in db.calls:
            assert len(params) <= 800
        assert len(db.calls[0][1]) == 800
        assert len(db.calls[-1][1]) == 2
