"""PERF-72: the LIVE authority checks in a delivery batch must not be N+1.

``filter_authorized_deliveries`` already resolved the webhook rows in one
``WHERE id IN (...)`` pass, but still issued one SELECT per queued delivery
for channel state, server state, owner state and membership. A batch of N
due events paid for N reads of each of those tables, even though a batch
normally references only a few distinct rows.

These tests assert a single bounded bulk read per table (call-count) and that
the fail-closed decisions and delivery order are unchanged (value assertions).
"""

from src.core.webhooks.delivery import process_due_retries


class _BatchDB:
    """Answers the bulk reads; any per-row fetch_one is a test failure."""

    def __init__(self, webhook_rows, channels, servers, owners, members):
        self.webhook_rows = webhook_rows
        self.channels = channels  # id -> deleted flag
        self.servers = servers  # id -> deleted flag
        self.owners = owners  # id -> (account_locked, deletion_status)
        self.members = members  # set of (server_id, user_id)
        self.calls = {}

    def _bump(self, table):
        self.calls[table] = self.calls.get(table, 0) + 1

    def fetch_all(self, sql, params=None):
        params = tuple(params or ())
        if "FROM webhook_webhooks" in sql:
            self._bump("webhook_webhooks")
            return [
                dict(self.webhook_rows[i]) for i in params if i in self.webhook_rows
            ]
        if "FROM srv_channels" in sql:
            self._bump("srv_channels")
            return [
                {"id": i, "deleted": self.channels[i]}
                for i in params
                if i in self.channels
            ]
        if "FROM srv_servers" in sql:
            self._bump("srv_servers")
            return [
                {"id": i, "deleted": self.servers[i]}
                for i in params
                if i in self.servers
            ]
        if "FROM auth_users" in sql:
            self._bump("auth_users")
            rows = []
            for i in params:
                state = self.owners.get(i)
                if state is not None:
                    rows.append(
                        {
                            "account_locked": state[0],
                            "deletion_status": state[1],
                            "id": i,
                        }
                    )
            return rows
        if "FROM srv_members" in sql:
            self._bump("srv_members")
            if "DISTINCT server_id" in sql:
                present = {sid for sid, _ in self.members}
                return [{"server_id": sid} for sid in params if sid in present]
            pairs = list(zip(params[0::2], params[1::2]))
            return [
                {"server_id": sid, "user_id": uid}
                for sid, uid in pairs
                if (sid, uid) in self.members
            ]
        raise AssertionError("unexpected fetch_all: %s" % sql)

    def fetch_one(self, sql, params=None):
        raise AssertionError("per-row fetch_one must not be used: %s" % sql)


class _LegacyDB(_BatchDB):
    """Legacy seam: only the webhook rows support ``IN``; checks are per-row."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.per_row_calls = 0

    def fetch_all(self, sql, params=None):
        if "FROM webhook_webhooks" in sql:
            return super().fetch_all(sql, params)
        raise AssertionError("legacy seam has no IN support for %s" % sql)

    def fetch_one(self, sql, params=None):
        self.per_row_calls += 1
        if "FROM srv_channels" in sql:
            return {"deleted": self.channels.get(int(params[0]), 0)}
        if "FROM srv_servers" in sql:
            return {"deleted": self.servers.get(int(params[0]), 0)}
        if "FROM auth_users" in sql:
            state = self.owners.get(int(params[0]))
            if state is None:
                return None
            return {"account_locked": state[0], "deletion_status": state[1]}
        if "FROM srv_members" in sql:
            if "user_id" in sql:
                return (
                    {"id": 1}
                    if (int(params[0]), int(params[1])) in self.members
                    else None
                )
            return (
                {"present": 1}
                if int(params[0]) in {s for s, _ in self.members}
                else None
            )
        raise AssertionError("unexpected fetch_one: %s" % sql)


class _StubQueue:
    def __init__(self, db, records):
        self._db = db
        self._records = records
        self.succeeded = []

    def get_pending_retries(self, limit=100):
        return list(self._records)

    def mark_success(self, retry_id, status):
        self.succeeded.append(retry_id)

    def mark_failure_with_counts(self, record, status, error):
        raise AssertionError("unexpected failed delivery")


class _CapturingDeliverer:
    def __init__(self):
        self.payloads = []

    def deliver(self, record):
        self.payloads.append(record["payload"])
        return 200


def _fixture():
    webhook_rows = {
        10: {"id": 10, "creator_id": 1, "channel_id": 100, "server_id": 1000},
        11: {"id": 11, "creator_id": 1, "channel_id": 100, "server_id": 1000},
        12: {"id": 12, "creator_id": 2, "channel_id": 200, "server_id": 2000},
    }
    channels = {100: 0, 200: 0}
    servers = {1000: 0, 2000: 0}
    owners = {1: (0, "active"), 2: (0, "active")}
    members = {(1000, 1), (2000, 2)}
    records = [
        {
            "id": i,
            "webhook_id": wid,
            "payload": {"n": i},
            "endpoint_url": "https://example.com/hook",
        }
        for i, wid in enumerate([10, 11, 99, 12])
    ]
    return webhook_rows, channels, servers, owners, members, records


def test_live_authority_is_one_bulk_read_per_table_and_order_is_preserved():
    rows, channels, servers, owners, members, records = _fixture()
    db = _BatchDB(rows, channels, servers, owners, members)
    queue = _StubQueue(db, records)
    deliverer = _CapturingDeliverer()

    stats = process_due_retries(queue, deliverer, require_live_owner=True)

    # Before the fix these were 4 per-row SELECTs on each live-state table.
    assert db.calls == {
        "webhook_webhooks": 1,
        "srv_channels": 1,
        "srv_servers": 1,
        "auth_users": 1,
        "srv_members": 1,
    }
    assert stats["processed"] == 3
    assert stats["delivered"] == 3
    assert stats["failed"] == 0
    assert deliverer.payloads == [{"n": 0}, {"n": 1}, {"n": 3}]
    assert queue.succeeded == [0, 1, 3]


def test_tombstoned_server_suppresses_only_its_deliveries():
    rows, channels, servers, owners, members, records = _fixture()
    servers[2000] = 1  # the server behind webhook 12 is deleted
    db = _BatchDB(rows, channels, servers, owners, members)
    queue = _StubQueue(db, records)
    deliverer = _CapturingDeliverer()

    stats = process_due_retries(queue, deliverer, require_live_owner=True)

    assert stats["processed"] == 2
    assert stats["delivered"] == 2
    assert deliverer.payloads == [{"n": 0}, {"n": 1}]
    assert queue.succeeded == [0, 1]


def test_removed_membership_fails_closed_only_with_other_members_present():
    rows, channels, servers, owners, members, records = _fixture()
    members.discard((2000, 2))
    members.add((2000, 999))  # a verified removal, not a legacy empty server
    db = _BatchDB(rows, channels, servers, owners, members)
    queue = _StubQueue(db, records)
    deliverer = _CapturingDeliverer()

    stats = process_due_retries(queue, deliverer, require_live_owner=True)

    assert stats["processed"] == 2
    assert deliverer.payloads == [{"n": 0}, {"n": 1}]
    assert queue.succeeded == [0, 1]
    # The fallback read is only paid for when a creator is missing membership.
    assert db.calls["srv_members"] == 2


def test_legacy_seam_falls_back_to_per_row_checks_without_changing_deliveries():
    rows, channels, servers, owners, members, records = _fixture()
    db = _LegacyDB(rows, channels, servers, owners, members)
    queue = _StubQueue(db, records)
    deliverer = _CapturingDeliverer()

    stats = process_due_retries(queue, deliverer, require_live_owner=True)

    assert db.per_row_calls >= 4
    assert stats["delivered"] == 3
    assert deliverer.payloads == [{"n": 0}, {"n": 1}, {"n": 3}]
    assert queue.succeeded == [0, 1, 3]
