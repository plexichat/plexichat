"""Adjacent quadrants of PlexiSum operation-id replay dedupe.

``SumManager.apply_operation`` dedupes a client-chosen operation id -- the
"nonce" the client keeps in its IndexedDB WAL -- and the gateway SUM_OP send
path relies on that dedupe being exact:

* same nonce after a gateway reconnect  -> idempotent replay, no new revision;
* new nonce after a reconnect           -> a genuinely new operation, never
  collapsed into the old one by content or revision;
* client restart (persisted nonce)      -> the durable main-database log, not
  in-memory session state, is the dedupe authority;
* two workbooks ("channels")            -> the nonce is scoped per workbook,
  so one channel can never replay the other's revision.

The existing regressions pin same-session retries, session-drop retries and
cross-principal binding; these pin the remaining scoping quadrants.
"""

from types import SimpleNamespace

import pytest

from src.api.websocket.handlers.sum import SumHandler
from src.core.suite.sum.manager import SumManager
from src.core.suite.sum.schema import create_tables as create_sum_tables

pytestmark = [pytest.mark.unit]


def _cells(row, value, column=0):
    return [{"row": row, "column": column, "value_type": "number", "value": value}]


def _durable_ops(db, workbook_id):
    return db.fetch_all(
        "SELECT operation_id, actor_id, result_revision FROM sum_operations "
        "WHERE workbook_id = ? ORDER BY result_revision ASC",
        (int(workbook_id),),
    )


@pytest.fixture
def sum_manager(db, server_manager, tmp_path):
    create_sum_tables(db)
    return SumManager(db, servers_module=server_manager, storage_dir=str(tmp_path))


@pytest.fixture
def workbook(sum_manager, two_users):
    owner, _other = two_users
    return owner, sum_manager, sum_manager.create_workbook(owner.id, "Replay")


# === Gateway send path =====================================================


class _FakeConnection:
    def __init__(self, user_id, connection_id="conn-1"):
        self.user_id = user_id
        self.connection_id = connection_id
        self.is_authenticated = True
        self.is_selftest = False
        self.sent = []

    def check_rate_limit(self, _limit):
        return True

    async def send_json(self, payload):
        self.sent.append(payload)
        return True


class _FakeDispatcher:
    _rate_limit_per_minute = 120

    def __init__(self):
        # No subscribers: the relay is a no-op and the assertion stays on the
        # apply/dedupe path.
        self._session_manager = SimpleNamespace(
            get_connections_for_users=lambda user_ids: []
        )

    async def _send_to_connection(self, connection, payload):
        await connection.send_json(payload)
        return True


@pytest.mark.asyncio
async def test_gateway_reconnect_replay_of_the_persisted_nonce_is_idempotent(
    sum_manager, workbook, monkeypatch
):
    owner, manager, wb = workbook
    workbook_id = int(wb["id"])
    sheet_id = int(wb["sheets"][0]["id"])
    monkeypatch.setattr(
        "src.api.websocket.handlers.sum._get_sum_manager", lambda: manager
    )
    monkeypatch.setattr("src.api.websocket.sum._get_sum_manager", lambda: manager)
    monkeypatch.setattr("src.api.websocket.sum._capability_allows_sum", lambda: True)

    handler = SumHandler()
    connection = _FakeConnection(owner.id)
    dispatcher = _FakeDispatcher()
    frame = {
        "workbook_id": workbook_id,
        "op": {
            "operation_id": "wal-nonce",
            "operation_type": "set_cell",
            "sheet_id": sheet_id,
            "base_revision": 0,
            "cells": _cells(0, 7),
        },
    }

    assert await handler.handle_sum_op(connection, frame, dispatcher) == (
        None,
        None,
        None,
    )
    # Gateway reconnect: the client replays the SAME persisted WAL nonce.
    assert await handler.handle_sum_op(connection, frame, dispatcher) == (
        None,
        None,
        None,
    )

    current = manager.get_workbook(owner.id, workbook_id)
    assert int(current["current_revision"]) == 1
    assert [
        op["operation_id"] for op in manager.replay_operations(owner.id, workbook_id)
    ] == ["wal-nonce"]
    assert [row["operation_id"] for row in _durable_ops(manager._db, workbook_id)] == [
        "wal-nonce"
    ]


# === Reconnect with a new nonce ============================================


def test_reconnect_with_a_new_nonce_applies_as_a_new_operation(sum_manager, workbook):
    owner, manager, wb = workbook
    workbook_id = int(wb["id"])
    sheet_id = int(wb["sheets"][0]["id"])
    cells = _cells(0, 7)

    first = manager.apply_operation(
        owner.id, workbook_id, sheet_id, "nonce-1", "set_cell", 0, cells
    )
    # Same content, rebased onto the new revision, but a fresh nonce: this is
    # a new operation. Dedupe must be keyed by the nonce, not by content.
    second = manager.apply_operation(
        owner.id, workbook_id, sheet_id, "nonce-2", "set_cell", 1, cells
    )

    assert first["replayed"] is False
    assert second["replayed"] is False
    assert second["revision"] == first["revision"] + 1
    assert [row["operation_id"] for row in _durable_ops(manager._db, workbook_id)] == [
        "nonce-1",
        "nonce-2",
    ]


# === Client restart (persisted nonce) ======================================


def test_persisted_nonce_replays_after_a_manager_restart(
    sum_manager, workbook, tmp_path
):
    owner, manager, wb = workbook
    workbook_id = int(wb["id"])
    sheet_id = int(wb["sheets"][0]["id"])
    cells = _cells(0, 7)

    first = manager.apply_operation(
        owner.id, workbook_id, sheet_id, "persisted-nonce", "set_cell", 0, cells
    )

    # Restart: the live session is gone and a fresh manager is built over the
    # same database. The WAL's persisted nonce (the client survived a reload)
    # must still replay from the durable log.
    SumManager._drop_session(workbook_id)
    fresh = SumManager(
        manager._db,
        servers_module=manager._servers,
        storage_dir=str(tmp_path),
    )
    replay = fresh.apply_operation(
        owner.id, workbook_id, sheet_id, "persisted-nonce", "set_cell", 0, cells
    )

    assert replay["replayed"] is True
    assert replay["revision"] == first["revision"]
    assert len(_durable_ops(manager._db, workbook_id)) == 1


# === Collisions between two channels ======================================


def test_same_nonce_in_two_workbooks_does_not_collide(sum_manager, two_users):
    owner, _other = two_users
    workbook_a = sum_manager.create_workbook(owner.id, "Channel A")
    workbook_b = sum_manager.create_workbook(owner.id, "Channel B")
    wb_a, wb_b = int(workbook_a["id"]), int(workbook_b["id"])
    sheet_a = int(workbook_a["sheets"][0]["id"])
    sheet_b = int(workbook_b["sheets"][0]["id"])

    # Advance A so its revision for the shared nonce differs from B's first.
    sum_manager.apply_operation(
        owner.id, wb_a, sheet_a, "a-first", "set_cell", 0, _cells(0, 1)
    )
    a = sum_manager.apply_operation(
        owner.id, wb_a, sheet_a, "shared-nonce", "set_cell", 1, _cells(1, 11)
    )
    assert a["replayed"] is False
    assert a["revision"] == 2

    b = sum_manager.apply_operation(
        owner.id, wb_b, sheet_b, "shared-nonce", "set_cell", 0, _cells(1, 22)
    )

    # A key scoped only to (actor, nonce) would have replayed A's revision 2.
    assert b["replayed"] is False
    assert b["revision"] == 1
    assert b["revision"] != a["revision"]

    view_a = sum_manager.read_viewport(owner.id, wb_a, sheet_a, 0, 2, 0, 1)
    view_b = sum_manager.read_viewport(owner.id, wb_b, sheet_b, 0, 2, 0, 1)
    values_a = {int(c["row"]): c["value"] for c in view_a["cells"] if c["column"] == 0}
    values_b = {int(c["row"]): c["value"] for c in view_b["cells"] if c["column"] == 0}
    assert values_a == {0: 1, 1: 11}
    assert values_b == {1: 22}
