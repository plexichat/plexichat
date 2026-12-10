"""Snapshot consistency of the coalesced PlexiSum workbook flush.

A live session is a cached snapshot of ``blob_revision`` plus every durable
operation committed above it. Another worker can append operations to the
shared log and advance ``current_revision`` without promoting a blob, so the
revision a session actually represents is
``loaded_blob_revision + pending`` -- NOT the workbook's global
``current_revision``.

Two invariants are covered here:

* a flush must label the promoted blob and compact the durable log with the
  revision its snapshot represents, otherwise it deletes a sibling worker's
  operations that its own snapshot never applied (silent data loss);
* materialization must replay the missing operations into an existing
  session before reusing it as a write base, otherwise the next local edit
  is applied on top of a snapshot with holes.
"""

import time

import pytest

import src.core.suite.sum._shared as sum_shared_module
import src.core.suite.sum.manager as sum_manager_module
from src.core.suite.sum.manager import SumManager
from src.core.suite.sum.schema import create_tables as create_sum_tables


def _apply(manager, owner, workbook_id, sheet_id, operation_id, row, column, value):
    return manager.apply_operation(
        owner.id,
        workbook_id,
        int(sheet_id),
        operation_id,
        "set_cell",
        row,
        [{"row": row, "column": column, "value_type": "number", "value": value}],
    )


def _append_sibling_operation(
    db, manager, owner, workbook_id, sheet_id, base_revision, row=99, value=999
):
    """Commit one operation the way a sibling worker process would.

    The shared log row and ``current_revision`` advance exactly as
    ``_append_op_durable`` does, but the local process's live session never
    observes it (no session replay, no blob promotion).
    """
    revision = int(base_revision) + 1
    db.execute(
        "INSERT INTO sum_operations (id, workbook_id, operation_id, actor_id, "
        "base_revision, result_revision, operation_type, sheet_id, "
        "payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            manager._generate_id(),
            int(workbook_id),
            f"sibling-op-{revision}",
            int(owner.id),
            int(base_revision),
            revision,
            "set_cell",
            str(sheet_id),
            manager._json(
                {
                    "sheet_id": str(sheet_id),
                    "cells": [
                        {
                            "row": row,
                            "column": 0,
                            "value_type": "number",
                            "value": value,
                        }
                    ],
                }
            ),
            int(time.time() * 1000),
        ),
    )
    db.execute(
        "UPDATE sum_workbooks SET current_revision = ? WHERE id = ?",
        (revision, int(workbook_id)),
    )
    return revision


@pytest.fixture
def snapshot_env(db, two_users, server_manager, tmp_path, monkeypatch):
    # Pin the age-based window far beyond the test duration so only the
    # explicit flush below promotes a blob.
    monkeypatch.setattr(sum_shared_module, "SUM_FLUSH_MAX_MS", 10**6)
    owner, _ = two_users
    create_sum_tables(db)
    manager = SumManager(db, servers_module=server_manager, storage_dir=str(tmp_path))
    workbook = manager.create_workbook(owner.id, "Snapshot Consistency")
    workbook_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])
    for i in range(5):
        _apply(manager, owner, workbook_id, sheet_id, f"local-{i}", i, 0, i)
    return manager, owner, workbook_id, sheet_id, db


def test_flush_compacts_only_the_revision_its_snapshot_represents(snapshot_env):
    """A flush must never delete a sibling's op its snapshot does not contain."""
    manager, owner, workbook_id, sheet_id, db = snapshot_env
    sibling_revision = _append_sibling_operation(
        db, manager, owner, workbook_id, sheet_id, base_revision=5
    )

    with manager._session_lock(workbook_id):
        session = sum_manager_module._WORKBOOK_SESSIONS[workbook_id]
        # The session still represents revision 5: it never applied the
        # sibling's operation 6.
        assert int(session.loaded_blob_revision) + int(session.pending) == 5
        manager._flush_session_unlocked(workbook_id, session)

    row = db.fetch_one(
        "SELECT blob_revision, current_revision FROM sum_workbooks WHERE id = ?",
        (workbook_id,),
    )
    assert int(row["blob_revision"]) == 5
    assert int(row["current_revision"]) == sibling_revision

    remaining = db.fetch_all(
        "SELECT result_revision FROM sum_operations WHERE workbook_id = ? "
        "ORDER BY result_revision ASC",
        (workbook_id,),
    )
    # The sibling's operation is still durable and will be replayed on the
    # next materialization; deleting it would silently lose its cell edit.
    assert [int(r["result_revision"]) for r in remaining] == [sibling_revision]


def test_materialization_replays_sibling_ops_before_reusing_the_session(
    snapshot_env,
):
    """A live session is brought up to the log before it is a write base."""
    manager, owner, workbook_id, sheet_id, db = snapshot_env
    sibling_revision = _append_sibling_operation(
        db, manager, owner, workbook_id, sheet_id, base_revision=5
    )

    viewport = manager.read_viewport(owner.id, workbook_id, sheet_id, 0, 120, 0, 2)
    values = {int(c["row"]): c["value"] for c in viewport["cells"] if c["column"] == 0}
    assert values.get(99) == 999, "sibling operation was not replayed into the session"

    session = sum_manager_module._WORKBOOK_SESSIONS[workbook_id]
    assert int(session.pending) == sibling_revision
