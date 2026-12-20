"""Adversarial whole-file imports that forge the target's workbook identity.

``SumManagerWorkbooks._adopt_uploaded_identity`` keeps the uploaded file's
``(actor_id, operation_id)`` replay log only for a backup/restore of the same
workbook. The attestation is a plain ``sum_meta.workbook_id`` row, so a crafted
import can claim the target's id while carrying an oplog from a different
generation. That kept log is the replay/dedupe authority: a colliding nonce
would silently suppress the next edit and surface the foreign history through
``replay_operations``. These pin that a claimed identity alone never adopts
foreign rows.
"""

from src.core.suite.sum.manager import SumManager
from src.core.suite.sum.schema import create_tables as create_sum_tables


def _manager(db, server_manager):
    create_sum_tables(db)
    return SumManager(db, servers_module=server_manager)


def _cells(row, value, column=0):
    return [{"row": row, "column": column, "value_type": "number", "value": value}]


def _file_op_ids(manager, workbook_id):
    connection, path = manager._open_sqlite(manager._file_bytes(int(workbook_id)))
    try:
        return [
            row["operation_id"]
            for row in connection.execute(
                "SELECT operation_id FROM sum_operations ORDER BY result_revision ASC"
            ).fetchall()
        ]
    finally:
        manager._close_sqlite(connection, path)


def _file_workbook_ids(manager, workbook_id):
    connection, path = manager._open_sqlite(manager._file_bytes(int(workbook_id)))
    try:
        return [
            str(row["value"])
            for row in connection.execute(
                "SELECT value FROM sum_meta WHERE key = 'workbook_id' ORDER BY rowid"
            ).fetchall()
        ]
    finally:
        manager._close_sqlite(connection, path)


def _rewrite_file(manager, workbook_id, mutate):
    """Return the workbook file bytes after *mutate* edited its SQLite DB."""
    connection, path = manager._open_sqlite(manager._file_bytes(int(workbook_id)))
    try:
        mutate(connection)
        connection.commit()
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        connection.commit()
        with open(path, "rb") as file_handle:
            return file_handle.read()
    finally:
        manager._close_sqlite(connection, path)


def _claim_workbook_id(connection, workbook_id):
    """Forge the single identity row an import needs to look like a restore."""
    connection.execute("DELETE FROM sum_meta WHERE key = 'workbook_id'")
    connection.execute(
        "INSERT INTO sum_meta (key, value) VALUES ('workbook_id', ?)",
        (str(int(workbook_id)),),
    )


def _source_with_ops(manager, owner, nonces):
    source = manager.create_workbook(owner.id, "Source")
    source_id = int(source["id"])
    source_sheet = int(source["sheets"][0]["id"])
    for revision, nonce in enumerate(nonces):
        manager.apply_operation(
            owner.id,
            source_id,
            source_sheet,
            nonce,
            "set_cell",
            revision,
            _cells(revision, revision + 1),
        )
    return source_id, source_sheet


def _target(manager, owner):
    return int(manager.create_workbook(owner.id, "Target")["id"])


def test_import_claiming_the_target_id_does_not_adopt_a_foreign_oplog(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    source_id, source_sheet = _source_with_ops(manager, owner, ["source-nonce"])
    target_id = _target(manager, owner)

    forged = _rewrite_file(
        manager,
        source_id,
        lambda connection: _claim_workbook_id(connection, target_id),
    )
    manager.upload_file(owner.id, target_id, forged)

    assert _file_workbook_ids(manager, target_id) == [str(target_id)]
    # The foreign generation is neither surfaced nor used to suppress edits.
    assert manager.replay_operations(owner.id, target_id) == []
    revision = int(manager.get_workbook(owner.id, target_id)["current_revision"])
    result = manager.apply_operation(
        owner.id,
        target_id,
        source_sheet,
        "source-nonce",
        "set_cell",
        revision,
        _cells(1, 9),
    )
    assert result["replayed"] is False, (
        "the forged import's nonce replayed and suppressed the new edit"
    )
    assert result["revision"] == revision + 1
    assert _file_op_ids(manager, target_id) == ["source-nonce"]


def test_import_claiming_the_target_id_does_not_replay_a_colliding_nonce(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    target_id = _target(manager, owner)
    manager.apply_operation(
        owner.id,
        target_id,
        int(manager.get_workbook(owner.id, target_id)["sheets"][0]["id"]),
        "shared-nonce",
        "set_cell",
        0,
        _cells(0, 1),
    )
    # Another generation used the same client nonce at a different revision.
    source_id, source_sheet = _source_with_ops(
        manager, owner, ["source-seed", "shared-nonce"]
    )

    def forge(connection):
        _claim_workbook_id(connection, target_id)
        connection.execute(
            "UPDATE sum_operations SET result_revision = 5 "
            "WHERE operation_id = 'shared-nonce'"
        )

    manager.upload_file(owner.id, target_id, _rewrite_file(manager, source_id, forge))

    revision = int(manager.get_workbook(owner.id, target_id)["current_revision"])
    result = manager.apply_operation(
        owner.id,
        target_id,
        source_sheet,
        "shared-nonce",
        "set_cell",
        revision,
        _cells(2, 3),
    )
    assert result["replayed"] is False, (
        "the forged oplog row replayed revision 5 and suppressed the edit"
    )
    assert result["revision"] == revision + 1
    assert _file_op_ids(manager, target_id) == ["shared-nonce"]


def _seed_durable_only_operation(db, workbook_id, actor_id, operation_id, revision):
    """Append an operation only to the durable log, like an unflushed sibling."""
    db.execute(
        "INSERT INTO sum_operations (id, workbook_id, operation_id, actor_id, "
        "base_revision, result_revision, operation_type, sheet_id, payload_json, "
        "created_at) VALUES (?, ?, ?, ?, ?, ?, 'set_cell', NULL, '{}', 0)",
        (
            9_876_543_210,
            int(workbook_id),
            operation_id,
            int(actor_id),
            int(revision) - 1,
            int(revision),
        ),
    )
    db.execute(
        "UPDATE sum_workbooks SET current_revision = ? WHERE id = ?",
        (int(revision), int(workbook_id)),
    )


def test_import_claiming_the_target_id_does_not_shadow_an_in_flight_op(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    source_id, source_sheet = _source_with_ops(
        manager, owner, ["source-seed", "in-flight"]
    )
    target_id = _target(manager, owner)
    # A sibling worker committed revision 1 but has not flushed it to the file.
    _seed_durable_only_operation(db, target_id, owner.id, "in-flight", 1)

    forged = _rewrite_file(
        manager,
        source_id,
        lambda connection: _claim_workbook_id(connection, target_id),
    )
    manager.upload_file(owner.id, target_id, forged, base_revision=1)

    revision = int(manager.get_workbook(owner.id, target_id)["current_revision"])
    result = manager.apply_operation(
        owner.id,
        target_id,
        source_sheet,
        "in-flight",
        "set_cell",
        revision,
        _cells(2, 4),
    )
    assert result["replayed"] is False, (
        "the forged row shadowed the in-flight operation and suppressed its retry"
    )
    assert result["revision"] == revision + 1
    assert _file_op_ids(manager, target_id) == ["in-flight"]
