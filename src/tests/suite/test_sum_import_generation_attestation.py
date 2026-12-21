"""Adjacent quadrants of the workbook-generation attestation on import.

``SumManagerWorkbooks._adopt_uploaded_identity`` keeps an uploaded file's
operation log only when every ``(actor_id, operation_id, result_revision)``
row already belongs to the target workbook's current generation (main
database log plus stored file). A file that merely claims the target's
``sum_meta.workbook_id`` is not enough. These pin the quadrants next to the
forged-identity regression:

* a backup from an older generation of the same workbook (same actor, same
  nonce, same revision, but superseded by a generation bump) is not adopted;
* a row with a valid actor and nonce but a rewritten revision fails the
  whole file closed -- the valid rows next to it are not partially adopted;
* a generation bump racing an import rejects the stale import and the
  winning generation's log still replays exactly once.
"""

import pytest

from src.core.suite.sum.manager import SumConflictError, SumManager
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


def _target(manager, owner):
    return int(manager.create_workbook(owner.id, "Target")["id"])


def _source_with_nonce(manager, owner, nonce="source-nonce"):
    source = manager.create_workbook(owner.id, "Source")
    source_id = int(source["id"])
    sheet_id = int(source["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, source_id, sheet_id, nonce, "set_cell", 0, _cells(0, 7)
    )
    return source_id, sheet_id


def test_import_of_an_older_generation_backup_is_not_adopted(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    target = manager.create_workbook(owner.id, "Target")
    target_id = int(target["id"])
    target_sheet = int(target["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, target_id, target_sheet, "old-nonce", "set_cell", 0, _cells(0, 1)
    )
    older_generation = manager._file_bytes(target_id)

    # A foreign import bumps the generation: the file identity is reset and
    # the superseded generation's log is dropped from both stores.
    source_id, _source_sheet = _source_with_nonce(manager, owner)
    manager.upload_file(owner.id, target_id, manager._file_bytes(source_id))
    assert _file_op_ids(manager, target_id) == []

    # The pre-bump backup still attests to the target id and carries the exact
    # (actor, nonce, revision) the old generation produced, but that
    # generation is superseded: it is not this workbook's current history.
    manager.upload_file(owner.id, target_id, older_generation)
    assert _file_op_ids(manager, target_id) == []

    revision = int(manager.get_workbook(owner.id, target_id)["current_revision"])
    result = manager.apply_operation(
        owner.id,
        target_id,
        target_sheet,
        "old-nonce",
        "set_cell",
        revision,
        _cells(1, 3),
    )
    assert result["replayed"] is False, (
        "a superseded generation's nonce replayed and suppressed the new edit"
    )
    assert result["revision"] == revision + 1


def test_import_with_a_valid_actor_but_wrong_revision_fails_closed(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    workbook = manager.create_workbook(owner.id, "Rewritten")
    workbook_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, workbook_id, sheet_id, "kept-nonce", "set_cell", 0, _cells(0, 1)
    )
    manager.apply_operation(
        owner.id, workbook_id, sheet_id, "rewritten-nonce", "set_cell", 1, _cells(1, 2)
    )

    def rewrite(connection):
        connection.execute(
            "UPDATE sum_operations SET result_revision = 9 "
            "WHERE operation_id = 'rewritten-nonce'"
        )

    manager.upload_file(
        owner.id, workbook_id, _rewrite_file(manager, workbook_id, rewrite)
    )

    # One rewritten row fails the whole file closed: the untouched row is not
    # partially adopted either.
    assert _file_op_ids(manager, workbook_id) == []
    revision = int(manager.get_workbook(owner.id, workbook_id)["current_revision"])
    for nonce in ("kept-nonce", "rewritten-nonce"):
        result = manager.apply_operation(
            owner.id,
            workbook_id,
            sheet_id,
            nonce,
            "set_cell",
            revision,
            _cells(2, 3),
        )
        assert result["replayed"] is False, (
            f"{nonce} replayed after a rewritten-revision import and suppressed "
            "the new edit"
        )
        assert result["revision"] == revision + 1
        revision = result["revision"]


def test_generation_bump_racing_an_import_rejects_the_stale_import(
    db, two_users, server_manager, monkeypatch
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    target = manager.create_workbook(owner.id, "Target")
    target_id = int(target["id"])
    target_sheet = int(target["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, target_id, target_sheet, "target-nonce", "set_cell", 0, _cells(0, 1)
    )
    source_id, source_sheet = _source_with_nonce(manager, owner)

    original = manager._known_operation_keys
    fired = []

    def known_then_generation_bump(workbook_id):
        known = original(workbook_id)
        if not fired:
            fired.append(True)
            # Another import resets the file identity after this import read
            # the generation it is about to attest against.
            manager.upload_file(owner.id, target_id, manager._file_bytes(source_id))
        return known

    monkeypatch.setattr(manager, "_known_operation_keys", known_then_generation_bump)
    with pytest.raises(SumConflictError):
        manager.upload_file(owner.id, target_id, manager._file_bytes(target_id))

    # The racing bump won; the rejected import left no row behind that could
    # suppress a later edit (the file now holds the source's sheet).
    assert _file_op_ids(manager, target_id) == []
    revision = int(manager.get_workbook(owner.id, target_id)["current_revision"])
    result = manager.apply_operation(
        owner.id,
        target_id,
        source_sheet,
        "target-nonce",
        "set_cell",
        revision,
        _cells(2, 4),
    )
    assert result["replayed"] is False, (
        "the rejected import's nonce replayed and suppressed the new edit"
    )
    assert result["revision"] == revision + 1
