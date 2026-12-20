"""Adjacent quadrants of whole-file import after the nonce-grafting fix.

``SumManagerWorkbooks._adopt_uploaded_identity`` keeps the uploaded file's
``(actor_id, operation_id)`` replay log only while the file attests to the
target workbook's own identity in ``sum_meta.workbook_id``; otherwise the
import is a new identity and starts with an empty log. The base regression
pins a foreign file carrying one well-formed id. These pin the quadrants
around it:

* a file with no ``workbook_id`` at all must fail closed (reset);
* an ambiguous file with duplicate ``workbook_id`` rows must fail closed:
  a single matching row is not attestation while another row disagrees,
  and duplicates that all name the target are still ambiguous;
* importing the same file twice must neither graft the foreign log on the
  second import nor duplicate a replayed operation;
* repeated export/import cycles must keep the file log exact: the second
  import neither duplicates nor loses replay entries, and a retry still
  resolves to the revision it first applied;
* after a foreign import, re-exporting and re-importing the target's own file
  must keep only the target's post-import log, so the foreign nonce applies
  fresh while the target's own nonce still replays exactly once;
* an edit that commits while the import is in flight must survive the
  import's revision CAS, and its nonce must still replay exactly once.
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


def _duplicate_workbook_id(connection, values):
    """Rebuild ``sum_meta`` without its primary key, holding *values*.

    ``upload_file`` accepts any valid PlexiSum SQLite file, so the metadata
    table's uniqueness is not guaranteed; a crafted export can carry several
    ``workbook_id`` rows and a plain ``fetchone`` sees only the first.
    """
    connection.execute("ALTER TABLE sum_meta RENAME TO sum_meta_legacy")
    connection.execute("CREATE TABLE sum_meta (key TEXT, value TEXT NOT NULL)")
    connection.execute(
        "INSERT INTO sum_meta (key, value) "
        "SELECT key, value FROM sum_meta_legacy WHERE key != 'workbook_id'"
    )
    for value in values:
        connection.execute(
            "INSERT INTO sum_meta (key, value) VALUES ('workbook_id', ?)",
            (str(value),),
        )
    connection.execute("DROP TABLE sum_meta_legacy")


def _source_with_nonce(manager, owner, nonce="source-nonce", value=7):
    source = manager.create_workbook(owner.id, "Source")
    source_id = int(source["id"])
    sheet_id = int(source["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, source_id, sheet_id, nonce, "set_cell", 0, _cells(0, value)
    )
    return source_id, sheet_id


def _target(manager, owner):
    target = manager.create_workbook(owner.id, "Target")
    return int(target["id"])


def _assert_new_identity(manager, owner, target_id, sheet_id, nonce):
    assert _file_op_ids(manager, target_id) == []
    assert manager.replay_operations(owner.id, target_id) == []
    revision = int(manager.get_workbook(owner.id, target_id)["current_revision"])
    result = manager.apply_operation(
        owner.id, target_id, sheet_id, nonce, "set_cell", revision, _cells(1, 9)
    )
    assert result["replayed"] is False, (
        "the imported workbook's nonce replayed and suppressed the new edit"
    )
    assert result["revision"] == revision + 1
    return result


def test_import_without_a_workbook_id_starts_a_new_identity(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    source_id, source_sheet = _source_with_nonce(manager, owner)
    target_id = _target(manager, owner)

    raw = _rewrite_file(
        manager,
        source_id,
        lambda connection: connection.execute(
            "DELETE FROM sum_meta WHERE key = 'workbook_id'"
        ),
    )
    manager.upload_file(owner.id, target_id, raw)

    assert _file_workbook_ids(manager, target_id) == [str(target_id)]
    _assert_new_identity(manager, owner, target_id, source_sheet, "source-nonce")


def test_import_with_duplicate_workbook_ids_starts_a_new_identity(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    source_id, source_sheet = _source_with_nonce(manager, owner)
    target_id = _target(manager, owner)

    # The first row names the target, the second still names the source: the
    # file is ambiguous, so it must not attest to either identity.
    raw = _rewrite_file(
        manager,
        source_id,
        lambda connection: _duplicate_workbook_id(
            connection, [target_id, source_id]
        ),
    )
    manager.upload_file(owner.id, target_id, raw)

    assert _file_workbook_ids(manager, target_id) == [str(target_id)]
    _assert_new_identity(manager, owner, target_id, source_sheet, "source-nonce")


def test_import_with_identical_duplicate_target_ids_starts_a_new_identity(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    source_id, source_sheet = _source_with_nonce(manager, owner)
    target_id = _target(manager, owner)

    # Both rows name the target, so a guard that dedupes the values or only
    # checks whether they agree would attest identity and keep the source's
    # log. The file is still malformed and its nonce must not suppress the
    # new edit.
    raw = _rewrite_file(
        manager,
        source_id,
        lambda connection: _duplicate_workbook_id(
            connection, [target_id, target_id]
        ),
    )
    manager.upload_file(owner.id, target_id, raw)

    assert _file_workbook_ids(manager, target_id) == [str(target_id)]
    _assert_new_identity(manager, owner, target_id, source_sheet, "source-nonce")


def test_importing_the_same_file_twice_never_grafts_or_duplicates(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    source_id, source_sheet = _source_with_nonce(manager, owner)
    target_id = _target(manager, owner)
    raw = manager._file_bytes(source_id)

    for _attempt in range(2):
        manager.upload_file(owner.id, target_id, raw)
        result = _assert_new_identity(
            manager, owner, target_id, source_sheet, "source-nonce"
        )
        # A retry of the just-applied nonce replays once: no second revision
        # and no duplicate file-log entry.
        retry = manager.apply_operation(
            owner.id,
            target_id,
            source_sheet,
            "source-nonce",
            "set_cell",
            result["revision"],
            _cells(1, 9),
        )
        assert retry["replayed"] is True
        assert retry["revision"] == result["revision"]
        assert _file_op_ids(manager, target_id) == ["source-nonce"]


def test_import_racing_an_edit_keeps_the_edit_nonce(
    db, two_users, server_manager, monkeypatch
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    source_id, _source_sheet = _source_with_nonce(manager, owner)
    target = manager.create_workbook(owner.id, "Target")
    target_id = int(target["id"])
    target_sheet = int(target["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, target_id, target_sheet, "first-edit", "set_cell", 0, _cells(0, 1)
    )
    foreign = manager._file_bytes(source_id)

    original = manager._adopt_uploaded_identity

    def adopt_while_editing(data, workbook_id):
        result = original(data, workbook_id)
        # This edit commits after upload_file read the workbook revision but
        # before it publishes the replacement.
        manager.apply_operation(
            owner.id, target_id, target_sheet, "in-flight", "set_cell", 1, _cells(1, 2)
        )
        return result

    monkeypatch.setattr(manager, "_adopt_uploaded_identity", adopt_while_editing)
    with pytest.raises(SumConflictError):
        manager.upload_file(owner.id, target_id, foreign, base_revision=1)

    # The racing edit was neither lost nor replayed a second time.
    replay = manager.apply_operation(
        owner.id, target_id, target_sheet, "in-flight", "set_cell", 2, _cells(1, 2)
    )
    assert replay["replayed"] is True
    assert replay["revision"] == 2
    assert [
        operation["operation_id"]
        for operation in manager.replay_operations(owner.id, target_id)
    ] == ["first-edit", "in-flight"]
    assert _file_op_ids(manager, target_id) == ["first-edit", "in-flight"]
    assert int(manager.get_workbook(owner.id, target_id)["current_revision"]) == 2


def test_repeated_export_import_cycles_keep_the_file_log_exact(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    workbook = manager.create_workbook(owner.id, "Cycles")
    workbook_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, workbook_id, sheet_id, "cycle-nonce", "set_cell", 0, _cells(0, 7)
    )

    for cycle in range(2):
        manager.upload_file(owner.id, workbook_id, manager._file_bytes(workbook_id))
        assert (
            int(manager.get_workbook(owner.id, workbook_id)["current_revision"])
            == cycle + 2
        )
        # Each round trip replaces the file wholesale: the log is kept once,
        # never appended to.
        assert _file_op_ids(manager, workbook_id) == ["cycle-nonce"]
        assert _file_workbook_ids(manager, workbook_id) == [str(workbook_id)]

    # The kept entry still resolves a retry to its original revision instead
    # of applying the edit a second time.
    retry = manager.apply_operation(
        owner.id, workbook_id, sheet_id, "cycle-nonce", "set_cell", 3, _cells(1, 8)
    )
    assert retry["replayed"] is True
    assert retry["revision"] == 1

    # A fresh edit is logged once and survives the next cycle too.
    fresh = manager.apply_operation(
        owner.id, workbook_id, sheet_id, "fresh-nonce", "set_cell", 3, _cells(1, 9)
    )
    assert fresh["replayed"] is False
    assert fresh["revision"] == 4
    manager.upload_file(owner.id, workbook_id, manager._file_bytes(workbook_id))
    assert _file_op_ids(manager, workbook_id) == ["cycle-nonce", "fresh-nonce"]
    assert [
        operation["operation_id"]
        for operation in manager.replay_operations(owner.id, workbook_id)
    ] == ["cycle-nonce", "fresh-nonce"]


def test_reimport_after_a_foreign_import_keeps_only_the_target_log(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    source_id, source_sheet = _source_with_nonce(manager, owner)
    target = manager.create_workbook(owner.id, "Target")
    target_id = int(target["id"])
    target_sheet = int(target["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, target_id, target_sheet, "target-nonce", "set_cell", 0, _cells(0, 1)
    )

    # First import: a foreign identity, so the source log is dropped.
    manager.upload_file(owner.id, target_id, manager._file_bytes(source_id))
    assert _file_op_ids(manager, target_id) == []
    # The target now holds the source's sheet; log an edit under a new nonce.
    manager.apply_operation(
        owner.id,
        target_id,
        source_sheet,
        "post-import-nonce",
        "set_cell",
        2,
        _cells(1, 2),
    )
    # Second import: the file attests to the target now, so its log survives.
    manager.upload_file(owner.id, target_id, manager._file_bytes(target_id))

    assert _file_workbook_ids(manager, target_id) == [str(target_id)]
    assert _file_op_ids(manager, target_id) == ["post-import-nonce"]
    assert [
        operation["operation_id"]
        for operation in manager.replay_operations(owner.id, target_id)
    ] == ["post-import-nonce"]

    # The foreign nonce is absent from the kept log: it must apply fresh.
    fresh = manager.apply_operation(
        owner.id, target_id, source_sheet, "source-nonce", "set_cell", 4, _cells(2, 3)
    )
    assert fresh["replayed"] is False
    assert fresh["revision"] == 5
    # The target's own nonce still replays exactly once, at its first
    # revision, without appending a duplicate entry.
    replay = manager.apply_operation(
        owner.id,
        target_id,
        source_sheet,
        "post-import-nonce",
        "set_cell",
        5,
        _cells(2, 4),
    )
    assert replay["replayed"] is True
    assert replay["revision"] == 3
    assert _file_op_ids(manager, target_id) == ["post-import-nonce", "source-nonce"]
