"""Dedupe-key construction across the non-``set_cell`` operation surfaces.

``SumManagerOperations.apply_operation`` dedupes client-nonce operations on
``(workbook_id, actor_id, operation_id)`` in the main log and on
``(actor_id, operation_id)`` in the workbook file. The file key is only safe
while one workbook owns the file, so the audit below covers the rest of the
matrix:

* structural insert/delete and ``set_format`` replay idempotently;
* a structural nonce reused in a second workbook is not collapsed;
* a workbook instantiated from a template starts without the template's
  operation keys (template instantiation copies the file bytes wholesale);
* a whole-file export/import round trip keeps the file log only while the file
  attests to the same workbook identity; importing another workbook's file is
  a new identity and must not graft its operation keys onto this one;
* chart features carry no client nonce at all: they never enter the revision
  log, so there is no dedupe key that could collide or replay;
* server-generated import keys change on retry, so a stale retry is fenced by
  the revision CAS instead of the key.
"""

import base64

import pytest

from src.core.suite.sum.manager import SumConflictError, SumManager
from src.core.suite.sum.schema import create_tables as create_sum_tables


def _manager(db, server_manager):
    create_sum_tables(db)
    return SumManager(db, servers_module=server_manager)


def _cells(row, value, column=0):
    return [{"row": row, "column": column, "value_type": "number", "value": value}]


def _durable_ops(db, workbook_id):
    return db.fetch_all(
        "SELECT operation_id, result_revision FROM sum_operations "
        "WHERE workbook_id = ? ORDER BY result_revision ASC",
        (int(workbook_id),),
    )


def _replay_ids(manager, owner, workbook_id):
    return [
        op["operation_id"] for op in manager.replay_operations(owner, int(workbook_id))
    ]


def _values(manager, owner, workbook_id, sheet_id, rows=5):
    viewport = manager.read_viewport(owner, workbook_id, sheet_id, 0, rows, 0, 1)
    return {
        int(cell["row"]): cell["value"]
        for cell in viewport["cells"]
        if int(cell["column"]) == 0
    }


# === Structural ops: insert / delete =======================================


def test_insert_rows_replay_shifts_the_sheet_once(db, two_users, server_manager):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    workbook = manager.create_workbook(owner.id, "Insert replay")
    workbook_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, workbook_id, sheet_id, "seed", "set_cell", 0, _cells(0, 7)
    )

    first = manager.apply_operation(
        owner.id,
        workbook_id,
        sheet_id,
        "insert-nonce",
        "insert_rows",
        1,
        [{"row": 0, "column": 0, "count": 2}],
    )
    # Same nonce, stale base revision: the replay check runs before the CAS.
    retry = manager.apply_operation(
        owner.id,
        workbook_id,
        sheet_id,
        "insert-nonce",
        "insert_rows",
        0,
        [{"row": 0, "column": 0, "count": 2}],
    )

    assert first["replayed"] is False
    assert retry["replayed"] is True
    assert retry["revision"] == first["revision"] == 2
    assert _replay_ids(manager, owner.id, workbook_id).count("insert-nonce") == 1
    # One insert moves the seed from row 0 to row 2; a second would move it to 4.
    assert _values(manager, owner.id, workbook_id, sheet_id) == {2: 7}


def test_delete_rows_replay_removes_the_band_once(db, two_users, server_manager):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    workbook = manager.create_workbook(owner.id, "Delete replay")
    workbook_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])
    for row, value in ((0, 10), (1, 20), (2, 30)):
        manager.apply_operation(
            owner.id,
            workbook_id,
            sheet_id,
            f"seed-{row}",
            "set_cell",
            row,
            _cells(row, value),
        )

    first = manager.apply_operation(
        owner.id,
        workbook_id,
        sheet_id,
        "delete-nonce",
        "delete_rows",
        3,
        [{"row": 0, "column": 0, "count": 1}],
    )
    retry = manager.apply_operation(
        owner.id,
        workbook_id,
        sheet_id,
        "delete-nonce",
        "delete_rows",
        0,
        [{"row": 0, "column": 0, "count": 1}],
    )

    assert first["replayed"] is False
    assert retry["replayed"] is True
    assert retry["revision"] == first["revision"] == 4
    # One delete drops row 0; a second would also drop the old row 1 (20).
    assert _values(manager, owner.id, workbook_id, sheet_id) == {0: 20, 1: 30}


# === Format ops ============================================================


def test_set_format_replay_keeps_one_revision(db, two_users, server_manager):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    workbook = manager.create_workbook(owner.id, "Format replay")
    workbook_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])
    style = {"bold": True}

    first = manager.apply_operation(
        owner.id,
        workbook_id,
        sheet_id,
        "format-nonce",
        "set_format",
        0,
        [{"row": 0, "column": 0, "style": style}],
    )
    retry = manager.apply_operation(
        owner.id,
        workbook_id,
        sheet_id,
        "format-nonce",
        "set_format",
        0,
        [{"row": 0, "column": 0, "style": style}],
    )

    assert first["replayed"] is False
    assert retry["replayed"] is True
    assert retry["revision"] == first["revision"] == 1
    assert [row["operation_id"] for row in _durable_ops(db, workbook_id)] == [
        "format-nonce"
    ]
    viewport = manager.read_viewport(owner.id, workbook_id, sheet_id, 0, 1, 0, 1)
    assert viewport["cells"][0]["style"] == style


# === Same key, different workbook =========================================


def test_structural_nonce_is_scoped_to_its_workbook(db, two_users, server_manager):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    workbook_a = manager.create_workbook(owner.id, "Channel A")
    workbook_b = manager.create_workbook(owner.id, "Channel B")
    a_id, a_sheet = int(workbook_a["id"]), int(workbook_a["sheets"][0]["id"])
    b_id, b_sheet = int(workbook_b["id"]), int(workbook_b["sheets"][0]["id"])

    # Advance A so the shared nonce resolves to a different revision there.
    manager.apply_operation(
        owner.id, a_id, a_sheet, "a-first", "set_cell", 0, _cells(0, 1)
    )
    a = manager.apply_operation(
        owner.id,
        a_id,
        a_sheet,
        "shared-nonce",
        "insert_rows",
        1,
        [{"row": 0, "column": 0, "count": 1}],
    )
    b = manager.apply_operation(
        owner.id,
        b_id,
        b_sheet,
        "shared-nonce",
        "insert_rows",
        0,
        [{"row": 0, "column": 0, "count": 1}],
    )

    # A key scoped only to (actor, nonce) would have replayed A's revision 2.
    assert a["replayed"] is False and a["revision"] == 2
    assert b["replayed"] is False and b["revision"] == 1
    replay_b = manager.apply_operation(
        owner.id,
        b_id,
        b_sheet,
        "shared-nonce",
        "insert_rows",
        0,
        [{"row": 0, "column": 0, "count": 1}],
    )
    assert replay_b["replayed"] is True
    assert replay_b["revision"] == 1


# === A copied file must not carry another workbook's keys =================


def test_template_copy_does_not_inherit_operation_keys(db, two_users, server_manager):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    template = manager.create_workbook(owner.id, "Template", template=True)
    template_id = int(template["id"])
    sheet_id = int(template["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, template_id, sheet_id, "tpl-nonce", "set_cell", 0, _cells(0, 7)
    )

    copy = manager.create_from_template(owner.id, template_id, "Copy")
    copy_id = int(copy["id"])
    copy_revision = int(copy["current_revision"])

    # The copy is a new identity, not a continuation of the template's log.
    assert manager.replay_operations(owner.id, copy_id) == []
    result = manager.apply_operation(
        owner.id,
        copy_id,
        sheet_id,
        "tpl-nonce",
        "set_cell",
        copy_revision,
        _cells(1, 9),
    )
    assert result["replayed"] is False, (
        "the template's nonce replayed inside the copy and suppressed the write"
    )
    assert result["revision"] == copy_revision + 1
    assert _values(manager, owner.id, copy_id, sheet_id) == {0: 7, 1: 9}

    # The template keeps its own replay history.
    template_retry = manager.apply_operation(
        owner.id, template_id, sheet_id, "tpl-nonce", "set_cell", 0, _cells(0, 7)
    )
    assert template_retry["replayed"] is True


def test_template_copy_chain_resets_every_generation(db, two_users, server_manager):
    """A copy used as a template resets the log again: each generation starts
    empty and only its own nonces replay."""
    owner, _other = two_users
    manager = _manager(db, server_manager)
    template = manager.create_workbook(owner.id, "Root template", template=True)
    root_id = int(template["id"])
    sheet_id = int(template["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, root_id, sheet_id, "root-nonce", "set_cell", 0, _cells(0, 1)
    )

    first = manager.create_from_template(owner.id, root_id, "First copy")
    first_id = int(first["id"])
    manager.apply_operation(
        owner.id,
        first_id,
        sheet_id,
        "first-nonce",
        "set_cell",
        int(first["current_revision"]),
        _cells(1, 2),
    )
    # The intermediate copy becomes a template: a chain, not a fork.
    manager.set_template(owner.id, first_id, True)
    second = manager.create_from_template(owner.id, first_id, "Second copy")
    second_id = int(second["id"])
    second_revision = int(second["current_revision"])

    assert manager.replay_operations(owner.id, second_id) == []
    assert [
        op["operation_id"] for op in manager.replay_operations(owner.id, first_id)
    ] == ["first-nonce"]
    assert [
        op["operation_id"] for op in manager.replay_operations(owner.id, root_id)
    ] == ["root-nonce"]

    # The intermediate copy's nonce is a fresh key in the next generation.
    result = manager.apply_operation(
        owner.id,
        second_id,
        sheet_id,
        "first-nonce",
        "set_cell",
        second_revision,
        _cells(2, 3),
    )
    assert result["replayed"] is False
    assert result["revision"] == second_revision + 1
    # Materialized contents carry across the chain even though the log does not.
    assert _values(manager, owner.id, second_id, sheet_id) == {0: 1, 1: 2, 2: 3}


def test_template_updated_after_copy_stays_out_of_the_copy(
    db, two_users, server_manager
):
    """Editing the template after a copy neither advances the copy's revision
    nor puts the template's later nonce into the copy's replay history."""
    owner, _other = two_users
    manager = _manager(db, server_manager)
    template = manager.create_workbook(owner.id, "Live template", template=True)
    template_id = int(template["id"])
    sheet_id = int(template["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, template_id, sheet_id, "before-copy", "set_cell", 0, _cells(0, 1)
    )

    copy = manager.create_from_template(owner.id, template_id, "Copy")
    copy_id = int(copy["id"])
    copy_revision = int(copy["current_revision"])

    later = manager.apply_operation(
        owner.id, template_id, sheet_id, "after-copy", "set_cell", 1, _cells(3, 99)
    )
    assert later["replayed"] is False
    assert (
        int(manager.get_workbook(owner.id, copy_id)["current_revision"])
        == copy_revision
    )
    assert manager.replay_operations(owner.id, copy_id) == []

    # Reusing the post-copy template nonce in the copy is a new edit there...
    reused = manager.apply_operation(
        owner.id,
        copy_id,
        sheet_id,
        "after-copy",
        "set_cell",
        copy_revision,
        _cells(4, 5),
    )
    assert reused["replayed"] is False
    assert reused["revision"] == copy_revision + 1
    assert _values(manager, owner.id, copy_id, sheet_id) == {0: 1, 4: 5}
    # ... while the template's own nonce still replays in the template.
    template_retry = manager.apply_operation(
        owner.id, template_id, sheet_id, "after-copy", "set_cell", 0, _cells(3, 99)
    )
    assert template_retry["replayed"] is True


def test_template_and_copy_undo_histories_do_not_cross(db, two_users, server_manager):
    """An undo in the copy never rewinds the template's history (or vice versa).

    The file operation log is the replay authority the editor's history is
    built from, so each entry an undo adds must stay on its own workbook.
    """
    owner, _other = two_users
    manager = _manager(db, server_manager)
    template = manager.create_workbook(owner.id, "Template", template=True)
    template_id = int(template["id"])
    sheet_id = int(template["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, template_id, sheet_id, "tpl-edit", "set_cell", 0, _cells(0, 11)
    )

    copy = manager.create_from_template(owner.id, template_id, "Copy")
    copy_id = int(copy["id"])
    edited = manager.apply_operation(
        owner.id,
        copy_id,
        sheet_id,
        "copy-edit",
        "set_cell",
        int(copy["current_revision"]),
        _cells(1, 22),
    )
    undone = manager.apply_operation(
        owner.id,
        copy_id,
        sheet_id,
        "copy-undo",
        "clear_cell",
        edited["revision"],
        [{"row": 1, "column": 0}],
    )
    assert undone["replayed"] is False

    copy_history = [
        op["operation_id"] for op in manager.replay_operations(owner.id, copy_id)
    ]
    template_history = [
        op["operation_id"] for op in manager.replay_operations(owner.id, template_id)
    ]
    assert copy_history == ["copy-edit", "copy-undo"]
    assert template_history == ["tpl-edit"]
    assert _values(manager, owner.id, template_id, sheet_id) == {0: 11}
    # The copy's undo cleared its own row 1; a cleared cell reads as blank.
    copy_values = {
        row: value
        for row, value in _values(manager, owner.id, copy_id, sheet_id).items()
        if value is not None
    }
    assert copy_values == {0: 11}

    # The reverse direction: a later template edit stays out of the copy's
    # history, so a copy undo can never rewind it.
    manager.apply_operation(
        owner.id, template_id, sheet_id, "tpl-edit-2", "set_cell", 1, _cells(2, 33)
    )
    assert [
        op["operation_id"] for op in manager.replay_operations(owner.id, copy_id)
    ] == ["copy-edit", "copy-undo"]


# === Ops without a client nonce: chart features ===========================


def test_chart_features_never_enter_the_operation_key_space(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    workbook = manager.create_workbook(owner.id, "Charts")
    workbook_id = int(workbook["id"])

    first = manager.create_feature(owner.id, workbook_id, "chart", {"type": "line"})
    second = manager.create_feature(owner.id, workbook_id, "chart", {"type": "line"})

    # Feature CRUD is main-database metadata with a server-generated id and no
    # client nonce: it cannot be suppressed or replayed by the SUM_OP key.
    assert first["id"] != second["id"]
    assert int(manager.get_workbook(owner.id, workbook_id)["current_revision"]) == 0
    assert (
        db.fetch_all(
            "SELECT id FROM sum_operations WHERE workbook_id = ?", (workbook_id,)
        )
        == []
    )


# === Keys that change on retry ============================================


def test_import_retry_with_a_fresh_key_is_fenced_by_the_revision_cas(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    workbook = manager.create_workbook(owner.id, "Import retry")
    workbook_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])

    first = manager.import_csv(
        owner.id, workbook_id, sheet_id, "value\n1\n", base_revision=0
    )
    # The server generates the operation id per call, so a retry carries a
    # different key. The revision CAS - not the key - must fence it.
    with pytest.raises(SumConflictError):
        manager.import_csv(
            owner.id, workbook_id, sheet_id, "value\n1\n", base_revision=0
        )

    assert [row["operation_id"] for row in _durable_ops(db, workbook_id)] == [
        first["operation_id"]
    ]
    assert int(manager.get_workbook(owner.id, workbook_id)["current_revision"]) == 1


# === Whole-file export / import ===========================================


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


def test_workbook_file_round_trip_preserves_the_operation_log(
    db, two_users, server_manager
):
    """Downloading and re-uploading the same workbook keeps its replay keys.

    This is the backup/restore contract: a client retry that was already
    applied before the restore must still replay instead of applying twice
    (a structural retry would shift rows twice).
    """
    owner, _other = two_users
    manager = _manager(db, server_manager)
    workbook = manager.create_workbook(owner.id, "Round trip")
    workbook_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, workbook_id, sheet_id, "round-trip-nonce", "set_cell", 0, _cells(0, 7)
    )

    exported = manager.download_file(owner.id, workbook_id)
    raw = base64.b64decode(exported["content"])
    # A later edit makes the exported file stale, like restoring a backup.
    manager.apply_operation(
        owner.id, workbook_id, sheet_id, "later-nonce", "set_cell", 1, _cells(1, 8)
    )
    uploaded = manager.upload_file(owner.id, workbook_id, raw, base_revision=2)

    # The uploaded file is this workbook's own identity, so its log survives.
    assert _file_op_ids(manager, workbook_id) == ["round-trip-nonce"]
    retry = manager.apply_operation(
        owner.id,
        workbook_id,
        sheet_id,
        "round-trip-nonce",
        "set_cell",
        uploaded["revision"],
        _cells(0, 7),
    )
    assert retry["replayed"] is True
    assert retry["revision"] == 1
    # The post-export edit was rolled back by the restore, and the retry did
    # not re-apply it as a new operation.
    assert _values(manager, owner.id, workbook_id, sheet_id) == {0: 7}


def test_imported_workbook_file_does_not_carry_operation_keys(
    db, two_users, server_manager
):
    """Another workbook's exported log must not become this workbook's log.

    ``upload_file`` replaces the whole file, including the file-scoped
    ``(actor_id, operation_id)`` replay authority. Importing a file exported
    from a different workbook keeps that workbook's keys, so reusing one of
    its nonces here would replay the foreign revision and silently suppress
    the new edit (and the foreign history would surface through
    ``replay_operations``).
    """
    owner, _other = two_users
    manager = _manager(db, server_manager)
    source = manager.create_workbook(owner.id, "Source")
    source_id = int(source["id"])
    source_sheet = int(source["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, source_id, source_sheet, "source-nonce", "set_cell", 0, _cells(0, 7)
    )

    target = manager.create_workbook(owner.id, "Target")
    target_id = int(target["id"])

    exported = manager.download_file(owner.id, source_id)
    manager.upload_file(owner.id, target_id, base64.b64decode(exported["content"]))

    # The imported file is a new identity for the target workbook.
    assert _file_op_ids(manager, target_id) == []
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
        "the exported workbook's nonce replayed after import and suppressed "
        "the new edit"
    )
    assert result["revision"] == revision + 1
    assert _values(manager, owner.id, target_id, source_sheet) == {0: 7, 1: 9}
