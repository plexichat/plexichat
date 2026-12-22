"""File-format attestation of whole-file imports: hostile rows and truncation.

Round three pinned the identity/generation quadrants of
``SumManagerWorkbooks._adopt_uploaded_identity``: a claimed
``sum_meta.workbook_id`` is not enough, and only rows belonging to the target's
current generation are kept. This round moves one level down, to the storage
classes of the oplog rows and to the raw file bytes:

* a structurally valid workbook whose ``sum_operations`` rows carry hostile
  values in the key columns (NULL actor, NULL nonce, a JSON list as the nonce,
  a negative / NULL / infinite revision) must never be adopted as this
  workbook's history;
* a valid row followed by an invalid one must fail the whole file closed: the
  valid prefix is not partially adopted by a short-circuiting check;
* a file truncated mid-row must be rejected by validation before anything is
  published: the target keeps its exact file bytes, revision and replay log,
  and stays usable.
"""

import pytest

from src.core.suite.sum._shared import SumValidationError
from src.core.suite.sum.manager import SumManager
from src.core.suite.sum.schema import create_tables as create_sum_tables


def _manager(db, server_manager):
    create_sum_tables(db)
    return SumManager(db, servers_module=server_manager)


def _cells(row, value, column=0):
    return [{"row": row, "column": column, "value_type": "number", "value": value}]


def _file_operation_rows(manager, workbook_id):
    connection, path = manager._open_sqlite(manager._file_bytes(int(workbook_id)))
    try:
        return [
            tuple(row)
            for row in connection.execute(
                "SELECT operation_id, actor_id, result_revision FROM sum_operations"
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
    """Return plain SQLite bytes after *mutate* edited a copy of the file."""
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
    connection.execute("DELETE FROM sum_meta WHERE key = 'workbook_id'")
    connection.execute(
        "INSERT INTO sum_meta (key, value) VALUES ('workbook_id', ?)",
        (str(int(workbook_id)),),
    )


def _replace_operations(connection, rows):
    """Rebuild the file oplog without its constraints and insert *rows*.

    The rebuilt table still exposes every column the format requires, so the
    workbook passes schema validation; only the row values are hostile. The
    primary key is dropped so duplicate and NULL keys can be represented the
    way an arbitrary uploaded SQLite file can.
    """
    connection.execute("ALTER TABLE sum_operations RENAME TO sum_operations_legacy")
    connection.execute(
        "CREATE TABLE sum_operations (operation_id, actor_id, base_revision, "
        "result_revision, operation_type, payload_json, created_at)"
    )
    for operation_id, actor_id, base_revision, result_revision in rows:
        connection.execute(
            "INSERT INTO sum_operations (operation_id, actor_id, base_revision, "
            "result_revision, operation_type, payload_json, created_at) "
            "VALUES (?, ?, ?, ?, 'set_cell', '{}', 0)",
            (operation_id, actor_id, base_revision, result_revision),
        )
    connection.execute("DROP TABLE sum_operations_legacy")


def _target(manager, owner):
    workbook = manager.create_workbook(owner.id, "Target")
    return int(workbook["id"]), int(workbook["sheets"][0]["id"])


def _source_with_nonce(manager, owner, nonce="foreign-nonce"):
    workbook = manager.create_workbook(owner.id, "Source")
    workbook_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])
    manager.apply_operation(
        owner.id, workbook_id, sheet_id, nonce, "set_cell", 0, _cells(0, 7)
    )
    return workbook_id, sheet_id


def _assert_nonce_applies_fresh(manager, owner, workbook_id, sheet_id, nonce):
    revision = int(manager.get_workbook(owner, workbook_id)["current_revision"])
    result = manager.apply_operation(
        owner, workbook_id, sheet_id, nonce, "set_cell", revision, _cells(1, 9)
    )
    assert result["replayed"] is False, (
        "the hostile import's nonce replayed and suppressed the new edit"
    )
    assert result["revision"] == revision + 1


# Every row is structurally representable in SQLite and names a value that
# cannot come from a genuine log row, which always stores (int, str, int).
_HOSTILE_ROWS = [
    pytest.param(lambda actor: ("foreign-nonce", None, 0, 1), id="actor-null"),
    pytest.param(lambda actor: (None, actor, 0, 1), id="nonce-null"),
    pytest.param(
        lambda actor: ('["foreign-nonce"]', actor, 0, 1), id="nonce-json-list"
    ),
    pytest.param(lambda actor: ("foreign-nonce", actor, 0, -1), id="revision-negative"),
    pytest.param(lambda actor: ("foreign-nonce", actor, 0, None), id="revision-null"),
    pytest.param(
        lambda actor: ("foreign-nonce", float("inf"), 0, 1), id="actor-infinity"
    ),
    pytest.param(
        lambda actor: ("foreign-nonce", actor, 0, float("inf")),
        id="revision-infinity",
    ),
]


@pytest.mark.parametrize("hostile_row", _HOSTILE_ROWS)
def test_hostile_oplog_row_values_are_never_adopted(
    db, two_users, server_manager, hostile_row
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    target_id, _target_sheet = _target(manager, owner)
    source_id, source_sheet = _source_with_nonce(manager, owner)

    def forge(connection):
        _claim_workbook_id(connection, target_id)
        _replace_operations(connection, [hostile_row(owner.id)])

    manager.upload_file(owner.id, target_id, _rewrite_file(manager, source_id, forge))

    # The whole oplog is dropped and the file is re-identified, not adopted.
    assert _file_operation_rows(manager, target_id) == []
    assert _file_workbook_ids(manager, target_id) == [str(target_id)]
    _assert_nonce_applies_fresh(
        manager, owner.id, target_id, source_sheet, "foreign-nonce"
    )


# A genuine log row always stores (INTEGER actor, TEXT nonce, INTEGER
# revision). Each case below stores another SQLite storage class in one key
# column and picks the target nonce so that the old int()/str() coercion
# projected the forged row onto a key the target already knew: int(1.0),
# int("1"), str(b"known"), str(None), str(-0.0), str(2**63 as REAL).
_HUGE_REAL = float(2**63)

_HOSTILE_STORAGE_ROWS = [
    # actor_id -- the INTEGER column
    pytest.param("known", lambda actor: ("known", str(actor), 0, 1), id="actor-text"),
    pytest.param("known", lambda actor: ("known", float("nan"), 0, 1), id="actor-nan"),
    pytest.param(
        "known", lambda actor: ("known", -0.0, 0, 1), id="actor-negative-zero"
    ),
    pytest.param(
        "known", lambda actor: ("known", _HUGE_REAL, 0, 1), id="actor-beyond-2^63"
    ),
    pytest.param("known", lambda actor: ("known", b"1", 0, 1), id="actor-blob"),
    pytest.param(
        "known", lambda actor: ("known", '{"id": 1}', 0, 1), id="actor-json-object"
    ),
    # operation_id -- the TEXT column
    pytest.param("b'known'", lambda actor: (b"known", actor, 0, 1), id="nonce-blob"),
    pytest.param("None", lambda actor: (None, actor, 0, 1), id="nonce-null"),
    pytest.param("-0.0", lambda actor: (-0.0, actor, 0, 1), id="nonce-negative-zero"),
    pytest.param(
        str(_HUGE_REAL), lambda actor: (_HUGE_REAL, actor, 0, 1), id="nonce-beyond-2^63"
    ),
    pytest.param(
        "known", lambda actor: ('["known"]', actor, 0, 1), id="nonce-json-list"
    ),
    # result_revision -- the INTEGER column
    pytest.param("known", lambda actor: ("known", actor, 0, "1"), id="revision-text"),
    pytest.param("known", lambda actor: ("known", actor, 0, 1.0), id="revision-real"),
    pytest.param(
        "known", lambda actor: ("known", actor, 0, float("nan")), id="revision-nan"
    ),
    pytest.param(
        "known", lambda actor: ("known", actor, 0, -0.0), id="revision-negative-zero"
    ),
    pytest.param(
        "known",
        lambda actor: ("known", actor, 0, _HUGE_REAL),
        id="revision-beyond-2^63",
    ),
    pytest.param("known", lambda actor: ("known", actor, 0, b"1"), id="revision-blob"),
    pytest.param(
        "known", lambda actor: ("known", actor, 0, "[1]"), id="revision-json-array"
    ),
]


@pytest.mark.parametrize("known_nonce, hostile_row", _HOSTILE_STORAGE_ROWS)
def test_hostile_oplog_storage_classes_are_never_adopted(
    db, two_users, server_manager, known_nonce, hostile_row
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    target_id, target_sheet = _target(manager, owner)
    manager.apply_operation(
        owner.id, target_id, target_sheet, known_nonce, "set_cell", 0, _cells(0, 3)
    )
    source_id, source_sheet = _source_with_nonce(manager, owner)

    def forge(connection):
        _claim_workbook_id(connection, target_id)
        _replace_operations(connection, [hostile_row(owner.id)])

    manager.upload_file(owner.id, target_id, _rewrite_file(manager, source_id, forge))

    # The foreign row is not this workbook's history under any storage class.
    assert _file_operation_rows(manager, target_id) == []
    assert _file_workbook_ids(manager, target_id) == [str(target_id)]
    _assert_nonce_applies_fresh(manager, owner.id, target_id, source_sheet, known_nonce)


def test_valid_row_before_an_invalid_row_is_not_partially_adopted(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    target_id, target_sheet = _target(manager, owner)
    manager.apply_operation(
        owner.id, target_id, target_sheet, "known-nonce", "set_cell", 0, _cells(0, 1)
    )
    source_id, source_sheet = _source_with_nonce(manager, owner)

    # The first row is exactly an attested key of the target; the second is
    # malformed. A prefix check (or any()) would adopt the first row's log.
    def forge(connection):
        _claim_workbook_id(connection, target_id)
        _replace_operations(
            connection,
            [
                ("known-nonce", owner.id, 0, 1),
                (None, None, 0, 1),
            ],
        )

    manager.upload_file(owner.id, target_id, _rewrite_file(manager, source_id, forge))

    assert _file_operation_rows(manager, target_id) == []
    assert _file_workbook_ids(manager, target_id) == [str(target_id)]
    _assert_nonce_applies_fresh(
        manager, owner.id, target_id, source_sheet, "foreign-nonce"
    )


def test_truncated_file_mid_row_is_rejected_without_partial_adoption(
    db, two_users, server_manager
):
    owner, _other = two_users
    manager = _manager(db, server_manager)
    target_id, target_sheet = _target(manager, owner)
    manager.apply_operation(
        owner.id, target_id, target_sheet, "target-nonce", "set_cell", 0, _cells(0, 5)
    )

    def fill(connection):
        for index in range(500):
            connection.execute(
                "INSERT INTO sum_operations (operation_id, actor_id, base_revision, "
                "result_revision, operation_type, payload_json, created_at) "
                "VALUES (?, 1, ?, ?, 'set_cell', ?, 0)",
                (f"filler-{index:04d}", index, index + 1, '{"cells": []}'),
            )

    raw = _rewrite_file(manager, target_id, fill)
    assert raw.startswith(b"SQLite format 3")
    # Half of an odd number of pages lands inside a page, cutting row records.
    truncated = raw[: len(raw) // 2]

    before_bytes = manager._file_bytes(target_id)
    before_revision = int(manager.get_workbook(owner.id, target_id)["current_revision"])
    before_replay = [
        operation["operation_id"]
        for operation in manager.replay_operations(owner.id, target_id)
    ]

    with pytest.raises(SumValidationError):
        manager.upload_file(owner.id, target_id, truncated)

    # Nothing was published: the stored file, revision and log are untouched.
    assert manager._file_bytes(target_id) == before_bytes
    assert (
        int(manager.get_workbook(owner.id, target_id)["current_revision"])
        == before_revision
    )
    assert [
        operation["operation_id"]
        for operation in manager.replay_operations(owner.id, target_id)
    ] == before_replay
    # And the workbook still accepts a normal edit afterwards.
    result = manager.apply_operation(
        owner.id,
        target_id,
        target_sheet,
        "after-truncation",
        "set_cell",
        before_revision,
        _cells(2, 11),
    )
    assert result["replayed"] is False
