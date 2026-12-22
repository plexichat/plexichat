"""DSAR export work is bounded by the row cap, not by the subject's size.

The collectors used to fetch whole tables (``fetch_all`` with no SQL LIMIT)
and the 100k-row cap ran only afterwards, so a subject with millions of rows
was fully materialized before anything was discarded (the audit measured
529.6 MiB peak for a 1.6M-row subject). Generation then built the complete
serialized artifact in memory before the quota gate could reject it.

These tests pin the fix from both ends:

* collection issues a SQL ``LIMIT`` and materializes a constant number of
  rows no matter how large the subject is;
* the artifact writer consumes one category at a time, so its peak does not
  grow with the number of categories;
* for ordinary (small) subjects the streamed JSON/ZIP bytes are identical to
  the legacy whole-payload output.
"""

from __future__ import annotations

import io
import json
import re
import time
import tracemalloc
import uuid
import zipfile

import pytest

from src.core.dsar.security import MAX_EXPORT_ROWS_PER_CATEGORY

pytestmark = pytest.mark.integration

MIB = 1024 * 1024
QUOTAS = {
    "max_records_per_category": 100_000,
    "max_total_records": 500_000,
    "max_export_bytes": 100 * MIB,
}


# ---------------------------------------------------------------------------
# SQL-level row bound
# ---------------------------------------------------------------------------


class _HugeMessagesDB:
    """DB double with ``total_rows`` messages that honours SQL LIMIT.

    Rows are generated only for the messages query, and the double records the
    LIMIT the collector asked for so the test can prove the bound reached SQL
    rather than being applied after the fetch.
    """

    type = "sqlite"

    def __init__(self, total_rows: int, blob: str = "payload") -> None:
        self.total_rows = total_rows
        self.blob = blob
        self.rows_served = 0
        self.limit_seen = None
        self._author_id = 0

    def fetch_all(self, query, params=()):
        text = " ".join(str(query).split())
        lower = text.lower()
        if "from msg_messages" not in lower or "author_id" not in lower:
            return []
        match = re.search(r"\blimit\s+(\d+)\s*$", text, re.IGNORECASE)
        self.limit_seen = int(match.group(1)) if match else None
        bound = (
            self.total_rows
            if match is None
            else min(int(match.group(1)), self.total_rows)
        )
        self._author_id = params[0] if params else 0
        self.rows_served += bound
        row = {
            "id": 1,
            "conversation_id": 2,
            "author_id": self._author_id,
            "content": self.blob,
            "created_at": 0,
            "edited_at": None,
            "deleted_at": None,
            "message_type": "text",
            "reply_to_id": None,
        }
        return [dict(row) for _ in range(bound)]

    def fetch_one(self, query, params=()):
        return None

    def execute(self, query, params=()):
        return None


def _collect_peak(db) -> int:
    from src.core.dsar.collector import DataCollector

    subject_id = 7
    tracemalloc.start()
    try:
        DataCollector(db).collect_all(subject_id)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return peak


def test_collection_issues_sql_limit_and_peak_is_subject_independent():
    """1.6M rows must not mean 1.6M rows in memory: the SQL cap bounds it."""
    small = _HugeMessagesDB(200_000, blob="x" * 32)
    large = _HugeMessagesDB(1_600_000, blob="x" * 32)

    small_peak = _collect_peak(small)
    large_peak = _collect_peak(large)

    cap = MAX_EXPORT_ROWS_PER_CATEGORY
    # The collector asked SQL for exactly one row past the cap (the extra row
    # is what lets ``bound_export_data`` recognise truncation) and the DB
    # never returned more than that, regardless of the 1.6M-row subject.
    assert large.limit_seen == cap + 1
    assert large.rows_served == cap + 1
    assert small.rows_served == cap + 1

    # Both subjects materialize the same bounded prefix, so the peak does not
    # scale with the subject. The pre-fix code kept every row and would have
    # needed >500 MiB for the 1.6M subject; this ceiling is far below that
    # while leaving room for the privacy passes over the capped prefix.
    ceiling = 200 * MIB
    assert large_peak < ceiling, f"large subject peaked at {large_peak / MIB:.1f} MiB"
    assert small_peak < ceiling
    assert large_peak < small_peak * 1.5 + 20 * MIB, (
        f"peak grew with subject size: {small_peak} -> {large_peak}"
    )


def test_row_limit_helpers_preserve_existing_sql():
    from src.core.dsar.bounded import with_row_limit

    assert (
        with_row_limit("SELECT * FROM t WHERE x = ?", 5)
        == "SELECT * FROM t WHERE x = ? LIMIT 5"
    )
    # An existing top-level LIMIT is authoritative and not duplicated.
    assert with_row_limit("SELECT * FROM t LIMIT 3", 5) == "SELECT * FROM t LIMIT 3"
    # An inner LIMIT does not bound the outer result, so the statement is
    # wrapped instead of left unbounded.
    wrapped = with_row_limit("SELECT * FROM (SELECT * FROM t LIMIT 3) AS x", 5)
    assert wrapped.endswith("LIMIT 5")
    assert "SELECT * FROM (" in wrapped
    # Non-SELECT statements pass through verbatim.
    assert with_row_limit("UPDATE t SET x = 1", 5) == "UPDATE t SET x = 1"


# ---------------------------------------------------------------------------
# Streaming artifact writer
# ---------------------------------------------------------------------------


class _DiscardHandle:
    """File-like sink that keeps nothing, like a socket or a huge artifact."""

    def __init__(self) -> None:
        self.written = 0

    def write(self, chunk) -> int:
        self.written += len(chunk)
        return len(chunk)


def test_json_writer_peak_is_bounded_by_one_category():
    """Many large categories stream through; peak is one category, not all."""
    from src.core.dsar.export_formats import _QuotaSink, _write_json_envelope_stream

    categories = 80
    rows_per_category = 200
    row_blob = "x" * 1024

    def entries():
        for index in range(categories):
            yield (
                f"category_{index}",
                {
                    "rows": [
                        {"id": row, "blob": row_blob}
                        for row in range(rows_per_category)
                    ]
                },
            )

    handle = _DiscardHandle()
    sink = _QuotaSink(handle, QUOTAS["max_export_bytes"])
    tracemalloc.start()
    try:
        _write_json_envelope_stream(entries(), sink, 1, 2, 3, QUOTAS)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    # > 15 MiB of artifact was produced, but never more than roughly one
    # category was alive at a time.
    assert sink.written > 15 * MIB
    assert peak < 8 * MIB, f"writer peaked at {peak / MIB:.1f} MiB"


def test_json_writer_enforces_record_and_byte_quotas():
    from src.core.dsar.export_formats import _QuotaSink, _write_json_envelope_stream
    from src.core.dsar.privacy import ExportQuotaExceeded

    def rows(count):
        return [{"id": index} for index in range(count)]

    # Per-category record quota.
    with pytest.raises(ExportQuotaExceeded):
        _write_json_envelope_stream(
            iter([("messages", {"messages": rows(5)})]),
            _QuotaSink(io.BytesIO(), QUOTAS["max_export_bytes"]),
            1,
            2,
            3,
            dict(QUOTAS, max_records_per_category=1),
        )

    # Total record quota.
    with pytest.raises(ExportQuotaExceeded):
        _write_json_envelope_stream(
            iter([("a", rows(2)), ("b", rows(2))]),
            _QuotaSink(io.BytesIO(), QUOTAS["max_export_bytes"]),
            1,
            2,
            3,
            dict(QUOTAS, max_records_per_category=10, max_total_records=3),
        )

    # Byte quota (100 MiB default behaviour, lowered here).
    with pytest.raises(ExportQuotaExceeded):
        _write_json_envelope_stream(
            iter([("messages", {"messages": rows(50)})]),
            _QuotaSink(io.BytesIO(), 100),
            1,
            2,
            3,
            QUOTAS,
        )


# ---------------------------------------------------------------------------
# Identical output for small subjects
# ---------------------------------------------------------------------------


@pytest.fixture
def subject_with_friend(db, auth_manager, pii_gen):
    from unittest.mock import patch

    from src.core.dsar import setup as dsar_setup
    from src.utils import encryption

    dsar_setup(db)
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        alice = auth_manager.register(
            username=f"stream_a_{uuid.uuid4().hex[:10]}",
            email=pii_gen.email(),
            password="TestPass123!",
        )
        bob = auth_manager.register(
            username=f"stream_b_{uuid.uuid4().hex[:10]}",
            email=pii_gen.email(),
            password="TestPass123!",
        )
    db.execute(
        "INSERT INTO rel_friends (user_id, friend_id, created_at) VALUES (?, ?, ?)",
        (alice.id, bob.id, int(time.time())),
    )
    return db, alice


def test_streamed_json_bytes_are_identical_to_legacy_envelope(subject_with_friend):
    from src.core.dsar.collector import DataCollector
    from src.core.dsar.export_formats import (
        _QuotaSink,
        _write_json_envelope_stream,
        build_json_envelope_bytes,
    )

    db, subject = subject_with_friend
    collector = DataCollector(db)
    data = collector.collect_all(subject.id)

    streamed = dict(
        collector.iter_finalized_categories(
            collector.iter_raw_categories(subject.id), subject.id
        )
    )
    assert list(streamed) == list(data)
    assert {k: v for k, v in streamed.items() if k != "exported_at"} == {
        k: v for k, v in data.items() if k != "exported_at"
    }

    request_id, generated_at = 4242, 1_700_000_000
    legacy = build_json_envelope_bytes(data, request_id, subject.id, generated_at)
    buffer = io.BytesIO()
    sink = _QuotaSink(buffer, QUOTAS["max_export_bytes"])
    _write_json_envelope_stream(
        iter(data.items()), sink, request_id, subject.id, generated_at, QUOTAS
    )
    assert buffer.getvalue() == legacy


def test_streamed_zip_members_match_legacy_parts(subject_with_friend):
    from src.core.dsar.collector import DataCollector
    from src.core.dsar.export_formats import (
        _QuotaSink,
        _write_zip_stream,
        build_zip_export_parts,
    )

    db, subject = subject_with_friend
    data = DataCollector(db).collect_all(subject.id)
    request_id, generated_at = 4343, 1_700_000_000

    manifest, parts = build_zip_export_parts(data, request_id, subject.id, generated_at)
    buffer = io.BytesIO()
    sink = _QuotaSink(buffer, None)
    _write_zip_stream(
        iter(data.items()),
        sink,
        request_id,
        subject.id,
        generated_at,
        QUOTAS,
        manifest_names=list(data),
    )

    archive = zipfile.ZipFile(io.BytesIO(buffer.getvalue()))
    assert archive.read("manifest.json") == manifest
    for name, member in parts.items():
        assert archive.read(f"{name}.json") == member


# ---------------------------------------------------------------------------
# Streaming generation path end to end
# ---------------------------------------------------------------------------


def test_generate_manual_streams_large_exports(db, auth_manager, pii_gen, monkeypatch):
    """Forcing the streaming branch still produces the legacy payload."""
    from unittest.mock import patch

    import src.core.dsar.collector as collector_module
    import src.core.dsar.export_formats as export_formats_module
    from src.core.dsar import request_data_export, setup as dsar_setup
    from src.core.dsar.collector import DataCollector, buffer_small_export
    from src.core.dsar.manager import DSARManager
    from src.utils import encryption

    dsar_setup(db)
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        subject = auth_manager.register(
            username=f"stream_gen_{uuid.uuid4().hex[:10]}",
            email=pii_gen.email(),
            password="TestPass123!",
        )
    request = request_data_export(subject.id, format="json")
    db.execute(
        "UPDATE dsar_requests SET status = 'approved' WHERE id = ?",
        (request["id"],),
    )

    # Force the bounded streaming branch: switch after the first entry.
    monkeypatch.setattr(
        collector_module,
        "buffer_small_export",
        lambda entries: buffer_small_export(entries, max_rows=0, max_bytes=1),
    )
    used_stream = []
    real_stream = export_formats_module.ExportFormatGenerator.generate_json_stream

    def _spy(self, *args, **kwargs):
        used_stream.append(True)
        return real_stream(self, *args, **kwargs)

    monkeypatch.setattr(
        export_formats_module.ExportFormatGenerator,
        "generate_json_stream",
        _spy,
    )

    result = DSARManager(db).generate_manual(request["id"], admin_id=1)
    assert result is not None
    assert used_stream, "the forced-large export did not use the streaming writer"

    row = dict(
        db.fetch_one("SELECT * FROM dsar_requests WHERE id = ?", (request["id"],))
    )
    assert row["status"] == "ready"
    artifact = json.loads(
        export_formats_module.ExportFormatGenerator(db=db).retrieve(row["storage_path"])
    )
    collected = DataCollector(db).collect_all(subject.id)
    assert artifact["export_type"] == "dsar_json"
    assert artifact["request_id"] == request["id"]
    assert {k: v for k, v in artifact["data"].items() if k != "exported_at"} == {
        k: v for k, v in collected.items() if k != "exported_at"
    }
    assert row["file_size_bytes"] == len(
        json.dumps(artifact, indent=2, default=str).encode("utf-8")
    )
