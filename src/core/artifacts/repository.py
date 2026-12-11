"""
Artifacts repository - Data access for the `artifacts` and `voice_calls` tables.

These functions operate directly on a `db` connection (the same pattern used by
the messaging/voice managers) and translate between DB rows and the dataclass
models in `models.py`. All values are bound as query parameters; sort keys are
constrained to an explicit allow-list so no user input is interpolated into SQL.
"""

import json
import threading
import time
from collections import OrderedDict
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import utils.logger as logger

from src.core.base import SnowflakeID
from .models import (
    Artifact,
    ArtifactType,
    ArtifactStatus,
    VoiceCall,
)


_COLUMNS = (
    "id",
    "conversation_id",
    "channel_id",
    "server_id",
    "author_id",
    "artifact_type",
    "title",
    "summary",
    "status",
    "recorded",
    "has_transcript",
    "payload",
    "retention_policy",
    "expires_at",
    "license_feature",
    "rev",
    "created_at",
    "updated_at",
)

# Repository-level default page size applied when a caller omits ``limit``
# (L7): prevents unbounded full-table materialization by internal callers.
_DEFAULT_LIST_LIMIT = 200
# Hard ceiling for an *explicit* limit. SQLite reads a negative ``LIMIT`` as
# unlimited and a very large positive one as "up to N", so neither value may
# reach ``LIMIT ? OFFSET ?`` unchecked. This mirrors the manager's page cap and
# keeps the repository safe for direct callers that bypass the manager.
_MAX_LIST_LIMIT = 2000
_MAX_LIST_OFFSET = 10_000_000


# Allow-list of columns that may be used in ORDER BY. `duration` is a synthetic
# key resolved to the `voice_calls.duration_seconds` column via a LEFT JOIN.
_SORT_COLUMNS = {
    "created_at": "a.created_at",
    "title": "a.title",
    "type": "a.artifact_type",
    "duration": "vc.duration_seconds",
}


def _json_dumps(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    # A create-request payload already carries the exact default-form JSON
    # derived by the schema's 1 MB size gate. Persist those bytes instead of
    # serializing the same (up to 1 MB) payload a second time. The attribute
    # is artifact-specific, so a canonical dict from another subsystem (which
    # may use compact separators) cannot leak a different representation here.
    canonical = getattr(value, "artifact_persisted_json", None)
    if isinstance(canonical, str):
        return canonical
    return json.dumps(value)


def _json_loads(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            return value
    return value


def _parse_artifact_type(row: Dict[str, Any]) -> ArtifactType:
    """Parse a persisted artifact_type string, tolerating legacy drift.

    ``ArtifactType`` raises for unknown non-null strings (L18: silently
    collapsing them to ``FUTURE`` masked schema drift and made divergent
    rows unfilterable). A read of such a row must not crash the caller, but
    the divergence must not pass silently either - log it and fall back to
    the explicit ``FUTURE`` member.
    """
    raw_type = row["artifact_type"]
    try:
        return ArtifactType(raw_type)
    except ValueError:
        logger.error(
            "artifact %s has unknown artifact_type %r; treating as 'future'",
            row["id"],
            raw_type,
        )
        return ArtifactType.FUTURE


def row_to_artifact(row: Dict[str, Any]) -> Artifact:
    """Build an :class:`Artifact` from a DB row dict."""
    return Artifact(
        id=row["id"],
        conversation_id=row.get("conversation_id"),
        channel_id=row.get("channel_id"),
        server_id=row.get("server_id"),
        author_id=row["author_id"],
        artifact_type=_parse_artifact_type(row),
        title=row["title"],
        summary=row.get("summary"),
        status=ArtifactStatus(row["status"]),
        recorded=bool(row.get("recorded", 0)),
        has_transcript=bool(row.get("has_transcript", 0)),
        payload=_json_loads(row.get("payload")) or {},
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        rev=int(row.get("rev", 0) or 0),
        retention_policy=_json_loads(row.get("retention_policy")),
        expires_at=row.get("expires_at"),
        license_feature=row.get("license_feature"),
    )


def artifact_to_row(artifact: Artifact) -> Dict[str, Any]:
    """Serialize an :class:`Artifact` back into a column→value dict."""
    return {
        "id": artifact.id,
        "conversation_id": artifact.conversation_id,
        "channel_id": artifact.channel_id,
        "server_id": artifact.server_id,
        "author_id": artifact.author_id,
        "artifact_type": artifact.artifact_type.value,
        "title": artifact.title,
        "summary": artifact.summary,
        "status": artifact.status.value,
        "recorded": 1 if artifact.recorded else 0,
        "has_transcript": 1 if artifact.has_transcript else 0,
        "payload": _json_dumps(artifact.payload),
        "retention_policy": _json_dumps(artifact.retention_policy),
        "expires_at": artifact.expires_at,
        "license_feature": artifact.license_feature,
        "rev": int(artifact.rev or 0),
        "created_at": artifact.created_at,
        "updated_at": artifact.updated_at,
    }


def create_artifact(db, artifact: Artifact) -> Artifact:
    """Insert an artifact row and return it unchanged.

    A new artifact whose payload carries a legacy numeric ``rev`` (editor
    stamps) seeds the column from it so the first optimistic write continues
    the chain instead of colliding at rev 1.
    """
    row = artifact_to_row(artifact)
    if int(row["rev"] or 0) <= 0:
        from .revision import payload_revision

        seeded = payload_revision(artifact.payload)
        if seeded is not None and seeded > 0:
            row["rev"] = seeded
    placeholders = ", ".join("?" for _ in _COLUMNS)
    column_list = ", ".join(_COLUMNS)
    query = f"INSERT INTO artifacts ({column_list}) VALUES ({placeholders})"
    db.execute(query, tuple(row[c] for c in _COLUMNS))
    return artifact


def get_artifact(db, artifact_id: SnowflakeID) -> Optional[Artifact]:
    """Fetch a single artifact by id."""
    row = db.fetch_one("SELECT * FROM artifacts WHERE id = ?", (artifact_id,))
    if not row:
        return None
    return row_to_artifact(row)


def get_artifact_gate_scope(db, artifact_id: SnowflakeID) -> Optional[SimpleNamespace]:
    """Fetch only the columns an artifact authorization gate actually reads.

    ``get_artifact`` selects every column and parses the ``payload``,
    ``summary`` and ``retention_policy`` JSON blobs, which can be megabytes of
    user-authored text. A WebSocket subscription re-authorization pass runs
    once per live subscription on every artifact opcode and only needs the
    artifact's existence, scope, owner id and type. Read exactly those four
    columns instead of the whole row, keeping the missing-row and legacy-type
    semantics (unknown types fall back to ``FUTURE``) so the gate stays
    fail-closed without loading the large columns.
    """
    row = db.fetch_one(
        "SELECT conversation_id, server_id, author_id, artifact_type "
        "FROM artifacts WHERE id = ?",
        (artifact_id,),
    )
    if not row:
        return None
    if isinstance(row, dict):
        conversation_id = row.get("conversation_id")
        server_id = row.get("server_id")
        author_id = row.get("author_id")
        raw_type = row.get("artifact_type")
    else:
        # Defensive: positional adapters use this column order.
        conversation_id, server_id, author_id, raw_type = (
            row[0],
            row[1],
            row[2],
            row[3],
        )
    try:
        artifact_type = ArtifactType(raw_type)
    except ValueError:
        artifact_type = ArtifactType.FUTURE
    return SimpleNamespace(
        conversation_id=conversation_id,
        server_id=server_id,
        author_id=author_id,
        artifact_type=artifact_type,
    )


# Maximum number of ids a single batched hydration query may carry. Conversion
# batches are capped well below this, but the repository is also called by
# other domains and must never build an unbounded ``IN (...)`` clause.
_MAX_ID_BATCH = 256


def get_artifacts_by_ids(db, ids) -> Dict[SnowflakeID, Artifact]:
    """Fetch many artifacts in one bounded query, keyed by numeric id.

    Conversion used to resolve every newly created row with its own SELECT.
    Callers that already hold a set of ids can now hydrate them in a single
    round trip instead.
    """
    unique: List[SnowflakeID] = []
    seen = set()
    for value in ids:
        try:
            artifact_id = int(value)
        except (TypeError, ValueError):
            continue
        if artifact_id not in seen:
            seen.add(artifact_id)
            unique.append(artifact_id)
    if not unique:
        return {}
    if len(unique) > _MAX_ID_BATCH:
        raise ValueError(f"Cannot fetch more than {_MAX_ID_BATCH} artifacts at once")
    placeholders = ", ".join("?" for _ in unique)
    rows = db.fetch_all(
        f"SELECT * FROM artifacts WHERE id IN ({placeholders})", tuple(unique)
    )
    return {
        int(row["id"]): row_to_artifact(row)
        for row in rows
        if row and row.get("id") is not None
    }


# Columns that may never be rewritten directly through ``update_artifact``:
# ``rev`` is the optimistic-concurrency revision and only moves via the
# atomic ``expected_rev`` path (or is seeded at insert). A stray ``rev`` in
# fields would let a caller rewind/forge the revision chain.
_IMMUTABLE_UPDATE_COLUMNS = frozenset({"rev"})


def update_artifact(
    db,
    artifact_id: SnowflakeID,
    expected_rev: Optional[int] = None,
    **fields: Any,
) -> Optional[Artifact]:
    """Update the given columns for an artifact and return the refreshed row.

    Only known columns are accepted; unknown keys are ignored to avoid
    constructing SQL from arbitrary input. ``rev`` is never writable through
    ``fields``; it is only advanced by the optimistic-concurrency path.

    Args:
        db: Database connection.
        artifact_id: The ID of the artifact to update.
        expected_rev: When provided, the row is updated only if its current
            ``rev`` equals this value, and ``rev`` is advanced by one in the
            same statement (``SET rev = rev + 1 ... WHERE id = ? AND rev = ?``).
            A concurrent writer who already advanced the revision makes the
            UPDATE match zero rows and this returns ``None`` — the caller can
            distinguish a stale write from a missing artifact by re-fetching.
        **fields: Column-value pairs to update. Only keys listed in
            ``_COLUMNS`` are accepted; unknown keys are silently ignored.

    Returns:
        The updated :class:`Artifact`, ``None`` when no artifact exists with
        the given ``artifact_id``, or (with ``expected_rev``) ``None`` when
        the row exists but its revision has already moved past ``expected_rev``.
    """
    allowed: Dict[str, Any] = {}
    model_fields = set(Artifact.__dataclass_fields__.keys())
    for key, value in fields.items():
        if key not in _COLUMNS or key in _IMMUTABLE_UPDATE_COLUMNS:
            continue
        if key in model_fields and key in ("artifact_type",):
            allowed[key] = value.value if hasattr(value, "value") else value
        elif key in ("status",):
            allowed[key] = value.value if hasattr(value, "value") else value
        elif key in ("recorded", "has_transcript"):
            allowed[key] = 1 if value else 0
        elif key in ("payload", "retention_policy"):
            allowed[key] = _json_dumps(value)
        else:
            allowed[key] = value

    if not allowed:
        return get_artifact(db, artifact_id)

    if expected_rev is not None:
        set_clause = ", ".join(f"{col} = ?" for col in allowed)
        # ``rev = rev + 1`` is a raw expression: it must NOT be bound as a
        # parameter (SQLite binds literals, and ``rev = ? + 1`` with the old
        # value would not be atomic under a concurrent writer).
        params = tuple(allowed.values()) + (artifact_id, expected_rev)
        cursor = db.execute(
            f"UPDATE artifacts SET {set_clause}, rev = rev + 1 WHERE id = ? AND rev = ?",
            params,
        )
        if getattr(cursor, "rowcount", 0) <= 0:
            return None
        return get_artifact(db, artifact_id)

    set_clause = ", ".join(f"{col} = ?" for col in allowed)
    params = tuple(allowed.values()) + (artifact_id,)
    db.execute(
        f"UPDATE artifacts SET {set_clause} WHERE id = ?",
        params,
    )
    return get_artifact(db, artifact_id)


def _strict_int_or_none(value: Any) -> Optional[int]:
    """Return *value* as an int only when it is an unambiguous integer."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def delete_artifact_cascade(
    db,
    artifact_id: SnowflakeID,
    *,
    expected_expires_at: Optional[int] = None,
    expected_rev: Optional[int] = None,
) -> bool:
    """Delete an artifact row and all rows that reference it.

    Removes the artifact's metadata row plus its ordered operations log
    (``artifact_ops``) and any voice-call records linked via
    ``voice_calls.artifact_id``. Media purges are the caller's responsibility
    (the repository deliberately does not couple to the media module).

    When either ``expected_expires_at`` / ``expected_rev`` guard is supplied
    (the retention purge's claim), the row DELETE restates the guard and
    runs FIRST: only the worker whose conditional delete actually removes
    the row may then touch the cascade children, so a sibling that
    refreshed the row's expiry (or claimed it) after the caller's snapshot
    keeps its row and children intact. The guarded path fails closed on a
    malformed guard value or an unreportable rowcount. With no guards the
    legacy unconditional order is unchanged.

    Args:
        db: Database connection.
        artifact_id: The ID of the artifact to delete.
        expected_expires_at: When given, only delete a row whose
            ``expires_at`` still equals this snapshot value.
        expected_rev: When given, only delete a row whose ``rev`` still
            equals this claimed revision.

    Returns:
        ``True`` if the metadata row was removed, ``False`` otherwise.
    """
    if expected_expires_at is not None or expected_rev is not None:
        clauses = ["id = ?"]
        params: List[Any] = [artifact_id]
        if expected_expires_at is not None:
            snapshot = _strict_int_or_none(expected_expires_at)
            if snapshot is None:
                return False
            clauses.append("expires_at = ?")
            params.append(snapshot)
        if expected_rev is not None:
            claimed_rev = _strict_int_or_none(expected_rev)
            if claimed_rev is None:
                return False
            clauses.append("rev = ?")
            params.append(claimed_rev)
        cursor = db.execute(
            f"DELETE FROM artifacts WHERE {' AND '.join(clauses)}", tuple(params)
        )
        rowcount = getattr(cursor, "rowcount", None)
        # Fail closed on an unreportable count: an unknown rowcount is not
        # proof this worker won the conditional delete.
        if (
            not isinstance(rowcount, int)
            or isinstance(rowcount, bool)
            or rowcount < 1
        ):
            return False
        try:
            db.execute(
                "DELETE FROM artifact_ops WHERE artifact_id = ?", (artifact_id,)
            )
            db.execute(
                "DELETE FROM voice_calls WHERE artifact_id = ?", (artifact_id,)
            )
        except Exception as e:  # pragma: no cover - defensive
            logger.warning(f"Cascade cleanup failed for artifact {artifact_id}: {e}")
        return True
    try:
        db.execute("DELETE FROM artifact_ops WHERE artifact_id = ?", (artifact_id,))
        db.execute("DELETE FROM voice_calls WHERE artifact_id = ?", (artifact_id,))
    except Exception as e:  # pragma: no cover - defensive
        logger.warning(f"Cascade cleanup failed for artifact {artifact_id}: {e}")
    cursor = db.execute("DELETE FROM artifacts WHERE id = ?", (artifact_id,))
    return bool(getattr(cursor, "rowcount", 0) > 0)


def delete_artifact(
    db,
    artifact_id: SnowflakeID,
    *,
    expected_expires_at: Optional[int] = None,
    expected_rev: Optional[int] = None,
) -> bool:
    """Delete an artifact row and its cascade-linked rows.

    Args:
        db: Database connection.
        artifact_id: The ID of the artifact to delete.
        expected_expires_at: Optional expiry snapshot the row must still
            carry for the delete to proceed (see ``delete_artifact_cascade``).
        expected_rev: Optional claimed revision the row must still carry.

    Returns:
        ``True`` if a row was removed, ``False`` otherwise.
    """
    return delete_artifact_cascade(
        db,
        artifact_id,
        expected_expires_at=expected_expires_at,
        expected_rev=expected_rev,
    )


def _build_where(filters: Dict[str, Any]) -> tuple[str, List[Any]]:
    """Construct a parameterized WHERE clause from the filters dict."""
    clauses: List[str] = []
    params: List[Any] = []

    # Exact-match scalar filters.
    for col in (
        "conversation_id",
        "channel_id",
        "author_id",
        "status",
    ):
        if filters.get(col) is not None:
            clauses.append(f"a.{col} = ?")
            value = filters[col]
            if col == "status" and hasattr(value, "value"):
                value = value.value
            params.append(value)

    # Server id: accepts a single value or a list (used by the Suite shared
    # feed to gather the caller's memberships in one query).
    server_id = filters.get("server_id")
    if server_id is not None:
        if isinstance(server_id, (list, tuple, set, frozenset)):
            ids = [int(v) for v in server_id]
            if not ids:
                # ``IN ()`` is invalid SQL; an empty membership set must
                # match nothing rather than raise a syntax error.
                clauses.append("1 = 0")
            else:
                placeholders = ", ".join("?" for _ in ids)
                clauses.append(f"a.server_id IN ({placeholders})")
                params.extend(ids)
        else:
            clauses.append("a.server_id = ?")
            params.append(server_id)

    # Artifact type: accepts a single value or a list.
    artifact_type = filters.get("artifact_type")
    if artifact_type is not None:
        if isinstance(artifact_type, (list, tuple, set)):
            items = [t.value if hasattr(t, "value") else t for t in artifact_type]
            if not items:
                # ``IN ()`` is accepted by SQLite but is a syntax error on
                # PostgreSQL; an empty type filter must match nothing.
                clauses.append("1 = 0")
            else:
                placeholders = ", ".join("?" for _ in items)
                clauses.append(f"a.artifact_type IN ({placeholders})")
                params.extend(items)
        else:
            value = (
                artifact_type.value
                if hasattr(artifact_type, "value")
                else artifact_type
            )
            clauses.append("a.artifact_type = ?")
            params.append(value)

    # Boolean flags stored as ints.
    if filters.get("recorded") is not None:
        clauses.append("a.recorded = ?")
        params.append(1 if filters["recorded"] else 0)
    if filters.get("has_transcript") is not None:
        clauses.append("a.has_transcript = ?")
        params.append(1 if filters["has_transcript"] else 0)

    # Free-text search across title/summary. LIKE wildcards in user input are
    # escaped so a bare "%" cannot match every row (filter evasion / DoS on
    # listing); the escape char is declared explicitly in the clause.
    search = filters.get("search")
    if search:
        clauses.append("(a.title LIKE ? ESCAPE '\\' OR a.summary LIKE ? ESCAPE '\\')")
        like = "%{}%".format(
            str(search).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        )
        params.extend((like, like))

    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def list_artifacts(db, filters: Optional[Dict[str, Any]] = None) -> List[Artifact]:
    """List artifacts matching ``filters`` with sorting and pagination."""
    filters = filters or {}
    where, params = _build_where(filters)

    sort_by = filters.get("sort_by", "created_at")
    sort_column = _SORT_COLUMNS.get(sort_by, "a.created_at")
    sort_order = (
        "DESC" if str(filters.get("sort_order", "desc")).lower() == "desc" else "ASC"
    )

    joins = ""
    if sort_by == "duration":
        joins = " LEFT JOIN voice_calls vc ON vc.artifact_id = a.id"

    limit = filters.get("limit")
    offset = filters.get("offset", 0)

    # L7: an omitted limit used to return the ENTIRE table (only the HTTP
    # route clamped). Cap the repository default so internal callers can never
    # accidentally materialize unbounded result sets; callers that need a
    # larger page pass an explicit limit (up to ``_MAX_LIST_LIMIT``).
    #
    # Clamp the explicit value too: the manager's ``list_with_filters`` already
    # does this, but ``list_artifacts`` is a public core API and callers can (and
    # do, e.g. suite feeds) reach it directly. SQLite treats ``LIMIT -1`` as
    # *unlimited*, so a negative limit from a computed/config value would dump
    # the whole artifact table here despite the documented repository invariant.
    if limit is None:
        limit = _DEFAULT_LIST_LIMIT
    else:
        try:
            limit = max(0, min(int(limit), _MAX_LIST_LIMIT))
        except (TypeError, ValueError):
            limit = 0
    try:
        offset = max(0, min(int(offset), _MAX_LIST_OFFSET))
    except (TypeError, ValueError):
        offset = 0

    query = (
        f"SELECT a.* FROM artifacts a{joins}{where} ORDER BY {sort_column} {sort_order}"
    )
    if limit is not None:
        query += " LIMIT ? OFFSET ?"
        params.extend((limit, offset))

    rows = db.fetch_all(query, tuple(params))
    return [row_to_artifact(row) for row in rows]


def count_artifacts(db, filters: Optional[Dict[str, Any]] = None) -> int:
    """Count artifacts matching ``filters`` (ignoring limit/offset/sort)."""
    filters = filters or {}
    where, params = _build_where(filters)
    row = db.fetch_one(
        f"SELECT COUNT(*) AS count FROM artifacts a{where}", tuple(params)
    )
    return int(row["count"]) if row else 0


# === Artifact ops log (artifact_ops table) ===

# Op types that carry no durable document state and are never persisted.
# ``presence`` / ``presence_leave`` announce board participants (the roster is
# ephemeral by design, like live cursors) and must never bloat the ops log.
_TRANSIENT_OP_TYPES = {
    "cursor",
    "snapshot_request",
    "typing",
    "selection",
    "presence",
    "presence_leave",
}
_MAX_ARTIFACT_OP_BYTES = 256 * 1024


# Serializes in-process seq allocation per artifact. SQLite already
# serializes writers at the database level, so this lock adds no effective
# contention beyond what the engine imposes — but it collapses the
# SELECT-MAX/INSERT race window between threads of this process so the
# UNIQUE-retry loop below (which still arbitrates cross-process races)
# almost never has to fire more than once.
#
# The registry is process-global and keyed by artifact id. Without a bound,
# every artifact ever appended to would pin a mutex here forever — a steady
# in-process memory leak as artifacts accumulate. Entries are LRU-ordered and
# evicted once idle. A lock that still has live guards is *never* evicted:
# otherwise a second thread could receive a different mutex for the same
# artifact while the first is mid-append, defeating the serialization this
# registry exists to provide. ``_ArtifactLockGuard`` owns the refcount and
# must be used as a context manager (the sole caller already is).
_APPEND_LOCKS_MAX = 1024
_APPEND_LOCKS_GUARD = threading.Lock()
_APPEND_LOCKS: "OrderedDict[Any, _ArtifactLock]" = OrderedDict()


class _ArtifactLock:
    __slots__ = ("lock", "refs")

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.refs = 0


class _ArtifactLockGuard:
    """Acquire a per-artifact mutex on enter; release and drop its ref on exit."""

    __slots__ = ("_key", "_entry")

    def __init__(self, key: Any, entry: _ArtifactLock) -> None:
        self._key = key
        self._entry = entry

    def __enter__(self):
        self._entry.lock.acquire()
        return self._entry.lock

    def __exit__(self, exc_type, exc, tb):
        self._entry.lock.release()
        with _APPEND_LOCKS_GUARD:
            self._entry.refs -= 1
            _prune_append_locks_locked()
        return False


def _prune_append_locks_locked() -> None:
    """Evict idle LRU locks until the registry is back under its cap.

    Caller holds ``_APPEND_LOCKS_GUARD``. Locks with live guards are skipped:
    evicting one would hand the next caller a different mutex and break the
    serialization guarantee. When every retained lock is in use the registry
    may temporarily exceed the cap, but that is bounded by concurrency, not
    by the lifetime number of artifacts.
    """
    while len(_APPEND_LOCKS) > _APPEND_LOCKS_MAX:
        for key, entry in _APPEND_LOCKS.items():
            if entry.refs == 0:
                del _APPEND_LOCKS[key]
                break
        else:
            break  # all retained locks are currently in use


def _append_lock(artifact_id: SnowflakeID) -> _ArtifactLockGuard:
    """Return a context manager serializing appends to one artifact."""
    with _APPEND_LOCKS_GUARD:
        entry = _APPEND_LOCKS.get(artifact_id)
        if entry is None:
            entry = _ArtifactLock()
            _APPEND_LOCKS[artifact_id] = entry
        else:
            _APPEND_LOCKS.move_to_end(artifact_id)
        entry.refs += 1
        _prune_append_locks_locked()
        return _ArtifactLockGuard(artifact_id, entry)


def _reset_append_locks() -> None:
    """Drop every per-artifact lock (tests / explicit reclamation only)."""
    with _APPEND_LOCKS_GUARD:
        _APPEND_LOCKS.clear()


def _fetch_next_seq(db, artifact_id: SnowflakeID) -> int:
    """Return the next per-artifact sequence number (MAX(seq) + 1).

    Uses ``db.execute`` directly (not ``fetch_one``) so the result is never
    served from the query cache: a just-inserted op must be visible.
    """
    row = db.execute(
        "SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq "
        "FROM artifact_ops WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchone()
    if not row:
        return 1
    try:
        return int(row["next_seq"])
    except (KeyError, TypeError, IndexError):
        try:
            return int(row[0])
        except (TypeError, IndexError):
            return 1


def append_artifact_op(
    db,
    artifact_id: SnowflakeID,
    op_type: str,
    actor_id: Optional[int],
    data: Any,
) -> Optional[int]:
    """Append an op to an artifact's ordered operations log.

    Returns the assigned ``seq``, or ``None`` when the artifact does not exist
    or the op could not be persisted. ``seq`` is allocated as ``MAX(seq) + 1``
    and the ``UNIQUE(artifact_id, seq)`` constraint is used to detect races:
    on a collision the insert is retried with a fresh sequence number.

    Args:
        db: Database connection.
        artifact_id: Target artifact.
        op_type: Op kind (e.g. ``edit``, ``stroke``).
        actor_id: User that produced the op (nullable).
        data: JSON-serializable op payload.
    """
    if op_type in _TRANSIENT_OP_TYPES:
        return None
    try:
        # Measure the exact representation persisted below (``_json_dumps`` ->
        # ``json.dumps`` with default ``ensure_ascii=True``). Measuring a more
        # compact form (e.g. ``ensure_ascii=False``) would let non-ASCII payloads
        # pass the cap while being stored at nearly twice the allowed size.
        data_json = _json_dumps(data)
        if (
            data_json is not None
            and len(data_json.encode("utf-8")) > _MAX_ARTIFACT_OP_BYTES
        ):
            logger.warning(
                "Artifact op rejected for %s: payload too large", artifact_id
            )
            return None
    except (TypeError, ValueError):
        logger.warning(
            "Artifact op rejected for %s: payload is not JSON serializable", artifact_id
        )
        return None
    if get_artifact(db, artifact_id) is None:
        return None
    now = int(time.time() * 1000)
    # Atomic seq allocation: in-process threads serialize on the per-artifact
    # mutex while ``UNIQUE(artifact_id, seq)`` (schema.py) arbitrates races
    # from other processes/connections — a colliding loser retries with a
    # fresh number instead of dropping an op. Transient lock contention
    # ("database is locked") is retried too; anything else surfaces.
    with _append_lock(artifact_id):
        for _ in range(32):
            seq = _fetch_next_seq(db, artifact_id)
            try:
                db.execute(
                    "INSERT INTO artifact_ops "
                    "(artifact_id, seq, op_type, actor_id, data, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (artifact_id, seq, op_type, actor_id, data_json, now),
                )
            except Exception as e:
                # Retry only on unique/integrity collisions or transient lock
                # contention; anything else surfaces.
                lowered = str(e).lower()
                if (
                    "unique" in lowered
                    or "integrity" in lowered
                    or "database is locked" in lowered
                    or "database table is locked" in lowered
                    or "deadlock" in lowered
                ):
                    continue
                logger.warning(f"Failed to persist artifact op for {artifact_id}: {e}")
                return None
            # A successful INSERT without an exception IS success: return the
            # seq unconditionally. A rowcount guard here would be wrong — some
            # drivers report 0/-1 rowcount on successful INSERTs, which would
            # loop and insert phantom duplicate ops for a single append call.
            return seq
    logger.warning(f"Failed to persist artifact op for {artifact_id}: seq contention")
    return None


def list_artifact_ops(
    db,
    artifact_id: SnowflakeID,
    after_seq: int = 0,
    limit: int = 500,
) -> List[Dict[str, Any]]:
    """Return ops for an artifact ordered by ``seq`` ascending.

    Each entry carries ``seq``, ``op_type``, ``actor_id``, ``created_at``, and
    the original op payload under ``op`` (the same shape used on the
    ``ARTIFACT_SYNC`` wire format for late-joiner replay).
    """
    safe_limit = max(1, min(int(limit), 2000))
    safe_after = max(0, int(after_seq))
    rows = db.fetch_all(
        "SELECT seq, op_type, actor_id, data, created_at "
        "FROM artifact_ops WHERE artifact_id = ? AND seq > ? "
        "ORDER BY seq ASC LIMIT ?",
        (artifact_id, safe_after, safe_limit),
    )
    ops: List[Dict[str, Any]] = []
    for row in rows:
        try:
            ops.append(
                {
                    "seq": int(row["seq"]),
                    "op_type": row["op_type"],
                    "actor_id": row.get("actor_id"),
                    "created_at": row.get("created_at"),
                    "op": _json_loads(row.get("data")),
                }
            )
        except Exception as row_error:  # pragma: no cover - defensive
            logger.debug(f"skipping unreadable artifact history row: {row_error}")
            continue
    return ops


# === Voice calls (voice_calls table) ===

_VOICE_CALL_COLUMNS = (
    "id",
    "artifact_id",
    "conversation_id",
    "channel_id",
    "server_id",
    "initiator_id",
    "started_at",
    "ended_at",
    "duration_seconds",
    "recorded",
    "transcript_artifact_id",
    "consented_participants",
    "participant_count",
    "created_at",
    "updated_at",
)


def row_to_voice_call(row: Dict[str, Any]) -> VoiceCall:
    """Build a :class:`VoiceCall` from a DB row dict."""
    consented = _json_loads(row.get("consented_participants"))
    if consented is None:
        consented = []
    return VoiceCall(
        id=row["id"],
        conversation_id=row.get("conversation_id"),
        channel_id=row.get("channel_id"),
        server_id=row.get("server_id"),
        initiator_id=row.get("initiator_id"),
        started_at=row["started_at"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        artifact_id=row.get("artifact_id"),
        ended_at=row.get("ended_at"),
        duration_seconds=row.get("duration_seconds"),
        recorded=bool(row.get("recorded", 0)),
        transcript_artifact_id=row.get("transcript_artifact_id"),
        consented_participants=list(consented),
        participant_count=int(row.get("participant_count", 0) or 0),
    )


def voice_call_to_row(call: VoiceCall) -> Dict[str, Any]:
    """Serialize a :class:`VoiceCall` back into a column→value dict."""
    return {
        "id": call.id,
        "artifact_id": call.artifact_id,
        "conversation_id": call.conversation_id,
        "channel_id": call.channel_id,
        "server_id": call.server_id,
        "initiator_id": call.initiator_id,
        "started_at": call.started_at,
        "ended_at": call.ended_at,
        "duration_seconds": call.duration_seconds,
        "recorded": 1 if call.recorded else 0,
        "transcript_artifact_id": call.transcript_artifact_id,
        "consented_participants": _json_dumps(call.consented_participants),
        "participant_count": call.participant_count,
        "created_at": call.created_at,
        "updated_at": call.updated_at,
    }


def create_voice_call(db, call: VoiceCall) -> VoiceCall:
    """Insert a voice_calls row and return it unchanged."""
    row = voice_call_to_row(call)
    placeholders = ", ".join("?" for _ in _VOICE_CALL_COLUMNS)
    column_list = ", ".join(_VOICE_CALL_COLUMNS)
    query = f"INSERT INTO voice_calls ({column_list}) VALUES ({placeholders})"
    db.execute(query, tuple(row[c] for c in _VOICE_CALL_COLUMNS))
    return call


def get_voice_call(db, call_id: SnowflakeID) -> Optional[VoiceCall]:
    """Fetch a single voice call by id."""
    row = db.fetch_one("SELECT * FROM voice_calls WHERE id = ?", (call_id,))
    if not row:
        return None
    return row_to_voice_call(row)


def get_active_voice_call_by_channel(
    db, channel_id: SnowflakeID
) -> Optional[VoiceCall]:
    """Fetch the active (not ended) voice call for a channel, if any."""
    row = db.fetch_one(
        "SELECT * FROM voice_calls WHERE channel_id = ? AND ended_at IS NULL "
        "ORDER BY started_at DESC LIMIT 1",
        (channel_id,),
    )
    if not row:
        return None
    return row_to_voice_call(row)


def get_active_voice_calls(db) -> List[VoiceCall]:
    """Return every active (not ended) voice call.

    The consent paths need this: a participant's withdrawal has to reach the
    calls and recordings they are actually part of, not only the one the
    client's dialog happened to name.
    """
    rows = db.fetch_all(
        "SELECT * FROM voice_calls WHERE ended_at IS NULL ORDER BY started_at DESC"
    )
    calls: List[VoiceCall] = []
    for row in rows or []:
        try:
            calls.append(row_to_voice_call(row))
        except Exception as row_error:
            logger.debug(f"skipping unreadable voice call row: {row_error}")
            continue
    return calls


# === Server artifact settings (per-server retention overrides) ===


def get_server_retention_days(db, server_id: SnowflakeID) -> Optional[int]:
    """Return the per-server retention override (days) or ``None``.

    Reads from the ``server_artifact_settings`` table created by migration 048.
    Returns ``None`` when no override exists (the caller then falls back to the
    global default).
    """
    row = db.fetch_one(
        "SELECT retention_days FROM server_artifact_settings WHERE server_id = ?",
        (server_id,),
    )
    if not row:
        return None
    raw = row.get("retention_days")
    if raw is None:
        return None
    try:
        days = int(raw)
    except (TypeError, ValueError):
        return None
    return days if days > 0 else None


def set_server_retention_days(
    db, server_id: SnowflakeID, retention_days: Optional[int]
) -> None:
    """Create or update a per-server retention override.

    Passing ``retention_days=None`` clears the override (deletes the row), so
    the server falls back to the global ``default_retention_days``.
    """
    now = int(time.time() * 1000)
    if retention_days is None:
        db.execute(
            "DELETE FROM server_artifact_settings WHERE server_id = ?",
            (server_id,),
        )
        return

    try:
        days = int(retention_days)
    except (TypeError, ValueError):
        raise ValueError("retention_days must be a positive integer or None")
    if days <= 0:
        raise ValueError("retention_days must be a positive integer or None")

    # Conditional upsert: UPDATE first (a no-op when the row is missing), then
    # INSERT only when nothing was updated. A concurrent insert can still hit
    # the UNIQUE(server_id) constraint; that means the other writer won the
    # race, so re-apply the UPDATE instead of surfacing a 500.
    cursor = db.execute(
        "UPDATE server_artifact_settings "
        "SET retention_days = ?, updated_at = ? WHERE server_id = ?",
        (days, now, server_id),
    )
    if getattr(cursor, "rowcount", 0) > 0:
        return
    try:
        db.execute(
            "INSERT INTO server_artifact_settings "
            "(server_id, retention_days, created_at, updated_at) "
            "VALUES (?, ?, ?, ?)",
            (server_id, days, now, now),
        )
    except Exception as e:
        if not ("unique" in str(e).lower() or "integrity" in str(e).lower()):
            raise
        db.execute(
            "UPDATE server_artifact_settings "
            "SET retention_days = ?, updated_at = ? WHERE server_id = ?",
            (days, now, server_id),
        )


# Columns that may never be rewritten through ``update_voice_call``: they are
# set at insert time (identity, creation) or owned by other subsystems (the
# linked artifact id). Silently allowing them let a caller corrupt referential
# integrity (L8).
_VOICE_CALL_IMMUTABLE_COLUMNS = frozenset(
    {"id", "artifact_id", "created_at", "updated_at"}
)


def update_voice_call(db, call_id: SnowflakeID, **fields: Any) -> Optional[VoiceCall]:
    """Update mutable columns of a voice call row.

    Identity/creation columns (``id``, ``artifact_id``, ``created_at``,
    ``updated_at``) are always ignored, no matter what the caller passes, so
    a stray ``created_at`` cannot silently rewrite history (L8).
    """
    allowed: Dict[str, Any] = {}
    for key, value in fields.items():
        if key not in _VOICE_CALL_COLUMNS:
            continue
        if key in _VOICE_CALL_IMMUTABLE_COLUMNS:
            continue
        if key in ("recorded",):
            allowed[key] = 1 if value else 0
        elif key in ("consented_participants",):
            allowed[key] = _json_dumps(value)
        else:
            allowed[key] = value

    if not allowed:
        return get_voice_call(db, call_id)

    set_clause = ", ".join(f"{col} = ?" for col in allowed)
    params = tuple(allowed.values()) + (call_id,)
    db.execute(
        f"UPDATE voice_calls SET {set_clause} WHERE id = ?",
        params,
    )
    return get_voice_call(db, call_id)


# === Per-feature server settings (server_artifact_feature_settings table) ===


def get_feature_settings(db, server_id: SnowflakeID, feature: str) -> Dict[str, str]:
    """Return all setting key-value pairs for a feature on a server."""
    rows = db.fetch_all(
        "SELECT setting_key, setting_value FROM server_artifact_feature_settings "
        "WHERE server_id = ? AND feature = ?",
        (server_id, feature),
    )
    return {row["setting_key"]: row["setting_value"] for row in rows} if rows else {}


def set_feature_setting(
    db, server_id: SnowflakeID, feature: str, key: str, value: Optional[str]
) -> None:
    """Set or clear a single feature setting for a server.

    Pass value=None to delete the setting (revert to default).
    """
    now = int(time.time() * 1000)
    if value is None:
        db.execute(
            "DELETE FROM server_artifact_feature_settings "
            "WHERE server_id = ? AND feature = ? AND setting_key = ?",
            (server_id, feature, key),
        )
        return

    # PERF-ZA142: an admin re-save that leaves the stored value unchanged used
    # to run an unconditional UPDATE, bumping updated_at on every request.
    # The feature-settings endpoint writes one row per key, so a panel that
    # re-submits identical config on each load/retry rewrote every row. Read
    # the stored value first and skip the write when it already matches; a
    # genuine change still falls through to the UPDATE-first conditional
    # upsert below, so the concurrent-INSERT race guard is unchanged.
    existing = db.fetch_one(
        "SELECT setting_value FROM server_artifact_feature_settings "
        "WHERE server_id = ? AND feature = ? AND setting_key = ?",
        (server_id, feature, key),
    )
    if existing is not None:
        current = (
            existing["setting_value"] if isinstance(existing, dict) else existing[0]
        )
        if current == value:
            return

    # Conditional upsert (see set_server_retention_days): avoids the
    # SELECT-then-INSERT race where two concurrent writers both miss the
    # SELECT and one INSERT dies on UNIQUE(server_id, feature, setting_key).
    cursor = db.execute(
        "UPDATE server_artifact_feature_settings SET setting_value = ?, updated_at = ? "
        "WHERE server_id = ? AND feature = ? AND setting_key = ?",
        (value, now, server_id, feature, key),
    )
    if getattr(cursor, "rowcount", 0) > 0:
        return
    try:
        db.execute(
            "INSERT INTO server_artifact_feature_settings "
            "(server_id, feature, setting_key, setting_value, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (server_id, feature, key, value, now, now),
        )
    except Exception as e:
        if not ("unique" in str(e).lower() or "integrity" in str(e).lower()):
            raise
        db.execute(
            "UPDATE server_artifact_feature_settings SET setting_value = ?, updated_at = ? "
            "WHERE server_id = ? AND feature = ? AND setting_key = ?",
            (value, now, server_id, feature, key),
        )


# A bulk save used to call ``set_feature_setting`` once per key (one UPDATE,
# plus an INSERT for every miss). The whole non-null batch now goes through a
# single ``execute_many`` upsert keyed on the table's existing UNIQUE
# constraint, and cleared keys go through one scoped DELETE. 500 is the same
# bind-variable bound other bulk helpers in this tree use; the HTTP route caps
# a request at 50 keys, so normal batches issue exactly one DELETE.
_FEATURE_SETTINGS_KEY_CHUNK_SIZE = 500

_FEATURE_SETTING_UPSERT_SQL = (
    "INSERT INTO server_artifact_feature_settings "
    "(server_id, feature, setting_key, setting_value, created_at, updated_at) "
    "VALUES (?, ?, ?, ?, ?, ?) "
    "ON CONFLICT (server_id, feature, setting_key) DO UPDATE SET "
    "setting_value = excluded.setting_value, updated_at = excluded.updated_at"
)


def set_feature_settings_bulk(
    db, server_id: SnowflakeID, feature: str, settings: Dict[str, Optional[str]]
) -> Dict[str, str]:
    """Set or clear multiple feature settings atomically.

    The replaced loop paid ``set_feature_setting`` (1-2 statements) per key.
    All non-null values are folded into one ``execute_many`` upsert; the
    conflict target preserves an existing row's ``id``/``created_at`` just as
    the old UPDATE did and closes the SELECT/INSERT race without a per-key
    retry. Cleared keys are removed with one server/feature-scoped DELETE.
    Validation stays in the route and the caller still emits exactly one
    audit/change event per request, so no per-key side effect is lost.
    Returns the full effective settings after the operation.
    """
    in_trans = getattr(db, "in_transaction", False)
    if not in_trans:
        db.begin_transaction()
    try:
        now = int(time.time() * 1000)
        to_set = [
            (server_id, feature, key, value, now, now)
            for key, value in settings.items()
            if value is not None
        ]
        if to_set:
            db.execute_many(_FEATURE_SETTING_UPSERT_SQL, to_set)

        to_clear = [key for key, value in settings.items() if value is None]
        for start in range(0, len(to_clear), _FEATURE_SETTINGS_KEY_CHUNK_SIZE):
            chunk = to_clear[start : start + _FEATURE_SETTINGS_KEY_CHUNK_SIZE]
            placeholders = ",".join("?" for _ in chunk)
            db.execute(
                "DELETE FROM server_artifact_feature_settings "
                "WHERE server_id = ? AND feature = ? "
                f"AND setting_key IN ({placeholders})",
                (server_id, feature, *chunk),
            )
        if not in_trans:
            db.commit()
    except Exception:
        if not in_trans:
            db.rollback()
        raise
    return get_feature_settings(db, server_id, feature)


def get_voice_call_uncached(db, call_id: SnowflakeID) -> Optional[VoiceCall]:
    """Fetch a voice call bypassing the query cache (fresh consent state)."""
    cursor = db.execute("SELECT * FROM voice_calls WHERE id = ?", (call_id,))
    row = cursor.fetchone()
    if not row:
        return None
    try:
        return row_to_voice_call(dict(row))
    except Exception:
        return None


def get_channel_voice_user_ids(db, channel_id: SnowflakeID) -> List[int]:
    """Return live ``voice_states`` member ids for a channel, bypassing cache."""
    cursor = db.execute(
        "SELECT user_id FROM voice_states WHERE channel_id = ?",
        (channel_id,),
    )
    rows = cursor.fetchall() or []
    user_ids: List[int] = []
    for row in rows:
        value = None
        try:
            value = row["user_id"]
        except (KeyError, TypeError, IndexError):
            try:
                value = row[0]
            except (TypeError, IndexError):
                value = None
        if value is None:
            continue
        try:
            user_ids.append(int(value))
        except (TypeError, ValueError):
            continue
    return user_ids
