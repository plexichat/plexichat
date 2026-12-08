"""
Reports Module - Message and user reporting for content moderation.

Provides:
- Message reporting (text content, not just attachments)
- User behavior reporting
- Admin review system
- Auto-action thresholds

Usage:
    from src.core import reports
    reports.setup(db)

    # Report a message
    report = reports.report_message(reporter_id, message_id, reason, details)
"""

import time
from typing import Optional, List, Dict, Any
from dataclasses import dataclass
from enum import Enum

import utils.logger as logger
import utils.config as config

from src.core.security.hardening import HardeningViolation, bounded_int, parse_id
from src.utils.encryption import generate_snowflake_id


class ReportStatus(Enum):
    """Status of a report."""

    PENDING = "pending"
    REVIEWED = "reviewed"
    ACTIONED = "actioned"
    DISMISSED = "dismissed"


class ReportCategory(Enum):
    """Category of report."""

    HARASSMENT = "harassment"
    SPAM = "spam"
    INAPPROPRIATE = "inappropriate"
    ILLEGAL = "illegal"
    HATE_SPEECH = "hate_speech"
    THREATS = "threats"
    IMPERSONATION = "impersonation"
    OTHER = "other"


@dataclass
class MessageReport:
    """Represents a message report."""

    id: int
    message_id: int
    channel_id: int
    server_id: Optional[int]
    reporter_id: int
    reported_user_id: int
    reason: str
    category: str
    details: Optional[str]
    message_content: Optional[str]
    evidence_urls: Optional[str]
    priority: str
    status: ReportStatus
    reported_at: int
    reviewed_at: Optional[int]
    reviewed_by: Optional[int]
    admin_notes: Optional[str]
    action_taken: Optional[str]
    assigned_to: Optional[int]
    escalated_at: Optional[int]
    resolution: Optional[str]


@dataclass
class UserReport:
    """Represents a user behavior report."""

    id: int
    reported_user_id: int
    reporter_id: int
    reason: str
    category: str
    details: Optional[str]
    evidence_message_ids: Optional[List[int]]
    evidence_urls: Optional[str]
    priority: str
    status: ReportStatus
    reported_at: int
    reviewed_at: Optional[int]
    reviewed_by: Optional[int]
    admin_notes: Optional[str]
    action_taken: Optional[str]
    assigned_to: Optional[int]
    escalated_at: Optional[int]
    resolution: Optional[str]


_db: Any = None
_messaging = None
_setup_complete = False


# Canonical ``SELECT *`` column order for the report tables, mirroring the
# CREATE TABLE statements in ``schema.py``. Tuple rows are zipped against
# these names and funneled through the dict branch of the mappers below, so
# a schema reorder/add can only break in ONE place (pinned by
# test_schema_column_order) instead of silently mis-mapping positional
# indexes across two mappers.
MESSAGE_REPORT_COLUMNS = (
    "id",
    "message_id",
    "channel_id",
    "server_id",
    "reporter_id",
    "reported_user_id",
    "reason",
    "category",
    "details",
    "message_content",
    "evidence_urls",
    "priority",
    "status",
    "reported_at",
    "reviewed_at",
    "reviewed_by",
    "admin_notes",
    "action_taken",
    "assigned_to",
    "escalated_at",
    "resolution",
)

USER_REPORT_COLUMNS = (
    "id",
    "reported_user_id",
    "reporter_id",
    "reason",
    "category",
    "details",
    "evidence_message_ids",
    "evidence_urls",
    "priority",
    "status",
    "reported_at",
    "reviewed_at",
    "reviewed_by",
    "admin_notes",
    "action_taken",
    "assigned_to",
    "escalated_at",
    "resolution",
)


# Upper bound for admin report-listing pages. ``limit`` used to reach SQL
# ``LIMIT ?`` verbatim, and SQLite reads ``LIMIT -1`` as *unlimited* -- so
# ``GET /admin/moderation/message-reports?limit=-1`` (and the user-report
# listing) returned every row instead of an empty page. Clamping from below
# fixes that; clamping from above keeps one request from materializing an
# unbounded result set.
MAX_PAGE_SIZE = 200

# The legacy moderator queues page with ``LIMIT ? OFFSET ?``: SQLite walks the
# whole ordered index and discards ``offset`` rows before returning a page, so
# page N costs O(N). The optional keyset cursor below seeks instead, using the
# ``(reported_at, id)`` pair every listed row already carries. ``id DESC`` is
# the stable tiebreaker because many reports can share one millisecond.
# 19 digits of epoch-ms, a colon, 19 digits of snowflake id: the longest real
# cursor is 39 chars; 41 is a hard cap with a little slack.
_REPORT_CURSOR_MAX_CHARS = 41

# Only these tables may be interpolated into the page query; the value is a
# module-private constant, never caller input, but the guard keeps it that way.
_REPORT_LIST_TABLES = ("message_reports", "user_reports")


# ``ReportCategory`` is a closed set, but the core submission helpers are also
# called directly (see the module README and internal callers), not just via
# the HTTP route. Enforce the enum at the store boundary so a direct caller
# cannot persist arbitrary strings -- markup, control characters, or junk --
# into ``category``, which is later rendered in moderator/admin UIs.
_VALID_REPORT_CATEGORIES = frozenset(c.value for c in ReportCategory)

# Snowflake identifiers are positive signed 64-bit integers.
MAX_SNOWFLAKE_ID = 2**63 - 1

# Keep the core evidence cap at least as strict as the HTTP boundary so a
# direct caller cannot attach an unbounded list of ids to a single report.
MAX_EVIDENCE_IDS = 20


def _validated_category(category: str) -> str:
    """Return a canonical report category, or raise ``ValueError``.

    The value must be one of the :class:`ReportCategory` values (lower-case
    enum names, e.g. ``"harassment"``). Anything else is rejected before it
    reaches the database.
    """
    if not isinstance(category, str) or category not in _VALID_REPORT_CATEGORIES:
        raise ValueError("invalid report category")
    return category


def _validated_target_id(value: Any, field: str) -> int:
    """Return a genuine snowflake target id, or raise ``ValueError``.

    SQLite gives ``BIGINT`` columns INTEGER affinity and quietly promotes a
    coercible value into a *different, real* id: ``True`` -> ``1``, ``"7"`` ->
    ``7``, ``2.0`` -> ``2`` and ``5.9`` -> ``5``. A direct caller of these core
    helpers could therefore file a report against an account or message it
    never named. ``type()`` (not ``isinstance``) is required so ``bool``, an
    ``int`` subclass, is rejected too. Only plain in-range integers pass.
    """
    if type(value) is not int or not 1 <= value <= MAX_SNOWFLAKE_ID:
        raise ValueError(f"invalid {field}")
    return value


def _validated_actor_id(value: Any, field: str) -> int:
    """Return a genuine snowflake actor id, or raise ``ValueError``.

    ``reporter_id`` is the audit actor recorded on a report (and on every
    auto-generated media hash report). It lands in a ``BIGINT`` column whose
    INTEGER affinity quietly promotes coercible values into a *different,
    real* account id: ``True`` -> ``1``, ``"7"`` -> ``7``, ``7.9`` -> ``7``.
    A direct caller of these public core helpers could therefore file a
    report that is audited as if it came from an account that never filed it.
    Reject bools, floats, junk, negatives and out-of-range values; normalise
    canonical decimal strings (the HTTP layer's ``SnowflakeID`` is a ``str``
    subclass) to a genuine in-range ``int`` before any storage side effect.
    """
    if isinstance(value, bool):
        raise ValueError(f"invalid {field}")
    if type(value) is int:
        actor = value
    elif isinstance(value, str):
        if not value or not all("0" <= ch <= "9" for ch in value):
            raise ValueError(f"invalid {field}")
        actor = int(value)
    else:
        raise ValueError(f"invalid {field}")
    if not 1 <= actor <= MAX_SNOWFLAKE_ID:
        raise ValueError(f"invalid {field}")
    return actor


def _validated_evidence_ids(evidence_message_ids):
    """Normalise evidence message ids, rejecting injected/oversized values.

    Evidence ids are persisted as a comma-separated string and parsed back
    with ``int()`` on read (``_row_to_user_report``). Joining arbitrary caller
    input therefore lets a submitter inject extra ids (``"1,2"``), smuggle
    control characters/markup into a moderator field, or store values that
    crash the reader. Only ASCII decimal snowflakes in range are accepted.

    Returns a list of canonical ``int`` ids, or ``None`` when nothing was
    supplied.
    """
    if evidence_message_ids is None:
        return None
    if isinstance(evidence_message_ids, (str, bytes)) or not isinstance(
        evidence_message_ids, (list, tuple)
    ):
        raise ValueError("evidence_message_ids must be a list of ids")
    if len(evidence_message_ids) > MAX_EVIDENCE_IDS:
        raise ValueError("too many evidence message ids")

    normalised = []
    for raw in evidence_message_ids:
        # bool is an int subclass but is never a valid snowflake id.
        if isinstance(raw, bool) or not isinstance(raw, (int, str)):
            raise ValueError("invalid evidence message id")
        if isinstance(raw, str):
            # ASCII digits only: reject commas, control chars, whitespace and
            # non-ASCII digit look-alikes that ``int()`` would otherwise parse.
            if not raw or not all("0" <= ch <= "9" for ch in raw):
                raise ValueError("invalid evidence message id")
            raw = int(raw)
        if not 1 <= raw <= MAX_SNOWFLAKE_ID:
            raise ValueError("evidence message id out of range")
        normalised.append(raw)
    return normalised


def setup(db, messaging_module=None) -> None:
    """Initialize the reports module."""
    global _db, _messaging, _setup_complete

    _db = db
    _messaging = messaging_module
    _setup_complete = True
    logger.info("Reports module initialized")


def is_setup() -> bool:
    """Check if module is initialized."""
    return _setup_complete


def _get_db():
    """Get database instance."""
    if not _setup_complete:
        raise RuntimeError(
            "Reports module not initialized. Call reports.setup(db) first."
        )
    return _db


def create_tables(db) -> None:
    """Create report tables.

    Delegates to the canonical schema definition in
    ``src.core.reports.schema`` so the unified ``reports`` table and the
    legacy ``message_reports`` / ``user_reports`` tables stay in sync.
    """
    from src.core.reports.schema import create_tables as _schema_create_tables

    _schema_create_tables(db)


def _get_config(key: str, default: Any = None) -> Any:
    """Get reports configuration value."""
    reports_config = config.get("reports", {})
    return reports_config.get(key, default)


# === Message Reports ===


def report_message(
    reporter_id: int,
    message_id: int,
    channel_id: int,
    reason: str,
    category: str = "other",
    details: Optional[str] = None,
    server_id: Optional[int] = None,
    reported_user_id: Optional[int] = None,
    message_content: Optional[str] = None,
) -> MessageReport:
    """
    Report a message for content moderation.
    Automatically captures attachment hashes if present.
    """
    # Validate the closed category enum before any storage side effect.
    category = _validated_category(category)
    # The reporter is the audit actor of the report. Without this guard a
    # coercible value would be promoted by SQLite into a different real
    # account id, misattributing the report (and its media hash reports).
    reporter_id = _validated_actor_id(reporter_id, "reporter_id")
    # Target ids land in ``BIGINT`` columns whose INTEGER affinity quietly
    # promotes coercible values to other real ids (True -> 1, "7" -> 7,
    # 5.9 -> 5). Validate both targets so a direct caller cannot attribute a
    # report to a user/message it never named.
    message_id = _validated_target_id(message_id, "message_id")
    reported_user_id = (
        _validated_target_id(reported_user_id, "reported_user_id")
        if reported_user_id is not None
        else None
    )
    db = _get_db()

    report_id = generate_snowflake_id()
    now = int(time.time() * 1000)

    # The primary report and its derived media hash reports are one logical
    # submission. SQLite runs with isolation_level=None (autocommit), so a
    # failure on a later attachment write used to leave the primary report
    # committed while the reported file's hash was never recorded -- a torn
    # moderation state. Hold all related writes in one transaction and surface
    # (rather than swallow) a failed attachment write so it rolls everything
    # back. DB doubles without transaction control keep the legacy path.
    supports_txn = all(
        hasattr(db, method) for method in ("begin_transaction", "commit", "rollback")
    )
    if supports_txn:
        db.begin_transaction()
    try:
        # 1. Store the primary message report
        db.execute(
            """INSERT INTO message_reports 
           (id, message_id, channel_id, server_id, reporter_id, reported_user_id,
            reason, category, details, message_content, status, reported_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)""",
            (
                report_id,
                message_id,
                channel_id,
                server_id,
                reporter_id,
                reported_user_id or 0,
                reason,
                category,
                details,
                message_content,
                now,
            ),
        )

        # 2. If message has attachments, also create media hash reports
        # This allows the media moderation system to block the specific file hash
        if _messaging:
            try:
                msg = _messaging.get_message(reporter_id, message_id)
            except Exception as e:
                # Attachment extraction is enrichment; a failure here writes
                # nothing, so the primary report can still be committed.
                logger.warning(f"Failed to extract attachments for media report: {e}")
                msg = None
            if msg and msg.attachments:
                for att in msg.attachments:
                    if hasattr(att, "checksum") and att.checksum:
                        # Use generate_snowflake_id() for the media report too
                        media_report_id = generate_snowflake_id()
                        db.execute(
                            """INSERT INTO media_hash_reports 
                               (id, hash_value, reporter_id, reason, details, status, reported_at, uploader_id, message_id, attachment_url)
                               VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)""",
                            (
                                media_report_id,
                                att.checksum,
                                reporter_id,
                                reason,
                                f"Reported via message {message_id}: {details or ''}",
                                now,
                                reported_user_id,
                                message_id,
                                att.url,
                            ),
                        )
                        logger.info(
                            f"Automatically created media hash report for {att.checksum[:16]} from message {message_id}"
                        )
        if supports_txn:
            db.commit()
    except Exception:
        if supports_txn:
            db.rollback()
        # Concurrent duplicate: another worker won the insert between the
        # route's find_open check and this one, and the partial unique index
        # on pending rows (idx_message_reports_active_reporter_message)
        # rejected ours. Return the winner's pending report so the retry is
        # an idempotent success instead of a 500. Re-query rather than sniff
        # driver-specific error text; a failure with no pending winner keeps
        # the original error.
        try:
            existing = find_open_message_report(reporter_id, message_id)
        except Exception:
            existing = None
        if existing is not None:
            return existing
        raise

    # ``reason`` is user-supplied free text that routinely quotes the reported
    # message and pastes personal details; keep it out of the application log.
    # IDs and the closed category enum retain the moderation signal.
    logger.info(
        "Message %s reported by user %s (category=%s)",
        message_id,
        reporter_id,
        category,
    )

    return MessageReport(
        id=report_id,
        message_id=message_id,
        channel_id=channel_id,
        server_id=server_id,
        reporter_id=reporter_id,
        reported_user_id=reported_user_id or 0,
        reason=reason,
        category=category,
        details=details,
        message_content=message_content,
        evidence_urls=None,
        priority="medium",
        status=ReportStatus.PENDING,
        reported_at=now,
        reviewed_at=None,
        reviewed_by=None,
        admin_notes=None,
        action_taken=None,
        assigned_to=None,
        escalated_at=None,
        resolution=None,
    )


def get_message_report(report_id: int) -> Optional[MessageReport]:
    """Get a message report by ID."""
    db = _get_db()

    row = db.fetch_one("SELECT * FROM message_reports WHERE id = ?", (report_id,))

    if not row:
        return None

    return _row_to_message_report(row)


def find_open_message_report(
    reporter_id: int, message_id: int
) -> Optional[MessageReport]:
    """Return the reporter's most recent still-pending message report, if any.

    Used to make submissions idempotent: re-reporting the same message does not
    flood the moderation queue with duplicates.
    """
    db = _get_db()
    row = db.fetch_one(
        """SELECT * FROM message_reports
           WHERE reporter_id = ? AND message_id = ? AND status = 'pending'
           ORDER BY reported_at DESC LIMIT 1""",
        (reporter_id, message_id),
    )
    return _row_to_message_report(row) if row else None


def find_open_user_report(
    reporter_id: int, reported_user_id: int
) -> Optional[UserReport]:
    """Return the reporter's most recent still-pending user report, if any."""
    db = _get_db()
    row = db.fetch_one(
        """SELECT * FROM user_reports
           WHERE reporter_id = ? AND reported_user_id = ? AND status = 'pending'
           ORDER BY reported_at DESC LIMIT 1""",
        (reporter_id, reported_user_id),
    )
    return _row_to_user_report(row) if row else None


def _parse_report_cursor(before: Any) -> tuple:
    """Parse a ``"reported_at:id"`` keyset cursor.

    Both halves are already returned on every listed row, so a caller can pass
    the last row it saw back to continue the listing. They go through the
    shared integer gates: a malformed, homoglyph, negative or oversized token
    is rejected with ``HardeningViolation`` (a ``ValueError``) before it can
    become a live range predicate.
    """
    if isinstance(before, bool) or not isinstance(before, str):
        raise HardeningViolation("report cursor must be a string")
    if len(before) > _REPORT_CURSOR_MAX_CHARS:
        raise HardeningViolation("report cursor is too long")
    parts = before.split(":")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise HardeningViolation("report cursor must be 'reported_at:id'")
    # reported_at is an epoch-millisecond BIGINT: same signed 64-bit range.
    reported_at = bounded_int(
        parts[0], "cursor.reported_at", minimum=0, maximum=MAX_SNOWFLAKE_ID
    )
    report_id = parse_id(parts[1], "cursor.id")
    return reported_at, report_id


def _query_report_page(
    db,
    table: str,
    status_filter: Optional[str],
    limit: int,
    offset: int,
    before: Optional[str],
) -> List[Any]:
    """Fetch one page of a legacy report queue from ``db``.

    ``before`` is additive: when omitted the historical ``ORDER BY reported_at
    DESC LIMIT ? OFFSET ?`` query runs byte-for-byte. When supplied, the page
    is seeked with ``(reported_at, id) < (?, ?)`` on the same index the OFFSET
    walk uses, so a deep page costs O(page size) instead of O(offset). Mixing
    the two addressing styles is refused rather than silently preferring one.
    """
    if table not in _REPORT_LIST_TABLES:
        raise ValueError("invalid report table")

    # Clamp from below: SQLite reads ``LIMIT -1`` as *unlimited*, so a
    # negative limit would dump every report instead of an empty page.
    limit = max(0, min(limit, MAX_PAGE_SIZE))
    offset = max(0, offset)

    where = ""
    params: List[Any] = []
    if status_filter:
        where = " WHERE status = ?"
        params.append(status_filter)

    if before is None:
        return db.fetch_all(
            f"SELECT * FROM {table}{where} ORDER BY reported_at DESC LIMIT ? OFFSET ?",
            tuple(params + [limit, offset]),
        )

    if offset:
        raise HardeningViolation("report cursor cannot be combined with offset")
    reported_at, report_id = _parse_report_cursor(before)
    where += " AND " if where else " WHERE "
    # Row-value comparison keeps the seek in one index range; the expanded
    # OR form (reported_at < ? OR (reported_at = ? AND id < ?)) is a filter
    # the planner cannot turn into a single ordered range.
    return db.fetch_all(
        f"SELECT * FROM {table}{where}(reported_at, id) < (?, ?) "
        "ORDER BY reported_at DESC, id DESC LIMIT ?",
        tuple(params + [reported_at, report_id, limit]),
    )


def get_message_reports(
    status_filter: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    before: Optional[str] = None,
) -> List[MessageReport]:
    """Get message reports for admin review.

    ``before`` is an optional keyset cursor (``"reported_at:id"`` of the last
    row seen) that replaces the OFFSET walk with an indexed seek.
    """
    rows = _query_report_page(
        _get_db(), "message_reports", status_filter, limit, offset, before
    )
    return [_row_to_message_report(row) for row in rows]


def get_message_report_counts() -> Dict[str, int]:
    """Get counts of message reports by status."""
    db = _get_db()

    counts = {"pending": 0, "reviewed": 0, "actioned": 0, "dismissed": 0, "total": 0}

    rows = db.fetch_all(
        "SELECT status, COUNT(*) as count FROM message_reports GROUP BY status"
    )

    for row in rows:
        status = row["status"] if isinstance(row, dict) else row[0]
        count = row["count"] if isinstance(row, dict) else row[1]
        if status in counts:
            counts[status] = count
        counts["total"] += count

    return counts


def review_message_report(
    report_id: int, admin_id: int, action: str, notes: Optional[str] = None
) -> bool:
    """
    Review a message report.

    Args:
        report_id: Report ID
        admin_id: Admin user ID
        action: 'action', 'dismiss', or 'review'
        notes: Admin notes

    Returns:
        True if successful
    """
    db = _get_db()
    now = int(time.time() * 1000)

    if action == "action":
        status = "actioned"
    elif action == "dismiss":
        status = "dismissed"
    else:
        status = "reviewed"

    result = db.execute(
        """UPDATE message_reports 
           SET status = ?, reviewed_at = ?, reviewed_by = ?, 
               admin_notes = ?, action_taken = ?
           WHERE id = ?""",
        (status, now, admin_id, notes, action, report_id),
    )

    affected = result.rowcount if hasattr(result, "rowcount") else 1
    return affected > 0


def _row_to_message_report(row) -> MessageReport:
    """Convert database row to MessageReport.

    Accepts mapping rows (what the DB layer always returns) and positional
    tuple rows (raw cursors, legacy callers). Tuples are zipped against
    :data:`MESSAGE_REPORT_COLUMNS`; short rows simply lack trailing keys
    and fall back to the defaults below instead of misreading columns
    (F-BUG-1: a missing timestamp is ``0``/``"pending"``, never garbage
    from a neighbouring column).
    """
    if not isinstance(row, dict):
        row = dict(zip(MESSAGE_REPORT_COLUMNS, row))
    return MessageReport(
        id=row["id"],
        message_id=row["message_id"],
        channel_id=row["channel_id"],
        server_id=row.get("server_id"),
        reporter_id=row["reporter_id"],
        reported_user_id=row["reported_user_id"],
        reason=row["reason"],
        category=row.get("category", "other"),
        details=row.get("details"),
        message_content=row.get("message_content"),
        evidence_urls=row.get("evidence_urls"),
        priority=row.get("priority", "medium"),
        status=ReportStatus(row.get("status", "pending")),
        reported_at=row.get("reported_at", 0),
        reviewed_at=row.get("reviewed_at"),
        reviewed_by=row.get("reviewed_by"),
        admin_notes=row.get("admin_notes"),
        action_taken=row.get("action_taken"),
        assigned_to=row.get("assigned_to"),
        escalated_at=row.get("escalated_at"),
        resolution=row.get("resolution"),
    )


# === User Reports ===


def report_user(
    reporter_id: int,
    reported_user_id: int,
    reason: str,
    category: str = "other",
    details: Optional[str] = None,
    evidence_message_ids: Optional[List[int]] = None,
) -> UserReport:
    """
    Report a user for behavior issues.

    Args:
        reporter_id: User ID of reporter
        reported_user_id: User being reported
        reason: Brief reason for report
        category: Report category
        details: Additional details
        evidence_message_ids: List of message IDs as evidence

    Returns:
        UserReport object
    """
    # Validate the closed category enum and normalise evidence ids before any
    # storage side effect. Arbitrary evidence strings would corrupt the
    # comma-separated column and crash the reader's ``int()`` conversion.
    category = _validated_category(category)
    reporter_id = _validated_actor_id(reporter_id, "reporter_id")
    validated_evidence = _validated_evidence_ids(evidence_message_ids)
    reported_user_id = _validated_target_id(reported_user_id, "reported_user_id")
    db = _get_db()

    report_id = generate_snowflake_id()
    now = int(time.time() * 1000)

    evidence_str = None
    if validated_evidence:
        evidence_str = ",".join(str(mid) for mid in validated_evidence)

    try:
        db.execute(
            """INSERT INTO user_reports 
               (id, reported_user_id, reporter_id, reason, category, details,
                evidence_message_ids, status, reported_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)""",
            (
                report_id,
                reported_user_id,
                reporter_id,
                reason,
                category,
                details,
                evidence_str,
                now,
            ),
        )
    except Exception:
        # Concurrent duplicate: another worker won the insert between the
        # route's find_open check and this one, and the partial unique index
        # on pending rows (idx_user_reports_active_reporter_reported)
        # rejected ours. Return the winner's pending report so the retry is
        # an idempotent success instead of a 500. Re-query rather than sniff
        # driver-specific error text; a failure with no pending winner keeps
        # the original error.
        try:
            existing = find_open_user_report(reporter_id, reported_user_id)
        except Exception:
            existing = None
        if existing is not None:
            return existing
        raise

    # Free-text ``reason`` stays out of logs; see the message-report call above.
    logger.info(
        "User %s reported by user %s (category=%s)",
        reported_user_id,
        reporter_id,
        category,
    )

    return UserReport(
        id=report_id,
        reported_user_id=reported_user_id,
        reporter_id=reporter_id,
        reason=reason,
        category=category,
        details=details,
        evidence_message_ids=validated_evidence,
        evidence_urls=None,
        priority="medium",
        status=ReportStatus.PENDING,
        reported_at=now,
        reviewed_at=None,
        reviewed_by=None,
        admin_notes=None,
        action_taken=None,
        assigned_to=None,
        escalated_at=None,
        resolution=None,
    )


def get_user_report(report_id: int) -> Optional[UserReport]:
    """Get a user report by ID."""
    db = _get_db()

    row = db.fetch_one("SELECT * FROM user_reports WHERE id = ?", (report_id,))

    if not row:
        return None

    return _row_to_user_report(row)


def get_user_reports(
    status_filter: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    before: Optional[str] = None,
) -> List[UserReport]:
    """Get user reports for admin review.

    ``before`` is an optional keyset cursor (``"reported_at:id"`` of the last
    row seen) that replaces the OFFSET walk with an indexed seek.
    """
    rows = _query_report_page(
        _get_db(), "user_reports", status_filter, limit, offset, before
    )
    return [_row_to_user_report(row) for row in rows]


def get_user_report_counts() -> Dict[str, int]:
    """Get counts of user reports by status."""
    db = _get_db()

    counts = {"pending": 0, "reviewed": 0, "actioned": 0, "dismissed": 0, "total": 0}

    rows = db.fetch_all(
        "SELECT status, COUNT(*) as count FROM user_reports GROUP BY status"
    )

    for row in rows:
        status = row["status"] if isinstance(row, dict) else row[0]
        count = row["count"] if isinstance(row, dict) else row[1]
        if status in counts:
            counts[status] = count
        counts["total"] += count

    return counts


def review_user_report(
    report_id: int, admin_id: int, action: str, notes: Optional[str] = None
) -> bool:
    """
    Review a user report.

    Args:
        report_id: Report ID
        admin_id: Admin user ID
        action: 'action', 'dismiss', or 'review'
        notes: Admin notes

    Returns:
        True if successful
    """
    db = _get_db()
    now = int(time.time() * 1000)

    if action == "action":
        status = "actioned"
    elif action == "dismiss":
        status = "dismissed"
    else:
        status = "reviewed"

    result = db.execute(
        """UPDATE user_reports 
           SET status = ?, reviewed_at = ?, reviewed_by = ?, 
               admin_notes = ?, action_taken = ?
           WHERE id = ?""",
        (status, now, admin_id, notes, action, report_id),
    )

    affected = result.rowcount if hasattr(result, "rowcount") else 1
    return affected > 0


def _row_to_user_report(row) -> UserReport:
    """Convert database row to UserReport.

    Accepts mapping rows and positional tuple rows (zipped against
    :data:`USER_REPORT_COLUMNS`); short rows fall back to defaults instead
    of misreading columns — see :func:`_row_to_message_report`.
    """
    if not isinstance(row, dict):
        row = dict(zip(USER_REPORT_COLUMNS, row))

    evidence_ids = None
    evidence_str = row.get("evidence_message_ids")
    if evidence_str:
        evidence_ids = [int(x) for x in evidence_str.split(",") if x]

    return UserReport(
        id=row["id"],
        reported_user_id=row["reported_user_id"],
        reporter_id=row["reporter_id"],
        reason=row["reason"],
        category=row.get("category", "other"),
        details=row.get("details"),
        evidence_message_ids=evidence_ids,
        evidence_urls=row.get("evidence_urls"),
        priority=row.get("priority", "medium"),
        status=ReportStatus(row.get("status", "pending")),
        reported_at=row.get("reported_at", 0),
        reviewed_at=row.get("reviewed_at"),
        reviewed_by=row.get("reviewed_by"),
        admin_notes=row.get("admin_notes"),
        action_taken=row.get("action_taken"),
        assigned_to=row.get("assigned_to"),
        escalated_at=row.get("escalated_at"),
        resolution=row.get("resolution"),
    )
