import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import utils.logger as logger
from src.core.auth.tokens import is_expired
from src.utils.encryption import generate_snowflake_id
from src.core.security.hardening import (
    HardeningViolation,
    bounded_int,
    safe_join,
)
from .config import (
    auto_approve_after_hours,
    export_quotas,
    get_dsar_config,
    resolved_local_export_path,
)
from .privacy import (
    _canonical_subject_id,
    assert_export_ready,
    assert_export_subject_active,
)
from .export_formats import (
    build_json_envelope_bytes,
    build_zip_export_parts,
    zip_serialized_size,
)
from .security import (
    InvalidExportInput,
    bound_export_data,
    validate_export_id,
)


# Hard upper bound for the admin listing endpoint. Mirrors the ``le=200``
# taken by the sibling admin routes (see src/api/routes/admin/audit.py) and
# caps direct core callers that bypass the route.
MAX_ADMIN_PAGE_SIZE = 200


def _is_genuine_request_owner(owner_id: Any, user_id: Any) -> bool:
    """Only a genuine ``int`` owner id from the authoritative row proves ownership.

    ``cancel_request`` used a loose ``request["user_id"] != user_id``
    comparison against the authoritative ``dsar_requests.user_id`` column. A
    malformed-but-coercible value there (a float id such as ``7.0``, or
    ``True``) compares equal to a *different* caller's genuine integer id, so
    that caller is treated as the owner and can cancel somebody else's
    personal-data export request (and scrub its export files). Require a
    genuine integer from the row and fail closed otherwise. ``type()`` (not
    ``isinstance``) also rejects ``bool``, an ``int`` subclass.
    """
    if type(owner_id) is not int:
        return False
    # Judge the caller by the same canonical rule as the row side:
    # ``int(user_id)`` aliased ``True`` to user 1, truncated a
    # non-integral float such as ``7.9`` to owner 7, and raised
    # ``ValueError``/``TypeError`` on an empty/non-numeric subject
    # instead of failing closed.
    caller_id = _canonical_subject_id(user_id)
    return caller_id is not None and owner_id == caller_id


# DSAR export retention expiries are epoch *seconds* (see ``request_export``,
# which adds ``retention_days * 86400``), unlike the epoch-millisecond
# expiries used by auth credentials. Route them through the shared bounded
# ``is_expired`` gate after converting to ms: a zero/falsy/malformed or
# units-mismatched expiry must never buy a permanent download of a full
# personal-data export. ``None`` is the documented "no expiry" sentinel.
def export_expired(expires_at: Any, now_s: Optional[int] = None) -> bool:
    """Whether a DSAR export retention window has closed (fail closed)."""
    if expires_at is None:
        return False
    if isinstance(expires_at, bool):
        return True
    if isinstance(expires_at, int):
        exp_s = expires_at
    elif isinstance(expires_at, str) and expires_at.isascii() and expires_at.isdigit():
        exp_s = int(expires_at)
    else:
        return True
    if exp_s < 1:
        return True
    if now_s is None:
        now_s = int(time.time())
    if isinstance(now_s, bool) or not isinstance(now_s, int) or now_s < 1:
        return True
    return is_expired(exp_s * 1000, now_s * 1000)


# GET /users/@me/data-export used to SELECT every dsar_requests row the
# caller had ever created with no LIMIT. The HTTP route supplies capped
# limit/offset; ``limit=None`` keeps the full list read for internal
# callers, exactly as before.
MAX_USER_PAGE_SIZE = 200
MAX_USER_OFFSET = 1_000_000


class DSARManager:
    """
    High-level API for DSAR operations.
    Manages data export requests, approvals, and downloads.
    """

    def __init__(self, db):
        self._db = db
        self._audit_log = None
        self._harvester = None

    def _get_audit_log(self):
        """Lazy load audit log to avoid circular imports."""
        if self._audit_log is None:
            from .audit_log import DSARLog

            self._audit_log = DSARLog()
        return self._audit_log

    def _get_harvester(self):
        """Lazy load harvester to avoid circular imports."""
        if self._harvester is None:
            from .harvester import DSARHarvester

            self._harvester = DSARHarvester(self._db)
        return self._harvester

    def _invalidate_cache(self, pattern: str):
        """Invalidate cache for DSAR requests."""
        try:
            from src.core.database import invalidate_pattern

            invalidate_pattern(pattern)
        except Exception as cache_error:
            logger.debug(f"dsar cache invalidate failed: {cache_error}")

    def request_export(
        self, user_id: int, format: str = "json", categories: Optional[List[str]] = None
    ):
        """
        Create a new DSAR export request.
        """
        # Canonicalise before binding: raw True would insert user 1 on
        # SQLite, and a float/str encoding only matches by affinity.
        subject_id = _canonical_subject_id(user_id)
        if subject_id is None:
            raise ValueError(
                f"DSAR subject id={user_id!r} is not a valid subject identifier"
            )
        user_id = subject_id
        allowed_formats = {"json", "zip"}
        if format not in allowed_formats:
            raise ValueError(
                f"Unsupported export format: {format!r}. "
                f"Allowed formats: {sorted(allowed_formats)}"
            )

        request_id = generate_snowflake_id()
        now = int(time.time())

        metadata = {"categories": categories} if categories else None
        import json as _json

        metadata_json = _json.dumps(metadata) if metadata else None

        self._db.execute(
            """
            INSERT INTO dsar_requests
            (id, user_id, status, requested_at, format, metadata)
            VALUES (?, ?, 'pending', ?, ?, ?)
            """,
            (request_id, user_id, now, format, metadata_json),
        )

        self._invalidate_cache("dsar_request:*")

        policy = auto_approve_after_hours()
        if policy == 0:
            self._db.execute(
                "UPDATE dsar_requests SET status = 'approved' "
                "WHERE id = ? AND status = 'pending'",
                (request_id,),
            )

        audit_log = self._get_audit_log()
        audit_log.log_event(
            user_id,
            "REQUESTED",
            f"user:{user_id}",
            {"request_id": request_id, "format": format},
        )
        if policy == 0:
            audit_log.log_event(
                user_id,
                "AUTO_APPROVED",
                f"user:{user_id}",
                {"request_id": request_id, "policy": "immediate"},
            )

        logger.info(f"DSAR: Created export request {request_id} for user {user_id}")

        return self._get_request_by_id(request_id)

    def approve_request(self, request_id: int, admin_id: int):
        """
        Admin approves a DSAR request.
        """
        # Validate both caller ids before binding (same gate as
        # generate_manual): raw True/1.0 would alias request/admin 1 on
        # SQLite, and an empty/non-canonical admin id must fail closed
        # rather than be stored as the approving caller.
        request_id = validate_export_id(request_id, "request id")
        admin_id = validate_export_id(admin_id, "admin id")
        request = self._db.fetch_one(
            "SELECT * FROM dsar_requests WHERE id = ?", (request_id,)
        )
        if not request:
            raise ValueError(f"DSAR request {request_id} not found")

        if request["status"] not in ("pending",):
            raise ValueError(f"Cannot approve request in status: {request['status']}")

        # SECURITY: the advisory read is not authoritative. A concurrent admin
        # decision or harvester/cancel transition can move the row out of
        # 'pending' before the write lands. Bind the transition to 'pending'
        # and fail closed on a lost race, before any cache/audit side effect:
        # a late approval can never clobber a denial that landed first.
        cursor = self._db.execute(
            """
            UPDATE dsar_requests
            SET status = 'approved', admin_id = ?
            WHERE id = ? AND status = 'pending'
            """,
            (admin_id, request_id),
        )
        if getattr(cursor, "rowcount", 0) == 0:
            raise ValueError(
                f"DSAR request {request_id} changed state concurrently; "
                "refusing to approve"
            )

        self._invalidate_cache("dsar_request:*")

        audit_log = self._get_audit_log()
        audit_log.log_event(
            request["user_id"],
            "APPROVED",
            f"user:{request['user_id']}",
            {"request_id": request_id, "admin_id": admin_id},
        )

        logger.info(f"DSAR: Admin {admin_id} approved request {request_id}")

        return self._get_request_by_id(request_id)

    def deny_request(self, request_id: int, admin_id: int, reason: str):
        """
        Admin denies a DSAR request.
        """
        # Validate both caller ids before binding (see approve_request):
        # raw True/1.0 aliases request/admin 1, empty fails closed.
        request_id = validate_export_id(request_id, "request id")
        admin_id = validate_export_id(admin_id, "admin id")
        request = self._db.fetch_one(
            "SELECT * FROM dsar_requests WHERE id = ?", (request_id,)
        )
        if not request:
            raise ValueError(f"DSAR request {request_id} not found")

        if request["status"] != "pending":
            raise ValueError(f"Cannot deny request in status: {request['status']}")

        # SECURITY: same guarded state machine as approve_request. Refuse to
        # overwrite a newer decision that landed after the advisory read.
        cursor = self._db.execute(
            """
            UPDATE dsar_requests
            SET status = 'denied', admin_id = ?, denial_reason = ?
            WHERE id = ? AND status = 'pending'
            """,
            (admin_id, reason, request_id),
        )
        if getattr(cursor, "rowcount", 0) == 0:
            raise ValueError(
                f"DSAR request {request_id} changed state concurrently; "
                "refusing to deny"
            )

        self._invalidate_cache("dsar_request:*")

        audit_log = self._get_audit_log()
        audit_log.log_event(
            request["user_id"],
            "DENIED",
            f"user:{request['user_id']}",
            {"request_id": request_id, "admin_id": admin_id, "reason": reason},
        )

        # ``reason`` is admin-supplied free text that can carry personal
        # details (names, case notes, contact info). The shared log sanitizer
        # masks emails, credentials and query secrets but not arbitrary prose,
        # so keep the value out of the application log. IDs and the reason
        # length retain the operational signal without the PII.
        logger.info(
            "DSAR: Admin %s denied request %s (reason_len=%d)",
            admin_id,
            request_id,
            len(reason or ""),
        )

        return self._get_request_by_id(request_id)

    def cancel_request(self, request_id: int, user_id: int):
        """
        User cancels their own DSAR request.
        """
        # Validate the request id before binding: raw True/1.0 would
        # alias request 1 even though the caller-subject check below is
        # canonical. Int-like string ids bind as canonical int.
        request_id = validate_export_id(request_id, "request id")
        request = self._db.fetch_one(
            "SELECT * FROM dsar_requests WHERE id = ?", (request_id,)
        )
        if not request:
            raise ValueError(f"DSAR request {request_id} not found")

        # SECURITY: a coercible-but-non-int owner id (7.0 / True) compares
        # equal to a stranger's genuine int id and used to grant the cancel.
        # Only a genuine int from the authoritative row may attest ownership.
        if not _is_genuine_request_owner(request["user_id"], user_id):
            raise PermissionError("Cannot cancel another user's request")
        # Rebind the canonical caller int so audit/return paths below
        # never carry a raw float/str encoding of the subject. The ownership
        # check above passed through the same canonicalisation, so this is set.
        canonical_user_id = _canonical_subject_id(user_id)
        if canonical_user_id is None:
            raise PermissionError("Cannot cancel another user's request")
        user_id = canonical_user_id

        if request["status"] in ("ready", "downloaded", "expired", "failed"):
            raise ValueError(f"Cannot cancel request in status: {request['status']}")

        # SECURITY: if the request had already completed and a
        # generated export file exists, cancel MUST scrub the file
        # from storage. Previously the row was merely marked
        # ``cancelled`` while the export stayed on disk forever —
        # users have a GDPR right to deletion and an undeleted file
        # is an active compliance breach.
        #
        # ``storage_path`` is untrusted (table shared with other workers) and
        # the scrub's legacy absolute-path fallback removes the stored path
        # verbatim. Apply the same confinement + request-id binding the
        # download and expiry paths apply BEFORE deleting anything: a cancel
        # must never become an arbitrary host-file delete or remove another
        # subject's export.
        if self._download_export_path_is_safe(request):
            self._scrub_export_files(request)
        else:
            logger.warning(
                f"DSAR: refusing to scrub export for cancelled request "
                f"{request_id}: storage_path escapes the export root or is "
                f"not bound to this request id"
            )

        self._db.execute(
            "UPDATE dsar_requests SET status = 'cancelled' WHERE id = ?",
            (request_id,),
        )

        self._invalidate_cache("dsar_request:*")

        audit_log = self._get_audit_log()
        audit_log.log_event(
            user_id,
            "CANCELLED",
            f"user:{user_id}",
            {"request_id": request_id},
        )

        logger.info(f"DSAR: User {user_id} cancelled request {request_id}")

        return self._get_request_by_id(request_id)

    def get_user_requests(
        self, user_id: int, *, limit: Optional[int] = None, offset: int = 0
    ) -> List[Dict[str, Any]]:
        """List a bounded page of DSAR requests for a user.

        ``limit=None`` preserves the historical unbounded read for
        internal callers.
        """
        # Canonicalise before binding: raw True aliases user 1 on SQLite.
        subject_id = _canonical_subject_id(user_id)
        if subject_id is None:
            return []
        user_id = subject_id
        # Validate before any DB read. SQLite reads a negative LIMIT as
        # *unlimited*, so route through bounded_int instead of trusting
        # raw values. ``None`` keeps the internal unbounded read.
        if limit is not None:
            safe_limit = bounded_int(
                limit,
                "limit",
                minimum=1,
                maximum=MAX_USER_PAGE_SIZE,
                default=MAX_USER_PAGE_SIZE,
            )
        else:
            safe_limit = None
        safe_offset = bounded_int(
            offset,
            "offset",
            minimum=0,
            maximum=MAX_USER_OFFSET,
            default=0,
        )

        query = (
            "SELECT * FROM dsar_requests WHERE user_id = ? ORDER BY requested_at DESC"
        )
        params: tuple = (user_id,)
        if safe_limit is not None:
            query += " LIMIT ? OFFSET ?"
            params += (safe_limit, safe_offset)
        requests = self._db.fetch_all(query, params)
        return [dict(r) for r in requests]

    def get_request_status(
        self, request_id: int, user_id: int
    ) -> Optional[Dict[str, Any]]:
        """Get a specific DSAR request status (user can only see their own)."""
        # Canonicalise before binding: raw True aliases user 1 on SQLite.
        subject_id = _canonical_subject_id(user_id)
        if subject_id is None:
            return None
        user_id = subject_id
        # Same gate for the request id: raw True/1.0 aliases request 1.
        try:
            request_id = validate_export_id(request_id, "request id")
        except InvalidExportInput:
            return None
        request = self._db.fetch_one(
            "SELECT * FROM dsar_requests WHERE id = ? AND user_id = ?",
            (request_id, user_id),
        )
        return dict(request) if request else None

    def _download_export_path_is_safe(self, request: Dict[str, Any]) -> bool:
        """Confine a stored export path before the download route opens it.

        ``dsar_requests.storage_path`` comes from a table shared with other
        workers, so it is untrusted input. The expiry and erasure cleanup
        paths already confine and id-bind the same value before deleting it;
        the download getter feeds it to the storage backend's
        ``retrieve_stream`` (which opens the file). Apply the identical
        realpath + relative_to and id-binding rule on read: a tampered row, a
        planted symlink or a ``..`` traversal must never turn a download into
        a read of an arbitrary host file or of another subject's export.
        """
        storage_path = request.get("storage_path")
        if not storage_path:
            return False
        storage_path = str(storage_path)
        try:
            export_root = resolved_local_export_path()
            # realpath/resolve comparison rejects ".." traversal, symlink
            # escapes and absolute paths pointing outside the export store.
            resolved = safe_join(str(export_root), storage_path)
        except (OSError, ValueError, RuntimeError, HardeningViolation):
            return False

        # Namespace confinement: every export is written under the
        # ``dsar/`` layout (``ExportFormatGenerator._build_storage_path``),
        # but the resolved path is then handed to the configured backend,
        # whose namespace is not the local root (the database backend
        # shares ``media_blobs.path`` with media uploads). An in-root path
        # outside ``dsar/`` -- a media key, a bare in-root name, or a
        # ``dsar/../`` traversal resolving beside it -- names some other
        # object type, so refuse it on read.
        try:
            rel = Path(resolved).relative_to(export_root).as_posix()
        except ValueError:
            return False
        if rel.split("/", 1)[0] != "dsar":
            return False

        # Mirror the cleanup rule: an object named dsar_<id>.<ext> must belong
        # to this row's own request, never a guessed subject's export.
        # Bind BOTH the stored name and the resolved name: ``safe_join``
        # resolves symlinks, so an innocuous (or own-id) link name pointing
        # at another subject's in-root export otherwise passes containment
        # and the stored-name check while naming the victim's object.
        for candidate_name in (Path(storage_path).name, Path(resolved).name):
            match = re.fullmatch(r"dsar_(\d+)\.(?:json|zip)", candidate_name)
            if match:
                try:
                    if int(match.group(1)) != validate_export_id(request.get("id")):
                        return False
                except (InvalidExportInput, ValueError, TypeError):
                    return False
        return True

    def get_export_file(
        self, request_id: int, user_id: int
    ) -> Optional[Dict[str, Any]]:
        """
        Get storage path, backend, and checksum for download.
        User can only access their own requests.
        """
        # Canonicalise before binding: raw True aliases user 1 on SQLite.
        subject_id = _canonical_subject_id(user_id)
        if subject_id is None:
            return None
        user_id = subject_id
        try:
            request_id = validate_export_id(request_id, "request id")
        except InvalidExportInput:
            return None
        request = self._db.fetch_one(
            "SELECT * FROM dsar_requests WHERE id = ? AND user_id = ?",
            (request_id, user_id),
        )
        if not request:
            return None

        if request["status"] not in ("ready", "downloaded"):
            return None

        now = int(time.time())
        if export_expired(request.get("expires_at"), now):
            # SECURITY: the previous implementation merely flipped
            # the row to ``expired`` but did not delete the file.
            # Expired DSAR exports accumulate forever on disk and
            # are a compliance time-bomb. We must scrub the file
            # atomically with the status flip.
            #
            # ``storage_path`` is untrusted (shared table) and the scrub's
            # legacy absolute-path fallback removes the stored path
            # verbatim, so apply the same confinement + id-binding rule the
            # download itself uses BEFORE deleting anything: an expired row
            # must never turn a download request into deletion of an
            # arbitrary host file or of another subject's export.
            if self._download_export_path_is_safe(request):
                self._scrub_export_files(request)
            else:
                logger.warning(
                    f"DSAR: refusing to scrub expired export for request "
                    f"{request_id}: storage_path escapes the export root or "
                    f"is not bound to this request id"
                )
            self._db.execute(
                "UPDATE dsar_requests SET status = 'expired' WHERE id = ?",
                (request_id,),
            )
            return None

        # Deliberately do NOT flip the status to 'downloaded' here. The
        # status is advanced only after the bytes have actually been
        # streamed to the client (see the API route), so a failed or
        # partial download leaves the export 'ready' and re-downloadable
        # instead of becoming a permanently unrecoverable 400.
        if not request.get("storage_path"):
            return None
        # Confine the untrusted stored path on read with the same realpath +
        # relative_to and id-binding rule the cleanup sweep applies before
        # deleting it (DSARHarvester._expired_export_path_is_safe).
        if not self._download_export_path_is_safe(request):
            return None
        backend = request.get("storage_backend", "local")
        # Local-path existence can only be checked for the local
        # backend; database/S3 backends store objects keyed by a
        # relative path that will never exist on this filesystem
        # (checking it broke downloads for DB-blob deployments).
        #
        # The stored path is normally backend-relative
        # (``dsar/2026/11/...``), so probe it under the configured export
        # root exactly as ``_download_export_path_is_safe`` resolved it —
        # a bare exists resolves against the process CWD, reporting live
        # in-store exports missing and crediting stray CWD namesakes.
        if backend == "local":
            try:
                export_root = resolved_local_export_path()
                resolved_path = safe_join(
                    str(export_root), str(request["storage_path"])
                )
            except (OSError, ValueError, RuntimeError, HardeningViolation):
                return None
            if not os.path.exists(resolved_path):
                # The file is gone (e.g. cleaned up) even though the row
                # still says it is available; report unavailable so the
                # client can request a fresh export. Never raise here.
                return None

        self._invalidate_cache("dsar_request:*")

        return {
            "storage_backend": request.get("storage_backend", "local"),
            "storage_path": request.get("storage_path"),
            "checksum": request["checksum"],
            "file_size": request["file_size_bytes"],
            "format": request["format"],
            "status": request["status"],
        }

    def mark_export_downloaded(self, request_id: int, user_id: int) -> None:
        """Mark an export as downloaded after the bytes have been streamed.

        Called by the API route after a successful download so the
        one-shot semantics hold without ever blocking a failed download.
        Idempotent: only flips a 'ready' row, leaving 'downloaded' rows
        untouched.
        """
        # Canonicalise before binding: raw True aliases user 1 on SQLite.
        subject_id = _canonical_subject_id(user_id)
        if subject_id is None:
            return
        user_id = subject_id
        try:
            request_id = validate_export_id(request_id, "request id")
        except InvalidExportInput:
            return
        self._db.execute(
            "UPDATE dsar_requests SET status = 'downloaded' WHERE id = ? "
            "AND user_id = ? AND status = 'ready'",
            (request_id, user_id),
        )
        self._invalidate_cache("dsar_request:*")

        audit_log = self._get_audit_log()
        audit_log.log_event(
            user_id,
            "DOWNLOADED",
            f"user:{user_id}",
            {"request_id": request_id},
        )

    def get_admin_requests(
        self, status: Optional[str] = None, limit: int = 50, offset: int = 0
    ) -> List[Dict[str, Any]]:
        """Admin lists all DSAR requests with optional status filter.

        ``limit``/``offset`` are clamped before they reach SQL. SQLite reads
        ``LIMIT -1`` as *unlimited*, so an unclamped negative limit dumped
        every DSAR row (full export history for every user) regardless of the
        requested page; a negative offset was likewise passed through
        verbatim.
        """
        limit = max(0, min(int(limit), MAX_ADMIN_PAGE_SIZE))
        offset = max(0, int(offset))
        if status:
            requests = self._db.fetch_all(
                """
                SELECT * FROM dsar_requests
                WHERE status = ?
                ORDER BY requested_at DESC
                LIMIT ? OFFSET ?
                """,
                (status, limit, offset),
            )
        else:
            requests = self._db.fetch_all(
                """
                SELECT * FROM dsar_requests
                ORDER BY requested_at DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
        return [dict(r) for r in requests]

    def generate_manual(self, request_id: int, admin_id: int):
        """
        Admin manually triggers generation for a request.
        """
        # IDOR defence: validate the client supplied id and bind the fetched
        # row to it. A repository/DB helper that returns a different record
        # must never satisfy a requested export id. The route has already
        # authorised the calling admin for the ``data_export.process`` scope;
        # core callers get the same id validation and row binding.
        req_id = validate_export_id(request_id, "request id")
        acting_admin = validate_export_id(admin_id, "admin id")
        # Bind the validated int below, never the raw caller encoding:
        # a string request id must not reach the UPDATEs/builders raw.
        request_id = req_id
        request = self._db.fetch_one(
            "SELECT * FROM dsar_requests WHERE id = ?", (req_id,)
        )
        if (
            not request
            or validate_export_id(request.get("id"), "stored request id") != req_id
        ):
            raise ValueError(f"DSAR request {req_id} not found")

        if request["status"] not in ("pending", "approved"):
            raise ValueError(
                f"Cannot generate for request in status: {request['status']}"
            )

        # SECURITY: the approved dsar_requests row is a capability granted
        # for this user. Manual generation runs outside HTTP auth, so re-check
        # the approval target's live account state at consumption time and
        # fail closed if the subject was locked, frozen, deleted or unreadable.
        assert_export_subject_active(self._db, request["user_id"])

        # SECURITY (M3): transitions are guarded so a concurrent cancel
        # cannot be overwritten. If the row is no longer pending/approved
        # the request was cancelled or denied - refuse to resurrect it.
        cursor = self._db.execute(
            "UPDATE dsar_requests SET status = 'approved', admin_id = ? "
            "WHERE id = ? AND status IN ('pending', 'approved')",
            (acting_admin, request_id),
        )
        if getattr(cursor, "rowcount", 0) == 0:
            raise ValueError(
                f"Request {request_id} changed state concurrently; refusing to generate"
            )

        from .collector import DataCollector
        from .export_formats import ExportFormatGenerator

        # Bind the canonical subject int downstream (assert above has
        # already rejected a subject with no canonical identity).
        user_id = _canonical_subject_id(request["user_id"])
        if user_id is None:
            raise ValueError(f"DSAR request {request_id} has no canonical subject id")
        export_format = request.get("format", "json")

        # The claim carries a lease token (same columns as the expiry sweep):
        # the harvester reclaims a dead worker's row after a bounded lease,
        # and the completion writes below only resolve THIS claim.
        claim_now = int(time.time())
        claim_token = f"{claim_now}-{uuid.uuid4().hex}"
        cursor = self._db.execute(
            "UPDATE dsar_requests SET status = 'generating', claimed_at = ?, "
            "claim_token = ? WHERE id = ? AND status = 'approved'",
            (claim_now, claim_token, request_id),
        )
        if getattr(cursor, "rowcount", 0) == 0:
            raise ValueError(
                f"Request {request_id} was cancelled before generation started"
            )

        try:
            # Resolve the DSAR config once for this generation and reuse the
            # snapshot for quotas, privacy scrubbing and retention. Previously
            # each of those re-read and re-merged the whole config tree on the
            # (already expensive) generate hot path.
            effective_config = get_dsar_config()
            collector = DataCollector(self._db, config=effective_config)

            # Small exports keep the legacy whole-payload pipeline (identical
            # output, one envelope serialization). Large ones stream category
            # by category into the artifact writer so peak memory is one
            # category - never the subject's full row count, which the
            # SQL-level collector cap already bounds per query.
            data: Dict[str, Any] = {}
            stream_entries = None
            if hasattr(collector, "iter_raw_categories"):
                from .collector import buffer_small_export

                raw_entries = collector.iter_raw_categories(user_id)
                buffered, exhausted = buffer_small_export(raw_entries)
                if exhausted:
                    data = collector.finalize_export(buffered)
                else:
                    import itertools

                    stream_entries = collector.iter_finalized_categories(
                        itertools.chain(buffered.items(), raw_entries), user_id
                    )
            else:
                data = collector.collect_all(user_id)

            if stream_entries is None:
                # Bound generation and fail closed: an incomplete or oversized
                # collection must leave this request 'failed', never 'ready'.
                # The hard row cap runs before any (pretty) serialization so a
                # runaway collector query cannot pull an effectively unbounded
                # payload into the artifact writer; truncating marks the export
                # incomplete, which the gate below refuses to write.
                bound_export_data(data)
                # Derive the exact artifact bytes once: the quota size gate and
                # the writer share the JSON envelope bytes or the ZIP member
                # bytes. The old ZIP path pretty-printed the payload twice.
                generated_at = int(time.time())
                # Bound before the format branch so both the quota gate and the
                # writer below read an initialised value.
                zip_parts: Optional[Tuple[bytes, Dict[str, bytes]]] = None
                envelope_bytes: Optional[bytes] = None
                if export_format == "zip":
                    # ZIP members serve both the quota size gate and the writer.
                    # The JSON envelope probe would pretty-print every collected
                    # category a second time purely to recover a length.
                    zip_parts = build_zip_export_parts(
                        data, request_id, user_id, generated_at
                    )
                    assert_export_ready(
                        data,
                        export_quotas(effective_config),
                        serialized_size=zip_serialized_size(zip_parts),
                    )
                else:
                    envelope_bytes = build_json_envelope_bytes(
                        data, request_id, user_id, generated_at
                    )
                    assert_export_ready(
                        data,
                        export_quotas(effective_config),
                        envelope_bytes=envelope_bytes,
                    )

                generator = ExportFormatGenerator(db=self._db)
                # Scope the artifact to THIS claim: a sibling that re-claims
                # the row after our lease lapses must never share our object
                # path (and our lost-claim cleanup must never delete it).
                generator._dsar_claim_tag = claim_token

                if export_format == "zip":
                    storage_path, checksum, file_size = generator.generate_zip(
                        data, request_id, user_id, parts=zip_parts
                    )
                else:
                    # Hand the writer the bytes serialized for the quota gate.
                    generator._dsar_envelope_bytes = envelope_bytes
                    storage_path, checksum, file_size = generator.generate_json(
                        data, request_id, user_id
                    )
            else:
                generator = ExportFormatGenerator(db=self._db)
                generator._dsar_claim_tag = claim_token
                quotas = export_quotas(effective_config)
                if export_format == "zip":
                    storage_path, checksum, file_size = generator.generate_zip_stream(
                        stream_entries,
                        request_id,
                        user_id,
                        quotas,
                        manifest_names=collector.export_category_names(),
                    )
                else:
                    storage_path, checksum, file_size = generator.generate_json_stream(
                        stream_entries, request_id, user_id, quotas
                    )

            retention_days = effective_config.get("harvester", {}).get(
                "retention_days", 7
            )
            expires_at = int(time.time()) + (retention_days * 86400)

            # SECURITY (M3): conditional completion update. If the user
            # cancelled while generation ran -- or this worker's lease
            # lapsed and a sibling re-claimed the row -- rowcount is 0;
            # delete the artifact instead of resurrecting a revoked export.
            cursor = self._db.execute(
                """
                UPDATE dsar_requests
                SET status = 'ready',
                    completed_at = ?,
                    expires_at = ?,
                    storage_backend = ?,
                    storage_path = ?,
                    checksum = ?,
                    file_size_bytes = ?
                WHERE id = ? AND status = 'generating'
                  AND claim_token = ?
                """,
                (
                    int(time.time()),
                    expires_at,
                    generator.backend_name,
                    storage_path,
                    checksum,
                    file_size,
                    request_id,
                    claim_token,
                ),
            )
            if getattr(cursor, "rowcount", 0) == 0:
                logger.warning(
                    f"DSAR: request {request_id} cancelled or re-claimed during "
                    f"manual generation; deleting generated artifact"
                )
                generator.delete(storage_path)
                audit_log = self._get_audit_log()
                audit_log.log_deletion_event(
                    user_id,
                    request_id,
                    generator.backend_name,
                    storage_path,
                    True,
                )
                raise ValueError(
                    f"Request {request_id} was cancelled during generation"
                )

            audit_log = self._get_audit_log()
            audit_log.log_event(
                user_id,
                "READY",
                f"user:{user_id}",
                {
                    "request_id": request_id,
                    "admin_id": acting_admin,
                    "file_size": file_size,
                },
            )
            audit_log.log_export_event(
                user_id,
                request_id,
                checksum,
                file_size,
                generator.backend_name,
                storage_path,
            )

            logger.info(
                f"DSAR: Admin {acting_admin} manually generated request {request_id}"
            )

            return self._get_request_by_id(request_id)

        except Exception as e:
            self._db.execute(
                """
                UPDATE dsar_requests
                SET status = 'failed', error_message = ?
                WHERE id = ? AND status = 'generating'
                  AND claim_token = ?
                """,
                (str(e), request_id, claim_token),
            )
            # SECURITY: a failed manual generation materialised no artifact,
            # but it is still a privileged action over a user's personal data
            # and must leave an audit trail just like approval and a successful
            # generation do. Mirror the harvester's FAILED event so a failure
            # can never pass unrecorded while only the DB row holds the error.
            # ``user_id`` comes from the fetched request row and ``acting_admin``
            # from the validated, route-authenticated admin id: both are
            # server-authoritative, never client-supplied. A broken audit sink
            # must not mask the original generation failure.
            try:
                audit_log = self._get_audit_log()
                audit_log.log_event(
                    user_id,
                    "FAILED",
                    f"user:{user_id}",
                    {
                        "request_id": request_id,
                        "admin_id": acting_admin,
                        "error": str(e),
                    },
                )
            except Exception as audit_error:
                logger.error(
                    f"DSAR: failed to audit generation failure for "
                    f"request {request_id}: {audit_error}"
                )
            raise

    def _get_request_by_id(self, request_id: int) -> Optional[Dict[str, Any]]:
        """Get a request by ID."""
        try:
            request_id = validate_export_id(request_id, "request id")
        except InvalidExportInput:
            return None
        request = self._db.fetch_one(
            "SELECT * FROM dsar_requests WHERE id = ?", (request_id,)
        )
        return dict(request) if request else None

    def _scrub_export_files(self, request: Dict[str, Any]) -> bool:
        """Securely delete any generated export files for a request.

        Called from cancel, expiry, and any other path that
        transitions a request to a state where its export must no
        longer exist on disk. We delete through the storage backend
        that wrote the export (local, S3/RustFS, or database) and log
        the outcome.

        Deletion MUST go through the backend rather than straight at
        the object it stored: ``dsar_requests.storage_path`` is the
        backend-relative path, and S3/RustFS prepend their configured
        ``path_prefix`` (the local backend its base directory) when
        they write the object. Deleting the bare ``storage_path`` off
        the S3 client missed the real key and left the export - full
        PII - sitting in the bucket past its retention window.

        Returns True when the export is confirmed gone (or there was
        nothing to delete). Callers that must account for leftovers - the
        account erasure path records unswept paths for an operator - use
        the False return; the retention paths ignore it.
        """
        storage_backend = request.get("storage_backend")
        storage_path = request.get("storage_path")
        if not storage_path:
            return True

        removed = False

        # Backend-aware delete: ``ExportFormatGenerator`` builds the
        # same backend (and therefore the same key layout) used to
        # write the export. It reports failure instead of raising, but
        # a construction failure (bad S3 credentials, boto3 missing)
        # is still possible, so keep the local fallback below
        # reachable regardless.
        #
        # Gate the backend delete with the download confinement rule at
        # this choke point: the local fallback below is root-confined,
        # but a backend delete is not -- for the database backend the
        # path keys the shared ``media_blobs`` namespace, so a tampered
        # row naming a media object (which passes the reaper's
        # ``dsar_<id>`` binding and the local-root lexical check) would
        # delete that object. Only a ``dsar/``-namespace, id-bound path
        # may be deleted through the backend; anything else is refused
        # here and left ``removed`` False for an operator sweep (the
        # confined local fallback below still handles legacy absolute
        # in-root artifacts).
        if self._download_export_path_is_safe(request):
            try:
                # Build the storage-backend generator once per manager and reuse it
                # across a batch of scrubs. Each construction re-reads the DSAR/media
                # config and builds a storage backend (for S3 that also creates a
                # boto3 client and issues a HeadBucket call), so a batch caller such
                # as the expiry sweep -- which uses ONE DSARManager for all expired
                # rows -- previously paid that cost once per row. Deletion is keyed
                # by the path argument and the backend config is identical for every
                # row, so sharing one generator is safe.
                generator = getattr(self, "_scrub_generator", None)
                if generator is None:
                    from .export_formats import ExportFormatGenerator

                    generator = ExportFormatGenerator(db=self._db)
                    self._scrub_generator = generator
                if generator.delete(str(storage_path)):
                    removed = True
                    logger.info(
                        f"DSAR: scrubbed export object for request "
                        f"{request.get('id')} ({storage_backend}) at {storage_path}"
                    )
                else:
                    logger.warning(
                        f"DSAR: export object for request {request.get('id')} "
                        f"({storage_backend}) at {storage_path} was not deleted; "
                        "it may still exist in the storage backend"
                    )
            except Exception as e:
                logger.warning(
                    f"DSAR: failed to scrub export object for request "
                    f"{request.get('id')}: {e}"
                )
        else:
            logger.warning(
                f"DSAR: refusing backend scrub for request "
                f"{request.get('id')}: storage_path {storage_path!r} is "
                f"outside the dsar export namespace or not bound to "
                f"this request id"
            )

        # Local fallback for rows holding an absolute filesystem path
        # (legacy rows written before export paths were backend-relative).
        # The backend-relative delete above never matches those.
        #
        # ``storage_path`` is untrusted (shared table) and this is the single
        # choke point every scrub caller funnels through -- including the
        # account-erasure reaper, whose only pre-check binds the object name
        # to the request id and therefore passes any non-``dsar_<id>`` name.
        # Confine the fallback to the configured export root (realpath via
        # ``safe_join``, so ``..`` and symlink escapes fail closed) exactly
        # like the download/cancel/expiry callers confine before scrubbing:
        # a tampered row must never turn a scrub into deletion of an
        # arbitrary host file. A refused path leaves ``removed`` False so
        # callers that account for leftovers report it for an operator sweep.
        try:
            path = str(storage_path)
            if os.path.isabs(path) and os.path.exists(path):
                export_root = resolved_local_export_path()
                try:
                    confined_path = safe_join(str(export_root), path)
                except (HardeningViolation, OSError, ValueError):
                    logger.warning(
                        f"DSAR: refusing to scrub export for request "
                        f"{request.get('id')}: storage_path {path!r} escapes "
                        f"the export root"
                    )
                else:
                    # ``safe_join`` returns the realpath, so removing it
                    # deletes the symlink *target*, not the link. An
                    # in-root link (innocuous or own-id name) pointing at
                    # another subject's ``dsar_<id>`` export is still
                    # inside the root and passes containment + the
                    # stored-name binding, yet would delete the victim.
                    # Refuse symlinked final components (legit exports are
                    # regular files; LocalStorage rejects symlinks on
                    # write) and bind the resolved object name to this
                    # request, covering interior directory links.
                    resolved_match = re.fullmatch(
                        r"dsar_(\d+)\.(?:json|zip)", Path(confined_path).name
                    )
                    resolved_bound_elsewhere = False
                    if resolved_match:
                        try:
                            resolved_bound_elsewhere = int(
                                resolved_match.group(1)
                            ) != validate_export_id(request.get("id"))
                        except (InvalidExportInput, ValueError, TypeError):
                            resolved_bound_elsewhere = True
                    if os.path.islink(path) or resolved_bound_elsewhere:
                        logger.warning(
                            f"DSAR: refusing to scrub export for request "
                            f"{request.get('id')}: storage_path {path!r} is a "
                            f"symlink or resolves to another request's export"
                        )
                    else:
                        os.remove(confined_path)
                        removed = True
                        logger.info(
                            f"DSAR: scrubbed export file (local fallback) "
                            f"for request {request.get('id')} at {storage_path}"
                        )
        except Exception as e:
            logger.warning(
                f"DSAR: local fallback delete failed for "
                f"request {request.get('id')} at {storage_path}: {e}"
            )

        # Every deletion must be audited with a self-verifying integrity
        # hash, including failed attempts (``deleted`` records the outcome).
        # An audit-write failure must never stop the actual scrub.
        try:
            self._get_audit_log().log_deletion_event(
                _canonical_subject_id(request.get("user_id")) or 0,
                _canonical_subject_id(request.get("id")) or 0,
                str(storage_backend or "local"),
                str(storage_path),
                removed,
            )
        except Exception as audit_error:
            logger.error(
                f"DSAR: failed to audit deletion of export for request "
                f"{request.get('id')}: {audit_error}"
            )

        return removed
