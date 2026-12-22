"""
Transcript export service - Chat transcript export functionality.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import json
import csv
import html
import io
import os
import secrets
import tempfile
import threading
import time

from pathlib import Path
import re

import utils.logger as logger
import utils.config as config
from ..repositories.message import MessageRepository
from ..repositories.participant import ParticipantRepository
from .base import BaseService
from src.core.base import SnowflakeID
from src.core.security.hardening import reject_control_characters

# Server-generated export IDs are always ``export_`` + base64url entropy.
# The getters reject anything else so a crafted ``export_id`` can never
# drive path construction (traversal) or probe bookkeeping.
# ``\Z`` (not ``$``) pins the end of the string: Python's ``$`` also matches
# just before a trailing newline, which let a crafted id such as
# ``export_<entropy>\n`` pass the old ``re.match`` check even though it is
# not a shape this service ever emits. The caller additionally uses
# ``fullmatch`` so the value is consumed in full even if the pattern changes.
_EXPORT_ID_RE = re.compile(r"^export_[A-Za-z0-9_-]{16,}\Z")

# The only formats the generators emit. An unrecognised value falls back to
# JSON for the *content*, so the same normalised value MUST drive the output
# filename too: otherwise a caller that bypasses the route's allowlist can put
# traversal/path text in ``export_format`` and have the JSON artifact written
# outside the private session directory (the fallback only sanitised content,
# not the path built from the raw string).
_EXPORT_FORMATS = frozenset({"json", "csv", "txt", "html"})

# Message content is untrusted free text: any user can author a message whose
# text begins with a spreadsheet formula trigger. A CSV transcript opened in
# Excel/Sheets evaluates a cell starting with one of these characters
# (``=HYPERLINK(...)``, ``=cmd|...``, ``@SUM(...)``), so every data cell must be
# rendered as a literal string before it reaches the CSV writer. Leading
# whitespace/control characters are unsafe too because spreadsheets strip
# them before evaluating the remainder.
_CSV_FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")

# Transcripts are generated into the private artifact file in bounded chunks
# instead of one fully materialised string: a 10k-message export (the default
# ``transcript_export.max_messages_per_export``) with large messages used to
# hold the message rows, the rendered document and its CSV/JSON buffer all at
# once -- several times the artifact size per concurrent export. 64 KiB keeps
# the extra working set flat regardless of transcript size.
_EXPORT_CHUNK_CHARS = 64 * 1024


def _csv_cell(value: Any) -> str:
    """Render a value as a literal CSV cell, never as a spreadsheet formula."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return text
    probe = text.lstrip(" \t\r\n")
    if text[0] in _CSV_FORMULA_LEADS or (probe and probe[0] in _CSV_FORMULA_LEADS):
        return "'" + text
    return text


def _resolve_date_zone(tz_name: Optional[str]):
    """Resolve an IANA timezone name for export date bounds.

    Falls back to UTC when the name is absent or not recognised, so an
    unusable timezone can never silently reintroduce server-local
    interpretation of the date bounds.
    """
    if not tz_name or tz_name.upper() == "UTC":
        return timezone.utc
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(tz_name)
    except Exception:
        logger.warning(f"Transcript export: unknown timezone '{tz_name}'; using UTC")
        return timezone.utc


def _parse_iso_date_bound(value: str, tz_name: Optional[str]) -> int:
    """Parse an ISO-8601 date/datetime into epoch milliseconds.

    A value carrying no explicit UTC offset is interpreted in ``tz_name``
    (default UTC), matching the request's documented "timezone for dates"
    contract and the UTC-millis storage of ``created_at``. The previous
    implementation called ``.timestamp()`` on the naive value, which the
    platform resolves in the SERVER's local zone -- so the same request
    filtered differently depending on the host's TZ.

    Raises ``ValueError`` for an unparseable value.
    """
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_resolve_date_zone(tz_name))
    return int(parsed.timestamp() * 1000)


class TranscriptExportService(BaseService):
    """Service for chat transcript export."""

    # Process-local cache of exports. Records are ALSO persisted as JSON
    # metadata files inside the (0700) storage directory, so status and
    # download requests served by a DIFFERENT worker process still find
    # the export instead of 404-ing (multi-worker amnesia).
    _exports: Dict[str, Dict[str, Any]] = {}
    # RLock: ID allocation re-checks membership while the caller already
    # holds the lock so generation + rate-check + placeholder reservation
    # commit atomically in one critical section (no TOCTOU).
    _lock = threading.RLock()
    _hydrated = False

    @staticmethod
    def _storage_parent() -> Path:
        """Base directory for transcript export artifacts.

        A relative ``transcript_export.storage_dir`` is anchored to the
        platform data base -- never the process CWD -- mirroring how
        ``LocalStorage`` anchors a relative DSAR ``local_path`` and the
        DSAR ``resolved_local_export_path()`` probes. A bare
        ``Path(configured)`` left generation (``mkdtemp`` under the
        relative parent, persisted in the record's ``file_path``) and the
        download/cleanup confinement roots CWD-relative, so a worker
        launched from -- or chdir'd to -- another directory wrote,
        confined against, and swept a different tree than the worker
        that produced the export. ``~`` is expanded and the result
        resolved so confinement compares canonical paths.
        """
        configured = (config.get("transcript_export", {}) or {}).get("storage_dir")
        if configured:
            expanded = Path(str(configured)).expanduser()
            if not expanded.is_absolute():
                from src.runtime_paths import data_base_dir

                expanded = data_base_dir() / expanded
            return expanded.resolve()
        return Path.home() / ".plexichat" / "data" / "transcript_exports"

    @classmethod
    def _records_dir(cls) -> Path:
        return cls._storage_parent() / "records"

    @classmethod
    def _new_export_id(cls) -> str:
        """Generate a collision-free unpredictable export id (256-bit).

        The membership re-check runs under the lock; callers that already
        hold ``_lock`` (request_export's atomic reserve) stay correct
        because the lock is re-entrant, and the placeholder insert below
        lands before the outer critical section is released.
        """
        for _ in range(10):
            candidate = f"export_{secrets.token_urlsafe(32)}"
            with cls._lock:
                if candidate not in cls._exports:
                    return candidate
        # 10 consecutive 256-bit collisions is effectively impossible;
        # fail closed rather than falling back to anything predictable.
        raise RuntimeError("export id allocation failed: repeated collision")

    @staticmethod
    def _is_valid_export_id(export_id: Any) -> bool:
        """True only for server-shaped export IDs (traversal-safe)."""
        if not isinstance(export_id, str):
            return False
        # Reject control characters explicitly before matching. The strict
        # base64url class already excludes them, but spelling the rule out
        # keeps the gate correct if the pattern is ever widened, and closes
        # the trailing-newline bypass that ``$`` + ``match`` allowed.
        try:
            reject_control_characters(export_id, field="export_id")
        except ValueError:
            return False
        return bool(_EXPORT_ID_RE.fullmatch(export_id))

    @staticmethod
    def _artifact_name_is_bound_to_export(artifact: Path, export_id: str) -> bool:
        """True only for this service's own artifact shape for ``export_id``.

        ``request_export`` always writes ``<export_id>.<fmt>`` (allowlisted
        format) into a private session directory, and export ids carry no
        dot, so the resolved artifact's stem must be exactly this export's
        id. Binding the *resolved* name -- not just confining it to the
        store -- is what stops a tampered record (records hydrate from
        JSON shared with other workers) or an in-store symlink alias from
        serving or deleting another subject's transcript export.
        """
        return artifact.stem == export_id and artifact.suffix[1:] in _EXPORT_FORMATS

    @staticmethod
    def _ensure_private_dir(path: Path) -> None:
        """Create a directory with 0700 perms (chmod fixes pre-existing)."""
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass

    @staticmethod
    def _write_private_file(path: str, content: Any) -> None:
        """Write a file atomically with 0600 perms (no world-readable window).

        ``open()`` + ``chmod`` leaves the bytes world-readable under a
        permissive umask until the chmod lands; ``os.open`` with an explicit
        mode applies the restriction at creation time instead.
        O_EXCL fails closed on collision; O_NOFOLLOW refuses to follow a
        pre-planted symlink at the target path.
        """
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            if isinstance(content, str):
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(content)
                fd = -1
            else:
                with os.fdopen(fd, "wb") as f:
                    f.write(content)
                fd = -1
        finally:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    @staticmethod
    def _write_private_stream(path: str, chunks: Any) -> int:
        """Write an iterable of text chunks with the same 0600 guarantees.

        Same creation contract as ``_write_private_file`` (O_EXCL refuses a
        collision, O_NOFOLLOW refuses a pre-planted symlink, mode 0600 applies
        at creation), but each chunk is written and released before the next
        one is produced. The caller keeps its own error cleanup: a generator
        that raises mid-stream leaves a partial file that the request path
        removes, exactly like a failed single ``write`` did.

        Returns the number of characters written.
        """
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        written = 0
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                fd = -1
                for chunk in chunks:
                    if not chunk:
                        continue
                    f.write(chunk)
                    written += len(chunk)
        finally:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return written

    def __init__(
        self,
        db: Any,
        message_repo: MessageRepository,
        participant_repo: ParticipantRepository,
    ) -> None:
        super().__init__(db)
        self._message_repo = message_repo
        self._participant_repo = participant_repo

    def request_export(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        export_format: str = "json",
        from_date: Optional[str] = None,
        to_date: Optional[str] = None,
        timezone: str = "UTC",
    ) -> Dict[str, Any]:
        """Request a transcript export."""
        export_config = config.get("transcript_export", {})
        retention_hours = export_config.get("temporary_storage_hours", 24)

        file_path: Optional[str] = None
        export_id: Optional[str] = None
        now = time.time()
        # Bound the process-local registry on the WRITE path. Records carry a
        # ``temporary_storage_hours`` expiry, but eviction used to run only from
        # get_export_status/get_export_file_path -- a caller that created
        # exports and never polled them (a bulk exporter, or an attacker
        # churning accounts) grew ``_exports`` forever: the TTL was recorded
        # but never enforced, so stale metadata and disk-file references pinned
        # the worker's memory for its whole lifetime. Reclaiming expired
        # entries before each insert makes the TTL a real bound. It is safe for
        # correctness: only expired records are dropped (a live one is still
        # served from the on-disk record/memory), and every failure path here
        # remains fail-closed.
        self._cleanup_expired(now)
        try:
            # AUTHORIZATION FIRST: a non-participant must never consume
            # rate-limit budget nor produce any artifact on disk, even when
            # the HTTP route's own checks are bypassed.
            if not self._participant_repo.exists(conversation_id, user_id):
                raise PermissionError(
                    f"User {user_id} is not a participant of "
                    f"conversation {conversation_id}"
                )

            # RATE LIMIT next, enforced BEFORE any generation work or file
            # creation so a rate-limited caller never produces an untracked
            # plaintext file on disk.
            #
            # MULTI-WORKER: the budget must be spent in the SHARED limiter.
            # Counting this process's ``_exports`` registry was a per-worker
            # counter: the registry is hydrated from disk at most once, so a
            # sibling worker's later exports are never observed and every
            # worker got its own full hourly quota -- N x the configured limit
            # under ``--scale backend=N``. ``check_rate_limit`` performs one
            # atomic INCR+EXPIRE in the shared store, so the cap holds across
            # the fleet. A limiter that cannot answer fails CLOSED rather than
            # handing out an unbounded quota.
            min_interval = export_config.get("rate_limit", {}).get(
                "requests_per_hour", 5
            )
            try:
                hourly_limit = int(min_interval)
            except (TypeError, ValueError):
                hourly_limit = 5
            allowed = False
            if hourly_limit > 0:
                try:
                    from src.core.database import check_rate_limit

                    allowed, _remaining = check_rate_limit(
                        f"transcript_export:{user_id}",
                        min(hourly_limit, 1_000_000),
                        3600,
                    )
                except Exception as exc:
                    logger.error(f"Transcript export rate limiter failed: {exc}")
                    allowed = False
            # A non-positive configured limit keeps the old block-everything
            # semantics instead of being silently widened to one per hour.
            with self._lock:
                export_id = self._new_export_id()
                if not allowed:
                    rate_limited = True
                    # Untracked ID for the response only: never inserted,
                    # so a limited caller consumes no slot and leaves no
                    # entry behind.
                else:
                    rate_limited = False
                    self._exports[export_id] = {
                        "export_id": export_id,
                        "user_id": str(user_id),
                        "status": "pending",
                        "created_at": now,
                        "expires_at": int(now) + retention_hours * 3600,
                    }
            if rate_limited:
                return {
                    "export_id": export_id,
                    "status": "failed",
                    "message_count": 0,
                    "file_url": None,
                    "expires_at": None,
                    "error": f"Rate limit exceeded (max {min_interval} exports per hour)",
                }

            max_messages = export_config.get("max_messages_per_export", 10000)

            messages = self._get_messages_for_export(
                user_id,
                conversation_id,
                from_date,
                to_date,
                max_messages,
                timezone,
            )

            # Normalise once. Any value outside the emitted-format set resolves
            # to "json", and that same value is used for the path and the
            # persisted record so content, filename and metadata cannot drift
            # apart (a raw string here used to reach os.path.join below).
            effective_format = (
                export_format if export_format in _EXPORT_FORMATS else "json"
            )
            # Stream the transcript into the artifact instead of building the
            # whole document first: each chunk is written and released before
            # the next message is rendered, so peak memory no longer grows
            # with the export size. The generators are the same ones the
            # compatibility ``_generate_*`` helpers join.
            if effective_format == "csv":
                chunks, mime = self._iter_csv_chunks(messages), "text/csv"
            elif effective_format == "txt":
                chunks, mime = self._iter_txt_chunks(messages), "text/plain"
            elif effective_format == "html":
                chunks, mime = self._iter_html_chunks(messages), "text/html"
            else:  # json is the normalised fallback for every other value
                chunks, mime = self._iter_json_chunks(messages), "application/json"

            # Store in a private (0700) directory under the app data dir;
            # the shared system tempdir is typically world-readable and
            # these bytes contain users' message contents.
            parent = self._storage_parent()
            self._ensure_private_dir(parent)
            session_dir = tempfile.mkdtemp(prefix="gen_", dir=str(parent))
            try:
                os.chmod(session_dir, 0o700)
            except OSError:
                pass
            file_path = os.path.join(session_dir, f"{export_id}.{effective_format}")

            self._write_private_stream(file_path, chunks)

            expiry = int(now) + (
                export_config.get("temporary_storage_hours", 24) * 3600
            )

            export_info = {
                "export_id": export_id,
                "user_id": str(user_id),
                "status": "ready",
                "message_count": len(messages),
                "file_path": file_path,
                "file_url": f"/channels/{conversation_id}/messages/export/{export_id}/download",
                "expires_at": expiry,
                "created_at": now,
                "mime_type": mime,
                "format": effective_format,
            }
            with self._lock:
                self._exports[export_id] = export_info
            self._persist_record(export_info)
            return export_info

        except Exception as e:
            logger.error(f"Export generation failed: {e}", exc_info=True)
            # Failure path: never leave an orphaned plaintext transcript
            # behind on disk. The placeholder is replaced with a terminal
            # failed record under lock so concurrent bookkeeping never
            # loses or corrupts the entry.
            if file_path:
                try:
                    os.remove(file_path)
                    os.rmdir(os.path.dirname(file_path))
                except OSError:
                    pass
            if isinstance(e, PermissionError):
                # Authorization failure leaves NOTHING behind: no file
                # (none was created), no bookkeeping entry, no rate-limit
                # budget consumed. The response carries an untracked ID so
                # the caller learns nothing enumerable.
                return {
                    "export_id": export_id or f"export_{secrets.token_urlsafe(32)}",
                    "status": "failed",
                    "message_count": 0,
                    "file_url": None,
                    "expires_at": None,
                    "error": str(e),
                }
            if export_id is None:
                # Allocation itself failed (collision storm): nothing was
                # reserved, so report without inserting.
                return {
                    "export_id": f"export_{secrets.token_urlsafe(32)}",
                    "status": "failed",
                    "message_count": 0,
                    "file_url": None,
                    "expires_at": None,
                    "error": str(e),
                }
            failed_at = time.time()
            with self._lock:
                self._exports[export_id] = {
                    "export_id": export_id,
                    "user_id": str(user_id),
                    "status": "failed",
                    "message_count": 0,
                    "file_url": None,
                    "expires_at": int(failed_at) + 3600,
                    "created_at": now,
                    "error": str(e),
                }
            return {
                "export_id": export_id,
                "status": "failed",
                "message_count": 0,
                "file_url": None,
                "expires_at": None,
                "error": str(e),
            }

    def get_export_status(self, export_id: str) -> Optional[Dict[str, Any]]:
        """Get the status of an export."""
        if not self._is_valid_export_id(export_id):
            return None
        self._cleanup_expired()
        self._hydrate()
        with self._lock:
            info = self._exports.get(export_id)
            return dict(info) if info is not None else None

    def get_export_file_path(self, export_id: str, user_id: str = "") -> Optional[str]:
        """Get the file path for a completed export (with optional ownership check)."""
        if not self._is_valid_export_id(export_id):
            return None
        self._cleanup_expired()
        self._hydrate()
        with self._lock:
            info = self._exports.get(export_id)
            if not info or info.get("status") != "ready":
                return None
            if user_id and str(info.get("user_id", "")) != str(user_id):
                return None
            file_path = info.get("file_path")
            if not file_path:
                return None
            # Records are hydrated from JSON written by other workers, so
            # the artifact path is untrusted. Cleanup confines the same
            # value with resolve()+relative_to(); apply the identical rule
            # before the download route opens it via FileResponse. A
            # tampered record or a planted symlink must never turn a
            # download into a read of an arbitrary host file.
            try:
                storage_root = Path(self._storage_parent()).resolve()
                artifact = Path(file_path).resolve()
            except (OSError, RuntimeError, ValueError):
                return None
            if not artifact.is_relative_to(storage_root):
                return None
            # Confinement alone is not ownership: a symlink (or a tampered
            # record) inside the store can resolve to another subject's
            # ``<victim_export_id>.<fmt>`` artifact, which is still
            # in-store. Bind the resolved name to this export id, mirroring
            # the DSAR download binding (``dsar_<own_id>.<ext>``).
            if not self._artifact_name_is_bound_to_export(artifact, export_id):
                return None
            return str(artifact)

    @classmethod
    def _persist_record(cls, info: Dict[str, Any]) -> None:
        """Persist an export record so other worker processes can see it.

        The record is written to a uniquely-named temp file created with
        O_EXCL 0600 (``tempfile.mkstemp``) in the same directory and then
        atomically renamed over the target: no predictable ``.tmp`` path,
        no truncate-follows-symlink window, no world-readable bytes.
        """
        try:
            if not cls._is_valid_export_id(info.get("export_id")):
                return
            records_dir = cls._records_dir()
            cls._ensure_private_dir(records_dir)
            try:
                os.chmod(cls._storage_parent(), 0o700)
            except OSError:
                pass
            record_path = records_dir / f"{info['export_id']}.json"
            payload = json.dumps(info)
            # mkstemp: O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600 at creation.
            fd, tmp_path = tempfile.mkstemp(dir=str(records_dir), prefix=".tmp-")
            try:
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(payload)
                os.replace(tmp_path, record_path)
                try:
                    os.chmod(record_path, 0o600)
                except OSError:
                    pass
            except BaseException:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        except Exception as e:
            logger.warning(
                f"Transcript export: failed to persist record "
                f"{info.get('export_id')}: {e}"
            )

    @classmethod
    def _hydrate(cls) -> None:
        """Load persisted export records created by other workers."""
        if cls._hydrated:
            return
        with cls._lock:
            if cls._hydrated:
                return
            try:
                records_dir = cls._records_dir()
                if records_dir.is_dir():
                    now = time.time()
                    # Best-effort sweep of stale mkstemp leftovers from
                    # crashed workers (never matched by the *.json glob).
                    for stale in records_dir.glob(".tmp-*"):
                        try:
                            if now - stale.stat().st_mtime > 3600:
                                stale.unlink(missing_ok=True)
                        except OSError:
                            continue
                    for record_file in records_dir.glob("*.json"):
                        try:
                            with open(record_file, encoding="utf-8") as f:
                                info = json.load(f)
                            eid = info.get("export_id")
                            if not eid:
                                continue
                            if (info.get("expires_at") or 0) < now:
                                record_file.unlink(missing_ok=True)
                                continue
                            cls._exports.setdefault(eid, info)
                        except (OSError, ValueError):
                            continue
            except Exception as e:
                logger.warning(f"Transcript export: record hydration failed: {e}")
            cls._hydrated = True

    def _cleanup_expired(self, now: Optional[float] = None) -> None:
        """Remove expired exports from memory, records, and disk.

        A caller that already captured an instant can pass ``now`` to avoid a
        redundant clock read; callers without one keep the prior behaviour.
        """
        self._hydrate()
        if now is None:
            now = time.time()
        # Snapshot + pop under lock: iterating the live dict without the
        # lock races with concurrent request_export inserts and raises
        # "dictionary changed size during iteration".
        with self._lock:
            expired_ids = [
                eid
                for eid, info in self._exports.items()
                if (info.get("expires_at") or 0) < now
            ]
            expired_infos = {eid: self._exports.pop(eid, None) for eid in expired_ids}
        # Records can be hydrated from JSON written by other workers, so both
        # the id and the artifact path in a record are untrusted. Confine the
        # sweep to this service's own store: a tampered record must not turn a
        # TTL cleanup into deletion of files outside the export directory.
        storage_root = Path(self._storage_parent()).resolve()
        for eid in expired_ids:
            # A traversal-shaped id must never reach the record-path build.
            if not self._is_valid_export_id(eid):
                continue
            info = expired_infos.get(eid)
            if info and info.get("file_path"):
                try:
                    artifact = Path(info["file_path"]).resolve()
                    # resolve() collapses ".." and follows symlinks, so a
                    # planted symlink cannot redirect a delete outside the
                    # private export store. In-store is not enough either:
                    # a symlink alias resolving to another subject's
                    # artifact must not delete it (or rmdir its session
                    # directory), so bind the resolved name to this
                    # export id exactly as the download getter does.
                    if artifact.is_relative_to(
                        storage_root
                    ) and self._artifact_name_is_bound_to_export(artifact, eid):
                        os.remove(str(artifact))
                        os.rmdir(str(artifact.parent))
                except (OSError, ValueError, RuntimeError):
                    pass
            try:
                (self._records_dir() / f"{eid}.json").unlink(missing_ok=True)
            except OSError:
                pass

    def _get_messages_for_export(
        self,
        requester_id: SnowflakeID,
        conversation_id: SnowflakeID,
        from_date: Optional[str] = None,
        to_date: Optional[str] = None,
        max_messages: int = 10000,
        tz_name: Optional[str] = "UTC",
    ) -> List[Dict[str, Any]]:
        """Get messages for export with optional date filtering.

        SECURITY: validates that the requester is a participant of the
        conversation before dumping ANY message content. Without this a
        guessed/enumerated conversation id yields other users' private
        messages even when the HTTP route's own checks are bypassed.
        """
        if not self._participant_repo.exists(conversation_id, requester_id):
            raise PermissionError(
                f"User {requester_id} is not a participant of "
                f"conversation {conversation_id}"
            )

        from_ts = None
        to_ts = None

        if from_date:
            try:
                from_ts = _parse_iso_date_bound(from_date, tz_name)
            except ValueError:
                raise ValueError(f"Invalid from_date format: {from_date}")

        if to_date:
            try:
                to_ts = _parse_iso_date_bound(to_date, tz_name)
            except ValueError:
                raise ValueError(f"Invalid to_date format: {to_date}")

        # Apply the date bounds in SQL rather than filtering a capped fetch.
        # Fetching ``limit`` newest rows (``ORDER BY id DESC``) *before*
        # filtering meant an older date window returned nothing once a
        # conversation exceeded ``max_messages``; ASC ordering also yields a
        # chronological transcript.
        messages = self._message_repo.get_by_conversation(
            conversation_id,
            limit=max_messages,
            from_ts=from_ts,
            to_ts=to_ts,
            ascending=True,
        )

        if not messages:
            return []

        result = []
        for msg in messages:
            msg_time = msg.get("created_at", 0)
            if from_ts is not None and msg_time < from_ts:
                continue
            if to_ts is not None and msg_time > to_ts:
                continue
            result.append(msg)

        return result

    def _iter_json_chunks(self, messages: List[Dict[str, Any]]):
        """Yield the JSON transcript incrementally.

        ``JSONEncoder.iterencode`` is the same engine ``json.dumps`` uses, so
        the concatenated chunks are byte-identical to the one-shot document
        while each message is encoded and released instead of the whole
        rendered string being held alongside its source rows.
        """
        data = []
        for msg in messages:
            data.append(
                {
                    "id": str(msg.get("id", "")),
                    "author_id": str(msg.get("author_id", "")),
                    "content": msg.get("content", ""),
                    "created_at": msg.get("created_at", 0),
                    "edited_at": msg.get("edited_at"),
                    "reply_to_id": str(msg.get("reply_to_id", ""))
                    if msg.get("reply_to_id")
                    else None,
                }
            )
        encoder = json.JSONEncoder(indent=2, ensure_ascii=False)
        yield from encoder.iterencode(data)

    def _generate_json(
        self, messages: List[Dict[str, Any]], user_id: SnowflakeID
    ) -> tuple:
        """Generate JSON export (whole document; prefer ``_iter_json_chunks``)."""
        return "".join(self._iter_json_chunks(messages)), "application/json"

    def _iter_csv_chunks(self, messages: List[Dict[str, Any]]):
        """Yield the CSV transcript in bounded chunks.

        The ``csv.writer`` calls are unchanged (so the bytes are identical);
        rows accumulate only until the chunk threshold, then the buffer is
        handed off and reset instead of the whole file living in a StringIO.
        """
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            ["id", "author_id", "content", "created_at", "edited_at", "reply_to_id"]
        )

        for msg in messages:
            writer.writerow(
                [
                    # SECURITY (CSV formula injection): message content and
                    # ids are attacker-influenced. Render every cell through
                    # _csv_cell so a leading =/+/-/@ (or tab/CR) cannot turn
                    # the downloaded transcript into an executable payload
                    # when opened in a spreadsheet.
                    _csv_cell(msg.get("id", "")),
                    _csv_cell(msg.get("author_id", "")),
                    _csv_cell(msg.get("content", "")),
                    _csv_cell(msg.get("created_at", 0)),
                    _csv_cell(msg.get("edited_at", "")),
                    _csv_cell(msg.get("reply_to_id", ""))
                    if msg.get("reply_to_id")
                    else "",
                ]
            )
            if buffer.tell() >= _EXPORT_CHUNK_CHARS:
                yield buffer.getvalue()
                buffer.seek(0)
                buffer.truncate(0)

        if buffer.tell():
            yield buffer.getvalue()

    def _generate_csv(
        self, messages: List[Dict[str, Any]], user_id: SnowflakeID
    ) -> tuple:
        """Generate CSV export (whole document; prefer ``_iter_csv_chunks``)."""
        return "".join(self._iter_csv_chunks(messages)), "text/csv"

    @staticmethod
    def _iter_line_chunks(lines: Any):
        """Join an iterable of lines into bounded chunks, preserving '\\n'.

        ``"".join(_iter_line_chunks(lines)) == "\\n".join(lines)`` exactly:
        every non-final chunk carries its separating newline, so txt/html
        output stays byte-identical while only one chunk is resident.
        """
        pending = []
        size = 0
        for line in lines:
            pending.append(line)
            size += len(line) + 1
            if size >= _EXPORT_CHUNK_CHARS:
                yield "\n".join(pending) + "\n"
                pending = []
                size = 0
        if pending:
            yield "\n".join(pending)

    def _iter_txt_chunks(self, messages: List[Dict[str, Any]]):
        """Yield the plain-text transcript in bounded chunks."""

        def lines():
            yield "=== Plexichat Chat Transcript ==="
            yield f"Generated: {datetime.now(timezone.utc).isoformat()}"
            yield f"Messages: {len(messages)}"
            yield "=" * 50
            yield ""
            for msg in messages:
                ts = msg.get("created_at", 0)
                try:
                    dt = datetime.fromtimestamp(ts / 1000, tz=timezone.utc)
                    time_str = dt.isoformat()
                except Exception:
                    time_str = str(ts)
                author = str(msg.get("author_id", "unknown"))
                content = msg.get("content", "") or "[attachment]"
                yield f"[{time_str}] User {author}:"
                yield f"  {content}"
                yield ""

        yield from self._iter_line_chunks(lines())

    def _generate_txt(
        self, messages: List[Dict[str, Any]], user_id: SnowflakeID
    ) -> tuple:
        """Generate plain text export (whole document; prefer ``_iter_txt_chunks``)."""
        return "".join(self._iter_txt_chunks(messages)), "text/plain"

    def _iter_html_chunks(self, messages: List[Dict[str, Any]]):
        """Yield the HTML transcript in bounded chunks."""

        def lines():
            yield "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            yield "<title>Plexichat Chat Transcript</title>"
            yield "<style>"
            yield "body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; background: #0b0f19; color: #f9fafb; }"
            yield "h1 { color: #6366f1; border-bottom: 2px solid #1f2937; padding-bottom: 10px; }"
            yield ".message { padding: 10px; margin: 8px 0; border-radius: 8px; background: #111827; border: 1px solid #1f2937; }"
            yield ".message .meta { font-size: 0.8em; color: #9ca3af; margin-bottom: 4px; }"
            yield ".message .content { color: #f9fafb; }"
            yield ".timestamp { color: #6b7280; font-size: 0.8em; }"
            yield "</style></head><body>"
            yield "<h1>Plexichat Chat Transcript</h1>"
            yield f"<p>Messages: {len(messages)} | Generated: {datetime.now(timezone.utc).isoformat()}</p>"
            yield "<div class='messages'>"
            for msg in messages:
                ts = msg.get("created_at", 0)
                try:
                    dt = datetime.fromtimestamp(ts / 1000, tz=timezone.utc)
                    time_str = dt.isoformat()
                except Exception:
                    time_str = str(ts)
                author = str(msg.get("author_id", "unknown"))
                content = msg.get("content", "") or "[attachment]"
                yield "<div class='message'>"
                yield f"<div class='meta'>User {author} <span class='timestamp'>{time_str}</span></div>"
                yield f"<div class='content'>{html.escape(content)}</div>"
                yield "</div>"
            yield "</div></body></html>"

        yield from self._iter_line_chunks(lines())

    def _generate_html(
        self, messages: List[Dict[str, Any]], user_id: SnowflakeID
    ) -> tuple:
        """Generate HTML export (whole document; prefer ``_iter_html_chunks``)."""
        return "".join(self._iter_html_chunks(messages)), "text/html"
