import re
import stat
import time
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import utils.config as config
import utils.logger as logger
from src.core.security.hardening import HardeningViolation, safe_join

from .collector import DataCollector, buffer_small_export
from .export_formats import (
    ExportFormatGenerator,
    build_json_envelope_bytes,
    build_zip_export_parts,
    zip_serialized_size,
)
from .config import export_quotas, get_dsar_config, resolved_local_export_path
from .privacy import (
    _canonical_subject_id,
    assert_export_ready,
    assert_export_subject_active,
    ExportSubjectInactiveError,
)
from .security import InvalidExportInput, bound_export_data, validate_export_id


def _export_subject_is_active(db, user_id) -> bool:
    """Re-check the live state of an approved export's target subject.

    A ``dsar_requests`` approval is a deferred capability consumed by this
    worker outside HTTP auth, while the admin lock/status-toggle and the
    deletion-freeze paths write ``auth_users`` directly. A subject can
    therefore be locked, frozen, purged or deleted after approval. Fail
    closed when the owner row is missing, unreadable, locked or not active,
    so no fresh PII artifact is generated for an account that can no longer
    act.
    """
    # Canonicalise before binding: raw True aliases user 1 on SQLite.
    subject_id = _canonical_subject_id(user_id)
    if subject_id is None:
        return False
    try:
        row = db.fetch_one(
            "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
            (subject_id,),
        )
    except Exception as exc:
        logger.warning(
            f"Harvester: export subject state lookup failed for {user_id}: {exc}"
        )
        return False
    if not row:
        return False
    if hasattr(row, "get"):
        locked = row.get("account_locked")
        deletion_status = row.get("deletion_status")
    else:
        locked = row[0] if len(row) > 0 else None
        deletion_status = row[1] if len(row) > 1 else None
    if bool(locked):
        return False
    return str(deletion_status or "active").lower() in ("active", "none", "")


class DSARHarvester:
    """
    Automated background worker for processing DSAR requests.
    Analogous to AccountReaper but for data exports instead of deletions.
    """

    def __init__(self, db, config_override: Optional[dict] = None):
        self._db = db
        self._config = config_override or config.get("dsar", {})
        self._harvester_config = self._config.get("harvester", {})
        self._is_running = False
        self._stop_event = threading.Event()
        self._thread = None

    def start(self):
        """Start the background harvester task."""
        if self._is_running:
            return

        if not self._config.get("enabled", True):
            logger.info("DSAR Harvester is disabled in configuration")
            return

        from .audit_log import DSARLog

        audit_log = DSARLog()
        try:
            is_valid, count, error = audit_log.verify_chain()
        except RuntimeError as chain_err:
            # rotate_on_broken_chain now FAILS LOUDLY (raises) instead of
            # silently resetting to a clean bill of health. Treat it like
            # any other invalid-chain result: halt the harvester loudly.
            is_valid, count, error = False, 0, str(chain_err)
        audit_config = self._config.get("audit_log", {})
        halt_on_invalid = audit_config.get("halt_on_invalid_audit", True)

        if not is_valid:
            # SECURITY: a real chain break IS serious (tamper-evident
            # failure of an audit log) but raising SystemExit(1) takes
            # the entire server down — operators can't examine what's
            # wrong, HTTP traffic stops, and a buggy pre-fix chain race
            # (or a deliberate GDPR-purge rotation) becomes a full
            # outage.  We now:
            #   - log CRITICAL every time;
            #   - if halt_on_invalid_audit is True, set a class-level
            #     halt flag so the harvester does NOT start its
            #     background thread (so we don't write NEW events to a
            #     known-broken chain), but the rest of the server boot
            #     keeps running so the operator can debug;
            #   - if halt_on_invalid_audit is False, log WARNING and
            #     proceed so operators can override on purpose
            #     (recovery from a known pre-fix race).
            msg = f"HARVESTER HALTED: Audit log integrity check failed! {error}"
            if halt_on_invalid:
                logger.critical(
                    f"{msg} - background export thread disabled; "
                    "server will continue to boot so the operator can inspect."
                )
                self._audit_halted = True
                return
            logger.warning(
                f"DSAR audit check failed but halt_on_invalid_audit=False. "
                f"Proceeding: {error}"
            )

        if count > 0:
            logger.info(f"DSAR Audit log verified: {count} records intact.")

        thread = self._thread
        if thread is not None and thread.is_alive():
            # A previous stop() timed out. Clearing the stop event for a new
            # thread would also un-cancel the old one, so refuse to start a
            # second writer instead.
            logger.warning(
                "DSAR Harvester previous worker is still draining; not starting another"
            )
            return

        self._stop_event.clear()
        self._is_running = True
        self._thread = threading.Thread(
            target=self._run_forever, daemon=True, name="DSARHarvester"
        )
        self._thread.start()
        logger.info("DSAR Harvester background task started")

    def stop(self, timeout: float = 5.0) -> bool:
        """Signal the loop and wait (bounded) for the worker thread to finish.

        Returns True when the worker is gone (never started, or joined). The
        loop checks the stop event before starting another harvest cycle, so
        the current cycle is allowed to finish; one that outlives ``timeout``
        leaves the thread alive and returns False instead of pretending it
        drained.
        """
        self._stop_event.set()
        self._is_running = False
        thread = self._thread
        if thread is None:
            return True
        if threading.current_thread() is thread:
            logger.warning(
                "DSAR Harvester stop called from its own worker thread; not joining itself"
            )
            return False
        thread.join(timeout)
        if thread.is_alive():
            logger.warning(
                f"DSAR Harvester worker still running after {timeout:g}s; "
                "shutdown continues without a full drain"
            )
            return False
        self._thread = None
        return True

    def _run_forever(self):
        interval = self._harvester_config.get("interval_hours", 1) * 3600
        while not self._stop_event.is_set():
            # HALT-FLAG GUARD: if ``start()`` flipped
            # ``self._audit_halted`` (chain-integrity failed at boot)
            # we MUST not run a harvest cycle, otherwise a new export
            # row would be appended to a known-broken chain.  Operators
            # reset by rotating the broken file aside and restarting.
            if getattr(self, "_audit_halted", False):
                logger.warning(
                    "DSAR Harvester: audit log chain is halted; skipping harvest cycle."
                )
                time.sleep(min(interval, 60))
                continue
            try:
                self.harvest()
            except Exception as e:
                logger.error(f"Harvester: Harvest cycle failed: {e}", exc_info=True)

            # Wait on the stop event instead of sleeping in increments:
            # stop() wakes the loop immediately and no further cycle starts
            # once shutdown has begun.
            self._stop_event.wait(interval)

    def harvest(self):
        """
        Main processing logic for DSAR requests.
        """
        # HALT-FLAG GUARD: refuse to run when the chain-integrity
        # check failed at startup so this dsar export log cannot be
        # extended against a known-broken chain.  Belt-and-braces with
        # the ``_run_forever`` guard so direct invocations (tests,
        # admin trigger, cron) are also no-ops.
        # Shutdown guard: likewise never start a new export pass once
        # stop() was called; the in-flight pass is awaited by stop().
        if self._stop_event.is_set():
            return
        if getattr(self, "_audit_halted", False):
            logger.warning(
                "DSAR Harvester: ``harvest()`` called while audit chain is halted; refusing to run."
            )
            return
        # SQLite reads ``LIMIT -1`` as *unlimited*, so a non-positive
        # configured ``batch_size`` would let a single harvest cycle export
        # every approved request at once (and ``LIMIT 0`` would stall the
        # worker forever). Clamp to at least one row per cycle.
        batch_size = max(1, int(self._harvester_config.get("batch_size", 10)))

        # Recover generation claims orphaned by a dead node BEFORE selecting
        # work, so a request stranded mid-generation is retried this cycle
        # instead of being lost forever.
        self._reclaim_expired_generation_claims(int(time.time()))
        self._cleanup_expired()

        policy = self._auto_approve_policy()
        if policy is not None:
            self._auto_approve_due(policy)

        require_admin = self._harvester_config.get("require_admin_review", True)
        # An explicit policy replaces the legacy boolean: pending requests are
        # only auto-approved by _auto_approve_due() above.
        if policy is not None:
            require_admin = True

        if require_admin:
            requests = self._db.fetch_all(
                """
                SELECT * FROM dsar_requests
                WHERE status = 'approved'
                ORDER BY requested_at ASC
                LIMIT ?
                """,
                (batch_size,),
            )
        else:
            pending = self._db.fetch_all(
                """
                SELECT * FROM dsar_requests
                WHERE status = 'pending'
                ORDER BY requested_at ASC
                LIMIT ?
                """,
                (batch_size,),
            )

            for req in pending:
                self._db.execute(
                    "UPDATE dsar_requests SET status = 'approved' WHERE id = ?",
                    (req["id"],),
                )

            requests = self._db.fetch_all(
                """
                SELECT * FROM dsar_requests
                WHERE status = 'approved'
                ORDER BY requested_at ASC
                LIMIT ?
                """,
                (batch_size,),
            )

        if not requests:
            return

        logger.info(f"Harvester: Processing {len(requests)} DSAR requests")

        for req in requests:
            try:
                self._process_request(req)
            except Exception as e:
                logger.error(
                    f"Harvester: Failed to process request {req.get('id')}: {e}",
                    exc_info=True,
                )
                # The row may already have been re-claimed by a sibling after
                # this worker's lease lapsed (``_process_request`` re-raises
                # after its own token-guarded failure write). A bare
                # ``WHERE id = ?`` here would overwrite that live claim with
                # 'failed': the sibling's token-guarded completion would then
                # match nothing and its just-generated export would be
                # discarded. Only fail a row nobody has claimed.
                self._db.execute(
                    "UPDATE dsar_requests SET status = 'failed', error_message = ? "
                    "WHERE id = ? AND status IN ('approved', 'pending') "
                    "AND claim_token IS NULL",
                    (str(e), req["id"]),
                )

    def _auto_approve_policy(self) -> Optional[int]:
        """Return the explicit DSAR auto-approval policy, if one is set."""
        try:
            value = get_dsar_config(self._config).get("auto_approve_after_hours")
        except Exception:
            return None
        if value is None:
            return None
        try:
            hours = int(value)
        except (TypeError, ValueError):
            return None
        return -1 if hours < -1 else hours

    def _auto_approve_due(self, policy: int) -> int:
        """Approve pending requests that are due under the policy."""
        if policy < 0:
            return 0
        if policy == 0:
            cursor = self._db.execute(
                "UPDATE dsar_requests SET status = 'approved' WHERE status = 'pending'"
            )
        else:
            cutoff = int(time.time()) - (policy * 3600)
            cursor = self._db.execute(
                "UPDATE dsar_requests SET status = 'approved' "
                "WHERE status = 'pending' AND requested_at <= ?",
                (cutoff,),
            )
        count = getattr(cursor, "rowcount", 0)
        if count:
            logger.info(
                "Harvester: auto-approved %s DSAR request(s) under policy %ss",
                count,
                policy,
            )
        return count

    def _expired_export_path_is_safe(self, request) -> bool:
        """Confine an expired export's stored path to the DSAR export root.

        ``dsar_requests.storage_path`` is read back from a table shared with
        other workers, so the TTL sweep treats it as untrusted. The scrub's
        legacy local fallback deletes absolute paths verbatim; a tampered row
        could otherwise turn expiry cleanup into an arbitrary-file delete, or
        delete another subject's artifact by guessing its request id.
        """
        storage_path = request.get("storage_path")
        if not storage_path:
            return True
        storage_path = str(storage_path)
        try:
            export_root = resolved_local_export_path()
            # resolve() + realpath comparison rejects ".." traversal, symlink
            # escapes and absolute paths pointing outside the export store.
            resolved = safe_join(str(export_root), storage_path)
        except (OSError, ValueError, HardeningViolation):
            return False

        # Namespace confinement (mirror of the download getter): exports
        # live under the ``dsar/`` layout, but the scrub hands the path to
        # the configured backend, whose namespace is not the local root
        # (e.g. the database backend shares ``media_blobs.path`` with
        # media uploads). An in-root path outside ``dsar/`` names another
        # object type and must never be scrubbed as an expired export.
        try:
            rel = Path(resolved).relative_to(export_root).as_posix()
        except ValueError:
            return False
        if rel.split("/", 1)[0] != "dsar":
            return False

        # Id binding: when the artifact name uses the current DSAR scheme it
        # must carry this row's own id, never a guessed subject's id.
        # Bind the resolved name as well as the stored name: ``safe_join``
        # resolves symlinks, so an innocuous link inside the root pointing
        # at another subject's ``dsar_<id>`` export would otherwise pass
        # containment while naming the victim's object.
        for candidate_name in (Path(storage_path).name, Path(resolved).name):
            match = re.fullmatch(r"dsar_(\d+)\.(?:json|zip)", candidate_name)
            if match:
                try:
                    if int(match.group(1)) != validate_export_id(request.get("id")):
                        return False
                except (InvalidExportInput, ValueError):
                    return False
        return True

    # ---- Multi-node safe expiry sweep -----------------------------------
    # Every API/worker node runs the harvester against the SAME database. The
    # due SELECT is only a hint: two nodes can read the same 'ready' row in a
    # tick, both scrub its PII export and both flip it. One conditional UPDATE
    # (ready -> expiring) claims a row for a single node; a per-cycle token
    # lets that node identify exactly the rows it won. A node that dies
    # mid-sweep leaves 'expiring' rows behind, so a bounded lease returns them
    # to 'ready' for a later cycle (at-least-once, never a permanent leak).
    EXPIRY_LEASE_MS = 5 * 60 * 1000

    def _reclaim_expired_expiry_claims(self, now: int) -> None:
        """Release claims whose lease lapsed so a dead node cannot block expiry."""
        cutoff = now - (self.EXPIRY_LEASE_MS // 1000)
        self._db.execute(
            "UPDATE dsar_requests SET status = 'ready', claimed_at = NULL, "
            "claim_token = NULL "
            "WHERE status = 'expiring' AND claimed_at <= ?",
            (cutoff,),
        )

    def _claim_expired_rows(self, ids, now: int) -> tuple:
        """Atomically claim still-'ready'/'downloaded' rows; return ``(token, won_ids)``.

        The conditional UPDATE is the single-winner decision: a sibling node
        racing on the same ids sees those rows already 'expiring' and affects
        zero of them. Fail closed when the driver cannot report an affected
        row count -- an unknown count must never be read as "we won".
        """
        token = f"{now}-{uuid.uuid4().hex}"
        # Bind only canonical int ids: raw True/1.0 would alias request 1.
        canonical_ids = []
        for _id in ids or []:
            try:
                canonical_ids.append(validate_export_id(_id, "request id"))
            except InvalidExportInput:
                continue
        ids = canonical_ids
        if not ids:
            return token, []
        placeholders = ",".join("?" for _ in ids)
        cursor = self._db.execute(
            "UPDATE dsar_requests SET status = 'expiring', claimed_at = ?, "
            f"claim_token = ? WHERE id IN ({placeholders}) "
            "AND (status = 'ready' OR status = 'downloaded')",
            (now, token, *ids),
        )
        rowcount = getattr(cursor, "rowcount", None)
        if not isinstance(rowcount, int) or isinstance(rowcount, bool) or rowcount < 1:
            return token, []
        rows = self._db.fetch_all(
            "SELECT id FROM dsar_requests "
            f"WHERE status = 'expiring' AND claim_token = ? AND id IN ({placeholders})",
            (token, *ids),
        )
        won = {int(r["id"]) for r in rows}
        return token, [i for i in ids if i in won]

    def _finish_expiry_claims(self, ids, token: str) -> None:
        """Flip this node's claimed rows to their terminal 'expired' state."""
        canonical_ids = []
        for _id in ids or []:
            try:
                canonical_ids.append(validate_export_id(_id, "request id"))
            except InvalidExportInput:
                continue
        ids = canonical_ids
        if not ids:
            return
        for start in range(0, len(ids), 500):
            chunk = ids[start : start + 500]
            placeholders = ",".join("?" for _ in chunk)
            self._db.execute(
                "UPDATE dsar_requests SET status = 'expired', "
                "claimed_at = NULL, claim_token = NULL "
                f"WHERE id IN ({placeholders}) AND status = 'expiring' "
                "AND claim_token = ?",
                (*chunk, token),
            )

    # ---- Multi-node safe generation claims ------------------------------
    # Flipping a request to 'generating' is a claim: the harvester and the
    # admin-triggered manual path both do it before collecting a subject's
    # PII, and exactly one worker may own the row. The claim used to be a
    # bare status flip with no lease, so a worker that died (or was
    # restarted) mid-generation left the row 'generating' forever -- no node
    # ever selects that status again and the request was silently lost, even
    # though every other node was healthy. Claims now record the same
    # ``claimed_at``/``claim_token`` pair the expiry sweep already uses, a
    # bounded lease returns dead claims to 'approved', and the completion
    # writes are token-guarded so a worker that finishes late cannot
    # overwrite a row a sibling has re-claimed.
    GENERATION_LEASE_SECONDS = 30 * 60

    def _generation_lease_seconds(self) -> int:
        raw = self._harvester_config.get(
            "generation_lease_seconds", self.GENERATION_LEASE_SECONDS
        )
        try:
            lease = int(raw)
        except (TypeError, ValueError):
            lease = self.GENERATION_LEASE_SECONDS
        return max(60, min(lease, 24 * 3600))

    def _reclaim_expired_generation_claims(self, now: int) -> None:
        """Return generation claims whose lease lapsed to 'approved'.

        Only rows that actually carry a claim are reclaimed. A NULL
        ``claimed_at`` predates the lease (or was written by an older
        worker), and stealing it from a still-running pre-upgrade worker
        would duplicate PII collection; those rows are left for an operator.
        The UPDATE is idempotent and bounded by the lease, so a live claim
        (recent ``claimed_at``) is never touched.
        """
        cutoff = now - self._generation_lease_seconds()
        self._db.execute(
            "UPDATE dsar_requests SET status = 'approved', claimed_at = NULL, "
            "claim_token = NULL "
            "WHERE status = 'generating' AND claimed_at IS NOT NULL "
            "AND claimed_at <= ?",
            (cutoff,),
        )

    def _claim_generation(self, request_id, now: int) -> Optional[str]:
        """Claim one request for generation; return this worker's token.

        The conditional UPDATE is the single-winner decision across nodes:
        ``None`` means a sibling (or a cancel) already moved the row, so this
        caller must not collect or write anything. The token identifies the
        exact claim the completion writes below are allowed to resolve.
        """
        try:
            request_id = validate_export_id(request_id, "request id")
        except InvalidExportInput:
            return None
        token = f"{now}-{uuid.uuid4().hex}"
        cursor = self._db.execute(
            "UPDATE dsar_requests SET status = 'generating', claimed_at = ?, "
            "claim_token = ? WHERE id = ? AND status IN ('approved', 'pending')",
            (now, token, request_id),
        )
        rowcount = getattr(cursor, "rowcount", None)
        if not isinstance(rowcount, int) or isinstance(rowcount, bool) or rowcount < 1:
            return None
        return token

    def _cleanup_expired(self):
        """Expire ready/downloaded requests whose retention window has passed.

        SECURITY (M4): expiring must also DELETE the underlying export
        file. Flipping the row alone left full PII archives on disk
        forever for users who never polled their download - a GDPR
        retention time-bomb. Downloaded rows are swept too: retrieving
        the artifact does not extend retention, and a 'downloaded' row
        the sweep skipped kept its PII file on disk past ``expires_at``
        indefinitely (the orphan sweep also skips referenced paths).

        MULTI-NODE: the due SELECT is a hint, not a claim. Rows are claimed
        with one conditional UPDATE before any file is touched, and the
        terminal flip is conditional on still owning the claim.
        """
        try:
            now = int(time.time())
            expired = self._db.fetch_all(
                """
                SELECT * FROM dsar_requests
                WHERE (status = 'ready' OR status = 'downloaded')
                  AND expires_at < ?
                """,
                (now,),
            )
            if expired:
                # Confinement is decided before claiming: an unsafe row must
                # never be claimed or emit any write.
                candidates = []
                for req in expired:
                    row = dict(req)
                    if not self._expired_export_path_is_safe(row):
                        logger.warning(
                            f"Harvester: skipping expired export for request "
                            f"{row.get('id')}: storage_path escapes the export "
                            f"root or is not bound to this request id"
                        )
                        continue
                    candidates.append(row)

                if candidates:
                    self._reclaim_expired_expiry_claims(now)
                    token, won_ids = self._claim_expired_rows(
                        [row["id"] for row in candidates], now
                    )
                    if won_ids:
                        from .manager import DSARManager

                        # One manager for the whole batch (audit log and
                        # storage backend are shared).
                        manager = DSARManager(self._db)
                        won = set(won_ids)
                        for row in candidates:
                            if row["id"] not in won:
                                continue
                            try:
                                manager._scrub_export_files(row)
                            except Exception as scrub_err:
                                logger.error(
                                    f"Harvester: failed to delete expired export "
                                    f"file for request {row.get('id')}: {scrub_err}"
                                )
                        self._finish_expiry_claims(won_ids, token)
                        logger.info(
                            f"Harvester: expired and deleted files for "
                            f"{len(won_ids)} DSAR requests"
                        )
            self._sweep_orphaned_files()
        except Exception as e:
            logger.error(f"Harvester: Failed to cleanup expired requests: {e}")

    def _sweep_orphaned_files(self):
        """Delete orphaned export files from local storage.

        A file is orphaned when it sits in the DSAR export directory,
        is older than the maximum retention window, and is not
        referenced by any dsar_requests.storage_path. Only meaningful
        for the local storage backend.
        """
        try:
            backend = config.get("media", {}).get("storage_backend", "local")
            if backend != "local":
                return

            # Anchor exactly as the local backend writes the exports: a
            # relative ``dsar.local_path`` belongs under the data base, so
            # sweeping a bare ``Path(value)`` would scan (and unlink aged
            # files in) a CWD-relative namesake tree instead.
            base = resolved_local_export_path()
            if not base.is_dir():
                return

            referenced = {
                row["storage_path"]
                for row in self._db.fetch_all(
                    """
                    SELECT DISTINCT storage_path FROM dsar_requests
                    WHERE storage_path IS NOT NULL
                    """
                )
                or []
            }

            max_retention_days = max(7, self._harvester_config.get("retention_days", 7))
            cutoff = time.time() - ((max_retention_days + 1) * 86400)

            removed = 0
            for path in base.rglob("*"):
                # One stat serves both the regular-file gate and the
                # retention-mtime check. ``Path.is_file()`` used to stat the
                # candidate for the existence gate and ``path.stat()`` below
                # stat'd the same export file again on every sweep cycle.
                try:
                    file_stat = path.stat()
                except OSError:
                    continue
                if not stat.S_ISREG(file_stat.st_mode):
                    continue
                rel = str(path.relative_to(base)).replace("\\", "/")
                # Referenced paths are stored as f"dsar/{date}/name.ext";
                # match on the trailing portion so date-dir prefixes line up.
                if any(str(ref).endswith(rel) for ref in referenced):
                    continue
                try:
                    if file_stat.st_mtime < cutoff:
                        path.unlink()
                        removed += 1
                except OSError as oe:
                    logger.warning(
                        f"Harvester: failed to remove orphaned export {path}: {oe}"
                    )
            if removed:
                logger.info(f"Harvester: swept {removed} orphaned DSAR export file(s)")
        except Exception as e:
            logger.warning(f"Harvester: orphan sweep skipped: {e}")

    def _process_request(self, request: dict):
        """Process a single DSAR request."""
        request_id = request["id"]
        user_id = request["user_id"]
        # Canonicalise both row ids before any gate/claim/collect/build:
        # the gates judge the subject canonically but do not rebind the
        # caller's locals, so a raw True/1.0/str subject or request id
        # would otherwise reach the claim UPDATEs, envelope builders
        # and audit log in its aliased encoding. Fail closed (skip)
        # when either has no canonical identity.
        subject_id = _canonical_subject_id(user_id)
        try:
            canonical_request_id = validate_export_id(request_id, "request id")
        except InvalidExportInput:
            canonical_request_id = None
        if subject_id is None or canonical_request_id is None:
            logger.warning(
                f"Harvester: skipping request {request_id!r} for subject "
                f"{user_id!r}: id has no canonical identity"
            )
            return
        user_id = subject_id
        request_id = canonical_request_id
        export_format = request.get("format", "json")

        logger.info(
            f"Harvester: Processing DSAR request {request_id} for user {user_id}"
        )

        # SECURITY: this approval record was granted while the subject was
        # active, but this worker consumes it later and bypasses HTTP auth.
        # Re-check the target account's live state before claiming the row or
        # collecting any PII; a locked, frozen, deleted or unreadable subject
        # must never get a fresh export artifact. Leave the approval queued
        # (do not flip it to 'generating'/'failed') and skip this cycle.
        try:
            assert_export_subject_active(self._db, user_id)
        except ExportSubjectInactiveError as e:
            logger.info(
                f"Harvester: skipping request {request_id} because its subject "
                f"is no longer active: {e}"
            )
            return

        # SECURITY: the approval row was filed while the subject was active,
        # but it is consumed asynchronously and without HTTP auth. Re-read
        # the authoritative auth_users state before claiming the row or
        # collecting any PII; leave inactive approvals queued, not failed.
        if not _export_subject_is_active(self._db, user_id):
            logger.info(
                f"Harvester: skipping request {request_id}: subject {user_id} "
                "is locked, deleted or no longer active"
            )
            return

        # SECURITY (M3): the transition to 'generating' must be
        # conditional. If the user cancelled while this request sat in
        # the queue, rowcount is 0 and we MUST NOT resurrect it. The claim
        # also carries a lease token (see ``_claim_generation``) so a
        # sibling can recover this row if this worker dies mid-export, and
        # so this worker cannot resolve a row a sibling has re-claimed.
        claim_token = self._claim_generation(request_id, int(time.time()))
        if claim_token is None:
            logger.info(
                f"Harvester: request {request_id} no longer approved "
                f"(cancelled/denied); skipping generation"
            )
            return

        storage_path = None
        try:
            # Resolve the DSAR config once per request and feed the same
            # snapshot to the quotas gate and the privacy scrubber so the
            # generation hot path does not re-read/re-merge the config tree.
            effective_config = get_dsar_config(self._config)
            collector = DataCollector(self._db, config=effective_config)

            # Small exports keep the legacy whole-payload pipeline (identical
            # output, one envelope serialization). Large ones stream category
            # by category into the artifact writer so peak memory is one
            # category - never the subject's full row count, which the
            # SQL-level collector cap already bounds per query.
            data: Dict[str, Any] = {}
            stream_entries = None
            if hasattr(collector, "iter_raw_categories"):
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
                # Cap each collected category BEFORE any serialization. The
                # harvester is the primary generation path; without this cap an
                # oversized collection is fully pretty-printed to build the
                # quota gate's envelope bytes only to be rejected afterwards.
                # Manual generation already does this -- keep both paths in
                # lockstep. Truncation marks the export incomplete so
                # ``assert_export_ready`` still fails closed and no artifact is
                # written.
                bound_export_data(data)
                # Bound generation and fail closed on partial collection. An
                # over-quota or incomplete export leaves the row 'failed'.
                # One full serialization for both the quota size gate and the
                # writer: JSON shares the envelope bytes, ZIP shares its member
                # bytes (the old ZIP path pretty-printed the payload twice).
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

            retention_days = self._harvester_config.get("retention_days", 7)
            expires_at = int(time.time()) + (retention_days * 86400)

            # SECURITY (M3): the completion update must be conditional on
            # the row still being 'generating' UNDER THIS CLAIM. If the user
            # cancelled while generation ran -- or this worker's lease
            # lapsed and a sibling re-claimed the row -- rowcount is 0; we
            # then delete the freshly written artifact instead of
            # resurrecting a revoked request as a live downloadable export.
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
                    f"Harvester: request {request_id} was cancelled or "
                    f"re-claimed during generation; deleting generated artifact"
                )
                from .audit_log import DSARLog

                generator.delete(storage_path)
                DSARLog().log_deletion_event(
                    user_id,
                    request_id,
                    generator.backend_name,
                    storage_path,
                    True,
                )
                return

            from .audit_log import DSARLog

            audit_log = DSARLog()
            audit_log.log_event(
                user_id,
                "READY",
                f"user:{user_id}",
                {"request_id": request_id, "file_size": file_size},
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
                f"Harvester: Successfully generated DSAR export for request {request_id}"
            )

        except Exception as e:
            # Guard the failure transition too: never overwrite a cancelled
            # row -- or a row a sibling re-claimed after this worker's lease
            # lapsed -- with 'failed'.
            self._db.execute(
                """
                UPDATE dsar_requests
                SET status = 'failed', error_message = ?
                WHERE id = ? AND status = 'generating'
                  AND claim_token = ?
                """,
                (str(e), request_id, claim_token),
            )
            if storage_path:
                try:
                    from .audit_log import DSARLog

                    # A partial artifact from a failed generation is still a
                    # deletion of a DSAR export and must be audited.
                    generator = ExportFormatGenerator(db=self._db)
                    deleted = generator.delete(storage_path)
                    DSARLog().log_deletion_event(
                        user_id,
                        request_id,
                        generator.backend_name,
                        storage_path,
                        deleted,
                    )
                except Exception as cleanup_error:
                    logger.debug(f"dsar export cleanup failed: {cleanup_error}")

            from .audit_log import DSARLog

            audit_log = DSARLog()
            audit_log.log_event(
                user_id,
                "FAILED",
                f"user:{user_id}",
                {"request_id": request_id, "error": str(e)},
            )

            raise
