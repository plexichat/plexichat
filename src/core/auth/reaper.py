import os
import re
import time
import threading

import utils.config as config
import utils.logger as logger
from src.core.database import invalidate_pattern

from .deletion_log import DeletionLog
from .gateway_revocation import close_user_gateway_connections


# Export object names use ``dsar_<request_id>.<ext>``. ``dsar_requests`` is a
# table shared with other workers, so ``storage_path`` is untrusted: the
# scrub's legacy local fallback deletes an absolute path verbatim. Without an
# id-binding check a row for one account could turn that account's erasure
# into the deletion of a *different* subject's export file. The DSAR expiry
# sweep (``DSARHarvester._expired_export_path_is_safe``) and the download
# getter (``DSARManager._download_export_path_is_safe``) apply the same rule.
_DSAR_EXPORT_NAME = re.compile(r"dsar_(\d+)\.(?:json|zip)\Z")

# Stale auth-session rows are erased only after a grace window: revocation
# paths capture the ids they just revoked and read them back to close gateway
# sockets, so a concurrent sweep must never delete a row that a recent
# revocation is still working with. Seven days also matches the default idle
# session lifetime (``sessions.expire_hours: 168``), so a row whose expiry is
# older than this cannot be a live credential under any default.
_SESSION_CLEANUP_RETENTION_MS = 7 * 24 * 60 * 60 * 1000
# Bound the work per harvest cycle. On a first run over a large backlog an
# unbounded DELETE would hold the reaper (and its write lock) for an
# unpredictable time; later cycles drain the rest.
_SESSION_CLEANUP_BATCH = 500
_SESSION_CLEANUP_MAX_BATCHES = 20

# Bounded lease for ONE account's purge. Every API/worker node runs its own
# reaper against the SAME database, so the due SELECT is only a hint: without
# an atomic claim two nodes purge the same frozen account concurrently
# (duplicate PURGE_STARTED/PURGED audit rows, racing media/DSAR scrubs and
# double deletes). The claim is stamped into ``auth_users.updated_at`` -- a
# row that is being purged has no other writer -- so no schema change is
# needed. A node that dies mid-purge leaves the stamp behind; once the lease
# lapses another node may retry, so an account is never lost.
_PURGE_LEASE_MS = 60 * 60 * 1000
_PURGE_LEASE_MIN_MS = 60 * 1000
_PURGE_LEASE_MAX_MS = 24 * 60 * 60 * 1000


def _dsar_export_path_is_bound_to_request(request: dict) -> bool:
    """False when the object name names a request other than this row's own.

    Legacy paths that do not use the ``dsar_<id>.<ext>`` scheme are left to
    the caller's existing handling; only the id-bearing form is bound.

    Both the stored name and the *resolved* name are bound, mirroring the
    DSAR download/expiry helpers: ``realpath`` follows symlinks, so an
    innocuous (or own-id) link name stored in the row could otherwise
    resolve to another subject's ``dsar_<victim_id>`` export still inside
    the store and turn this account's erasure into a cross-subject scrub.

    The normal stored form is backend-relative (``dsar/2026/11/...``), so a
    bare ``realpath`` on it resolves against the process CWD and never sees
    the in-store link. Relative paths are therefore also resolved against
    the configured export root, exactly as the download/expiry helpers
    resolve them via ``safe_join(export_root, storage_path)``.
    """
    path = request.get("storage_path") if isinstance(request, dict) else None
    if not path:
        return True
    path = str(path)
    try:
        candidate_names = [
            os.path.basename(path),
            os.path.basename(os.path.realpath(path)),
        ]
        if not os.path.isabs(path):
            from src.core.dsar.config import resolved_local_export_path

            export_root = resolved_local_export_path()
            candidate_names.append(
                os.path.basename(os.path.realpath(os.path.join(str(export_root), path)))
            )
    except (OSError, ValueError, RuntimeError):
        return False
    embedded_ids = []
    for candidate_name in candidate_names:
        match = _DSAR_EXPORT_NAME.fullmatch(candidate_name)
        if match is not None:
            embedded_ids.append(int(match.group(1)))
    if not embedded_ids:
        return True
    from src.core.dsar.security import InvalidExportInput, validate_export_id

    try:
        own = validate_export_id(request.get("id"))
    except (InvalidExportInput, ValueError, TypeError):
        return False
    return all(embedded == own for embedded in embedded_ids)


class AccountReaper:
    """
    Automated background task for permanent account erasure and rollback protection.
    """

    def __init__(self, db, auth_module=None):
        self._db = db
        self._auth = auth_module
        self._log = DeletionLog()
        self._config = config.get("authentication.account_deletion", {})
        self._reaper_config = self._config.get("reaper", {})
        self._is_running = False
        self._thread = None

    def start(self):
        """Start the background reaper task."""
        if self._is_running:
            return

        if not self._config.get("enabled", True):
            logger.info("Account Reaper is disabled in configuration")
            return

        # Integrity Check: Verify the hash chain before doing anything
        is_valid, count, error = self._log.verify_chain()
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
            #     halt flag so the reaper does NOT start its background
            #     thread (so we don't write NEW events to a known-broken
            #     chain), but the rest of the server boot keeps
            #     running so the operator can debug;
            #   - if halt_on_invalid_audit is False, log WARNING and
            #     proceed so operators can override on purpose
            #     (recovery from a known pre-fix race).
            msg = f"REAPER HALTED: Audit log integrity check failed! {error}"
            if halt_on_invalid:
                logger.critical(
                    f"{msg} - background purge thread disabled; "
                    "server will continue to boot so the operator can inspect."
                )
                self._audit_halted = True
                return
            logger.warning(
                f"deletion_log audit check failed but "
                f"halt_on_invalid_audit=False. Proceeding: {error}"
            )

        if count > 0:
            logger.info(f"Audit log verified: {count} records intact.")

        # Rollback protection: Check if we need to re-freeze accounts after a DB restore
        if self._reaper_config.get("boot_check_enabled", True):
            self.perform_rollback_protection_check()

        self._is_running = True
        self._thread = threading.Thread(
            target=self._run_forever, daemon=True, name="AccountReaper"
        )
        self._thread.start()
        logger.info("Account Reaper background task started")

    def stop(self):
        self._is_running = False

    def perform_rollback_protection_check(self):
        """
        Compares the external audit log with the database.
        If a user is scheduled for deletion in the log but 'active' in the DB,
        it re-freezes them immediately (handles DB rollbacks).
        """
        logger.info("Reaper: Performing rollback protection check...")
        scheduled = self._log.get_scheduled_deletions()
        if not scheduled:
            return

        for user_id, entry in scheduled.items():
            try:
                # Check current status in DB
                user_row = self._db.fetch_one(
                    "SELECT deletion_status FROM auth_users WHERE id = ?", (user_id,)
                )
                if user_row and user_row["deletion_status"] == "active":
                    logger.warning(
                        f"Reaper: Detected 'zombie' account {user_id} (active in DB but scheduled in log). Re-freezing..."
                    )

                    # Re-apply the freeze. The audit-log entry timestamp is
                    # in SECONDS while the deletion_at column is stored in
                    # MILLISECONDS, so convert before adding the grace
                    # period (also expressed in ms).
                    scheduled_at = entry["timestamp"]
                    grace_days = self._config.get("grace_period_days", 30)
                    deletion_at = self._rollback_deletion_at(
                        entry, scheduled_at, grace_days
                    )

                    # SECURITY: re-freezing a "zombie" account is ONE credential
                    # transition: the freeze state write (``deletion_status`` /
                    # ``deletion_at``) and retiring every auth session
                    # (``self._auth.logout_all``) must commit atomically. SQLite
                    # runs with isolation_level=None (each execute() commits
                    # immediately), so the old back-to-back autocommit writes
                    # left a half-transition: a failure or crash after the
                    # freeze but before the session revoke left a "frozen"
                    # account whose pre-freeze bearer sessions still had full
                    # access. Hold both writes in ONE transaction so a failure
                    # anywhere rolls the whole transition back. Fall back to
                    # legacy autocommit only for DB doubles / drivers that do
                    # not expose transaction control.
                    supports_txn = (
                        hasattr(self._db, "begin_transaction")
                        and hasattr(self._db, "commit")
                        and hasattr(self._db, "rollback")
                    )
                    if supports_txn:
                        self._db.begin_transaction()
                    try:
                        self._db.execute(
                            "UPDATE auth_users SET deletion_status = 'frozen', deletion_at = ? WHERE id = ?",
                            (deletion_at, user_id),
                        )
                        # Clear sessions again for safety
                        if self._auth:
                            self._auth.logout_all(user_id)
                        if supports_txn:
                            self._db.commit()
                    except Exception:
                        if supports_txn:
                            try:
                                self._db.rollback()
                            except (
                                Exception
                            ) as rb_exc:  # pragma: no cover - driver failure
                                logger.critical(
                                    "reaper re-freeze rollback failed for user %s: %s",
                                    user_id,
                                    rb_exc,
                                )
                        raise
            except Exception as e:
                logger.error(
                    f"Reaper: Rollback protection failed for user {user_id}: {e}"
                )

    @staticmethod
    def _rollback_deletion_at(entry: dict, scheduled_at: int, grace_days: int) -> int:
        """Resolve the ms-epoch ``deletion_at`` for a rollback re-freeze.

        The log entry ``timestamp`` is SECONDS while the ``deletion_at``
        column is MILLISECONDS. Prefer the authoritative ms ``deletion_at``
        recorded in the entry metadata (written by ``schedule`` and refreshed
        by ``DELAYED`` events) so an admin delay survives a DB restore;
        otherwise derive it from the log timestamp plus the grace period.
        Seconds-scale values are normalized to ms defensively.
        """
        try:
            metadata = entry.get("metadata") or {}
        except AttributeError:
            metadata = {}
        candidate = metadata.get("deletion_at") if isinstance(metadata, dict) else None
        if isinstance(candidate, bool):
            candidate = None
        if isinstance(candidate, (int, float)):
            candidate = int(candidate)
            if 0 < candidate < 100_000_000_000:
                # Seconds-scale epoch (admin-supplied or legacy) -> ms.
                candidate *= 1000
            if candidate > 0:
                return candidate
        return (int(scheduled_at) * 1000) + (int(grace_days) * 86400 * 1000)

    def _purge_lease_ms(self) -> int:
        """Bounded duration of one worker's claim over an account being purged."""
        raw = self._reaper_config.get("purge_lease_seconds", _PURGE_LEASE_MS // 1000)
        try:
            seconds = int(raw)
        except (TypeError, ValueError):
            seconds = _PURGE_LEASE_MS // 1000
        return max(_PURGE_LEASE_MIN_MS, min(seconds * 1000, _PURGE_LEASE_MAX_MS))

    def _claim_for_purge(self, user_id: int, now: int) -> "int | None":
        """Atomically lease one due frozen account for THIS worker.

        Returns the stamp written to ``auth_users.updated_at`` when this
        caller won, or ``None`` when a sibling worker already owns the
        account (its stamp lies in the future) or the account stopped being
        due (cancelled/delayed) between the due SELECT and this write.

        The conditional UPDATE is the single-winner decision, exactly like the
        DSAR/scheduled-message/push claims: a driver that cannot report an
        affected-row count is NOT a winner (fail closed), otherwise every node
        would purge.
        """
        claim_stamp = now + self._purge_lease_ms()
        cursor = self._db.execute(
            "UPDATE auth_users SET updated_at = ? "
            "WHERE id = ? AND deletion_status = 'frozen' AND deletion_at <= ? "
            "AND COALESCE(updated_at, 0) <= ?",
            (claim_stamp, user_id, now, now),
        )
        rowcount = getattr(cursor, "rowcount", None)
        if not isinstance(rowcount, int) or isinstance(rowcount, bool) or rowcount < 1:
            return None
        return claim_stamp

    def _release_purge_claim(
        self, user_id: int, claim_stamp: int, prior_updated_at: object
    ) -> None:
        """Restore the pre-claim stamp so a failed purge retries next cycle.

        Owner-guarded: only a row still carrying THIS worker's stamp is
        touched, so a lease that lapsed and was re-claimed by a sibling is
        never released underneath it. After a successful purge the row is
        gone and this is a no-op.
        """
        restore = prior_updated_at if isinstance(prior_updated_at, int) else 0
        try:
            self._db.execute(
                "UPDATE auth_users SET updated_at = ? WHERE id = ? AND updated_at = ?",
                (restore, user_id, claim_stamp),
            )
        except Exception as exc:
            # A failed release only delays the retry until the lease lapses.
            logger.debug(f"Reaper: could not release purge claim for {user_id}: {exc}")

    def _run_forever(self):
        interval = self._reaper_config.get("interval_hours", 24) * 3600
        while self._is_running:
            # HALT-FLAG GUARD: ``start()`` flips ``self._audit_halted``
            # when the chain could not be verified and the operator did
            # not override ``halt_on_invalid_audit``. Treat every cycle
            # entry as a no-op so the daemon never writes NEW rows to a
            # known-broken chain (which would silently extend a corrupt
            # history).  Operators can still re-init via a config flip
            # + restart without losing the halted signal otherwise.
            if getattr(self, "_audit_halted", False):
                logger.warning(
                    "Reaper: audit log chain is halted; skipping harvest cycle."
                )
                time.sleep(min(interval, 60))
                continue
            try:
                self.harvest()
            except Exception as e:
                logger.error(f"Reaper: Harvest cycle failed: {e}", exc_info=True)

            # Sleep in increments to allow faster shutdown
            for _ in range(int(interval / 10)):
                if not self._is_running:
                    break
                time.sleep(10)

    def harvest(self):
        """
        Main purge logic. Identifies and erases users past their grace period.
        Also cleans up expired passkey challenges.
        """
        # HALT-FLAG GUARD: skip every harvest cycle when the chain was
        # rejected at startup so we cannot write new rows against a
        # broken chain.  This sits alongside the ``_run_forever`` guard
        # so a direct invocation of ``harvest()`` (e.g. tests, cron,
        # admin trigger) is also a no-op.
        if getattr(self, "_audit_halted", False):
            logger.warning(
                "Reaper: ``harvest()`` called while audit chain is halted; refusing to run."
            )
            return
        # deletion_at is stored in MILLISECONDS (matching
        # DeletionMixin.schedule_account_deletion); compare in the same unit.
        now = int(time.time() * 1000)
        # SQLite reads ``LIMIT -1`` as *unlimited*, so a non-positive
        # configured ``batch_size`` would purge every frozen account in a
        # single cycle (and ``LIMIT 0`` would stall purges forever). Clamp to
        # at least one account per cycle.
        batch_size = max(1, int(self._reaper_config.get("batch_size", 50)))

        # Clean up expired auth artifacts and Suite download tickets.
        self._cleanup_passkey_challenges()
        self._cleanup_ws_tickets()
        self._cleanup_auth_sessions()
        self._cleanup_suite_tickets()

        # Find users ready for purge. A row whose ``updated_at`` is in the
        # future is leased by another worker's in-flight purge (or a crashed
        # one whose lease has not lapsed), so it is not selected here; that
        # keeps a busy batch from starving due rows behind claimed ones.
        purge_list = self._db.fetch_all(
            "SELECT id, username, updated_at FROM auth_users "
            "WHERE deletion_status = 'frozen' AND deletion_at <= ? "
            "AND COALESCE(updated_at, 0) <= ? LIMIT ?",
            (now, now, batch_size),
        )

        if not purge_list:
            return

        logger.info(f"Reaper: Beginning harvest for {len(purge_list)} accounts")

        # The admin_audit_log schema is fixed for the whole batch: resolving
        # target_user_id support once here avoids a real table+column lookup
        # (column_exists issues SQL) for every account. A failed probe leaves
        # the value as None so each purge still performs its own guarded
        # probe and reports its own failure, exactly as before the hoist.
        try:
            audit_has_target_col = self._db.column_exists(
                "admin_audit_log", "target_user_id"
            )
        except Exception as exc:
            logger.debug(
                "Reaper: admin_audit_log schema probe failed (%s); "
                "falling back to per-account probe",
                exc,
            )
            audit_has_target_col = None

        self._batch_audit_has_target_col = audit_has_target_col
        try:
            for user in purge_list:
                # Per-account error isolation: a single account whose erasure
                # raises must not abort the whole harvest cycle, or every other
                # scheduled deletion behind it is starved (a denial of service
                # on GDPR erasure). Record the failure as a tamper-evident audit
                # event naming the account with a fixed reason, then continue.
                uid = user["id"]
                # MULTI-WORKER: claim the account before any erasure side
                # effect. The due SELECT above is shared by every node, so
                # without this two workers purge the same account at once. A
                # lost claim means a sibling owns it this cycle; skip it and
                # never touch its data.
                claim_stamp = self._claim_for_purge(uid, now)
                if claim_stamp is None:
                    logger.debug(
                        f"Reaper: account {uid} is claimed by another worker; "
                        "skipping this cycle"
                    )
                    continue
                try:
                    self.purge_user(uid, user["username"])
                except Exception as exc:
                    self._log.log_event(
                        uid,
                        "PURGE_FAILED",
                        f"user:{uid}",
                        {"reason": "harvest_purge_exception"},
                    )
                    logger.error(
                        "Reaper: Purge failed for user %s (%s) during harvest; "
                        "continuing batch: %s",
                        uid,
                        user["username"],
                        exc,
                    )
                finally:
                    # Failed purges must be retryable immediately by the next
                    # cycle; a successful one has already deleted the row (the
                    # release is then a no-op). Owner-guarded so an expired
                    # lease re-claimed by a sibling is never released under it.
                    self._release_purge_claim(uid, claim_stamp, user["updated_at"])
        finally:
            # Direct purge callers must resolve this probe themselves.
            self._batch_audit_has_target_col = None

    def _cleanup_ws_tickets(self):
        """Purge expired single-use gateway tickets.

        auth_ws_tickets otherwise grows without bound: every gateway
        (re)connect mints a ticket and the expires_at index is useless if no
        row is ever deleted. The manager prunes lazily on mint; this sweep
        also covers deployments that stop minting tickets (idle instances).
        """
        try:
            result = self._db.execute(
                "DELETE FROM auth_ws_tickets WHERE expires_at < ?",
                (int(time.time() * 1000),),
            )
            removed = getattr(result, "rowcount", 0) or 0
            if removed > 0:
                logger.debug(f"Reaper: Cleaned up {removed} expired WS ticket(s)")
        except Exception as e:
            # The table may not exist on older databases; pruning is
            # best-effort and expired tickets are rejected on read anyway.
            logger.debug(f"Reaper: WS ticket cleanup skipped: {e}")

    def _cleanup_auth_sessions(self):
        """Purge auth-session rows that can no longer authenticate.

        ``auth_sessions`` gains a row per login and nothing ever removes them:
        logout/revocation and the per-user session cap only set
        ``revoked = 1``, so expired and revoked rows accumulate for the life
        of the deployment, together with their encrypted IP/User-Agent. Every
        consumer already rejects both states (the verifier, refresh, rotation
        and gateway-ticket paths all re-check expiry and ``revoked``), so the
        rows are dead weight -- and retaining personal data past its purpose
        is exactly what the deletion machinery exists to avoid.

        Only rows whose ``expires_at`` is already past the retention window
        are removed. A row that is merely revoked keeps its (possibly future)
        expiry until that passes, so a revocation in flight -- which reads the
        ids back to close cross-worker sockets -- always still sees its rows.
        """
        try:
            cutoff = int(time.time() * 1000) - _SESSION_CLEANUP_RETENTION_MS
            removed_total = 0
            for _ in range(_SESSION_CLEANUP_MAX_BATCHES):
                result = self._db.execute(
                    "DELETE FROM auth_sessions WHERE id IN ("
                    "SELECT id FROM auth_sessions WHERE expires_at < ? "
                    "ORDER BY id LIMIT ?)",
                    (cutoff, _SESSION_CLEANUP_BATCH),
                )
                removed = getattr(result, "rowcount", 0) or 0
                removed_total += removed
                # A short batch means the backlog is drained.
                if removed < _SESSION_CLEANUP_BATCH:
                    break
            if removed_total > 0:
                # A warm ``token_verify`` verdict would otherwise keep a
                # purged row authenticating for its short TTL: drop it after
                # the write, like every other session-state change.
                invalidate_pattern("token_verify:*")
                logger.debug(
                    f"Reaper: Cleaned up {removed_total} stale auth session(s)"
                )
        except Exception as e:
            # Best-effort: stale rows are still rejected on read, so a failed
            # sweep only costs space until the next cycle.
            logger.debug(f"Reaper: auth session cleanup skipped: {e}")

    def _cleanup_suite_tickets(self):
        """Remove redeemed/expired PlexiStash tickets when Suite is installed."""
        try:
            from src.core.suite.stash import StashManager

            removed = StashManager(self._db).cleanup_expired_tickets()
            if removed:
                logger.debug("Reaper: Cleaned up %d expired Suite ticket(s)", removed)
        except Exception as exc:
            # Suite is optional and its tables may not exist on older databases.
            logger.debug("Reaper: Suite ticket cleanup skipped: %s", exc)

    def _cleanup_passkey_challenges(self):
        """Clean up expired passkey challenges."""
        try:
            now = int(time.time() * 1000)  # milliseconds
            result = self._db.execute(
                "DELETE FROM auth_passkey_challenges WHERE expires_at < ?",
                (now,),
            )
            if result.rowcount > 0:
                logger.debug(
                    f"Reaper: Cleaned up {result.rowcount} expired passkey challenges"
                )
        except Exception as e:
            logger.error(f"Reaper: Failed to cleanup passkey challenges: {e}")

    def _purge_suite_data(self, user_id: int) -> list:
        """Erase user-owned Suite rows before removing the auth user.

        Suite tables are optional on older databases, so each statement is
        isolated. Child rows are removed before their parents for PostgreSQL
        installations with foreign keys enabled.

        PlexiSum workbook *content* lives in the blob store (``.plexisum``
        files) rather than the main database, so the Sum manager erases the
        files and its own metadata via ``purge_user_data`` when the module is
        initialized; the row-level deletes here are the schema-tolerant
        fallback for the remaining Suite tables.

        Returns the list of blob paths that could NOT be swept from external
        storage (empty when the managed purge ran or the user owned no
        workbooks). A non-empty return MUST be recorded by the caller: the
        GDPR row erasure still completes, but an operator blob sweep is due.
        """
        # Remove .plexisum files and Sum metadata through the manager so
        # workbook blobs do not leak on the storage adapter. This must run
        # before the row-level deletes below, which otherwise empty
        # sum_workbooks first and leave the files orphaned.
        #
        # Phase 1 — acquire a manager WITHOUT failing: any acquisition
        # problem (suite unimportable, manager never initialized, boot-time
        # setup unavailable) lands in ``manager_error`` and drops to the
        # row-level fallback. A genuine storage failure from an ACQUIRED
        # manager (phase 2) still raises so the cycle retries with the blob
        # pointers intact.
        sum_domain = None
        manager = None
        manager_error: Exception | None = None
        try:
            from src.core.suite import sum as sum_domain
        except Exception as exc:
            manager_error = exc
        else:
            try:
                manager = sum_domain.get_manager()
            except Exception:
                # Initialize through the same compatibility path as normal
                # boot before erasing any Sum rows.
                try:
                    import src.api as api

                    db = api.get_db()
                    if db is None:
                        raise RuntimeError("PlexiSum database unavailable")
                    manager = sum_domain.setup(
                        db,
                        servers_module=api.get_servers(),
                        media=api.get_media(),
                    )
                except Exception as exc:
                    manager = None
                    manager_error = exc

        if manager is not None and sum_domain is not None:
            # A configured Sum manager must be able to erase its external
            # workbook blobs before metadata is removed. Do not continue with
            # row deletion after a real storage failure, or the blob paths are
            # lost and the user's .plexisum files become orphaned.
            try:
                manager.purge_user_data(user_id)
            except Exception as exc:
                logger.error("Reaper: PlexiSum blob purge failed: %s", exc)
                raise
            unswept: list = []
        else:
            # The Sum manager is not initialized in this process (test,
            # self-test, or degraded boot) so no storage adapter can sweep
            # the external .plexisum blobs. Failing the whole GDPR erasure
            # here would leave the account frozen forever (scheduled
            # deletions never reaped); instead erase the metadata rows below
            # and return the blob paths so the caller records an operator
            # sweep.
            try:
                has_sum_tables = self._db.table_exists("sum_workbooks")
            except Exception as table_exc:
                # If the database cannot answer, assume the tables MAY exist
                # and run the (individually guarded, schema-tolerant) row
                # fallback below rather than skipping Sum erasure entirely.
                logger.debug(
                    "Reaper: Sum table probe failed (%s); attempting row fallback",
                    table_exc,
                )
                has_sum_tables = True
            if not has_sum_tables:
                logger.debug("Reaper: PlexiSum is not installed; skipping purge")
                unswept = []
            else:
                unswept = self._purge_sum_rows_fallback(
                    user_id, manager_error or RuntimeError("PlexiSum unavailable")
                )

        statements = (
            ("DELETE FROM suite_audit_log WHERE actor_id = ?", (user_id,)),
            (
                "DELETE FROM suite_audit_log WHERE resource_id IN "
                "(SELECT id FROM stash_items WHERE owner_id = ?)",
                (user_id,),
            ),
            ("DELETE FROM stash_download_tickets WHERE subject_id = ?", (user_id,)),
            (
                "DELETE FROM stash_grants WHERE created_by = ? OR "
                "(subject_type = 'user' AND subject_id = ?) OR item_id IN "
                "(SELECT id FROM stash_items WHERE owner_id = ?)",
                (user_id, str(user_id), user_id),
            ),
            (
                "DELETE FROM stash_versions WHERE created_by = ? OR item_id IN "
                "(SELECT id FROM stash_items WHERE owner_id = ?)",
                (user_id, user_id),
            ),
            ("DELETE FROM stash_items WHERE owner_id = ?", (user_id,)),
            ("DELETE FROM stash_collections WHERE owner_id = ?", (user_id,)),
        )
        for query, params in statements:
            try:
                self._db.execute(query, params)
            except Exception as exc:
                logger.debug("Reaper: optional Suite purge skipped: %s", exc)

        return unswept

    def _purge_sum_rows_fallback(self, user_id: int, cause: Exception) -> list:
        """Row-level Sum erasure when no Sum manager/storage adapter exists.

        Deletes the user's workbook metadata (child rows cascade from
        ``sum_workbooks`` via ``ON DELETE CASCADE``) and grants where the
        user is a subject on other people's workbooks. External ``.plexisum``
        blobs cannot be swept without the storage adapter, so their paths
        are collected and returned for an operator sweep (see ``purge_user``,
        which records them on the PURGED audit event).

        Every statement is individually guarded: the fallback is
        schema-tolerant across Suite versions and never vetoes the core
        account erasure.
        """
        blob_paths: list = []
        workbook_ids: list = []

        def _collect(query: str, params: tuple) -> None:
            try:
                rows = self._db.fetch_all(query, params)
            except Exception as exc:
                logger.debug("Reaper: Sum blob-path probe skipped: %s", exc)
                return
            for row in rows or []:
                try:
                    path = row.get("blob_path") if isinstance(row, dict) else row[0]
                except (AttributeError, IndexError, KeyError, TypeError) as exc:
                    logger.debug(f"reaper: unreadable blob row skipped: {exc}")
                    continue
                if path:
                    blob_paths.append(path)

        try:
            try:
                rows = self._db.fetch_all(
                    "SELECT id, blob_path FROM sum_workbooks WHERE owner_id = ?",
                    (user_id,),
                )
            except Exception as exc:
                logger.debug("Reaper: Sum workbook probe skipped: %s", exc)
                rows = []
            for row in rows or []:
                try:
                    if isinstance(row, dict):
                        workbook_ids.append(row["id"])
                        if row.get("blob_path"):
                            blob_paths.append(row["blob_path"])
                    else:
                        workbook_ids.append(row[0])
                        if row[1]:
                            blob_paths.append(row[1])
                except (AttributeError, IndexError, KeyError, TypeError) as exc:
                    logger.debug(f"reaper: unreadable workbook row skipped: {exc}")
                    continue
            if workbook_ids:
                placeholders = ",".join("?" * len(workbook_ids))
                ids = tuple(workbook_ids)
                _collect(
                    "SELECT blob_path FROM sum_snapshots WHERE "
                    f"workbook_id IN ({placeholders})",
                    ids,
                )
                _collect(
                    "SELECT blob_path FROM sum_revision_blobs WHERE "
                    f"workbook_id IN ({placeholders})",
                    ids,
                )
        except Exception as exc:
            logger.debug("Reaper: Sum blob-path collection skipped: %s", exc)

        for query, params in (
            ("DELETE FROM sum_grants WHERE subject_id = ?", (user_id,)),
            ("DELETE FROM sum_workbooks WHERE owner_id = ?", (user_id,)),
        ):
            try:
                self._db.execute(query, params)
            except Exception as exc:
                logger.debug("Reaper: Sum row fallback skipped: %s", exc)

        if blob_paths or workbook_ids:
            logger.error(
                "Reaper: purged user %s without a Sum storage adapter "
                "(%s); erased %d workbook row(s) but %d external blob(s) "
                "need an operator sweep: %s",
                user_id,
                cause,
                len(workbook_ids),
                len(blob_paths),
                ", ".join(str(p) for p in blob_paths[:10]),
            )
        else:
            logger.debug(
                "Reaper: Sum row fallback for user %s: no workbooks owned (%s)",
                user_id,
                cause,
            )
        return blob_paths

    def _purge_dsar_data(self, user_id: int) -> list:
        """Erase the user's DSAR rows and any export object they still hold.

        ``dsar_requests`` has no foreign key to ``auth_users``, so the core
        erasure below never reached it: after a purge the rows kept the
        erased user id and, for any request still ``ready``, the backend
        path of an export that is a full PII archive. This deletes each
        export through the storage backend that wrote it (so S3/RustFS keys
        keep their configured prefix), then the manifest and request rows.

        Like the Suite sweep, this never vetoes the account erasure: a
        backend failure is logged and the storage path is returned so the
        caller can record an operator sweep on the PURGED audit event.
        """
        unswept: list = []
        try:
            rows = self._db.fetch_all(
                "SELECT * FROM dsar_requests WHERE user_id = ?", (user_id,)
            )
        except Exception as exc:
            logger.debug("Reaper: DSAR purge skipped (no rows readable): %s", exc)
            return unswept

        if rows:
            from src.core.dsar.manager import DSARManager

            manager = DSARManager(self._db)
            for row in rows:
                request = dict(row)
                path = request.get("storage_path")
                if not path:
                    continue
                # A erasure must not become a cross-subject delete: a
                # tampered row for this user whose object name carries a
                # different request id would otherwise scrub that other
                # subject's export. Report it as unswept for an operator.
                if not _dsar_export_path_is_bound_to_request(request):
                    logger.warning(
                        "Reaper: DSAR export path for request %s names a "
                        "different request; refusing to scrub another "
                        "subject's data",
                        request.get("id"),
                    )
                    unswept.append(path)
                    continue
                try:
                    if not manager._scrub_export_files(request):
                        unswept.append(path)
                except Exception as exc:
                    logger.error(
                        "Reaper: DSAR export scrub failed for request %s: %s",
                        request.get("id"),
                        exc,
                    )
                    unswept.append(path)

        # Manifest rows are children of the request rows (ON DELETE CASCADE
        # is not enforced on every engine/connection), so delete them first.
        for query, params in (
            (
                "DELETE FROM dsar_export_manifest WHERE request_id IN "
                "(SELECT id FROM dsar_requests WHERE user_id = ?)",
                (user_id,),
            ),
            ("DELETE FROM dsar_requests WHERE user_id = ?", (user_id,)),
        ):
            try:
                self._db.execute(query, params)
            except Exception as exc:
                logger.error("Reaper: DSAR row purge failed: %s", exc)

        if rows:
            logger.info(
                "Reaper: erased %d DSAR request row(s) for user %s",
                len(rows),
                user_id,
            )
        return unswept

    def _purge_user_memberships(self, user_id: int) -> None:
        """Delete a purged user's server memberships and their role grants.

        ``srv_member_roles`` (child) must go before ``srv_members``
        (parent). Without a transaction a sibling role grant landing
        between those two statements survived the parent delete as an
        orphaned grant row for a deleted member (foreign keys are off on
        the SQLite purge paths), or aborted the parent delete on
        FK-enforcing engines after the child delete had already
        autocommitted -- the same window ``purge_server_recursive`` was
        fixed for in erasure. Hold both deletes (plus the re-sweep) in
        one transaction when the DB supports it (nested calls nest as
        savepoints; doubles without transaction control keep the legacy
        autocommit path), retry child-then-parent when an interleaved
        grant makes the parent delete fail, and finish with a sweep
        keyed on the member-id snapshot taken here so a grant landing
        between this sweep's own child and parent deletes is caught too.
        """
        member_ids: list = []
        try:
            rows = self._db.fetch_all(
                "SELECT id FROM srv_members WHERE user_id = ?", (user_id,)
            )
        except Exception:
            rows = None
        for row in rows or []:
            try:
                raw = row["id"] if isinstance(row, dict) else row[0]
                member_ids.append(int(raw))
            except Exception:
                continue

        def _delete_roles_then_members() -> None:
            for attempt in range(3):
                self._db.execute(
                    "DELETE FROM srv_member_roles WHERE member_id IN "
                    "(SELECT id FROM srv_members WHERE user_id = ?)",
                    (user_id,),
                )
                try:
                    self._db.execute(
                        "DELETE FROM srv_members WHERE user_id = ?", (user_id,)
                    )
                    return
                except Exception:
                    if attempt == 2:
                        raise

        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            _delete_roles_then_members()
            # Sibling-grant/join sweep: restate the child-before-parent
            # deletes for a grant (or fresh join) that landed after the
            # first child delete, then sweep the snapshot member ids --
            # after the parent rows are gone the user_id subquery above
            # can no longer resolve them.
            _delete_roles_then_members()
            for start in range(0, len(member_ids), 400):
                chunk = member_ids[start : start + 400]
                placeholders = ",".join("?" * len(chunk))
                self._db.execute(
                    f"DELETE FROM srv_member_roles WHERE member_id IN ({placeholders})",
                    tuple(chunk),
                )
        except Exception:
            if supports_txn:
                try:
                    self._db.rollback()
                except Exception:
                    pass
            raise
        if supports_txn:
            self._db.commit()

    def purge_user(self, user_id: int, username: str):
        """
        Performs a full idempotent erasure of a user account.

        ``harvest`` binds the batch-invariant schema probe on the instance
        for the duration of the batch; direct callers see no binding and
        still probe per call, preserving their behaviour and signature.
        """
        logger.info(f"Reaper: Purging user {user_id} ({username})")

        # AUDIT-FIRST: mirror ``force_purge_account`` -- an irreversible
        # erasure must never proceed without a tamper-evident deletion-audit
        # record. ``DeletionLog.log_event`` reports a failed append (missing
        # chain key or write error) by returning ``None``. The final PURGED
        # event below is written only AFTER every erasure side effect, so
        # checking that result alone cannot prevent an unaudited purge.
        # Write and verify a preflight audit row BEFORE touching any data so
        # both the scheduled-harvest path and direct purge callers fail closed
        # when the deletion-audit backing store is unavailable.
        audit_checksum = self._log.log_event(
            user_id,
            "PURGE_STARTED",
            f"user:{user_id}",
            {"username": username},
        )
        if not audit_checksum:
            logger.error(
                "AUDIT-MISMATCH: reaper could not write the deletion audit "
                "row for user %s; refusing erasure",
                user_id,
            )
            raise RuntimeError("Deletion audit log unavailable; purge refused")

        try:
            # 1. Anonymize Messages (author_id has NOT NULL constraint, keep it)
            if self._config.get("anonymize_content", True):
                self._db.execute(
                    "UPDATE msg_messages SET content = '[This message was sent by a deleted user]' WHERE author_id = ?",
                    (user_id,),
                )
            else:
                self._db.execute(
                    "DELETE FROM msg_messages WHERE author_id = ?", (user_id,)
                )

            # 2. Scrub Media (Avatars, Attachments)
            try:
                from src.core import avatars

                avatars.delete_user_avatar(user_id)
            except Exception as me:
                logger.warning(
                    f"Reaper: Failed to scrub some media for {user_id}: {me}"
                )

            # 2b. Scrub/delete artifact & transcript data (voice calls, call
            # artifacts, transcripts, and collaborative ops).
            try:
                from src.core.artifacts.privacy import anonymize_user_artifacts

                anonymize_user_artifacts(self._db, user_id, self._config)
            except Exception as ae:
                logger.warning(
                    f"Reaper: Failed to scrub artifact data for {user_id}: {ae}"
                )

            # 2c. Erase what the account owned beyond its own row: servers (with
            # their channels, conversations and messages), conversations left
            # with no participant, and uploaded media in object storage. Without
            # this the account's data stayed behind owned by a user id that no
            # longer exists, where nobody could administer or erase it.
            unswept_media: list = []
            try:
                from src.core.erasure import erase_user_residue

                residue = erase_user_residue(self._db, user_id)
                unswept_media = residue.get("media_unswept") or []
            except Exception as ee:
                logger.warning(
                    f"Reaper: Failed to erase owned servers/conversations/media "
                    f"for {user_id}: {ee}",
                    exc_info=True,
                )

            # 3. Final Database Erasure
            # Order matters: child tables before parent tables to respect FK constraints.
            # The Suite sweep returns external blob paths it could not delete
            # (manager-unavailable fallback); they are recorded on the PURGED
            # audit event below so operators can sweep them.
            unswept_suite_blobs = self._purge_suite_data(user_id)
            unswept_dsar_exports = self._purge_dsar_data(user_id)
            self._db.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
            self._db.execute("DELETE FROM auth_devices WHERE user_id = ?", (user_id,))
            self._db.execute(
                "DELETE FROM rel_friends WHERE user_id = ? OR friend_id = ?",
                (user_id, user_id),
            )
            self._db.execute(
                "DELETE FROM rel_blocked WHERE blocker_id = ? OR blocked_id = ?",
                (user_id, user_id),
            )
            self._db.execute(
                "DELETE FROM rel_friend_requests WHERE sender_id = ? OR recipient_id = ?",
                (user_id, user_id),
            )
            self._db.execute(
                "DELETE FROM admin_role_assignments WHERE admin_id = ?",
                (user_id,),
            )
            # Purging an admin must also revoke its admin bearer sessions.
            # SessionMixin.validate_session only rejects tokens for accounts
            # with auth_users.account_locked = 1; once the auth_users row is
            # erased below, that guard no longer fires, so without this
            # delete a purged admin keeps a valid admin token until natural
            # expiry. Role assignments above are already removed for the
            # same reason, so this admin table is known to exist here.
            self._db.execute(
                "DELETE FROM admin_sessions WHERE admin_id = ?",
                (user_id,),
            )
            # The admin-panel row is linked to the auth account by USERNAME as
            # often as by id equality (``admin_users.id`` is minted
            # independently), and ``validate_session`` accepts a token while no
            # matching ``auth_users`` row exists -- which is exactly the state
            # after the erase below. Retire the username-linked sessions too,
            # before the auth row disappears, so a purged admin's bearer cannot
            # outlive the account.
            self._db.execute(
                "DELETE FROM admin_sessions WHERE admin_id IN ("
                "SELECT a.id FROM admin_users a "
                "JOIN auth_users u ON u.username = a.username "
                "WHERE u.id = ?)",
                (user_id,),
            )
            self._purge_user_memberships(user_id)
            self._db.execute(
                "DELETE FROM srv_onboarding_progress WHERE user_id = ?", (user_id,)
            )
            # Tables without ON DELETE CASCADE on auth_users FK must be deleted explicitly
            # Delete admin_notes first (references feedback.ticket_id)
            # Use a two-step approach to avoid foreign key constraint issues
            try:
                # First, get all feedback IDs for this user
                feedback_ids = self._db.fetch_all(
                    "SELECT id FROM feedback WHERE user_id = ?", (user_id,)
                )
                if feedback_ids:
                    # Extract IDs from rows (handle both dict and tuple formats)
                    ids_to_delete = []
                    for row in feedback_ids:
                        if isinstance(row, dict):
                            ids_to_delete.append(row["id"])
                        else:
                            ids_to_delete.append(row[0])

                    # Delete admin_notes for these feedback IDs
                    if ids_to_delete:
                        placeholders = ",".join("?" * len(ids_to_delete))
                        self._db.execute(
                            f"DELETE FROM admin_notes WHERE ticket_id IN ({placeholders})",
                            tuple(ids_to_delete),
                        )
            except Exception as e:
                logger.warning(
                    f"Reaper: Failed to delete admin_notes for user {user_id}: {e}"
                )

            # Now delete feedback entries
            self._db.execute("DELETE FROM feedback WHERE user_id = ?", (user_id,))
            self._db.execute(
                "DELETE FROM message_reports WHERE reporter_id = ? OR reported_user_id = ?",
                (user_id, user_id),
            )
            audit_has_target_col = getattr(self, "_batch_audit_has_target_col", None)
            if audit_has_target_col is None:
                # Direct caller outside a harvest batch: preserve the
                # legacy per-account probe inside the purge try/except.
                audit_has_target_col = self._db.column_exists(
                    "admin_audit_log", "target_user_id"
                )
            if audit_has_target_col:
                self._db.execute(
                    "DELETE FROM admin_audit_log WHERE admin_id = ? OR target_user_id = ?",
                    (user_id, user_id),
                )
            else:
                self._db.execute(
                    "DELETE FROM admin_audit_log WHERE admin_id = ?",
                    (user_id,),
                )
            self._db.execute(
                "DELETE FROM media_hash_reports WHERE reporter_id = ?", (user_id,)
            )
            self._db.execute("DELETE FROM auth_users WHERE id = ?", (user_id,))
            self._db.execute(
                "DELETE FROM auth_deletion_records WHERE user_id = ?", (user_id,)
            )

            # 4. Final Log Entry
            purged_metadata: dict = {"username": username}
            if unswept_suite_blobs:
                # Cap the stored paths; the count is authoritative.
                purged_metadata["suite_blobs_unswept"] = len(unswept_suite_blobs)
                purged_metadata["suite_blob_paths"] = [
                    str(p) for p in unswept_suite_blobs[:50]
                ]
            if unswept_dsar_exports:
                purged_metadata["dsar_exports_unswept"] = len(unswept_dsar_exports)
                purged_metadata["dsar_export_paths"] = [
                    str(p) for p in unswept_dsar_exports[:50]
                ]
            if unswept_media:
                purged_metadata["media_objects_unswept"] = len(unswept_media)
                purged_metadata["media_object_paths"] = [
                    str(p) for p in unswept_media[:50]
                ]
            # purge_user deletes the session rows directly rather than going
            # through logout_all, so it must clear the verify verdict cache and
            # close live gateway sockets itself. Without both, a socket that
            # authenticated before the purge stays usable server-side, and a
            # cached verdict can outlive the erased sessions. The close below is
            # worker-local, so also publish the user-wide revocation: every
            # sibling worker must drop its own sockets for the erased account.
            invalidate_pattern("token_verify:*")
            try:
                from src.core.events.gateway_emit import emit_security_alert

                emit_security_alert(user_id, "session_revoked", detail={"revoke": True})
            except Exception as alert_exc:
                logger.debug(f"session_revoked alert not emitted: {alert_exc}")
            close_user_gateway_connections(user_id, "Account deleted")

            self._log.log_event(user_id, "PURGED", f"user:{user_id}", purged_metadata)

            logger.info(f"Reaper: Successfully purged user {user_id}")
        except Exception as e:
            logger.error(
                f"Reaper: Purge failed for user {user_id}: {e}. "
                f"User will be picked up in next harvest cycle.",
                exc_info=True,
            )
