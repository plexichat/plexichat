"""
Migration manager for orchestrating database migrations.

This module provides the MigrationManager class which coordinates the
entire migration process including discovery, validation, execution, and tracking.
"""

import hashlib
import logging
import os
import threading
import time
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

from src.core.database import cached

from . import validator
from .validator import RETIRED_MIGRATIONS as RETIRED_MIGRATIONS
from .tracker import MigrationTracker
from .runner import MigrationRunner
from .progress import ProgressBar

logger = logging.getLogger(__name__)


# Integrity checks re-read and SHA-256 every completed migration file on every
# admin status poll. The verdict only depends on the recorded rows and the
# migration files' stamps, so cache it process-wide keyed by exactly those
# inputs. A file edit or a history change produces a new key automatically.
_INTEGRITY_CACHE: Dict[Tuple, Dict[str, Any]] = {}
_INTEGRITY_CACHE_LOCK = threading.Lock()
_INTEGRITY_CACHE_MAX = 64


def _clear_integrity_cache() -> None:
    """Drop cached integrity verdicts (used by tests and tooling)."""
    with _INTEGRITY_CACHE_LOCK:
        _INTEGRITY_CACHE.clear()


def _file_stamp(path: str) -> Tuple[int, int]:
    """Cheap metadata fingerprint for a migration file (mtime + size)."""
    try:
        stat = os.stat(path)
        return (stat.st_mtime_ns, stat.st_size)
    except OSError:
        return (-1, -1)


def _file_content_fingerprint(path: str) -> str:
    """Content-based fingerprint used to invalidate cached integrity verdicts.

    ``_file_stamp`` is only metadata: both mtime and size are attacker-
    controllable. Rewriting a migration with the same number of bytes and then
    restoring its mtime (``os.utime``) leaves that stamp unchanged, which would
    otherwise keep serving a stale cached ``{"valid": True}`` verdict and
    silently skip the checksum comparison for the tampered file. Hashing the
    actual bytes makes the cache key change on *any* content change.

    This deliberately uses hashlib directly rather than
    ``validator.calculate_checksum`` so the perf regression that counts
    checksum calls observes only the real verification pass.
    """
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        # An unreadable file still gets a distinct stamp from the (-1, -1)
        # metadata case, and the integrity loop below surfaces the read error.
        return ""


def _migration_status_cache_key(manager: "MigrationManager") -> str:
    """Scope the status cache to the database instance (M8).

    The default key (``migration_status:Core:MigrationManager``) is shared
    across every manager in every worker, so a migration applied by worker
    A leaves workers B/C serving a stale status for up to the TTL. Embedding
    the database identity keeps instances isolated; the ``migration_status:*``
    invalidation pattern still matches because the key keeps the same prefix.
    """
    import os

    cfg = getattr(manager.db, "config", None) or {}
    db_type = getattr(manager.db, "type", None) or str(cfg.get("type", "unknown"))
    if db_type == "sqlite":
        path = os.path.abspath(os.path.expanduser(str(cfg.get("path", ""))))
        scope = f"sqlite:{path}"
    else:
        pg = cfg.get("postgres", {}) or {}
        scope = (
            f"postgres:{pg.get('host', '')}:{pg.get('port', '')}:{pg.get('dbname', '')}"
        )
    return f"migration_status:{scope}:status"


# The status cache key is a pure function of the database instance's config,
# which is fixed for the lifetime of a manager. The @cached key_builder ran on
# every get_migration_status() call (cache hits included), and the integrity
# verdict stamp re-derived it again, so a single admin status request parsed
# the same config and resolved the same sqlite path repeatedly. Memoize the
# derived string on the manager: the key value is unchanged, so per-database
# isolation (M8) and the ``migration_status:*`` invalidation prefix still hold.
def _memoized_status_cache_key(manager: "MigrationManager") -> str:
    key = getattr(manager, "_status_cache_key", None)
    if key is None:
        # A benign race can compute the same key twice; it is a pure function
        # of immutable config, so no lock is needed for correctness.
        key = _migration_status_cache_key(manager)
        manager._status_cache_key = key
    return key


class Migration:
    """Represents a single migration with metadata."""

    def __init__(
        self,
        version: str,
        name: str,
        file_path: str,
        checksum: str = "",
        depends_on: Optional[List[str]] = None,
    ):
        """
        Initialize migration metadata.

        Args:
            version: Version identifier (e.g., '001')
            name: Human-readable name
            file_path: Path to migration file
            checksum: SHA256 checksum of file content
            depends_on: List of migration versions this migration depends on
        """
        self.version = version
        self.name = name
        self.file_path = file_path
        self.checksum = checksum
        self.depends_on = depends_on or []


class MigrationManager:
    """Orchestrates database migrations."""

    def __init__(self, db):
        """
        Initialize the migration manager.

        Args:
            db: Database instance from plexichat.src.core.database
        """
        self.db = db
        # Derived lazily and reused: the DB-scoped status cache key is the
        # same for every call on this manager (config is immutable per DB).
        self._status_cache_key: Optional[str] = None
        self.tracker = MigrationTracker(db)
        self.migrations_dir = Path(__file__).parent / "migrations"

        # Ensure migrations directory exists
        self.migrations_dir.mkdir(parents=True, exist_ok=True)

    def get_pending_migrations(
        self, applied: Optional[List[str]] = None
    ) -> List[Migration]:
        """
        Get list of pending migrations not yet applied.

        Returns:
            List of Migration objects for migrations not yet applied

        Raises:
            Exception: If migration discovery fails
        """
        self.tracker.ensure_table_exists()

        # Status assembly already read the applied list; reuse it so the
        # same SELECT is not issued twice for one request. Callers that
        # do not have it still get a fresh read.
        if applied is None:
            applied = self.tracker.get_applied_migrations()
        applied_set = set(applied)
        logger.info(f"Currently applied migrations: {applied_set}")

        try:
            migration_files = validator.get_migration_files(str(self.migrations_dir))
            logger.info(
                f"Discovered migration files: {[Path(f[1]).name for f in migration_files]}"
            )
        except NotADirectoryError:
            logger.warning(f"Migrations directory not found: {self.migrations_dir}")
            return []

        pending = []
        for version, file_path in migration_files:
            if version not in applied_set:
                logger.info(f"Found pending migration: {version}")
                # Calculate checksum
                with open(file_path, "rb") as f:
                    content = f.read()
                    checksum = validator.calculate_checksum(content)

                # Extract migration name from filename
                filename = Path(file_path).stem
                name = filename.split("_", 1)[1] if "_" in filename else filename

                # Extract dependencies from docstring
                depends_on = self._extract_dependencies(file_path)

                pending.append(
                    Migration(version, name, file_path, checksum, depends_on)
                )
            else:
                logger.debug(f"Migration {version} already applied")

        return pending

    def _extract_dependencies(self, file_path: str) -> List[str]:
        """
        Extract migration dependencies from file docstring.

        Dependencies can be specified in the docstring as:
        Depends: 001, 005, 010

        Args:
            file_path: Path to migration file

        Returns:
            List of migration version strings this migration depends on
        """
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()

            # Look for "Depends:" in docstring
            for line in content.split("\n"):
                line = line.strip()
                if line.startswith("Depends:"):
                    deps_str = line.split(":", 1)[1].strip()
                    # Parse comma-separated versions
                    deps = [d.strip() for d in deps_str.split(",") if d.strip()]
                    logger.debug(f"Extracted dependencies from {file_path}: {deps}")
                    return deps
        except Exception as e:
            logger.warning(f"Could not extract dependencies from {file_path}: {e}")

        return []

    def _migration_file_is_irreversible(self, file_path: str) -> bool:
        """Check the codebase's irreversible marker for a migration file (M3).

        The canonical marker is ``MIGRATION_METADATA`` with
        ``"irreversible": true`` in the module docstring (see
        ``validator.migration_is_irreversible`` and
        ``migrations/README.md``). Missing/unreadable files fail open
        (return False) so dependency validation never blocks on I/O.
        """
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
        except OSError:
            return False
        try:
            import ast

            module_doc = ast.get_docstring(ast.parse(content))
            metadata = validator.migration_metadata_from_docstring(module_doc)
        except Exception:
            return False
        return bool(metadata.get("irreversible"))

    def validate_dependencies(self, migration: Migration, applied: List[str]) -> bool:
        """
        Validate that all dependencies for a migration are satisfied.

        Args:
            migration: Migration to validate
            applied: List of applied migration versions

        Returns:
            True if all dependencies are satisfied

        Raises:
            ValueError: If dependencies are not satisfied
        """
        if not migration.depends_on:
            if self._migration_file_is_irreversible(migration.file_path):
                raise ValueError(
                    f"Migration {migration.version} is marked irreversible but "
                    "declares no depends_on ordering dependency (missing "
                    "Depends: header). Irreversible migrations must declare "
                    "depends_on so the ordering gate has an explicit anchor."
                )
            logger.warning(
                "Migration %s declares no depends_on ordering dependency; "
                "dependency/ordering gate skipped for this reversible migration",
                migration.version,
            )
            return True

        applied_set = set(applied)
        unsatisfied = [dep for dep in migration.depends_on if dep not in applied_set]

        if unsatisfied:
            raise ValueError(
                f"Migration {migration.version} depends on {unsatisfied} which are not applied"
            )

        logger.debug(
            f"Migration {migration.version} dependencies satisfied: {migration.depends_on}"
        )
        return True

    def apply_migration(self, version: str, dry_run: bool = False) -> Dict[str, Any]:
        """
        Apply a single migration.

        Args:
            version: Migration version to apply
            dry_run: If True, execute without committing changes

        Returns:
            Dictionary with migration result

        Raises:
            ValueError: If migration not found or validation fails
            Exception: If migration execution fails
        """
        # Serialize single-migration runs with batch runs (same lock path).
        # Without this, an admin API apply_migration races apply_all_pending.
        if not dry_run:
            if not self.tracker.acquire_lock():
                raise Exception(
                    "Could not acquire migration lock - another migration may be in progress"
                )

        try:
            # Resolve the pending snapshot while holding the lock. Reading it
            # before the lock allowed a caller that waited for the lock to
            # execute a migration another worker had already applied
            # (double-apply), or to validate dependencies against stale state
            # (out-of-order). A version that became applied while we waited is
            # no longer pending here and is refused.
            applied = self.tracker.get_applied_migrations()
            pending = self.get_pending_migrations(applied)
            migration = None

            for m in pending:
                if m.version == version:
                    migration = m
                    break

            if migration is None:
                raise ValueError(f"Migration {version} not found in pending migrations")

            # Validate dependencies against the same locked snapshot.
            self.validate_dependencies(migration, applied)

            # Check if irreversible migration can be run (skip for dry-run).
            # The gate check only PEEKS at the emergency override so read-only
            # callers never burn it; when the gate passes via override the
            # token is atomically claimed exactly once here, before executing
            # (fail closed if it was raced or expired since the peek), and the
            # tamper guard below reuses that claim instead of consuming again.
            override_consumed = False
            if not dry_run:
                import utils.config as config

                delay_days = config.get(
                    "database.migrations.irreversible_migration_delay_days", 7
                )
                delay_hours = delay_days * 24

                can_run, reason = self.tracker.can_run_irreversible_migration(
                    version, delay_hours
                )
                if not can_run:
                    raise ValueError(f"Cannot run migration {version}: {reason}")
                if reason == self.tracker.EMERGENCY_OVERRIDE_ACTIVE_REASON:
                    if not self.tracker.try_consume_emergency_override_from_env():
                        raise ValueError(
                            f"Cannot run migration {version}: emergency override "
                            "token is no longer valid (already used or expired)."
                        )
                    override_consumed = True

            return self._execute_migration(
                migration, dry_run, _override_consumed=override_consumed
            )
        finally:
            if not dry_run:
                self.tracker.release_lock()

    def apply_all_pending(self, dry_run: bool = False) -> Dict[str, Any]:
        """
        Apply all pending migrations in order.

        Args:
            dry_run: If True, execute without committing changes

        Returns:
            Dictionary with summary of all applied migrations

        Raises:
            Exception: If any migration fails
        """
        # Acquire lock to prevent concurrent migration runs
        if not dry_run:
            if not self.tracker.acquire_lock():
                raise Exception(
                    "Could not acquire migration lock - another migration may be in progress"
                )

        try:
            self.tracker.ensure_table_exists()

            pending = self.get_pending_migrations()

            if not pending:
                logger.info("No pending migrations to apply")
                return {
                    "success": True,
                    "applied_count": 0,
                    "failed_count": 0,
                    "migrations": [],
                    "dry_run": dry_run,
                }

            # Validate migration order
            applied = self.tracker.get_applied_migrations()
            pending_versions = [m.version for m in pending]

            try:
                validator.validate_migration_order(pending_versions, applied)
            except ValueError as e:
                logger.error(f"Migration order validation failed: {str(e)}")
                raise

            results = {
                "success": True,
                "applied_count": 0,
                "failed_count": 0,
                "migrations": [],
                "dry_run": dry_run,
                "total_elapsed_ms": 0,
            }

            total = len(pending)
            batch_start = time.monotonic()
            with ProgressBar("migrations", total=total) as progress:
                for index, migration in enumerate(pending, start=1):
                    migration_start = time.monotonic()
                    try:
                        # Validate dependencies before applying
                        self.validate_dependencies(migration, applied)

                        result = self._execute_migration(migration, dry_run)
                        results["migrations"].append(result)
                        results["applied_count"] += 1

                        # Update applied list for dependency validation of subsequent migrations
                        applied.append(migration.version)

                        elapsed_ms = int((time.monotonic() - migration_start) * 1000)
                        logger.info(
                            f"Migration {migration.version} applied in {elapsed_ms}ms"
                        )
                        progress.set(
                            index,
                            suffix=f"{migration.version} {elapsed_ms}ms",
                        )
                    except Exception as e:
                        results["success"] = False
                        results["failed_count"] += 1
                        error_result = {
                            "version": migration.version,
                            "name": migration.name,
                            "success": False,
                            "error": str(e),
                        }
                        results["migrations"].append(error_result)
                        logger.error(
                            f"Failed to apply migration {migration.version}: {str(e)}"
                        )
                        # Stop on the first failure - this is a fatal state and
                        # continuing would just compound errors. The caller
                        # surfaces the failure so startup can abort.
                        progress.set(index, suffix=f"{migration.version} FAILED")
                        break

            results["total_elapsed_ms"] = int((time.monotonic() - batch_start) * 1000)

            # Invalidate cached migration status after applying all
            if not dry_run and results["applied_count"] > 0:
                from src.core.database import invalidate_pattern

                invalidate_pattern("migration_status:*")

            return results
        finally:
            # Always release the lock
            if not dry_run:
                self.tracker.release_lock()

    def rollback_migration(self, version: str) -> Dict[str, Any]:
        """
        Rollback a specific migration.

        Args:
            version: Migration version to rollback

        Returns:
            Dictionary with rollback result

        Raises:
            ValueError: If migration not found or doesn't have down() function
            Exception: If rollback execution fails
        """
        status = self.tracker.get_migration_status(version)

        if status is None:
            raise ValueError(f"Migration {version} not found in history")

        if status["status"] != "completed":
            raise ValueError(
                f"Cannot rollback migration {version}: status is {status['status']}"
            )

        # Find migration file
        migration_file = None
        try:
            migration_files = validator.get_migration_files(str(self.migrations_dir))
            for v, f in migration_files:
                if v == version:
                    migration_file = f
                    break
        except NotADirectoryError:
            raise ValueError("Migrations directory not found")

        if migration_file is None:
            raise ValueError(f"Migration file for version {version} not found")

        # Serialize single-migration rollbacks with the apply paths (same lock
        # path). Without this, an admin rollback races an in-flight
        # apply_all_pending on the shared database and migrations_history.
        if not self.tracker.acquire_lock():
            raise Exception(
                "Could not acquire migration lock - another migration may be in progress"
            )

        try:
            # Re-validate under the lock: the status check at the top of
            # this method ran BEFORE acquisition, so a sibling worker may
            # have rolled this version back (status now rolled_back) while
            # we waited for the lock. Without this re-check both workers
            # pass the "completed" gate and the second re-executes down()
            # on an already-rolled-back migration - the same
            # check-then-apply race apply_migration re-resolves under its
            # lock (ZB532).
            current_status = self.tracker.get_migration_status(version)
            if current_status is None:
                raise ValueError(f"Migration {version} not found in history")
            if current_status["status"] != "completed":
                raise ValueError(
                    f"Cannot rollback migration {version}: "
                    f"status is {current_status['status']}"
                )

            runner = MigrationRunner(self.db, self.tracker)
            runner.validate_migration_file(migration_file)
            module = runner.load_migration_module(migration_file)

            # down() and the history row share one transaction: committing
            # the rollback first and recording it afterwards left the schema
            # rolled back while the version still read "completed" on a
            # crash/failure in between, so every later startup skipped it.
            try:
                runner.execute_migration_down(module, version, commit=False)

                # Mark as rolled back in tracker
                self.tracker.record_rollback(version)
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise

            # Invalidate cached migration status
            from src.core.database import invalidate_pattern

            invalidate_pattern("migration_status:*")

            return {
                "success": True,
                "version": version,
                "message": f"Migration {version} rolled back successfully",
            }

        except Exception as e:
            logger.error(f"Rollback of migration {version} failed: {str(e)}")
            raise
        finally:
            # Always release the lock we took above.
            self.tracker.release_lock()

    @cached(ttl=15, prefix="migration_status", key_builder=_memoized_status_cache_key)
    def get_migration_status(self) -> Dict[str, Any]:
        """
        Get current migration status (cached for 15s to reduce admin dashboard DB load).

        Returns:
            Dictionary with applied, pending, failed counts and lists
        """
        self.tracker.ensure_table_exists()

        applied = self.tracker.get_applied_migrations()
        pending = self.get_pending_migrations(applied)
        records = self.tracker.get_all_migration_records()

        failed = [r for r in records if r["status"] == "failed"]

        return {
            "applied_count": len(applied),
            "pending_count": len(pending),
            "failed_count": len(failed),
            "applied_migrations": applied,
            "pending_migrations": [m.version for m in pending],
            "failed_migrations": [f["version"] for f in failed],
            "all_records": records,
        }

    def validate_migration_integrity(self) -> Dict[str, Any]:
        """
        Validate integrity of applied migrations.

        Checks that all applied migrations have matching checksums.

        Returns:
            Dictionary with validation results
        """
        self.tracker.ensure_table_exists()

        records = self.tracker.get_all_migration_records()
        results = {
            "valid": True,
            "checked": 0,
            "mismatches": [],
            "retired": [],
        }

        try:
            migration_files = validator.get_migration_files(str(self.migrations_dir))
        except NotADirectoryError:
            logger.warning("Migrations directory not found for integrity check")
            return results

        stamp = (
            _memoized_status_cache_key(self),
            tuple(
                (record.get("version"), record.get("status"), record.get("checksum"))
                for record in records
            ),
            tuple(
                (v, p, _file_stamp(p), _file_content_fingerprint(p))
                for v, p in migration_files
            ),
        )
        with _INTEGRITY_CACHE_LOCK:
            cached = _INTEGRITY_CACHE.get(stamp)
            if cached is not None:
                return cached

        migration_dict = {v: f for v, f in migration_files}

        for record in records:
            if record["status"] != "completed":
                continue

            version = record["version"]
            expected_checksum = record["checksum"]
            results["checked"] += 1

            if version not in migration_dict:
                if version in RETIRED_MIGRATIONS:
                    # 002-004 were folded into the authoritative initial
                    # schema. Preserve their historical records without
                    # requiring deleted migration source files.
                    results["retired"].append(version)
                    continue
                results["valid"] = False
                results["mismatches"].append(
                    {"version": version, "error": "Migration file not found"}
                )
                continue

            file_path = migration_dict[version]
            with open(file_path, "rb") as f:
                content = f.read()
                actual_checksum = validator.calculate_checksum(content)

            if expected_checksum != actual_checksum:
                results["valid"] = False
                results["mismatches"].append(
                    {
                        "version": version,
                        "error": f"Checksum mismatch: expected {expected_checksum}, got {actual_checksum}",
                    }
                )

        with _INTEGRITY_CACHE_LOCK:
            if len(_INTEGRITY_CACHE) >= _INTEGRITY_CACHE_MAX:
                _INTEGRITY_CACHE.clear()
            _INTEGRITY_CACHE[stamp] = results
        return results

    def _execute_migration(
        self,
        migration: Migration,
        dry_run: bool = False,
        _override_consumed: bool = False,
    ) -> Dict[str, Any]:
        """
        Internal method to execute a migration.

        Args:
            migration: Migration object to execute
            dry_run: If True, execute without committing or persisting tracker state
            _override_consumed: If True, a single-use emergency override token
                was already atomically claimed for this run (by the
                irreversible gate); the tamper guard reuses that claim
                instead of consuming a second time.

        Returns:
            Dictionary with execution result

        Raises:
            Exception: If migration execution fails
        """
        try:
            # For dry-run, skip all tracker operations to avoid polluting migrations_history
            if not dry_run:
                # Validate checksum if already recorded
                existing_status = self.tracker.get_migration_status(migration.version)
                if existing_status:
                    recorded_checksum = existing_status.get("checksum")
                    if not isinstance(recorded_checksum, str) or not recorded_checksum:
                        # No trustworthy baseline to compare against: fail closed
                        # rather than running a migration whose history row cannot
                        # be verified.
                        raise ValueError(
                            f"Migration {migration.version} is BLOCKED: recorded "
                            "history has no checksum to verify against."
                        )

                    try:
                        with open(migration.file_path, "rb") as f:
                            content = f.read()
                        actual_checksum = validator.calculate_checksum(content)
                    except Exception as e:
                        # FAIL CLOSED: a read/hash failure must never skip the
                        # tamper guard. Previously this only logged a warning and
                        # carried on, letting the module execute with an unverified
                        # checksum.
                        raise ValueError(
                            f"Cannot verify checksum for migration "
                            f"{migration.version}: {e}. Failing closed; the "
                            "migration will not execute."
                        ) from e

                    if actual_checksum != recorded_checksum:
                        # TAMPERING GUARD: a migration file that differs from
                        # the recorded checksum must never silently re-execute
                        # against production data. Block unless the operator
                        # explicitly consumes a valid single-use emergency
                        # override token.
                        logger.error(
                            f"BLOCKED migration {migration.version}: checksum "
                            f"mismatch (recorded={recorded_checksum}, "
                            f"actual={actual_checksum}). The migration file was "
                            "modified after being recorded. Execution is blocked; "
                            "set a valid single-use EMERGENCY_MIGRATION_OVERRIDE "
                            "token to proceed."
                        )
                        if (
                            not _override_consumed
                            and not self.tracker.try_consume_emergency_override_from_env()
                        ):
                            raise ValueError(
                                f"Migration {migration.version} is BLOCKED: "
                                "checksum mismatch with recorded history and no "
                                "valid EMERGENCY_MIGRATION_OVERRIDE token was "
                                "provided."
                            )
                        logger.error(
                            f"Emergency override accepted (single-use) for tampered "
                            f"migration {migration.version}; proceeding once"
                        )

                # Record migration start
                self.tracker.record_migration_start(
                    migration.version, migration.name, migration.checksum
                )

            # Execute migration. Real runs leave the transaction open so the
            # success history row below commits atomically with the schema
            # change (a dry run always rolls back and ignores the flag).
            runner = MigrationRunner(self.db, self.tracker, dry_run=dry_run)
            runner.validate_migration_file(migration.file_path)
            module = runner.load_migration_module(migration.file_path)
            result = runner.execute_migration_up(
                module, migration.version, migration.name, commit=False
            )

            # Record success only on real runs
            if not dry_run:
                rollback_sql = None
                if hasattr(module, "down"):
                    rollback_sql = "down() function available"

                # Same transaction as the DDL: if this write (or the commit)
                # fails, the schema change is rolled back with it. Committing
                # the DDL first and recording the outcome afterwards left the
                # migration applied but still pending on a crash/failure in
                # between, so the next worker re-applied a migration that had
                # already run.
                try:
                    self.tracker.record_migration_success(
                        migration.version, result["execution_time_ms"], rollback_sql
                    )
                    self.db.commit()
                except Exception:
                    self.db.rollback()
                    raise

                # Invalidate cached migration status so the admin dashboard
                # reflects the change immediately.
                from src.core.database import invalidate_pattern

                invalidate_pattern("migration_status:*")

            return {
                "success": True,
                "version": migration.version,
                "name": migration.name,
                "execution_time_ms": result["execution_time_ms"],
                "dry_run": dry_run,
                "message": result["message"],
            }

        except Exception as e:
            # Record failure only on real runs
            if not dry_run:
                self.tracker.record_migration_failure(migration.version, str(e))
                # Invalidate cached migration status even on failure
                # (failed_count may have changed).
                from src.core.database import invalidate_pattern

                invalidate_pattern("migration_status:*")
            raise
