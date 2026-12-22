"""
Artifact retention - background cleanup of expired artifact rows.

Implements the real retention behavior referenced by the admin REST endpoint:
delete every artifact whose ``expires_at`` is set and already in the past. A
scheduled background job (``RetentionCleanupJob``) runs this on a configured
interval, applying the per-server retention window to artifacts that have a
retention policy but no ``expires_at`` yet, then purging the expired rows.
Purges cascade through the artifact's linked rows (``artifact_ops`` and
``voice_calls``); media purges follow the same best-effort semantics as the
manager's ``delete``.
"""

import json
import threading
import time
from typing import Any, Dict, Optional

import utils.config as config_utils
from src.core.security.hardening import HardeningViolation, bounded_int
import utils.logger as logger


def _update_won(cursor: Any) -> bool:
    """True only when a guarded UPDATE provably affected a row.

    Fail closed on an unreportable rowcount (``None``/missing, or a ``bool``
    masquerading as an int): an unknown count is not proof this worker won
    the claim, so the caller must neither count the row nor delete it.
    """
    rowcount = getattr(cursor, "rowcount", None)
    return (
        isinstance(rowcount, int) and not isinstance(rowcount, bool) and rowcount >= 1
    )


def _due_row_identity(row: Any) -> tuple:
    """Strict ``(id, expires_at)`` for a due-sweep row, else ``(None, None)``.

    A malformed snapshot (missing/non-integer id or expiry, a ``bool``
    masquerading as an int) fails closed: the row is skipped this pass
    instead of binding a laundered value to a different artifact's claim.
    """
    try:
        artifact_id = row.get("id")
        expires_at = row.get("expires_at")
    except AttributeError:
        try:
            artifact_id, expires_at = row[0], row[1]
        except Exception:
            return (None, None)
    if isinstance(artifact_id, bool) or not isinstance(artifact_id, int):
        try:
            artifact_id = int(artifact_id)
        except (TypeError, ValueError):
            return (None, None)
        if isinstance(artifact_id, bool):
            return (None, None)
    if isinstance(expires_at, bool) or not isinstance(expires_at, int):
        return (None, None)
    return (artifact_id, expires_at)


def _claimed_rev(db: Any, artifact_id: int) -> Optional[int]:
    """Read back the revision this worker's claim stamped on the row."""
    try:
        row = db.fetch_one("SELECT rev FROM artifacts WHERE id = ?", (artifact_id,))
    except Exception:
        return None
    if row is None:
        return None
    try:
        rev = row.get("rev") if hasattr(row, "get") else row[0]
    except Exception:
        return None
    if isinstance(rev, bool) or not isinstance(rev, int):
        return None
    return rev


def purge_expired(
    db: Any,
    config: Optional[Dict[str, Any]] = None,
    actor_id: Any = None,
) -> int:
    """Delete artifacts whose retention window has elapsed.

    ``config`` controls ``default_retention_days`` and
    ``allow_per_server_override`` which affect what rows are considered expired:

    * ``default_retention_days`` — the global fallback retention period applied
      to artifacts that have a ``retention_policy`` but no per-server override.
    * ``allow_per_server_override`` — when enabled, a server-specific
      ``retention_days`` in ``server_artifact_settings`` takes priority over the
      global default.

    These settings are used by ``_apply_retention_windows`` to determine what
    ``expires_at`` values are set on artifacts; ``purge_expired`` then removes
    rows whose ``expires_at`` is in the past.

    Args:
        db: A connected database instance.
        config: Optional artifacts config dict.
        actor_id: Authenticated actor that requested the purge, when one
            exists (the admin route). Background cycles leave it unset and
            are recorded under the ``system`` actor.

    Returns:
        The number of artifact rows removed.
    """
    if db is None:
        return 0
    try:
        now = _now_ms()
        rows = db.fetch_all(
            "SELECT id, expires_at FROM artifacts "
            "WHERE expires_at IS NOT NULL AND expires_at <= ?",
            (now,),
        )
        removed = 0
        from src.core.artifacts.manager import ArtifactManager

        manager = ArtifactManager(db, _get_artifacts_config(config))
        for row in rows:
            try:
                artifact_id, snapshot_expires_at = _due_row_identity(row)
                if artifact_id is None:
                    continue
                # Sibling-refresh guard: the SELECT above is only a hint.
                # Every worker runs this sweep against the same shared
                # table, and a sibling can refresh a due artifact's
                # retention (a policy update recomputing ``expires_at``,
                # or a per-server override change) after the snapshot but
                # before the delete below. Claim each due row first with
                # one conditional UPDATE restating the snapshot expiry
                # (``expires_at`` unchanged and still past due bumps
                # ``rev``): exactly one winner per row proceeds, and a
                # just-refreshed row affects zero rows here, so neither
                # its row nor its media / Sum workbook is touched. The
                # delete restates the claimed revision and snapshot
                # expiry, so a refresh landing after the claim also wins.
                # The claim leaves ``expires_at`` untouched, so a row
                # whose delete later fails is simply re-selected next pass.
                cursor = db.execute(
                    "UPDATE artifacts SET rev = rev + 1 "
                    "WHERE id = ? AND expires_at = ? AND expires_at <= ?",
                    (artifact_id, snapshot_expires_at, now),
                )
                if not _update_won(cursor):
                    continue
                claimed_rev = _claimed_rev(db, artifact_id)
                if claimed_rev is None:
                    continue
                if manager.delete(
                    artifact_id,
                    purge_media=True,
                    expected_expires_at=snapshot_expires_at,
                    expected_rev=claimed_rev,
                ):
                    removed += 1
            except Exception as exc:
                logger.warning(f"Failed to purge artifact {row['id']}: {exc}")
        if removed:
            logger.info(f"Purged {removed} expired artifact(s)")
            _audit_purge(removed, now, actor_id)
        return removed
    except Exception as e:  # pragma: no cover - defensive
        logger.error(f"Failed to purge expired artifacts: {e}", exc_info=True)
        return 0


def _now_ms() -> int:
    """Current epoch timestamp in milliseconds."""
    return int(time.time() * 1000)


def _server_authoritative_actor(fallback: Any) -> Any:
    """Return the identity the server authenticated for this request.

    ``purge_expired`` is also reachable directly from module-level callers,
    so its ``actor_id`` argument is caller-controlled. A forged value would
    attribute a privileged bulk artifact deletion to the wrong principal in
    the tamper-evident audit trail. Prefer the identity the auth middleware
    bound to this request; keep the explicit value only for non-request
    callers (background cycles, workers and test doubles). This mirrors the
    pin/unpin and reaction-removal audit sinks.
    """
    try:
        from src.core.admin.logging import (
            _server_authoritative_actor as _resolve_actor,
        )

        return _resolve_actor(fallback)
    except Exception:  # pragma: no cover - core import-cycle guard
        pass
    try:
        from src.api.middleware.request_context import current_context

        ctx = current_context()
        if ctx is None:
            return fallback
        user = getattr(ctx, "user", None)
        if user is None:
            return fallback
        user_id = getattr(user, "user_id", None)
        if user_id is None or isinstance(user_id, bool):
            return fallback
        actor = int(user_id)
    except Exception:  # pragma: no cover - unwired dependency
        return fallback
    return actor if actor > 0 else fallback


def _audit_purge(removed: int, cutoff_ms: int, actor_id: Any = None) -> None:
    """Append tamper-evident evidence of a completed artifact purge.

    A retention purge destroys rows (and cascaded media) across the whole
    instance. The unstructured info line above can be edited or removed by
    anyone who can write the process logs, so on its own it is not evidence.
    Record the operation through the shared append-only, HMAC-chained audit
    store so an investigator can prove the purge ran, which actor (or the
    background system identity) requested it, how many rows were removed, and
    the server-computed eligibility cutoff. No caller-controlled value or
    artifact payload is written to the chain.

    A failed append is reported as a bounded, secret-safe warning but never
    turns a successful purge into a failed one: scheduled cleanup stays
    resilient while the audit failure itself remains visible.
    """
    try:
        from src.core.telemetry.audit import AuditChain

        # The actor is a privileged audit field: bind it to the identity the
        # server authenticated for this request instead of trusting the
        # caller-supplied argument. Non-request callers keep their value.
        audit_actor = _server_authoritative_actor(actor_id)
        AuditChain().append(
            action="artifact.retention_purge",
            actor_id=audit_actor if audit_actor is not None else "system",
            target_type="artifact",
            details={"purged": removed, "cutoff_ms": cutoff_ms},
        )
    except Exception as exc:
        from src.core.security.audit import safe_log_line

        logger.warning(safe_log_line("retention.purge.audit_failed", exc))


def _get_artifacts_config(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve the artifacts config dict, falling back to the live config."""
    if config:
        return config
    try:
        return config_utils.get("artifacts", {}) or {}
    except Exception:
        return {}


def resolve_retention_days(
    server_id: Any,
    config: Optional[Dict[str, Any]] = None,
    db: Any = None,
    override_cache: Optional[dict] = None,
) -> Optional[int]:
    """Resolve the effective retention period (days) for a server.

    Priority:
    1. A per-server override from the ``server_artifact_settings`` table, when
       ``allow_per_server_override`` is enabled and a row exists for the server.
    2. The global ``default_retention_days`` (``None`` => never expire).

    Args:
        server_id: The server whose retention period is being resolved. ``None``
            falls back directly to the global default.
        config: Optional artifacts config dict.

    Returns:
        The retention period in days, or ``None`` to indicate "never expire".
    """
    artifacts_cfg = _get_artifacts_config(config)
    allow_override = bool(artifacts_cfg.get("allow_per_server_override", False))

    if server_id is not None and allow_override:
        try:
            cache_key = int(server_id)
        except (TypeError, ValueError):
            cache_key = None
        cached = (
            override_cache.get(cache_key, _MISSING)
            if override_cache is not None and cache_key is not None
            else _MISSING
        )
        if cached is not _MISSING:
            # Primed by the bulk backfill: no per-server DB read needed.
            if cached is _NO_RETENTION_OVERRIDE:
                pass  # no override row -> global default below
            elif cached is None:
                return None  # explicit "never expire" override
            else:
                bounded = _bounded_retention_days(cached)
                if bounded is not None:
                    return bounded
        else:
            if db is None:
                db = _resolve_db(config)
            if db is not None:
                try:
                    row = db.fetch_one(
                        "SELECT retention_days FROM server_artifact_settings "
                        "WHERE server_id = ?",
                        (server_id,),
                    )
                    if row is not None:
                        raw = row.get("retention_days")
                        if raw is None:
                            return None
                        bounded = _bounded_retention_days(raw)
                        if bounded is not None:
                            return bounded
                except Exception as e:
                    logger.warning(
                        f"resolve_retention_days: failed to read server override "
                        f"for server {server_id}: {e}"
                    )

    default_days = artifacts_cfg.get("default_retention_days")
    if default_days is None:
        # License-free evaluation mode makes suite/artifact content ephemeral.
        from src.core.artifacts.capabilities import evaluation_ttl_days

        default_days = evaluation_ttl_days(artifacts_cfg)
        if default_days is None:
            return None
    return _bounded_retention_days(default_days)


def _resolve_db(config: Optional[Dict[str, Any]] = None) -> Any:
    """Best-effort acquisition of a connected db for resolving overrides.

    The scheduled job passes the db instance it was constructed with, but
    ``resolve_retention_days`` is also callable from contexts where only a
    config is available. In that case we try the live API module as a fallback
    so the resolution still works without fatally erroring.
    """
    try:
        import src.api as api_mod

        db = api_mod.get_db()
        if db is not None:
            return db
    except Exception as exc:
        logger.debug(f"_resolve_db failed: {exc}")
    return None


_MAX_RETENTION_DAYS = 36500  # a century; anything larger is a typo or abuse


def _bounded_retention_days(value: Any) -> Optional[int]:
    """Return a positive retention day count within a sane ceiling, else None."""
    try:
        return bounded_int(
            value, "retention days", minimum=1, maximum=_MAX_RETENTION_DAYS
        )
    except HardeningViolation:
        return None


def _seconds_per_day() -> int:
    return 86400


# Bound each ``server_artifact_settings`` IN (...) read. A cleanup cycle can
# span many artifacts/servers; an unbounded placeholder list is not acceptable.
_RETENTION_OVERRIDE_CHUNK = 500

# ``override_cache`` sentinels. ``_NO_RETENTION_OVERRIDE`` means a bulk chunk
# covered this server and found no row (fall through to the global default);
# absence from the cache means the chunk failed and the original per-server
# SELECT must still run as a fallback.
_MISSING = object()
_NO_RETENTION_OVERRIDE = object()


def _load_retention_overrides(server_ids, config=None, db=None) -> dict:
    """Bulk-load per-server retention overrides in bounded IN chunks.

    Returns ``{server_id: raw_retention_days}`` for servers with an override row
    and ``{server_id: _NO_RETENTION_OVERRIDE}`` for covered servers with no row.
    Servers whose chunk read failed are absent, so ``resolve_retention_days``
    keeps its original per-server SELECT for them. With per-server overrides
    disabled no query is issued (matching the single-item resolver).
    """
    artifacts_cfg = _get_artifacts_config(config)
    if not bool(artifacts_cfg.get("allow_per_server_override", False)):
        return {}
    if db is None:
        db = _resolve_db(config)
    if db is None:
        return {}
    try:
        ids = sorted({int(s) for s in server_ids if s is not None})
    except (TypeError, ValueError):
        return {}
    if not ids:
        return {}
    wanted = set(ids)
    overrides: dict = {}
    for start in range(0, len(ids), _RETENTION_OVERRIDE_CHUNK):
        chunk = ids[start : start + _RETENTION_OVERRIDE_CHUNK]
        placeholders = ",".join("?" for _ in chunk)
        try:
            rows = db.fetch_all(
                "SELECT server_id, retention_days FROM server_artifact_settings "
                f"WHERE server_id IN ({placeholders})",
                tuple(chunk),
            )
        except Exception as e:
            logger.warning(f"_load_retention_overrides: bulk override read failed: {e}")
            continue
        seen = set()
        for row in rows or []:
            try:
                sid = int(row["server_id"])
            except (TypeError, ValueError, KeyError, IndexError):
                continue
            if sid not in wanted:
                continue
            overrides[sid] = row.get("retention_days")
            seen.add(sid)
        for sid in chunk:
            if sid not in seen:
                overrides[sid] = _NO_RETENTION_OVERRIDE
    return overrides


def _parse_policy_days(policy: Any) -> Optional[int]:
    """Extract a ``days`` value from a stored ``retention_policy`` column."""
    if policy is None:
        return None
    if isinstance(policy, (int, float)):
        try:
            days = int(policy)
        except (TypeError, ValueError):
            return None
        return _bounded_retention_days(days)
    if isinstance(policy, str):
        text = policy.strip()
        if not text:
            return None
        try:
            obj = json.loads(text)
        except Exception:
            obj = None
        if isinstance(obj, dict):
            raw = obj.get("days")
        else:
            try:
                raw = int(text)
            except (TypeError, ValueError):
                raw = None
        if raw is None:
            return None
        try:
            days = int(raw)
        except (TypeError, ValueError):
            return None
        return _bounded_retention_days(days)
    if isinstance(policy, dict):
        raw = policy.get("days")
        if raw is None:
            return None
        try:
            days = int(raw)
        except (TypeError, ValueError):
            return None
        return _bounded_retention_days(days)
    return None


def _apply_retention_windows(db: Any, config: Optional[Dict[str, Any]] = None) -> int:
    """Apply retention windows to artifacts that have none yet.

    For every artifact that has a ``retention_policy`` but a ``NULL expires_at``,
    compute ``expires_at = created_at + retention_days`` using the resolved
    retention period (per-server override or global default). Artifacts with no
    resolvable retention period are left untouched (they never expire).

    The ``retention_policy`` column is stored as TEXT and may carry either a JSON
    object with a ``days`` key or a bare integer/string of days. When the column
    is JSON we honor an explicit ``days``; otherwise we fall back to the
    per-server / global resolution.

    Args:
        db: A connected database instance.
        config: Optional artifacts config dict.

    Returns:
        The number of artifacts whose ``expires_at`` was set.
    """
    if db is None:
        return 0

    try:
        rows = db.fetch_all(
            "SELECT id, server_id, retention_policy, created_at "
            "FROM artifacts WHERE expires_at IS NULL AND retention_policy IS NOT NULL"
        )
    except Exception as e:
        logger.error(
            f"Failed to read artifacts for retention windows: {e}", exc_info=True
        )
        return 0

    if not rows:
        return 0

    per_day_ms = _seconds_per_day() * 1000
    # Prime every per-server override in one bounded bulk read instead of letting
    # resolve_retention_days issue one ``server_artifact_settings`` SELECT per
    # artifact (an N+1 across a cleanup cycle spanning many servers).
    override_cache = _load_retention_overrides(
        (
            row.get("server_id")
            for row in rows
            if _parse_policy_days(row.get("retention_policy")) is None
        ),
        config,
        db,
    )
    pending: list = []
    for row in rows:
        artifact_id = row.get("id")
        server_id = row.get("server_id")
        policy = row.get("retention_policy")
        created_at = row.get("created_at")
        if artifact_id is None or created_at is None:
            continue

        policy_days = _parse_policy_days(policy)
        if policy_days is None:
            policy_days = resolve_retention_days(
                server_id, config, db, override_cache=override_cache
            )
        if policy_days is None or policy_days <= 0:
            continue

        expires_at = int(created_at) + policy_days * per_day_ms
        pending.append((expires_at, artifact_id))

    if not pending:
        return 0

    # L16: apply the windows in batched writes instead of one UPDATE per
    # row (N+1 query storm on large backlogs). Fall back to per-row writes
    # if the batch fails so a single bad row cannot block the rest.
    # The UPDATE restates ``expires_at IS NULL``: the SELECT above is a
    # hint, and a sibling that set an expiry (or cleared the policy) after
    # the snapshot must not have its value overwritten by this sweep's
    # computed window.
    updated = 0
    try:
        cursor = db.execute_many(
            "UPDATE artifacts SET expires_at = ? WHERE id = ? AND expires_at IS NULL",
            pending,
        )
        rowcount = getattr(cursor, "rowcount", None)
        updated = (
            rowcount if isinstance(rowcount, int) and rowcount >= 0 else len(pending)
        )
    except Exception as e:
        logger.warning(f"Retention window batch write failed, retrying per-row: {e}")
        for expires_at, artifact_id in pending:
            try:
                db.execute(
                    "UPDATE artifacts SET expires_at = ? "
                    "WHERE id = ? AND expires_at IS NULL",
                    (expires_at, artifact_id),
                )
                updated += 1
            except Exception as row_e:
                logger.warning(
                    f"Failed to apply retention window for artifact {artifact_id}: {row_e}"
                )

    if updated:
        logger.info(f"Applied retention windows to {updated} artifact(s)")
    return updated


class RetentionCleanupJob:
    """Scheduled background worker that applies retention and purges expired rows.

    Mirrors the ``AccountReaper`` pattern: a daemon thread loop that sleeps for
    the configured interval and performs a cleanup cycle. The cycle first applies
    retention windows to artifacts that have a policy but no ``expires_at``, then
    purges rows whose window has elapsed (unless ``purge_expired`` is disabled).

    Suite Stash ticket/item cleanup is deliberately NOT performed here: the
    dedicated, capability-gated ``StashCleanupJob`` owns it (including media
    object deletion via its wired fallback manager). Doing it in both daemons
    doubled the Stash full-table scans on every interval tick.
    """

    def __init__(self, db: Any, config: Optional[Dict[str, Any]] = None) -> None:
        self._db = db
        self._config = config
        self._is_running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _interval_seconds(self) -> int:
        artifacts_cfg = _get_artifacts_config(self._config)
        retention_cfg = artifacts_cfg.get("retention", {}) or {}
        minutes = retention_cfg.get("run_cleanup_interval_minutes", 60)
        try:
            minutes = int(minutes)
        except (TypeError, ValueError):
            minutes = 60
        if minutes <= 0:
            minutes = 60
        return minutes * 60

    def _purge_enabled(self) -> bool:
        artifacts_cfg = _get_artifacts_config(self._config)
        retention_cfg = artifacts_cfg.get("retention", {}) or {}
        return bool(retention_cfg.get("purge_expired", True))

    def start(self) -> None:
        """Start the background cleanup loop."""
        if self._is_running:
            return
        if self._db is None:
            logger.info("Artifact retention cleanup skipped: no database")
            return
        thread = self._thread
        if thread is not None and thread.is_alive():
            # A previous stop() timed out. Clearing the stop event for a new
            # thread would also un-cancel the old one, so refuse to start a
            # second writer instead.
            logger.warning(
                "Artifact retention previous worker is still draining; not starting another"
            )
            return

        self._stop_event.clear()
        self._is_running = True
        self._thread = threading.Thread(
            target=self._run_forever, daemon=True, name="RetentionCleanupJob"
        )
        self._thread.start()
        logger.info("Artifact retention cleanup job started")

    def stop(self, timeout: float = 5.0) -> bool:
        """Signal the loop and wait (bounded) for the worker thread to finish.

        Returns True when the worker is gone (never started, or joined). The
        loop checks the stop event before starting another cleanup pass, so
        the current pass is allowed to finish; one that outlives ``timeout``
        leaves the thread alive and returns False instead of pretending it
        drained.
        """
        self._stop_event.set()
        self._is_running = False
        thread = self._thread
        if thread is None:
            return True
        # Never join the current thread -- stop() called reentrantly from
        # inside the cleanup loop would deadlock forever.
        if threading.current_thread() is thread:
            logger.warning(
                "RetentionCleanupJob.stop called from its own worker thread; "
                "flagged for shutdown instead of joining"
            )
            return False
        thread.join(timeout)
        if thread.is_alive():
            logger.warning(
                f"Artifact retention worker still running after {timeout:g}s; "
                "shutdown continues without a full drain"
            )
            return False
        self._thread = None
        return True

    def run_once(self, db: Any = None) -> Dict[str, int]:
        """Run a single cleanup cycle: apply windows then purge expired.

        Args:
            db: Optional db override; defaults to the db passed at construction.

        Returns:
            A dict with ``applied`` (windows applied) and ``purged`` (rows removed).
        """
        target_db = db if db is not None else self._db
        if self._stop_event.is_set():
            # Shutdown began: never start another write batch.
            return {"applied": 0, "purged": 0}
        applied = _apply_retention_windows(target_db, self._config)
        purged = 0
        if self._purge_enabled():
            purged = purge_expired(target_db, self._config)
        else:
            logger.info(
                "Retention purge disabled (purge_expired=False): "
                "skipping deletion, only applying windows"
            )
        return {"applied": applied, "purged": purged}

    def _run_forever(self) -> None:
        interval = self._interval_seconds()
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception as e:
                logger.error(f"Retention cleanup cycle failed: {e}", exc_info=True)

            # Wait on the stop event instead of sleeping in steps: stop()
            # wakes the loop immediately and no further pass starts once
            # shutdown has begun.
            self._stop_event.wait(interval)
