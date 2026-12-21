"""
PlexiStash background cleanup job.

Mirrors the ``RetentionCleanupJob`` pattern (daemon thread loop): periodically
purges soft-deleted Stash items past their retention window and expires
one-time download tickets. Both operations are best-effort and isolated so a
failure in one never aborts the cycle.
"""

import logging
import threading
from typing import Any, Dict, Optional

import utils.logger as logger

from ..boundaries import validate_shared_config

#: How long ``stop()`` waits for an in-flight cleanup pass before reporting
#: the drain as incomplete. Bounded so a stuck DB/media call cannot hang
#: shutdown forever; the caller still learns the worker did not stop.
_STOP_JOIN_TIMEOUT = 5.0

# The degraded-fallback warning is emitted on this module's own logger rather
# than the process-wide AppLogger. That keeps the fail-loud signal observable
# on its own channel even when another component reconfigures the global
# logger singleton; it still propagates to the root handlers as usual.
_fallback_logger = logging.getLogger(__name__)


def _stash_config(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    import utils.config as cfg

    artifacts = config or cfg.get("artifacts", {}) or {}
    raw = artifacts.get("plexistash", {}) if isinstance(artifacts, dict) else {}
    return validate_shared_config(raw)


class StashCleanupJob:
    """Scheduled background worker for Stash item/ticket cleanup."""

    def __init__(self, db: Any, config: Optional[Dict[str, Any]] = None) -> None:
        self._db = db
        self._config = config
        self._is_running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _interval_seconds(self) -> int:
        stash_cfg = _stash_config(self._config)
        return int(stash_cfg["cleanup_interval_minutes"]) * 60

    def _retention_days(self) -> int:
        stash_cfg = _stash_config(self._config)
        return int(stash_cfg["retention_days"])

    def start(self) -> None:
        """Start the background cleanup loop."""
        if self._is_running:
            return
        if self._db is None:
            logger.info("Stash cleanup skipped: no database")
            return
        thread = self._thread
        if thread is not None and thread.is_alive():
            # A previous stop() timed out. Clearing the stop event for a new
            # thread would also un-cancel the old one, so refuse to start a
            # second writer instead.
            logger.warning(
                "Stash cleanup previous worker is still draining; not starting another"
            )
            return

        self._stop_event.clear()
        self._is_running = True
        self._thread = threading.Thread(
            target=self._run_forever, daemon=True, name="StashCleanupJob"
        )
        self._thread.start()
        logger.info("Stash cleanup job started")

    def _run_forever(self) -> None:
        interval = self._interval_seconds()
        while not self._stop_event.is_set():
            try:
                self.run_once()
            except Exception as exc:  # pragma: no cover - defensive
                logger.error(f"Stash cleanup cycle failed: {exc}")
            # Wait on the stop event instead of sleeping in steps: stop()
            # wakes the loop immediately and no further pass starts once
            # shutdown has begun.
            self._stop_event.wait(interval)

    def _resolve_manager(self):
        """Return the Stash manager to run a cleanup pass against.

        Prefers the bootstrapped singleton: it already carries the media and
        servers modules, which the retention purge needs to resolve and
        permanently delete referenced media objects. Falls back to a
        directly-constructed manager only when the domain has not been
        initialised, and wires the media module into that fallback when it
        is available. Without media the purge cannot delete referenced
        objects and soft-deleted items would be retained forever, so that
        degraded state is logged loudly instead of being silent.
        """
        from src.core.suite import stash as stash_domain

        try:
            return stash_domain.get_manager()
        except RuntimeError:
            pass

        media = None
        try:
            from src.core import media as media_domain

            media = media_domain._get_manager()
        except Exception:
            media = None
        if media is None:
            _fallback_logger.warning(
                "Stash cleanup fallback manager has no media module wired: "
                "referenced media objects will NOT be purged and soft-deleted "
                "items with media references will be retained past their "
                "retention window. Wire stash.setup(db, media=...) so the "
                "retention purge can delete media objects."
            )
        from src.core.suite.stash import StashManager

        return StashManager(self._db, media=media)

    def run_once(self) -> Dict[str, int]:
        """Run one cleanup cycle; returns counts of removed rows.

        A no-op once :meth:`stop` has been signalled: shutdown must never
        start another write batch. The stop event is also re-checked between
        the two batches, so a purge already in flight cannot chain into the
        ticket cleanup against a database that ``cleanup()`` is about to
        close.
        """
        if self._stop_event.is_set():
            return {"purged": 0, "expired": 0}
        purged = 0
        expired = 0
        try:
            manager = self._resolve_manager()
            purged = manager.purge_deleted_items(self._retention_days())
        except Exception as exc:
            logger.error(f"Stash deleted-item purge failed: {exc}")
        if self._stop_event.is_set():
            return {"purged": purged, "expired": 0}
        try:
            manager = self._resolve_manager()
            expired = manager.cleanup_expired_tickets()
        except Exception as exc:
            logger.error(f"Stash ticket cleanup failed: {exc}")
        if purged or expired:
            logger.info(
                f"Stash cleanup: purged {purged} deleted items, "
                f"expired {expired} tickets"
            )
        return {"purged": purged, "expired": expired}

    def stop(self, timeout: float = _STOP_JOIN_TIMEOUT) -> bool:
        """Signal the loop and wait for the worker thread to finish.

        Returns True when the worker is gone (never started, or joined).
        The loop checks the stop event between write batches, so an in-flight
        batch is allowed to finish before this returns; a batch that outlives
        ``timeout`` leaves the thread alive and returns False instead of
        pretending the worker drained.
        """
        self._stop_event.set()
        self._is_running = False
        thread = self._thread
        if thread is None:
            return True
        if threading.current_thread() is thread:
            logger.warning(
                "Stash cleanup stop called from its own worker thread; "
                "not joining itself"
            )
            return False
        thread.join(timeout)
        if thread.is_alive():
            logger.warning(
                f"Stash cleanup worker still running after {timeout:g}s; "
                "shutdown continues without a full drain"
            )
            return False
        self._thread = None
        return True
