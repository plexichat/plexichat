"""Shared cross-node push delivery claims.

Push delivery is best-effort, but one notification must not reach a device
twice just because two workers consumed the same fan-out event. The existing
dedupe is process-local: ``notifications.background`` keeps ``_pending_keys``
in one dispatcher and ``_bounded_unique_users`` dedupes one call. A second node
has its own queue and its own set, so a replayed ``NOTIFICATION_CREATE``/fan-out
event makes every node send the same device push.

This module supplies the missing *shared* guard: an atomic primary-key claim
in the database every worker already uses. The claim is also a bounded lease --
a worker that dies after claiming cannot suppress delivery forever, because an
expired, undelivered lease is reclaimed by the next worker to see the event.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Optional

import utils.logger as logger

#: Bounded lease for an *undelivered* claim (milliseconds). A worker that
#: claims and then crashes/times out stops suppressing delivery after this.
PUSH_DELIVERY_CLAIM_TTL_MS = 60_000
#: Retention for a completed delivery claim: long enough to collapse replays,
#: short enough that the table cannot grow without bound.
PUSH_DELIVERY_CLAIM_RETENTION_MS = 24 * 60 * 60 * 1000
#: Expired rows are swept at most once per this interval.
_CLAIM_PRUNE_INTERVAL_MS = 300_000

#: Bound on the per-process record of leases this store won but has not
#: finalized yet. A claim is normally finalized (or abandoned) immediately, so
#: the working set is tiny; the cap only stops a long stream of failed sends
#: from retaining entries without bound. Evicting an entry is fail-open: a
#: later finalize simply cannot prove ownership and leaves the lease to expire.
_MAX_TRACKED_LEASES = 1024

CLAIM_TABLE = "push_delivery_claims"

_CLAIM_DDL = (
    "CREATE TABLE IF NOT EXISTS push_delivery_claims ("
    "delivery_key TEXT PRIMARY KEY, "
    "claimed_at INTEGER NOT NULL, "
    "expires_at INTEGER NOT NULL, "
    "delivered_at INTEGER)"
)
_CLAIM_INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_push_delivery_claims_expires "
    "ON push_delivery_claims(expires_at)"
)


# ``push_delivery_key`` joins the recipient id and the caller-supplied
# notification id with ``:``. Both values are caller-influenced (string ids do
# reach this layer from fan-out payloads), so a value carrying the delimiter
# can forge the key of a DIFFERENT argument tuple: ("7:8", "42") and
# (7, "8:42") both produced ``push:7:8:42``. A glob metacharacter or a control
# character can also widen any pattern derived from the key. Render each value
# as exactly one bounded, delimiter-free, glob-inert segment. Decimal ids and
# ordinary ASCII pass through unchanged so existing claim keys keep their
# legacy shape.
_MAX_KEY_SEGMENT_LEN = 128


def _key_segment(value: object) -> str:
    """Encode ``value`` as a single bounded, delimiter-free key segment."""
    text = str(value)
    out = []
    for ch in text:
        code = ord(ch)
        if ch in "%:*?[]\x00" or code < 0x20 or code == 0x7F:
            out.append(f"%{code:02X}")
        else:
            out.append(ch)
    encoded = "".join(out)
    if len(encoded) > _MAX_KEY_SEGMENT_LEN:
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]
        encoded = encoded[: _MAX_KEY_SEGMENT_LEN - 13] + "~" + digest
    return encoded


def push_delivery_key(user_id: Any, data: Optional[dict]) -> Optional[str]:
    """Idempotency key for one user's delivery of one notification.

    ``None`` means the caller supplied no idempotency key (non-notification
    pushes such as voice renegotiation). Those keep their historical
    behaviour and are never deduped.
    """
    if not data:
        return None
    raw = data.get("notification_id")
    if raw is None:
        return None
    text = str(raw)
    if not text or len(text) > 128:
        return None
    return f"push:{_key_segment(user_id)}:{_key_segment(text)}"


def _now_ms() -> int:
    return int(time.time() * 1000)


class PushDeliveryClaimStore:
    """Atomic, shared delivery claim with a bounded reclaim path.

    The database is the arbiter: ``insert_or_ignore`` is an atomic primary-key
    claim on both SQLite and PostgreSQL, so exactly one worker wins even when
    several consume the same event on different nodes. Every failure fails
    open (a missed dedupe is preferable to suppressing a best-effort push) and
    is logged.
    """

    def __init__(
        self,
        db: Any,
        ttl_ms: int = PUSH_DELIVERY_CLAIM_TTL_MS,
        retention_ms: int = PUSH_DELIVERY_CLAIM_RETENTION_MS,
        now_fn: Optional[Callable[[], int]] = None,
    ) -> None:
        self._db = db
        self._ttl_ms = max(1, int(ttl_ms))
        self._retention_ms = max(self._ttl_ms, int(retention_ms))
        self._now_fn = now_fn if now_fn is not None else _now_ms
        self._ready = False
        self._lock = threading.Lock()
        self._last_prune_ms = 0
        # ``delivery_key -> claimed_at`` for leases this process won and has
        # not finalized. ``claimed_at`` identifies the claim row: a worker that
        # outlived its lease can never finalize a successor's row because the
        # successor's ``claimed_at`` is later.
        self._leases: "OrderedDict[str, int]" = OrderedDict()

    def _ensure_table(self) -> bool:
        if self._ready:
            return True
        with self._lock:
            if self._ready:
                return True
            try:
                self._db.execute(_CLAIM_DDL)
                self._db.execute(_CLAIM_INDEX_DDL)
                self._ready = True
                return True
            except Exception as exc:
                logger.debug(f"push delivery claim table unavailable: {exc}")
                return False

    def _prune(self, now: int) -> None:
        """Sweep expired claims (rate-limited) to bound table growth."""
        if now - self._last_prune_ms < _CLAIM_PRUNE_INTERVAL_MS:
            return
        self._last_prune_ms = now
        try:
            self._db.execute(
                "DELETE FROM push_delivery_claims WHERE expires_at <= ?", (now,)
            )
        except Exception as exc:
            logger.debug(f"push delivery claim prune failed: {exc}")
            return

    def claim(self, delivery_key: Optional[str]) -> bool:
        """True only for the worker that atomically won ``delivery_key``."""
        if not delivery_key:
            return True
        if not self._ensure_table():
            return True
        now = int(self._now_fn())
        try:
            # Bounded reclaim: a crashed worker's undelivered lease stops
            # blocking once it expires. A completed delivery is never
            # reclaimed; it is pruned only after its retention window.
            self._db.execute(
                "DELETE FROM push_delivery_claims "
                "WHERE delivery_key = ? AND delivered_at IS NULL AND expires_at <= ?",
                (delivery_key, now),
            )
            claimed = self._db.insert_or_ignore(
                CLAIM_TABLE,
                ["delivery_key", "claimed_at", "expires_at"],
                (delivery_key, now, now + self._ttl_ms),
            )
            if claimed:
                # Remember which lease row we won so ``mark_delivered`` can
                # prove ownership instead of finalizing whoever holds the key
                # now. Bounded: a failed send leaves its entry behind, so the
                # oldest entry is evicted rather than growing without limit.
                with self._lock:
                    self._leases[delivery_key] = now
                    self._leases.move_to_end(delivery_key)
                    while len(self._leases) > _MAX_TRACKED_LEASES:
                        self._leases.popitem(last=False)
            self._prune(now)
            return bool(claimed)
        except AttributeError:
            # Shared claim primitive unavailable on this DB handle (e.g. a
            # minimal stub): fall back to the historical best-effort path.
            return True
        except Exception as exc:
            logger.warning(f"push delivery claim failed open: {exc}")
            return True

    def mark_delivered(self, delivery_key: Optional[str]) -> bool:
        """Extend a won claim into a replay-suppressing delivered record.

        Only the lease this process actually won may be finalized. A slow
        sender can outlive its lease while another worker reclaims the key;
        an unconditional ``UPDATE ... WHERE delivery_key = ?`` from the stale
        sender would then mark the *successor's* claim delivered. If that
        successor crashes before delivering, every retry is suppressed for the
        whole retention window and the notification is lost. Matching on the
        won ``claimed_at`` makes a stale finalize a no-op, so the successor's
        bounded lease keeps its reclaim path.
        """
        if not delivery_key:
            return False
        with self._lock:
            claimed_at = self._leases.pop(delivery_key, None)
        if claimed_at is None:
            # No lease won by this process (dedupe disabled/failed open, or the
            # entry was evicted): never touch a row we cannot prove we own.
            return False
        now = int(self._now_fn())
        try:
            cursor = self._db.execute(
                "UPDATE push_delivery_claims SET delivered_at = ?, expires_at = ? "
                "WHERE delivery_key = ? AND claimed_at = ? AND delivered_at IS NULL",
                (now, now + self._retention_ms, delivery_key, claimed_at),
            )
            rowcount = getattr(cursor, "rowcount", None)
            try:
                if cursor is not None:
                    cursor.close()
            except Exception:
                pass
            # A known row count of 0 means the lease was reclaimed (or already
            # finalized) under us. An unknown count keeps the historical
            # optimistic success: callers only use this for logging.
            if isinstance(rowcount, int) and not isinstance(rowcount, bool):
                return rowcount > 0
            return True
        except Exception as exc:
            logger.debug(f"push delivery claim finalize failed: {exc}")
            return False
