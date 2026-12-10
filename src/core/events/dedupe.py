"""
Bounded dedupe registry for cross-worker pub/sub events.

Valkey pub/sub is at-most-once, but two real fan-out paths can still deliver
the same event to a worker more than once:

* the publishing worker receives its own echo.  The ``sw`` worker-id guard
  deliberately does NOT drop events tagged ``"unknown"`` (the pre-identity
  window at startup), so those echoes are otherwise re-dispatched to local
  clients on top of the local fan-out — a guaranteed duplicate delivery;
* a sibling worker reconnects or a publisher retries a burst, which can
  re-surface an event that was already ingested.

A single, bounded, TTL-expiring set of recently-seen event ids collapses
those duplicates.  The publisher records the id it just emitted and the
receiver checks/records on ingestion, sharing one registry so a worker
recognises its own echoes without relying solely on the ``sw`` tag.  The
registry is hard-bounded (``max_entries``) and time-bounded (``ttl_sec``),
so it cannot become an unbounded "retained message" memory leak.

Seen ids are additionally scoped by a worker generation. A restart /
identity rebind advances that generation, so an id remembered by a
previous incarnation cannot suppress a legitimate re-delivery of the
same event type with the same id. Advancing the generation drops the
old-epoch entries instead of retaining them forever.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Iterable, Optional, Union

#: Hard ceiling for the cumulative observability counters.  A long-lived
#: worker can ingest billions of events; the registry's ``_seen`` set is capped
#: by ``max_entries``/TTL, but the ``duplicates``/``evictions`` metrics kept
#: growing for the entire process lifetime (only the test-only ``clear`` reset
#: them).  Saturating at a fixed ceiling keeps those counters O(1) in memory
#: while a companion ``*_saturated`` flag preserves observability: once set, a
#: counter means "at least MAX_COUNTER" instead of an exact total.  The
#: dedupe decisions themselves are untouched by this bound.
MAX_COUNTER = (1 << 32) - 1

#: Upper bound for a publisher-stamped monotonic order value (milliseconds
#: since the epoch in production). Bools are rejected separately because
#: ``bool`` subclasses ``int``; values outside this range are legacy/unordered.
MAX_ORDER_VALUE = (1 << 63) - 1

#: Watermark token used by the legacy resource-wide :meth:`CrossWorkerDedupe.
#: is_stale` entry point. Per-recipient deliveries use the recipient id itself,
#: so this token can never collide with a real audience member.
_LEGACY_ORDER_TOKEN = object()


def _order_recipient_token(recipient: object) -> object:
    """Stable, bounded identity token for one audience member.

    Envelope audiences are schema-checked scalars (``str``/``int``), but keep
    this total: a malformed value must not raise on the receive path, and an
    unbounded string must not become part of a retained watermark key. All
    unidentifiable values share ``None`` so their ordering is still guarded
    collectively.
    """
    if type(recipient) is int:
        return recipient
    if isinstance(recipient, str):
        return recipient[:64]
    return None


class CrossWorkerDedupe:
    """Thread-safe, bounded, TTL-expiring dedupe set of event ids.

    Entries are keyed by a globally-unique event id (publisher worker id +
    uuid4).  Insertion order is preserved so a full registry evicts the
    oldest entries first (FIFO), giving a hard memory ceiling.  Expired
    entries are swept on every read, so an idle deployment does not retain
    ids forever.
    """

    def __init__(
        self,
        max_entries: int = 4096,
        ttl_sec: float = 300.0,
        max_counter: int = MAX_COUNTER,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl_sec = float(ttl_sec)
        self._max_counter = max(1, int(max_counter))
        self._seen: "OrderedDict[str, float]" = OrderedDict()
        self._lock = threading.Lock()
        # Worker generation. A restart / identity rebind advances it so
        # ids remembered by a previous incarnation cannot suppress a
        # legitimate re-delivery of the same type with the same id.
        # Bounded: a single integer, never a growing id history.
        self._epoch = 0
        # Per-resource monotonic watermark for cross-worker deliveries.
        # This registry belongs to ONE worker instance, so the watermarks do
        # not leak between in-process peers. Bounded exactly like ``_seen``.
        self._watermarks: "OrderedDict[tuple[str, object], int]" = OrderedDict()
        self._stale_drops = 0
        self._stale_drops_saturated = False
        # Observability counters — surface via health/dashboards.  These are
        # saturating (see ``MAX_COUNTER``) so they cannot grow without reset
        # over a long-lived worker's lifetime.
        self._duplicates = 0
        self._evictions = 0
        self._duplicates_saturated = False
        self._evictions_saturated = False

    def remember(self, event_id: str) -> None:
        """Record ``event_id`` as seen (called by the publisher).

        Recording at publish time is what lets a worker recognise its own
        echo: by the time the pub/sub message loops back, the id is already
        in the registry.  Empty ids are ignored (legacy payloads opt out of
        dedupe rather than being dropped).
        """
        if not event_id:
            return
        with self._lock:
            self._store(self._key(event_id))

    def is_duplicate(self, event_id: str) -> bool:
        """Return ``True`` if ``event_id`` was seen recently; record if new.

        Empty ids return ``False`` so pre-id payloads are still processed
        (backward compatibility — dedupe is opt-in via the envelope id).
        """
        if not event_id:
            return False
        with self._lock:
            self._sweep_expired_locked()
            key = self._key(event_id)
            if key in self._seen:
                self._record_duplicate_locked()
                return True
            self._store(key)
            return False

    @staticmethod
    def _is_ordered_version(version: object) -> bool:
        """Whether ``version`` can participate in monotonic ordering."""
        if isinstance(version, bool) or not isinstance(version, int):
            return False
        return 0 <= version <= MAX_ORDER_VALUE

    def _record_stale_drop_locked(self) -> None:
        """Bump the stale-drop counter with a hard ceiling. Lock held."""
        if self._stale_drops >= self._max_counter:
            self._stale_drops_saturated = True
        else:
            self._stale_drops += 1

    def _record_watermark_locked(self, key: str, token: object, version: int) -> None:
        """Store one watermark entry and enforce the hard size bound. Lock held."""
        entry = (key, token)
        if entry in self._watermarks:
            del self._watermarks[entry]
        self._watermarks[entry] = version
        while len(self._watermarks) > self._max_entries:
            self._watermarks.popitem(last=False)

    def is_stale(self, key: str, version: object) -> bool:
        """True when ``version`` predates the newest delivery for ``key``.

        ``key`` identifies one logical resource on the bus (a resource id such
        as ``artifact_id:<id>``), and ``version`` is the monotonic value the
        publishing worker stamped in the envelope. A delayed peer delivery of
        an older artifact/workbook revision (or of a delete that predates a
        re-add) must not overwrite newer state on this node, so the receiver
        drops it before fan-out.

        This is the legacy resource-wide entry point: it compares against the
        newest delivery for ``key`` across every recipient and records its own
        watermark under a dedicated token. The gateway receive path uses
        :meth:`filter_stale` instead, which tracks ordering per recipient.

        Missing, non-integer, boolean or out-of-range versions are treated as
        unordered legacy envelopes and are allowed through (duplicate-by-id
        suppression still applies). That keeps mixed-version workers working
        and, importantly, never turns a security event into a fail-open drop.
        The watermark registry is FIFO-bounded by ``max_entries``, so it cannot
        become an unbounded retained-resource map.
        """
        if not key or not self._is_ordered_version(version):
            return False
        assert isinstance(version, int)
        with self._lock:
            newest = None
            for (stored_key, _token), stored_version in self._watermarks.items():
                if stored_key == key and (newest is None or stored_version > newest):
                    newest = stored_version
            if newest is not None and version < newest:
                self._record_stale_drop_locked()
                return True
            self._record_watermark_locked(key, _LEGACY_ORDER_TOKEN, version)
            return False

    def filter_stale(
        self, key: str, version: object, recipients: Optional[Iterable[Any]]
    ) -> list:
        """Drop only the recipients that already received a newer ``version``.

        The ordering guard used to keep ONE watermark per resource for the
        whole worker. Every cross-worker event is broadcast to all workers,
        so that watermark advanced even for recipients with no connection
        here -- and a later, legitimately older delivery for a *different*
        recipient was then dropped as stale even though that recipient had
        never seen the newer event (delayed/queued publication, or wall-clock
        skew between workers). Keep the watermark per ``(resource, recipient)``
        so an event can only be ordered away for a principal that actually
        received something newer. The registry stays hard-bounded by
        ``max_entries``; eviction only forgets ordering history, which is the
        pre-existing best-effort contract.

        Returns the recipients that are not stale, in their original order.
        Missing, non-integer, boolean or out-of-range versions are unordered
        legacy envelopes and keep every recipient.
        """
        recipient_list = list(recipients) if recipients is not None else []
        if not key or not self._is_ordered_version(version):
            return recipient_list
        assert isinstance(version, int)
        kept: list = []
        with self._lock:
            for recipient in recipient_list:
                token = _order_recipient_token(recipient)
                entry = (key, token)
                previous = self._watermarks.get(entry)
                if previous is not None and version < previous:
                    self._record_stale_drop_locked()
                    continue
                self._record_watermark_locked(key, token, version)
                kept.append(recipient)
        return kept

    def watermark(self, key: str) -> Optional[int]:
        """Newest monotonic watermark for ``key`` across all recipients."""
        with self._lock:
            newest = None
            for (stored_key, _token), version in self._watermarks.items():
                if stored_key == key and (newest is None or version > newest):
                    newest = version
            return newest

    def _key(self, event_id: str) -> str:
        """Epoch-scoped storage key for ``event_id``. Lock held by callers."""
        return f"{self._epoch}:{event_id}"

    def bump_epoch(self) -> int:
        """Advance the worker generation, dropping prior-incarnation ids.

        A worker restart (identity rebind) must not let a still-live id
        from the previous incarnation suppress a legitimate re-delivery
        of the same event type with the same id. Clearing on the bump
        also keeps retention bounded: old-epoch ids are freed, not
        accumulated. The public call shape of ``is_duplicate(event_id)``
        is unchanged, so legacy peers and test doubles keep working.
        """
        with self._lock:
            self._epoch += 1
            self._seen.clear()
            return self._epoch

    def _record_duplicate_locked(self) -> None:
        """Bump the duplicate counter with a hard ceiling.  Lock held."""
        if self._duplicates >= self._max_counter:
            self._duplicates_saturated = True
        else:
            self._duplicates += 1

    def _record_eviction_locked(self) -> None:
        """Bump the eviction counter with a hard ceiling.  Lock held."""
        if self._evictions >= self._max_counter:
            self._evictions_saturated = True
        else:
            self._evictions += 1

    def _store(self, event_id: str) -> None:
        """Insert ``event_id`` and enforce the hard size bound.  Lock held.

        Re-storing an id (a publisher retrying a burst with the same envelope
        id) deletes then reinserts it so it moves to the end with a fresh
        timestamp.  That keeps ``_seen`` ordered oldest-first by insertion
        time, which is the invariant ``_sweep_expired_locked`` relies on to
        stop at the first live entry instead of scanning the whole registry.
        """
        if event_id in self._seen:
            del self._seen[event_id]
        self._seen[event_id] = time.monotonic()
        while len(self._seen) > self._max_entries:
            self._seen.popitem(last=False)
            self._record_eviction_locked()

    def _sweep_expired_locked(self) -> None:
        """Drop ids older than the TTL.  Lock held.

        ``_store`` keeps the registry ordered by time (oldest first), so every
        expired id forms a prefix.  Walk only that prefix and stop at the first
        live entry: the common case (nothing expired yet) is one O(1) check
        rather than an O(max_entries) scan plus a throwaway list allocation on
        every single event ingestion on the cross-worker hot path.
        """
        cutoff = time.monotonic() - self._ttl_sec
        while self._seen:
            event_id = next(iter(self._seen))
            if self._seen[event_id] >= cutoff:
                break
            self._seen.popitem(last=False)
            self._record_eviction_locked()

    def clear(self) -> None:
        """Reset the registry to its initial state.

        Both the remembered ids and the observability counters are dropped: a
        reset that kept the duplicate/eviction counts made anything reading
        ``metrics()`` afterwards depend on what the process had ingested
        before, which is what turned the regression tests order-sensitive.
        """
        with self._lock:
            self._seen.clear()
            self._epoch = 0
            self._watermarks.clear()
            self._duplicates = 0
            self._evictions = 0
            self._stale_drops = 0
            self._duplicates_saturated = False
            self._evictions_saturated = False
            self._stale_drops_saturated = False

    def metrics(self) -> Dict[str, Union[int, bool]]:
        """Return a snapshot of the dedupe cache size and counters.

        ``duplicates``/``evictions`` saturate at ``max_counter``; the matching
        ``*_saturated`` flags tell operators when a value is a lower bound
        rather than an exact total.  ``size``/``max`` remain exact so the hard
        retention bound is still directly observable.
        """
        with self._lock:
            return {
                "size": len(self._seen),
                "max": self._max_entries,
                "duplicates": self._duplicates,
                "evictions": self._evictions,
                "duplicates_saturated": self._duplicates_saturated,
                "evictions_saturated": self._evictions_saturated,
                "stale_drops": self._stale_drops,
                "stale_drops_saturated": self._stale_drops_saturated,
                "max_counter": self._max_counter,
                "epoch": self._epoch,
            }


# Process-wide singleton shared by the publisher (EventManager) and the
# receiver (cross-worker websocket listener).  Kept in the events package so
# neither layer owns the other's import.
cross_worker_dedupe = CrossWorkerDedupe()
