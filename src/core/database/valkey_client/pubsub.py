import asyncio
import random
import threading
import time
from collections import OrderedDict
from typing import Any, Optional

import utils.logger as logger

from .base import ValkeyClientBase, ValkeyOperationError

# Full-jitter exponential backoff for a failed RESUBSCRIBE on the reconnect
# hook. Without it every worker that reconnects after a broker outage re-issues
# its RESUBSCRIBE calls on the same ticks, so the recovery itself amplifies the
# outage. Full jitter (a uniform draw from [0, ceiling]) decorrelates the herd;
# the exponential ramp keeps a single transient race fast while a long stall
# stops a worker from hammering the broker at a constant rate. The ceiling
# bounds the worst-case wait per worker and never changes the attempt count.
_RESUBSCRIBE_BASE_DELAY_S = 0.005
_RESUBSCRIBE_MAX_DELAY_S = 0.05

# A published message is fanned out to EVERY subscriber on the channel and
# decoded by each worker. A caller/peer-controlled payload (event data,
# presence blob, artifact metadata) with no ceiling lets one publisher
# saturate the shared bus and force the whole fleet to allocate/decode it.
# Fail closed before issuing PUBLISH; normal-sized messages are unchanged.
# Mirrors the shared-tier write ceiling in ``bounded_json.MAX_SHARED_JSON_BYTES``.
MAX_PUBLISH_MESSAGE_BYTES = 1024 * 1024


def _resubscribe_delay(attempt: int, rng: Any = None) -> float:
    """Full-jitter backoff seconds after attempt ``attempt`` (zero-based) failed.

    The delay is drawn uniformly from ``[0, ceiling]`` where
    ``ceiling = min(_RESUBSCRIBE_MAX_DELAY_S, _RESUBSCRIBE_BASE_DELAY_S *
    2**attempt)``. ``rng`` is injectable so tests can assert the exact schedule
    with a stub; production uses the module-level ``random``.
    """
    generator = rng if rng is not None else random
    ceiling = min(
        _RESUBSCRIBE_MAX_DELAY_S,
        _RESUBSCRIBE_BASE_DELAY_S * (2 ** min(attempt, 32)),
    )
    return float(generator.uniform(0.0, ceiling))


def _publish_message_exceeds_ceiling(message: Any) -> bool:
    """Whether a pub/sub payload breaches the fan-out byte ceiling.

    UTF-8 text is never shorter than its character count, so a string longer
    than the ceiling is refused without allocating an equally large bytes
    object. Bytes payloads are measured directly; anything else is refused
    (GLIDE only publishes text).
    """
    if isinstance(message, str):
        if len(message) > MAX_PUBLISH_MESSAGE_BYTES:
            return True
        return len(message.encode("utf-8")) > MAX_PUBLISH_MESSAGE_BYTES
    if isinstance(message, (bytes, bytearray)):
        return len(message) > MAX_PUBLISH_MESSAGE_BYTES
    return True


class PubSubMixin(ValkeyClientBase):
    """Pub/sub commands, in blocking and awaitable form.

    ``try_get_pubsub_message`` is non-blocking on *both* GLIDE clients
    (it only drains a local buffer), so the awaitable form exists for
    call-site symmetry rather than because it does I/O.

    Scaling / reliability invariants
    --------------------------------
    * The set of subscribed channels is tracked locally and hard-bounded by
      ``_MAX_SUBSCRIPTIONS``. Valkey/GLIDE keeps its own subscription set, but
      without a local ceiling a caller that subscribes to dynamic (per-user /
      per-room) channels grows it without limit — inflating client memory and
      the fan-out of every published message. The cap fails closed (refused
      channels are counted and logged, never sent to the client).
    * Valkey does NOT persist pub/sub subscriptions across a reconnect. The
      local registry is the source of truth used by :meth:`resubscribe` (wired
      into ``connect`` / ``aconnect``) to restore them after the client is
      recreated, so a dropped connection does not silently turn the listener
      deaf.
    * Duplicate subscribe calls are deduped against the registry: a channel
      already tracked is never re-sent to the client.
    """

    # Hard ceiling on concurrently tracked subscriptions. Sized for a single
    # Plexichat instance; raise deliberately if a deployment needs headroom.
    _MAX_SUBSCRIPTIONS = 1024

    # A reconnect can land while Valkey is still finishing its own
    # handshake, so the first RESUBSCRIBE may transiently fail. Callers
    # that subscribe only once at startup never issue another subscribe()
    # to trigger the handle-change refresh path, so a single failure would
    # leave the node deaf for good. Restore boundedly on the reconnect
    # hook itself; if every attempt fails the hook still returns success
    # (connection is up) but resubscribe() has left _listening False.
    _RESUBSCRIBE_ATTEMPTS = 2

    _listening: bool = False

    # --- bounded subscription registry ----------------------------------

    def _ensure_subscription_state(self) -> None:
        """Lazily create the registry + lock.

        Lazy (rather than in ``__init__``) so the mixin composes safely with
        ``ValkeyClientBase`` and any future mixin that reorders or omits a
        cooperative ``super().__init__()`` call.
        """
        if getattr(self, "_subscriptions", None) is None:
            self._subscriptions: "OrderedDict[str, None]" = OrderedDict()
            self._subscription_lock = threading.Lock()
            # Observability: channels refused because the cap was reached.
            self._subscription_drops = 0
            # Handle the tracked channels were applied to. A reconnect can
            # hand back a different client while the registry still lists
            # every channel; Valkey does not carry subscriptions across that
            # boundary. Tracking the owner lets subscribe() re-apply the
            # whole set instead of leaving the node deaf to old channels.
            self._subscription_client: Any = None

    def _channel_set(self, channels: Any) -> set:
        return {self._prefixed_key(self._sanitize_key(c)) for c in channels}

    def _plan_subscribe_locked(self, full_channels: set) -> list:
        """Return the subset of ``full_channels`` that fits under the cap.

        Caller MUST hold ``self._subscription_lock``. Deterministic (sorted)
        so the accepted set is stable under concurrent callers. Channels that
        do not fit are counted as drops and never reach the client — fail
        closed rather than silently growing the registry past the ceiling.
        """
        if not full_channels:
            return []
        new = sorted(c for c in full_channels if c not in self._subscriptions)
        capacity = self._MAX_SUBSCRIPTIONS - len(self._subscriptions)
        if capacity <= 0:
            if new:
                self._subscription_drops += len(new)
                logger.warning(
                    "Pub/sub subscription cap (%d) reached; refusing %d channel(s)",
                    self._MAX_SUBSCRIPTIONS,
                    len(new),
                )
            return []
        accepted = new[:capacity]
        if len(new) > capacity:
            dropped = len(new) - capacity
            self._subscription_drops += dropped
            logger.warning(
                "Pub/sub subscription cap (%d) reached; refusing %d of %d new "
                "channel(s)",
                self._MAX_SUBSCRIPTIONS,
                dropped,
                len(new),
            )
        return accepted

    def inherit_subscriptions_from(self, previous: Any) -> int:
        """Carry tracked channels over from a retired client.

        A process-wide singleton reset (broker error) or a fork re-init builds
        a NEW client object; the registry -- the documented source of truth for
        restoring subscriptions -- lives on the old one. Without this handoff
        the fresh client has nothing to re-apply, so a worker that subscribed
        once at startup stays deaf to cross-worker events after the broker
        returns. Channels are only recorded here: the retired handle stays
        recorded as their owner so the next ``connect``/``subscribe``
        re-applies the whole set to a live handle (and retries if the restore
        failed). Returns the number of channels newly carried.
        """
        self._ensure_subscription_state()
        source = getattr(previous, "_subscriptions", None)
        if not source:
            return 0
        source_lock = getattr(previous, "_subscription_lock", None)
        if source_lock is None:
            channels = list(source.keys())
            previous_owner = getattr(previous, "_subscription_client", None)
        else:
            with source_lock:
                channels = list(source.keys())
                previous_owner = getattr(previous, "_subscription_client", None)
        added = 0
        with self._subscription_lock:
            for channel in channels:
                if len(self._subscriptions) >= self._MAX_SUBSCRIPTIONS:
                    break
                if channel not in self._subscriptions:
                    self._subscriptions[channel] = None
                    added += 1
            # The tracked channels were last applied to the retired handle,
            # never to this one. Keeping that owner (rather than clearing it)
            # makes the next subscribe() retry the restore if connect() could
            # not re-establish them.
            self._subscription_client = previous_owner
        return added

    def _refresh_if_client_changed(self, client: Any) -> None:
        """Re-apply tracked channels if the client handle was replaced.

        Pub/sub subscriptions are connection-scoped. A connection drop can
        hand us a fresh handle without going through ``connect`` (GLIDE
        recreates its own handle, and callers may swap it directly), so the
        new client knows nothing about the channels still in our registry.
        ``subscribe`` dedupes against that registry and would otherwise send
        only the newly requested channel -- every previously tracked
        invalidation channel stays unsubscribed and the scaled node is
        permanently stale. Refresh the whole tracked set on the current
        handle first. A failed refresh propagates (fail closed): no new
        channel is accepted while the listener's state is unknown.
        """
        self._ensure_subscription_state()
        with self._subscription_lock:
            needs_refresh = (
                bool(self._subscriptions)
                and getattr(self, "_subscription_client", None) is not None
                and self._subscription_client is not client
            )
        if needs_refresh:
            self.resubscribe()

    async def _arefresh_if_client_changed(self, aclient: Any) -> None:
        """Async counterpart of :meth:`_refresh_if_client_changed`."""
        self._ensure_subscription_state()
        with self._subscription_lock:
            needs_refresh = (
                bool(self._subscriptions)
                and getattr(self, "_subscription_client", None) is not None
                and self._subscription_client is not aclient
            )
        if needs_refresh:
            await self.aresubscribe()

    # --- reconnection hooks ---------------------------------------------

    def connect(self, _sleep=None, _rng=None) -> bool:
        """Connect, then restore subscriptions tracked before a connection drop.

        ``_sleep`` and ``_rng`` are injectable so tests can drive the bounded
        backoff with a stub clock and assert the exact schedule without real
        sleeps. The retry count is unchanged (still ``_RESUBSCRIBE_ATTEMPTS``
        calls); only the spacing between failed attempts is added. Fail-closed
        behaviour lives in :meth:`resubscribe` and is untouched: a failed
        restore still leaves ``_listening`` False.
        """
        ok = super().connect()
        if ok and getattr(self, "_subscriptions", None):
            sleep = _sleep if _sleep is not None else time.sleep
            rng = _rng if _rng is not None else random
            last_error = None
            for _attempt in range(self._RESUBSCRIBE_ATTEMPTS):
                try:
                    self.resubscribe()
                    last_error = None
                    break
                except Exception as e:
                    last_error = e
                    if _attempt + 1 < self._RESUBSCRIBE_ATTEMPTS:
                        # Space the retries with full-jitter exponential
                        # backoff so reconnecting workers do not hammer the
                        # broker in lockstep during an outage.
                        sleep(_resubscribe_delay(_attempt, rng))
            if last_error is not None:
                # A failed resubscribe must not mask a successful connection;
                # surface it loudly so operators can see the degraded state.
                logger.warning(
                    "Pub/sub resubscribe after reconnect failed: %s", last_error
                )
        return ok

    async def aconnect(self, _sleep=None, _rng=None) -> bool:
        """Async counterpart of :meth:`connect` (same fail-closed rules)."""
        ok = await super().aconnect()
        if ok and getattr(self, "_subscriptions", None):
            sleep = _sleep if _sleep is not None else asyncio.sleep
            rng = _rng if _rng is not None else random
            last_error = None
            for _attempt in range(self._RESUBSCRIBE_ATTEMPTS):
                try:
                    await self.aresubscribe()
                    last_error = None
                    break
                except Exception as e:
                    last_error = e
                    if _attempt + 1 < self._RESUBSCRIBE_ATTEMPTS:
                        await sleep(_resubscribe_delay(_attempt, rng))
            if last_error is not None:
                logger.warning(
                    "Pub/sub async resubscribe after reconnect failed: %s",
                    last_error,
                )
        return ok

    # --- publish ---------------------------------------------------------

    def publish(self, channel: str, message: str) -> int:
        if _publish_message_exceeds_ceiling(message):
            logger.warning(
                "Refused oversized pub/sub publish on %s (ceiling %d bytes)",
                channel,
                MAX_PUBLISH_MESSAGE_BYTES,
            )
            raise ValkeyOperationError(
                f"PUBLISH refused on {channel}: message exceeds "
                f"{MAX_PUBLISH_MESSAGE_BYTES} bytes"
            )
        self._ensure_connected()
        client = self._client
        assert client is not None
        full_channel = self._prefixed_key(self._sanitize_key(channel))

        try:
            count = int(client.publish(message, full_channel))
            logger.debug(f"GLIDE PUBLISH: {channel} -> {count} subscribers")
            return count
        except Exception as e:
            logger.error(f"GLIDE PUBLISH failed for {channel}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"PUBLISH failed: {e}")

    async def apublish(self, channel: str, message: str) -> int:
        if _publish_message_exceeds_ceiling(message):
            logger.warning(
                "Refused oversized pub/sub publish (async) on %s (ceiling %d bytes)",
                channel,
                MAX_PUBLISH_MESSAGE_BYTES,
            )
            raise ValkeyOperationError(
                f"PUBLISH refused on {channel}: message exceeds "
                f"{MAX_PUBLISH_MESSAGE_BYTES} bytes"
            )
        aclient = self._ensure_aconnected()
        full_channel = self._prefixed_key(self._sanitize_key(channel))

        try:
            count = int(await aclient.publish(message, full_channel))
            logger.debug(f"GLIDE PUBLISH (async): {channel} -> {count} subscribers")
            return count
        except Exception as e:
            logger.error(f"GLIDE PUBLISH (async) failed for {channel}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"PUBLISH failed: {e}")

    # --- subscribe / unsubscribe -----------------------------------------

    def subscribe(self, *channels: str) -> Any:
        self._ensure_connected()
        client = self._client
        assert client is not None
        full_channels = self._channel_set(channels)
        if not full_channels:
            return self._pubsub_handle

        self._ensure_subscription_state()
        # Re-apply channels tracked under a previous handle before deduping
        # the new request; see _refresh_if_client_changed.
        self._refresh_if_client_changed(client)
        with self._subscription_lock:
            accepted = self._plan_subscribe_locked(full_channels)
            if not accepted:
                return self._pubsub_handle
            # Reserve the accepted channels under the same lock that planned
            # them. Planning and recording in two separate critical sections
            # let concurrent subscribe() calls both observe the same free
            # capacity (exceeding the documented hard bound) or both send the
            # same channel to the broker. The reservation is rolled back if
            # the broker refuses the call.
            for c in accepted:
                self._subscriptions[c] = None

        try:
            client.subscribe(set(accepted))
        except Exception as e:
            with self._subscription_lock:
                for c in accepted:
                    self._subscriptions.pop(c, None)
            logger.error(f"GLIDE SUBSCRIBE failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SUBSCRIBE failed: {e}")

        with self._subscription_lock:
            self._subscription_client = client
            self._listening = True
        logger.debug(f"GLIDE SUBSCRIBE: {accepted}")
        return self._pubsub_handle

    async def asubscribe(self, *channels: str) -> Any:
        aclient = self._ensure_aconnected()
        full_channels = self._channel_set(channels)
        if not full_channels:
            return self._pubsub_handle

        self._ensure_subscription_state()
        # Re-apply channels tracked under a previous handle before deduping
        # the new request; see _arefresh_if_client_changed.
        await self._arefresh_if_client_changed(aclient)
        with self._subscription_lock:
            accepted = self._plan_subscribe_locked(full_channels)
            if not accepted:
                return self._pubsub_handle
            # Reserve under the planning lock (see subscribe): otherwise two
            # awaitable callers can both pass the cap check or both send the
            # same channel while the first broker round trip is suspended.
            for c in accepted:
                self._subscriptions[c] = None

        try:
            await aclient.subscribe(set(accepted))
        except Exception as e:
            with self._subscription_lock:
                for c in accepted:
                    self._subscriptions.pop(c, None)
            logger.error(f"GLIDE SUBSCRIBE (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SUBSCRIBE failed: {e}")

        with self._subscription_lock:
            self._subscription_client = aclient
            self._listening = True
        logger.debug(f"GLIDE SUBSCRIBE (async): {accepted}")
        return self._pubsub_handle

    def unsubscribe(self, *channels: str) -> None:
        self._ensure_subscription_state()
        with self._subscription_lock:
            if not self._listening and not self._subscriptions:
                return
            if channels:
                full_channels = self._channel_set(channels)
                to_remove = set(full_channels) & set(self._subscriptions)
            else:
                full_channels = None
                to_remove = set(self._subscriptions)

        client = self._client
        if not client:
            return

        # A silently replaced handle (GLIDE recreate / direct swap) knows
        # nothing about the tracked channels. Reconcile it with the registry
        # before unsubscribing, or this call would prune the local record
        # while the live handle stayed empty -- a deaf, scaled-out node.
        # A failed refresh propagates (fail closed): the registry stays
        # authoritative and a later subscribe() retries the whole set.
        self._refresh_if_client_changed(client)

        try:
            if channels:
                # Unsubscribe exactly what the caller asked for on the client;
                # prune only the subset we were tracking from the registry.
                client.unsubscribe(full_channels)
            else:
                # Valkey semantics: no channels == unsubscribe from everything.
                client.unsubscribe()
        except Exception as e:
            logger.error(f"GLIDE UNSUBSCRIBE failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"UNSUBSCRIBE failed: {e}")

        with self._subscription_lock:
            for c in to_remove:
                self._subscriptions.pop(c, None)
            if not self._subscriptions:
                self._listening = False
        logger.debug(f"GLIDE UNSUBSCRIBE: {channels or 'all'}")

    async def aunsubscribe(self, *channels: str) -> None:
        self._ensure_subscription_state()
        with self._subscription_lock:
            if not self._listening and not self._subscriptions:
                return
            if channels:
                full_channels = self._channel_set(channels)
                to_remove = set(full_channels) & set(self._subscriptions)
            else:
                full_channels = None
                to_remove = set(self._subscriptions)

        aclient = self._aclient
        if not aclient:
            return

        # Async counterpart of _refresh_if_client_changed in unsubscribe().
        await self._arefresh_if_client_changed(aclient)

        try:
            if channels:
                await aclient.unsubscribe(full_channels)
            else:
                await aclient.unsubscribe()
        except Exception as e:
            logger.error(f"GLIDE UNSUBSCRIBE (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"UNSUBSCRIBE failed: {e}")

        with self._subscription_lock:
            for c in to_remove:
                self._subscriptions.pop(c, None)
            if not self._subscriptions:
                self._listening = False
        logger.debug(f"GLIDE UNSUBSCRIBE (async): {channels or 'all'}")

    # --- reconnect / observability --------------------------------------

    def resubscribe(self) -> int:
        """Re-apply all locally-tracked subscriptions on the current client.

        Pub/sub subscriptions are connection-scoped: after ``connect()``
        recreates the client the server knows nothing about them. Without this
        call the listener silently stops receiving messages while
        ``_listening`` still reads ``True``. Returns the number of channels
        re-applied (0 when nothing was tracked).
        """
        self._ensure_connected()
        client = self._client
        assert client is not None
        self._ensure_subscription_state()
        with self._subscription_lock:
            channels = list(self._subscriptions.keys())
        if not channels:
            return 0
        try:
            client.subscribe(set(channels))
        except Exception as e:
            # Fail closed: a node that cannot re-establish its invalidation
            # subscriptions must not report itself as listening, or callers
            # assume cross-worker revocations still reach it.
            with self._subscription_lock:
                self._listening = False
            logger.error(f"GLIDE RESUBSCRIBE failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"RESUBSCRIBE failed: {e}")
        with self._subscription_lock:
            self._listening = True
            self._subscription_client = client
        logger.info("Pub/sub resubscribed to %d channel(s)", len(channels))
        return len(channels)

    async def aresubscribe(self) -> int:
        """Async counterpart of :meth:`resubscribe`."""
        aclient = self._ensure_aconnected()
        self._ensure_subscription_state()
        with self._subscription_lock:
            channels = list(self._subscriptions.keys())
        if not channels:
            return 0
        try:
            await aclient.subscribe(set(channels))
        except Exception as e:
            with self._subscription_lock:
                self._listening = False
            logger.error(f"GLIDE RESUBSCRIBE (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"RESUBSCRIBE failed: {e}")
        with self._subscription_lock:
            self._listening = True
            self._subscription_client = aclient
        logger.info("Pub/sub async resubscribed to %d channel(s)", len(channels))
        return len(channels)

    def get_subscription_metrics(self) -> dict:
        """Expose the bounded registry state for health/dashboards."""
        self._ensure_subscription_state()
        with self._subscription_lock:
            return {
                "subscriptions": len(self._subscriptions),
                "max": self._MAX_SUBSCRIPTIONS,
                "drops": self._subscription_drops,
                "listening": self._listening,
            }

    # --- message drain ---------------------------------------------------

    def get_pubsub_message(self) -> Optional[Any]:
        client = self._client
        if not client:
            return None
        try:
            return client.get_pubsub_message()
        except Exception:
            return None

    async def aget_pubsub_message(self) -> Optional[Any]:
        aclient = self._aclient
        if not aclient:
            return None
        try:
            return await aclient.get_pubsub_message()
        except Exception:
            return None

    def try_get_pubsub_message(self) -> Optional[Any]:
        client = self._client
        if not client:
            return None
        try:
            return client.try_get_pubsub_message()
        except Exception:
            return None

    async def atry_get_pubsub_message(self) -> Optional[Any]:
        aclient = self._aclient
        if not aclient:
            return None
        try:
            # Non-blocking on the async client too -- no await.
            return aclient.try_get_pubsub_message()
        except Exception:
            return None
