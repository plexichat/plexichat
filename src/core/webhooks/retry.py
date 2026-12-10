"""
Webhook retry queue - Exponential backoff retry system for webhook deliveries.

Provides reliable webhook delivery with:
- Configurable max retries (default 5)
- Exponential backoff with jitter (1s, 2s, 4s, 8s, 16s)
- Per-webhook retry state tracking
- Dead letter queue for permanently failed deliveries
- Automatic cleanup of expired retry records
"""

import json
import secrets
from collections import OrderedDict
from typing import Optional, List, Dict, Any, Callable, Iterable, cast

import utils.logger as logger
from src.core.base import timestamp_ms, generate_id
from src.core.events.snowflakes import stringify_snowflake_ids
from src.core.telemetry.scrubbing import redact_secrets
from src.core.webhooks.canonical import canonical_payload_bytes
from src.core.webhooks.url_safety import validate_delivery_endpoint


# When one event fans out to N webhook endpoints, all N retry rows carry the
# exact same canonical payload JSON string. get_pending_retries() used to run
# ``json.loads`` once per row, so a 500-subscriber fan-out paid for 500 full
# decodes of an identical string. Memoize the decoded dict by that full stored
# string: it is the compact ``json.dumps(payload, sort_keys=True)`` produced at
# enqueue, so it encodes every input to the parse. A different payload yields a
# different key and can never observe stale data. The cache is bounded, and
# oversized keys are skipped, so a flood of distinct/forged rows retains at
# most this many strings.
MAX_PARSED_PAYLOAD_CACHE_ENTRIES = 64
# Keys larger than the stored-payload bound (1 MiB) cannot represent a
# deliverable row anyway; skipping them keeps a forged oversized record from
# filling the cache with a multi-megabyte string.
_MAX_PARSED_PAYLOAD_CACHE_KEY_BYTES = 1024 * 1024


class _ParsedPayloadCache:
    """Bounded LRU of ``canonical payload JSON -> parsed payload dict``."""

    def __init__(self, max_entries: int = MAX_PARSED_PAYLOAD_CACHE_ENTRIES) -> None:
        self._max_entries = max(1, int(max_entries))
        self._entries: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._hits = 0
        self._misses = 0

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        """Return the cached dict, or ``None`` on a miss (also counted)."""
        value = self._entries.get(key)
        if value is None:
            self._misses += 1
            return None
        self._hits += 1
        self._entries.move_to_end(key)
        return value

    def put(self, key: str, value: Dict[str, Any]) -> None:
        self._entries[key] = value
        if len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def stats(self) -> Dict[str, int]:
        """Hit/miss counters and size, for observability and regression tests."""
        return {
            "size": len(self._entries),
            "max_entries": self._max_entries,
            "hits": self._hits,
            "misses": self._misses,
        }


_PARSED_PAYLOAD_CACHE = _ParsedPayloadCache()


def _parse_payload_json(raw_json: str) -> Dict[str, Any]:
    """Decode a canonical payload string, sharing the work across fan-out rows.

    The cached dict is returned as a fresh shallow copy so callers cannot
    mutate the cached value through its top-level keys. Nested values are
    shared and must be treated as read-only by delivery (they are: signing,
    the size bound and the HTTP body only read the payload). Keys larger than
    the stored-payload bound bypass the cache entirely so a forged oversized
    row cannot fill it with a multi-megabyte string.
    """
    cached = None
    use_cache = len(raw_json) <= _MAX_PARSED_PAYLOAD_CACHE_KEY_BYTES
    if use_cache:
        cached = _PARSED_PAYLOAD_CACHE.get(raw_json)
    if cached is not None:
        return dict(cached)
    try:
        parsed = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    if use_cache:
        _PARSED_PAYLOAD_CACHE.put(raw_json, parsed)
    return dict(parsed)


class WebhookRetryQueue:
    """Manages webhook delivery retries with exponential backoff."""

    # Retry configuration
    MAX_RETRIES = 5
    BASE_DELAY_MS = 1000  # 1 second
    MAX_DELAY_MS = 60000  # 1 minute cap
    JITTER_MS = 500  # Random jitter to avoid thundering herd
    RETRY_WINDOW_MS = 24 * 3600 * 1000  # 24 hours - auto-abandon after this
    CLEANUP_INTERVAL_MS = 3600 * 1000  # 1 hour between cleanups
    MAX_PAYLOAD_SIZE = 1024 * 1024  # 1MB max stored payload

    # Bounded visibility lease for a claimed delivery (milliseconds).
    # A worker that dies after claiming stops blocking the row after this
    # window; the next poller reclaims it under a fresh owner token.
    CLAIM_LEASE_MS = 60_000

    # Hard ceilings on untrusted/tamperable queue parameters. A row written by
    # an older version (or a tampered DB) must not be able to request an
    # unbounded retry budget, a multi-gigabyte exponent, or an unbounded batch.
    MAX_ALLOWED_RETRIES = 20
    MAX_BACKOFF_EXPONENT = 30
    MAX_LIMIT = 1000
    MAX_ENDPOINT_URL_LENGTH = 2048
    MAX_EVENT_TYPE_LENGTH = 128
    MAX_HEADER_NAME_LENGTH = 128
    MAX_HEADER_VALUE_LENGTH = 4096

    def __init__(self, db, webhook_manager=None):
        self._db = db
        self._webhook_manager = webhook_manager
        self._last_cleanup = 0
        # Stable per-worker owner token. A claim records this value so a
        # stale worker cannot ack a row another worker has reclaimed.
        self._owner_id = secrets.token_hex(16)
        self._claim_columns_ready = False

    def _has_claim_column(self, column: str) -> bool:
        """Whether ``webhook_retry_queue`` already has *column* on this dialect."""
        checker = getattr(self._db, "column_exists", None)
        if callable(checker):
            try:
                return bool(checker("webhook_retry_queue", column))
            except Exception:
                return False
        fetch_all = getattr(self._db, "fetch_all", None)
        if not callable(fetch_all):
            return False
        # ``fetch_all`` is duck-typed off the DB object. ``callable()`` narrows
        # the ``Any`` branch to ``(...) -> object``, but the real DB layer
        # returns a list of row dicts. Restore that precise signature so the
        # row iteration below is checked, without changing runtime behaviour.
        get_rows = cast(Callable[..., List[Dict[str, Any]]], fetch_all)
        try:
            if getattr(self._db, "type", None) == "postgres":
                rows = get_rows(
                    "SELECT column_name AS name FROM information_schema.columns "
                    "WHERE table_schema = 'public' "
                    "AND table_name = 'webhook_retry_queue'"
                )
            else:
                rows = get_rows("PRAGMA table_info(webhook_retry_queue)")
        except Exception:
            return False
        return column in {row["name"] for row in rows}

    def _ensure_claim_columns(self) -> None:
        """Create the owner/lease columns if an older DB lacks them.

        Fresh databases declare both columns in the schema. Probing first
        avoids issuing ``ALTER TABLE ... ADD COLUMN`` for columns that are
        already present: the database layer logs those duplicate-column
        failures at ERROR level even though they are caught here, which made
        every retry-dispatcher startup emit spurious errors. Long-lived
        deployments that predate the columns still self-heal on first use.
        """
        if self._claim_columns_ready:
            return
        for column, definition in (
            ("claimed_by", "TEXT"),
            ("lease_expires_at", "INTEGER"),
        ):
            if self._has_claim_column(column):
                continue
            try:
                self._db.execute(
                    f"ALTER TABLE webhook_retry_queue ADD COLUMN {column} {definition}"
                )
            except Exception:
                # Another process may have added it concurrently; safe to ignore.
                pass
        self._claim_columns_ready = True

    def _get_timestamp(self) -> int:
        return timestamp_ms()

    def _generate_id(self) -> int:
        return generate_id()

    def _calculate_delay(self, attempt: int) -> int:
        """
        Calculate exponential backoff delay with jitter.

        Delay = min(base * 2^attempt, max_delay) + random(0, jitter)

        ``attempt`` comes from a persisted row and may be corrupt or hostile;
        clamping it before the exponentiation keeps ``2**attempt`` from
        becoming a CPU/memory denial-of-service vector.
        """
        try:
            exponent = int(attempt)
        except (TypeError, ValueError):
            exponent = 0
        exponent = max(0, min(exponent, self.MAX_BACKOFF_EXPONENT))
        delay = min(
            self.BASE_DELAY_MS * (2**exponent),
            self.MAX_DELAY_MS,
        )
        jitter = secrets.randbelow(self.JITTER_MS + 1)
        return delay + jitter

    def enqueue(
        self,
        webhook_id: int,
        event_type: str,
        payload: Dict[str, Any],
        endpoint_url: str,
        signing_headers: Optional[Dict[str, str]] = None,
        *,
        allow_private_network: bool = False,
    ) -> Dict[str, Any]:
        """
        Enqueue a webhook delivery for retry tracking.

        If the first delivery fails, this record enables automatic retries
        with exponential backoff.

        Args:
            webhook_id: ID of the webhook
            event_type: Type of event (e.g., 'message.created')
            payload: Event payload dict
            endpoint_url: Target URL for delivery. Validated for SSRF
                safety (scheme allowlist, private/reserved IP blocking)
                BEFORE insertion; invalid URLs are rejected outright.
            signing_headers: Optional Ed25519 signing headers
            allow_private_network: Testing seam only (loopback end-to-end
                tests). Production callers must keep the strict default.

        Returns:
            Retry queue record dict

        Raises:
            ValueError: When the payload exceeds the size limit or the
                endpoint URL fails SSRF validation.
        """
        now = self._get_timestamp()

        # Bound the untrusted queue inputs before any work or persistence.
        if (
            not isinstance(endpoint_url, str)
            or not endpoint_url
            or len(endpoint_url) > self.MAX_ENDPOINT_URL_LENGTH
        ):
            raise ValueError("Webhook endpoint URL is missing or too long")
        if (
            not isinstance(event_type, str)
            or not event_type
            or len(event_type) > self.MAX_EVENT_TYPE_LENGTH
        ):
            raise ValueError("Webhook event type is missing or too long")
        if signing_headers:
            for name, value in signing_headers.items():
                if (
                    len(str(name)) > self.MAX_HEADER_NAME_LENGTH
                    or len(str(value)) > self.MAX_HEADER_VALUE_LENGTH
                ):
                    raise ValueError("Webhook signing header is too long")

        # SECURITY (SSRF): never persist an endpoint we would refuse to
        # POST to. Rejection happens here AND again at delivery time.
        validate_delivery_endpoint(
            endpoint_url, allow_private_network=allow_private_network
        )

        # Serialize snowflake ids as decimal strings at the wire boundary.
        # A webhook receiver is an external HTTP consumer (almost always
        # JavaScript), and a JS ``Number`` cannot hold a 64-bit snowflake
        # exactly, so a numeric id would be silently rounded. Normalize
        # BEFORE signing below: the Ed25519/HMAC signature covers the JSON
        # body we actually deliver, so stringifying after signing would
        # make every receiver reject the delivery.
        payload = stringify_snowflake_ids(payload)

        # Serialize the shared payload ONCE per endpoint. A fan-out of one
        # event to N endpoints used to pay for two full json.dumps calls per
        # endpoint: one here for the stored JSON / size bound and a second
        # inside sign_payload(). The compact canonical bytes are also the
        # exact bytes the signature covers and what the HTTP client sends,
        # so the size bound now agrees with the delivery-time bound instead
        # of measuring a slightly larger, differently-spaced encoding.
        payload_bytes = canonical_payload_bytes(payload)
        if len(payload_bytes) > self.MAX_PAYLOAD_SIZE:
            raise ValueError("Webhook payload exceeds maximum size")
        payload_json = payload_bytes.decode("utf-8")

        # Store signing headers if provided (they're ephemeral per-request,
        # but we need them for retries since timestamps change). If none
        # were supplied but a webhook manager is wired in, derive the
        # Ed25519 signature here so every outbound delivery is signed.
        metadata = {}
        if not signing_headers and self._webhook_manager is not None:
            try:
                sign_bytes: Any = getattr(
                    self._webhook_manager, "sign_payload_bytes", None
                )
                if callable(sign_bytes):
                    # Manager supports pre-serialized bytes: no second encode.
                    signing_headers = sign_bytes(webhook_id, payload_bytes)  # type: ignore[assignment]
                else:
                    # Back-compat with older/injected managers that only
                    # expose sign_payload(webhook_id, payload).
                    signing_headers = self._webhook_manager.sign_payload(
                        webhook_id, payload
                    )
            except Exception as e:  # signing is best-effort; never block delivery
                logger.warning(f"Failed to sign webhook delivery for {webhook_id}: {e}")
                signing_headers = None
        if signing_headers:
            metadata["original_signing_headers"] = signing_headers

        retry_id = self._generate_id()
        next_attempt_at = now  # First attempt is immediate

        self._db.execute(
            """INSERT INTO webhook_retry_queue
               (id, webhook_id, event_type, payload, endpoint_url,
                attempt_count, max_attempts, next_retry_at,
                status, created_at, updated_at, metadata)
               VALUES (?, ?, ?, ?, ?, 0, ?, ?, 'pending', ?, ?, ?)""",
            (
                retry_id,
                webhook_id,
                event_type,
                payload_json,
                endpoint_url,
                self.MAX_RETRIES,
                next_attempt_at,
                now,
                now,
                json.dumps(metadata) if metadata else None,
            ),
        )

        logger.debug(
            f"Enqueued webhook delivery {retry_id} for webhook {webhook_id} "
            f"(event: {event_type})"
        )

        return {
            "id": retry_id,
            "webhook_id": webhook_id,
            "event_type": event_type,
            "endpoint_url": endpoint_url,
            "attempt_count": 0,
            "max_attempts": self.MAX_RETRIES,
            "next_retry_at": next_attempt_at,
            "status": "pending",
            "created_at": now,
        }

    def mark_success(self, retry_id: int, response_status: int) -> bool:
        """Owner-guarded ack for rows that can still transition to delivered.

        A row whose lease expired and was reclaimed by a sibling carries
        that sibling's owner token, so a late ack from the original
        worker is ignored and the delivery is not lost (at-least-once).
        Unclaimed ``pending``/``retrying`` rows are not a stale ack from a
        competing worker: they have no owner to disagree with, and the
        retry/dead-letter repair paths ack them directly. ``delivered`` and
        ``dead_letter`` are terminal here, so a late failure cannot
        resurrect them.
        """
        self._ensure_claim_columns()
        now = self._get_timestamp()
        result = self._db.execute(
            """UPDATE webhook_retry_queue
               SET status = 'delivered', response_status = ?, attempt_count = attempt_count + 1,
                   delivered_at = ?, updated_at = ?, claimed_by = NULL, lease_expires_at = NULL
               WHERE id = ?
                 AND status IN ('pending', 'retrying', 'delivering')
                 AND (claimed_by IS NULL OR claimed_by = ?)""",
            (response_status, now, now, retry_id, self._owner_id),
        )
        changed = int(getattr(result, "rowcount", 0) or 0)
        if changed:
            logger.debug(f"Webhook delivery {retry_id} succeeded on delivery")
        return changed == 1

    def release_claim(self, retry_id: int) -> bool:
        """Release a claimed row without consuming a delivery attempt.

        The delivery worker claims a batch atomically, then may suppress
        individual rows before any POST (live-owner re-authorization in
        :func:`src.core.webhooks.delivery.process_due_retries`). A
        suppressed row was never delivered, so counting it as a failed
        attempt would be wrong; leaving it in ``delivering`` is worse:
        every later worker re-claims the same row after the lease lapses,
        re-suppresses it, and -- because ``next_retry_at`` never advances
        -- the stuck rows keep winning the oldest-first claim slots ahead
        of deliverable rows behind the batch limit.

        Release it back to ``retrying`` due one lease window from now (no
        attempt consumed, so a transient lockout can still deliver later)
        and discard the owner token under a fresh random one, mirroring
        :meth:`cleanup_expired`: the releasing worker must not be able to
        ack the row afterwards, and neither may a stale worker that held
        it before. Owner-guarded, so a worker whose lease was already
        reclaimed cannot release the sibling's claim.
        """
        self._ensure_claim_columns()
        now = self._get_timestamp()
        result = self._db.execute(
            """UPDATE webhook_retry_queue
               SET status = 'retrying', next_retry_at = ?, updated_at = ?,
                   claimed_by = ?, lease_expires_at = NULL
               WHERE id = ?
                 AND status = 'delivering'
                 AND claimed_by = ?""",
            (
                now + self.CLAIM_LEASE_MS,
                now,
                secrets.token_hex(16),
                retry_id,
                self._owner_id,
            ),
        )
        changed = int(getattr(result, "rowcount", 0) or 0)
        if changed:
            logger.debug(
                f"Released suppressed webhook delivery {retry_id} for later re-check"
            )
        return changed == 1

    # Maximum ids per lease-renewal statement. The IN list is bounded so a
    # large claimed batch keeps the statement (and its parameter tuple) small.
    CLAIM_RENEW_CHUNK = 500

    def renew_claims(self, retry_ids: Iterable[int]) -> int:
        """Extend the visibility lease of rows this worker still owns.

        A claim's lease is what stops a sibling worker from re-claiming a row
        while it is still being delivered. One delivery is bounded (per-request
        HTTP timeout, at most ``MAX_REDIRECTS + 1`` hops), but a whole claimed
        batch is not: slow or hanging endpoints keep a batch running far longer
        than ``CLAIM_LEASE_MS``. Once the lease lapses a sibling re-claims rows
        this worker is still POSTing -- duplicate deliveries -- and the
        owner-guarded acks then match nothing, so successfully delivered rows
        are never resolved either. The delivery loop renews its remaining
        claims as the batch progresses; this is the owner-guarded write it
        uses.

        Only rows still ``delivering`` under THIS worker's token are touched,
        so a lease already lost to a sibling is never extended. Returns the
        number of rows renewed.
        """
        self._ensure_claim_columns()
        ids: List[int] = []
        for raw in retry_ids or ():
            try:
                rid = int(raw)
            except (TypeError, ValueError):
                continue
            ids.append(rid)
            if len(ids) >= self.MAX_LIMIT:
                break
        if not ids:
            return 0
        now = self._get_timestamp()
        lease_until = now + self.CLAIM_LEASE_MS
        renewed = 0
        for start in range(0, len(ids), self.CLAIM_RENEW_CHUNK):
            chunk = ids[start : start + self.CLAIM_RENEW_CHUNK]
            placeholders = ",".join("?" * len(chunk))
            result = self._db.execute(
                f"""UPDATE webhook_retry_queue
                    SET lease_expires_at = ?
                    WHERE id IN ({placeholders})
                      AND status = 'delivering'
                      AND claimed_by = ?""",
                (lease_until, *chunk, self._owner_id),
            )
            try:
                changed = int(getattr(result, "rowcount", 0) or 0)
            except (TypeError, ValueError):
                changed = 0
            renewed += max(0, changed)
        return renewed

    def mark_failure(
        self,
        retry_id: int,
        response_status: Optional[int] = None,
        error: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Mark a webhook delivery as failed and schedule retry.

        If max retries exceeded, moves to dead letter queue.
        Returns updated retry record.

        Callers that only hold a retry id use this entry point, which reads the
        counters from the row. The delivery loop already owns those counters on
        the record returned by :meth:`get_pending_retries` (which uses
        ``SELECT *``), so it can use :meth:`mark_failure_with_counts` to skip
        the redundant read.
        """
        now = self._get_timestamp()
        row = self._db.fetch_one(
            "SELECT attempt_count, max_attempts FROM webhook_retry_queue WHERE id = ?",
            (retry_id,),
        )
        if not row:
            raise ValueError(f"Retry record {retry_id} not found")
        return self._apply_failure(
            retry_id,
            response_status,
            error,
            row["attempt_count"],
            row["max_attempts"],
            now,
        )

    def mark_failure_with_counts(
        self,
        record: Dict[str, Any],
        response_status: Optional[int] = None,
        error: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Fail a claimed delivery without re-reading its counters.

        ``record`` is a row already claimed by :meth:`get_pending_retries`, so
        it carries ``attempt_count`` and ``max_attempts``. Reusing them removes
        one database read per failed row from a batch without changing any of
        the backoff / clamping / dead-letter logic (that lives in
        :meth:`_apply_failure`, shared with :meth:`mark_failure`).
        """
        return self._apply_failure(
            record["id"],
            response_status,
            error,
            record.get("attempt_count"),
            record.get("max_attempts"),
            self._get_timestamp(),
        )

    def _apply_failure(
        self,
        retry_id: int,
        response_status: Optional[int],
        error: Optional[str],
        raw_attempt: Any,
        raw_max_attempts: Any,
        now: int,
    ) -> Dict[str, Any]:
        """Shared failure transition for both entry points."""
        self._ensure_claim_columns()
        # The delivery loop forwards raw transport/HTTP failure strings here,
        # and an httpx error can echo a URL query token or a response-body
        # credential. Scrub once at this single write funnel so neither path
        # can persist a secret into the ``last_error`` column.
        error = redact_secrets(error)

        # Clamp counters read from the DB: a tampered ``max_attempts`` must
        # not turn a transient failure into an unbounded retry loop.
        try:
            current_attempt = int(raw_attempt)
        except (TypeError, ValueError):
            current_attempt = 0
        try:
            max_attempts = int(raw_max_attempts)
        except (TypeError, ValueError):
            max_attempts = self.MAX_RETRIES
        current_attempt = max(0, min(current_attempt, self.MAX_ALLOWED_RETRIES))
        max_attempts = max(1, min(max_attempts, self.MAX_ALLOWED_RETRIES))
        new_attempt = current_attempt + 1

        if new_attempt >= max_attempts:
            # Move to dead letter queue
            self._db.execute(
                """UPDATE webhook_retry_queue
                   SET status = 'dead_letter', response_status = ?, last_error = ?,
                       attempt_count = ?, updated_at = ?, claimed_by = NULL, lease_expires_at = NULL
                   WHERE id = ?
                     AND status IN ('pending', 'retrying', 'delivering')
                     AND (claimed_by IS NULL OR claimed_by = ?)""",
                (response_status, error, new_attempt, now, retry_id, self._owner_id),
            )
            logger.warning(
                f"Webhook delivery {retry_id} moved to dead letter queue "
                f"after {new_attempt} attempts"
            )
            return {"id": retry_id, "status": "dead_letter", "attempts": new_attempt}

        # Schedule next retry with exponential backoff
        delay = self._calculate_delay(new_attempt)
        next_attempt_at = now + delay

        self._db.execute(
            """UPDATE webhook_retry_queue
               SET status = 'retrying', response_status = ?, last_error = ?,
                   attempt_count = ?, next_retry_at = ?, updated_at = ?,
                   claimed_by = NULL, lease_expires_at = NULL
               WHERE id = ?
                 AND status IN ('pending', 'retrying', 'delivering')
                 AND (claimed_by IS NULL OR claimed_by = ?)""",
            (
                response_status,
                error,
                new_attempt,
                next_attempt_at,
                now,
                retry_id,
                self._owner_id,
            ),
        )

        logger.debug(
            f"Webhook delivery {retry_id} failed (attempt {new_attempt}/{max_attempts}), "
            f"next retry in {delay}ms"
        )

        return {
            "id": retry_id,
            "status": "retrying",
            "attempts": new_attempt,
            "next_retry_at": next_attempt_at,
            "delay_ms": delay,
        }

    def get_pending_retries(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Get and ATOMICALLY CLAIM all webhook deliveries that are due.

        The whole due batch is claimed in ONE statement: an
        ``UPDATE ... WHERE id IN (SELECT ... LIMIT ?) ... RETURNING *``.
        The ``RETURNING`` rows are exactly the ones THIS statement flipped
        from ``pending``/``retrying`` to ``delivering``, so a concurrent
        worker that already claimed a subset can never be double-delivered
        by us. This keeps the old compare-and-swap guarantee but replaces
        one claim query per recipient with a single bounded claim query.
        Callers must resolve every claimed record through
        ``mark_success`` / ``mark_failure`` -- or ``release_claim`` for a
        record suppressed before any POST; records whose worker dies
        mid-delivery are re-claimed by the next poller once the bounded
        claim lease (``CLAIM_LEASE_MS``) expires, under a fresh owner token.

        A re-claim of an expired lease consumes one attempt, exactly like a
        recorded delivery failure would. Without that accounting a poison
        delivery that crashed or hung its worker on every attempt was
        re-claimed forever (``attempt_count`` never advanced because no
        worker survived to write a failure ack) and could never reach the
        dead-letter queue. Rows whose budget is exhausted by re-claims are
        resolved to ``dead_letter`` here and are not returned to the caller.
        """
        self._ensure_claim_columns()
        now = self._get_timestamp()
        owner = self._owner_id
        lease_until = now + self.CLAIM_LEASE_MS
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            limit = 100
        limit = max(1, min(limit, self.MAX_LIMIT))

        # One atomic claim for the entire batch. The subquery selects the
        # same due rows as the old SELECT (eligible status, due time, oldest
        # first); the outer status guard makes each row a compare-and-swap,
        # and RETURNING reports only the rows this statement actually
        # changed. No per-row UPDATE round-trip and no pre-claim SELECT.
        #
        # ``attempt_count`` advances by one only when the row being claimed
        # was already 'delivering' -- i.e. this is a re-claim after its
        # worker's lease expired. SET expressions see the OLD row on both
        # backends, so the CASE reads the pre-claim status. A first claim of
        # a pending/retrying row stays free; the failure ack accounts it.
        cursor = self._db.execute(
            """UPDATE webhook_retry_queue
               SET status = 'delivering', updated_at = ?, claimed_by = ?, lease_expires_at = ?,
                   attempt_count = COALESCE(attempt_count, 0)
                       + CASE WHEN status = 'delivering' THEN 1 ELSE 0 END
               WHERE id IN (
                   SELECT id FROM webhook_retry_queue
                   WHERE (status IN ('pending', 'retrying') AND next_retry_at <= ?)
                      OR (status = 'delivering'
                          AND lease_expires_at IS NOT NULL
                          AND lease_expires_at <= ?)
                   ORDER BY next_retry_at ASC
                   LIMIT ?
               )
               AND (
                   status IN ('pending', 'retrying')
                   OR (status = 'delivering'
                       AND lease_expires_at IS NOT NULL
                       AND lease_expires_at <= ?)
               )
               RETURNING *""",
            (now, owner, lease_until, now, now, limit, now),
        )
        try:
            raw_rows = cursor.fetchall()
            columns = [d[0] for d in (cursor.description or [])]
        finally:
            try:
                cursor.close()
            finally:
                release = getattr(self._db, "_release_conn", None)
                if callable(release):
                    release()

        results: List[Dict[str, Any]] = []
        for row in raw_rows:
            if hasattr(row, "keys"):
                data = dict(row)
            else:
                data = dict(zip(columns, row))
            if data.get("payload") and isinstance(data["payload"], str):
                # Keep the stored canonical JSON alongside the parsed dict.
                # Every row fanning out one event carries the same string, so
                # the delivery engine uses it as a cache key (for the byte-size
                # bound) and we decode it once instead of once per subscriber.
                raw_payload_json = data["payload"]
                data["payload"] = _parse_payload_json(raw_payload_json)
                data["payload_raw_json"] = raw_payload_json
            if data.get("metadata") and isinstance(data["metadata"], str):
                try:
                    data["metadata"] = json.loads(data["metadata"])
                except (json.JSONDecodeError, TypeError):
                    data["metadata"] = {}
            results.append(data)

        # A row whose budget was exhausted by lease re-claims must not be
        # delivered again: it has already outlived MAX attempts' worth of
        # workers. Resolve it to the dead-letter queue (owner-guarded, so a
        # sibling that somehow took it over is untouched) and keep it out of
        # the delivery batch.
        exhausted_ids = {
            data["id"] for data in results if self._attempts_exhausted(data)
        }
        if exhausted_ids:
            dead_lettered = self._dead_letter_exhausted_claims(exhausted_ids, now)
            if dead_lettered:
                logger.warning(
                    f"Moved {dead_lettered} webhook delivery(ies) to dead letter "
                    "queue after exhausting retries across claim leases"
                )
            results = [data for data in results if data.get("id") not in exhausted_ids]

        # RETURNING order is not guaranteed by either backend; keep the
        # original oldest-first processing order (id breaks ties).
        results.sort(key=lambda r: (r.get("next_retry_at", 0), r.get("id", 0)))
        return results

    def _attempts_exhausted(self, record: Dict[str, Any]) -> bool:
        """Whether a claimed row has no delivery attempt left.

        Counters come from the row and are treated as untrusted: the same
        clamps used by the failure transition bound them, so a tampered
        ``max_attempts`` cannot dead-letter a healthy row (or keep a poison
        one alive).
        """
        try:
            attempts = int(record.get("attempt_count") or 0)
        except (TypeError, ValueError):
            attempts = 0
        raw_max_attempts: Any = record.get("max_attempts")
        try:
            max_attempts = int(raw_max_attempts)
        except (TypeError, ValueError):
            max_attempts = self.MAX_RETRIES
        attempts = max(0, attempts)
        max_attempts = max(1, min(max_attempts, self.MAX_ALLOWED_RETRIES))
        return attempts >= max_attempts

    def _dead_letter_exhausted_claims(self, retry_ids: Iterable[int], now: int) -> int:
        """Resolve claimed rows that exhausted their budget to ``dead_letter``.

        Owner-guarded: only rows this worker just claimed as ``delivering``
        are touched, so a lease already reclaimed by a sibling is never
        resolved from under it. The IN list is chunked like
        :meth:`renew_claims` to keep each statement and its parameter tuple
        bounded.
        """
        ids: List[int] = []
        for raw in retry_ids or ():
            try:
                ids.append(int(raw))
            except (TypeError, ValueError):
                continue
        if not ids:
            return 0
        dead_lettered = 0
        for start in range(0, len(ids), self.CLAIM_RENEW_CHUNK):
            chunk = ids[start : start + self.CLAIM_RENEW_CHUNK]
            placeholders = ",".join("?" * len(chunk))
            result = self._db.execute(
                f"""UPDATE webhook_retry_queue
                    SET status = 'dead_letter', updated_at = ?,
                        claimed_by = NULL, lease_expires_at = NULL
                    WHERE id IN ({placeholders})
                      AND status = 'delivering'
                      AND claimed_by = ?""",
                (now, *chunk, self._owner_id),
            )
            try:
                changed = int(getattr(result, "rowcount", 0) or 0)
            except (TypeError, ValueError):
                changed = 0
            dead_lettered += max(0, changed)
        return dead_lettered

    def get_dead_letter_queue(
        self, webhook_id: Optional[int] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        """Get permanently failed webhook deliveries."""
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            limit = 50
        limit = max(1, min(limit, self.MAX_LIMIT))
        if webhook_id:
            rows = self._db.fetch_all(
                """SELECT * FROM webhook_retry_queue
                   WHERE status = 'dead_letter' AND webhook_id = ?
                   ORDER BY updated_at DESC LIMIT ?""",
                (webhook_id, limit),
            )
        else:
            rows = self._db.fetch_all(
                """SELECT * FROM webhook_retry_queue
                   WHERE status = 'dead_letter'
                   ORDER BY updated_at DESC LIMIT ?""",
                (limit,),
            )
        return [dict(row) for row in rows]

    def retry_dead_letter(self, retry_id: int) -> bool:
        """Manually retry a dead-letter entry.

        Return ``True`` only when an eligible dead-letter row was changed;
        callers must not report success for an unknown or already-retried id.

        The frozen signing headers captured at enqueue time are stripped:
        their timestamp predates the 5-minute replay window receivers
        enforce, so re-using them would guarantee permanent rejection.
        The delivery worker re-signs with a fresh timestamp when a webhook
        manager is available (see ``delivery.WebhookDeliverer``).
        """
        now = self._get_timestamp()
        row = self._db.fetch_one(
            "SELECT metadata FROM webhook_retry_queue WHERE id = ? AND status = 'dead_letter'",
            (retry_id,),
        )
        if not row:
            logger.debug("Dead letter entry %s was not eligible for retry", retry_id)
            return False

        metadata: Dict[str, Any] = {}
        raw_metadata = row["metadata"]
        if raw_metadata:
            if isinstance(raw_metadata, str):
                try:
                    metadata = json.loads(raw_metadata)
                except (json.JSONDecodeError, TypeError):
                    metadata = {}
            elif isinstance(raw_metadata, dict):
                metadata = dict(raw_metadata)
        metadata.pop("original_signing_headers", None)

        result = self._db.execute(
            """UPDATE webhook_retry_queue
               SET status = 'retrying', attempt_count = 0,
                   next_retry_at = ?, updated_at = ?, metadata = ?
               WHERE id = ? AND status = 'dead_letter'""",
            (
                now,
                now,
                json.dumps(metadata) if metadata else None,
                retry_id,
            ),
        )
        changed = int(getattr(result, "rowcount", 0) or 0)
        if changed == 1:
            logger.info(f"Manually retried dead letter entry {retry_id}")
            return True
        logger.debug("Dead letter entry %s was not eligible for retry", retry_id)
        return False

    def cleanup_expired(self) -> int:
        """
        Clean up old retry records that have been resolved or expired.

        Returns the number of records cleaned up.
        """
        now = self._get_timestamp()

        # Only cleanup periodically
        if now - self._last_cleanup < self.CLEANUP_INTERVAL_MS:
            return 0
        self._last_cleanup = now

        # Delete old delivered/failed records past the window
        cutoff = now - self.RETRY_WINDOW_MS
        delete_cursor = self._db.execute(
            """DELETE FROM webhook_retry_queue
               WHERE status IN ('delivered', 'dead_letter')
                 AND updated_at < ?""",
            (cutoff,),
        )
        deleted = int(getattr(delete_cursor, "rowcount", 0) or 0)

        # Auto-abandon stuck retrying records
        abandon_cursor = self._db.execute(
            """UPDATE webhook_retry_queue
               SET status = 'dead_letter', updated_at = ?
               WHERE status = 'retrying'
                 AND created_at < ?""",
            (now, cutoff),
        )
        abandoned = int(getattr(abandon_cursor, "rowcount", 0) or 0)

        # Re-claim records whose worker died mid-delivery: anything still
        # 'delivering' past the retry window goes back to 'pending' so a
        # live worker can retry it instead of leaking the row forever.
        # Invalidate any stale owner on the backstop reclaim too: a worker
        # waking after this sweep must not ack the now-pending row. The
        # token is discarded, so no live worker can match it.
        reclaim_cursor = self._db.execute(
            """UPDATE webhook_retry_queue
               SET status = 'pending', updated_at = ?, claimed_by = ?, lease_expires_at = NULL
               WHERE status = 'delivering'
                 AND updated_at < ?""",
            (now, secrets.token_hex(16), cutoff),
        )
        reclaimed = int(getattr(reclaim_cursor, "rowcount", 0) or 0)
        if reclaimed:
            logger.info(f"Reclaimed {reclaimed} stale delivering webhook retries")

        logger.debug("Cleaned up expired webhook retry records")
        return deleted + abandoned + reclaimed

    def get_stats(self, webhook_id: Optional[int] = None) -> Dict[str, int]:
        """Get retry queue statistics."""
        base_query = "SELECT status, COUNT(*) as count FROM webhook_retry_queue"
        if webhook_id:
            base_query += " WHERE webhook_id = ?"
        base_query += " GROUP BY status"

        params = (webhook_id,) if webhook_id else ()
        rows = self._db.fetch_all(base_query, params)

        stats = {
            "pending": 0,
            "retrying": 0,
            "delivering": 0,
            "delivered": 0,
            "dead_letter": 0,
            "total": 0,
        }
        for row in rows:
            s = row["status"]
            c = row["count"]
            if s in stats:
                stats[s] = c
            stats["total"] += c

        return stats
