"""
Relational database storage backend for rate limiting.
Supports both SQLite and PostgreSQL via the Database abstraction.
"""

# pyright: reportAttributeAccessIssue=false
# Database class uses mixins which pyright's protocol checking doesn't fully recognize
import asyncio
import time
import json
import math
from typing import Callable, Optional, List, Dict, Any
from src.core.database import Database
from ..exceptions import RateLimitStoreUnavailable
from .base import RateLimitStorage


def _is_lock_error(exc: Exception) -> bool:
    """Return True for transient SQLite lock errors worth retrying."""
    msg = str(exc).lower()
    return "database is locked" in msg or "database table is locked" in msg


def _escape_like_literal(text: str) -> str:
    """Escape LIKE metacharacters so ``text`` is matched literally.

    The escape character is declared explicitly (``ESCAPE '\\'``) in the
    prefix queries below; without this, a prefix containing ``%``/``_``
    (e.g. a route or user-derived namespace) acts as a wildcard and
    ``delete_by_prefix("%")`` wipes every bucket. Pair with the trailing
    ``%`` the callers append, which stays a real wildcard.
    """
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# --- Bounded decode of the peer-writable shared bucket row ----------------
# ``ratelimit_buckets.data`` is the distributed bucket document: every worker
# using this backend reads and rewrites the SAME row in the shared database.
# The old reader fed that peer-writable text straight to ``json.loads`` and
# installed the result as the mutable enforcement bucket. A sibling worker
# (or any client with write access to the table) could therefore plant an
# oversized/deeply nested document that every node decoded and wrote back.
# Apply a byte ceiling BEFORE ``json.loads`` can allocate, then bound the
# decoded tree on an iterative walk (depth/node/key/string/sequence and
# finite-float limits). Any violation is a cache miss: fail closed to an
# empty bucket so the caller recomputes from the authoritative numeric
# columns instead of trusting the poisoned blob.
MAX_DB_BUCKET_STATE_BYTES = 64 * 1024
MAX_DB_BUCKET_STATE_DEPTH = 12
MAX_DB_BUCKET_STATE_NODES = 1024
MAX_DB_BUCKET_STATE_KEYS = 128
MAX_DB_BUCKET_STATE_KEY_CHARS = 256
MAX_DB_BUCKET_STATE_STRING_CHARS = 16 * 1024
MAX_DB_BUCKET_STATE_SEQUENCE = 512
MAX_DB_BUCKET_STATE_INT = 2**63 - 1


def decode_database_bucket_state(raw: Any) -> Optional[Dict[str, Any]]:
    """Return a bounded bucket-state mapping, or ``None`` on any violation.

    Accepts raw JSON text/bytes from the shared row (the byte ceiling is
    enforced before the parse) or an already-decoded mapping from a client
    that only exposes higher-level JSON helpers. The shape walk is iterative
    so attacker-controlled nesting cannot exhaust the Python stack, and
    non-finite floats / non-string keys are never admitted to enforcement.
    ``raw`` is never mutated; the result is a fresh top-level copy.
    """
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            encoded = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        except (UnicodeEncodeError, TypeError):
            return None
        if not encoded or len(encoded) > MAX_DB_BUCKET_STATE_BYTES:
            return None
        try:
            value = json.loads(encoded.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, TypeError, RecursionError):
            return None
    elif isinstance(raw, dict):
        value = raw
    else:
        return None
    if not isinstance(value, dict):
        return None
    nodes = 0
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_DB_BUCKET_STATE_NODES or depth > MAX_DB_BUCKET_STATE_DEPTH:
            return None
        if node is None or isinstance(node, bool):
            continue
        if isinstance(node, int):
            if abs(node) > MAX_DB_BUCKET_STATE_INT:
                return None
        elif isinstance(node, float):
            if not math.isfinite(node):
                return None
        elif isinstance(node, str):
            if len(node) > MAX_DB_BUCKET_STATE_STRING_CHARS:
                return None
            if len(node.encode("utf-8", "ignore")) > MAX_DB_BUCKET_STATE_STRING_CHARS:
                return None
        elif isinstance(node, (list, tuple)):
            if len(node) > MAX_DB_BUCKET_STATE_SEQUENCE:
                return None
            stack.extend((item, depth + 1) for item in node)
        elif isinstance(node, dict):
            if len(node) > MAX_DB_BUCKET_STATE_KEYS:
                return None
            for key, item in node.items():
                if (
                    not isinstance(key, str)
                    or not key
                    or len(key) > MAX_DB_BUCKET_STATE_KEY_CHARS
                ):
                    return None
                stack.append((item, depth + 1))
        else:
            # Unexpected Python object from the shared row: never reflect it.
            return None
    return dict(value)


class DatabaseStorage(RateLimitStorage):
    """Atomic relational database storage for rate limit buckets."""

    # F8: bound the bucket table so crafted distinct URLs cannot grow it
    # without limit. Rows always carry ``expires_at`` (TTL) and excess rows
    # beyond this cap are evicted oldest-first on the write path.
    MAX_BUCKET_ROWS = 50000
    DEFAULT_BUCKET_TTL = 86400.0
    # Optimistic-concurrency retries for ``update_bucket``. A lost CAS race
    # simply re-reads and re-applies the mutation against the newer state.
    # Enough rounds for a busy bucket with many concurrent writers; combined
    # with the backoff below a contended spend converges instead of exhausting
    # its retries and failing closed.
    MAX_CAS_ATTEMPTS = 128
    # Class-level default so instances built via ``__new__`` (as some
    # tests do) still have the counter before ``__init__`` runs.
    _write_count = 0

    def __init__(self, db: Optional[Database] = None):
        """Initialize database storage."""
        self._db = db or Database()
        self._write_count = 0
        self._ensure_table()

    def _ensure_table(self):
        """Create the rate limit table if it doesn't exist."""
        # Database.execute handles placeholder conversion if needed
        self._db.execute(
            """CREATE TABLE IF NOT EXISTS ratelimit_buckets (
                key TEXT PRIMARY KEY,
                bucket_type TEXT,
                tokens REAL,
                last_update REAL,
                expires_at REAL,
                data TEXT
            )
        """
        )
        # Database class handles index creation differences if any (usually similar)
        if self._db.type == "sqlite":
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_ratelimit_expires ON ratelimit_buckets(expires_at)"
            )
        else:
            # PostgreSQL syntax
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_ratelimit_expires ON ratelimit_buckets(expires_at)"
            )

    def _cleanup(self):
        """Remove expired buckets."""
        now = time.time()
        # Database.execute converts ? to %s for PostgreSQL
        self._db.execute("DELETE FROM ratelimit_buckets WHERE expires_at < ?", (now,))

    def _maybe_enforce_cap(self) -> None:
        """Evict oldest rows when the bucket table exceeds its bound.

        F8: called on the write path (throttled to every 10th write plus
        an expired-row purge). Best-effort -- a cap failure must never
        break the rate-limit check itself.
        """
        try:
            self._write_count = getattr(self, "_write_count", 0) + 1
            if self._write_count % 10 != 0:
                return
            now = time.time()
            self._db.execute(
                "DELETE FROM ratelimit_buckets WHERE expires_at < ?", (now,)
            )
            row = self._db.fetch_one("SELECT COUNT(*) AS c FROM ratelimit_buckets")
            count = int(row["c"]) if row and "c" in row else 0
            if count > self.MAX_BUCKET_ROWS:
                excess = count - self.MAX_BUCKET_ROWS
                # Delete oldest-expiring rows first. (``Database.execute``
                # converts ``?`` to ``%s`` for PostgreSQL.)
                self._db.execute(
                    """DELETE FROM ratelimit_buckets WHERE key IN (
                        SELECT key FROM ratelimit_buckets
                        ORDER BY expires_at ASC LIMIT ?
                    )""",
                    (excess,),
                )
        except Exception as prune_error:
            import utils.logger as logger

            logger.debug(f"rate limit bucket prune failed: {prune_error}")

    def get_bucket(self, key: str) -> Optional[Dict[str, Any]]:
        """Get bucket state."""
        self._cleanup()
        row = self._db.fetch_one(
            "SELECT tokens, last_update, data FROM ratelimit_buckets WHERE key = ?",
            (key,),
        )
        if not row:
            return None

        try:
            data = (
                decode_database_bucket_state(row["data"])
                if row["data"] and str(row["data"]).strip()
                else {}
            ) or {}
        except (TypeError, ValueError):
            data = {}
        data.update({"tokens": row["tokens"], "last_update": row["last_update"]})
        return data

    def set_bucket(
        self, key: str, state: Dict[str, Any], ttl: Optional[float] = None
    ) -> None:
        """Set bucket state."""
        now = time.time()
        expires_at = now + (ttl or 86400)

        # Separate tokens and last_update from other data
        state_copy = state.copy()
        tokens = state_copy.pop("tokens", 0.0)
        last_update = state_copy.pop("last_update", now)
        bucket_type = state_copy.get("bucket_type", "route")

        data_json = json.dumps(state_copy)

        self._db.upsert(
            "ratelimit_buckets",
            ["key", "bucket_type", "tokens", "last_update", "expires_at", "data"],
            (
                key,
                bucket_type,
                float(tokens),
                float(last_update),
                float(expires_at),
                data_json,
            ),
            conflict_columns=["key"],
        )
        # F8: TTL is always set (expires_at above) and the row cap is
        # enforced on the write path.
        self._maybe_enforce_cap()

    def update_bucket(
        self,
        key: str,
        mutate_fn: Callable[[Dict[str, Any]], None],
        ttl: Optional[float] = None,
    ) -> None:
        """Atomically apply ``mutate_fn`` using optimistic concurrency (CAS).

        SECURITY: this backend has no real cross-process lock —
        :meth:`acquire_lock` hands out a constant token that cannot serialise
        two workers. Inheriting the base get->mutate->set therefore lost
        updates: two workers could read the same counter (e.g. ``request_count``
        for a fixed/sliding window, or the hourly/daily quota) and both write
        it back, spending one unit of quota twice. Serialise on the exact row
        values we read instead: a concurrent writer changes one of them and
        makes our conditional UPDATE affect zero rows, forcing a re-read and
        retry against the newer state. This is the same compare-and-set
        strategy :meth:`_eval_token_bucket_once` uses for token spends.
        """
        for attempt in range(self.MAX_CAS_ATTEMPTS):
            now = time.time()
            expires_at = now + (ttl if ttl is not None else self.DEFAULT_BUCKET_TTL)

            # Steady state the row already exists, so the old unconditional
            # insert-or-ignore was a guaranteed no-op statement on every
            # check. Read first and only insert on a miss (idempotent; two
            # racers then both CAS against the same row and only one wins
            # each round, exactly as before).
            row = self._db.fetch_one(
                "SELECT tokens, last_update, data FROM ratelimit_buckets WHERE key = ?",
                (key,),
            )
            if not row:
                self._db.insert_or_ignore(
                    "ratelimit_buckets",
                    ["key", "tokens", "last_update", "expires_at"],
                    (key, 0.0, now, expires_at),
                )
                row = self._db.fetch_one(
                    "SELECT tokens, last_update, data FROM ratelimit_buckets WHERE key = ?",
                    (key,),
                )
                if not row:
                    # Vanished between insert and select (cleanup race): retry.
                    continue

            old_tokens = row["tokens"]
            old_last_update = row["last_update"]
            old_data = row["data"]
            if old_tokens is None or old_last_update is None:
                # Normalize legacy NULL clocks under an exact-key guard, then
                # retry so the CAS compares concrete values (portable COALESCE).
                self._db.execute(
                    """UPDATE ratelimit_buckets
                       SET tokens = COALESCE(tokens, 0), last_update = COALESCE(last_update, ?)
                       WHERE key = ?""",
                    (now, key),
                )
                continue

            try:
                data = (
                    decode_database_bucket_state(old_data)
                    if old_data is not None and str(old_data).strip()
                    else {}
                ) or {}
            except (TypeError, ValueError):
                data = {}
            state: Dict[str, Any] = dict(data) if isinstance(data, dict) else {}
            state["tokens"] = old_tokens
            state["last_update"] = old_last_update

            mutate_fn(state)

            tokens = state.pop("tokens", 0.0)
            last_update = state.pop("last_update", now)
            bucket_type = state.get("bucket_type", "route")
            new_data = json.dumps(state)

            where = "key = ? AND tokens = ? AND last_update = ?"
            where_params: List[Any] = [key, old_tokens, old_last_update]
            if old_data is None:
                where += " AND data IS NULL"
            else:
                where += " AND data = ?"
                where_params.append(old_data)

            set_params: List[Any] = [
                float(tokens),
                float(last_update),
                float(expires_at),
                bucket_type,
                new_data,
            ]
            cursor = self._db.execute(
                """UPDATE ratelimit_buckets
                   SET tokens = ?, last_update = ?, expires_at = ?, bucket_type = ?, data = ?
                   WHERE """
                + where,
                tuple(set_params + where_params),
            )
            if cursor.rowcount == 0:
                # Another worker changed this bucket after our read: re-read
                # and re-apply rather than clobber its deduction. A short
                # backoff spreads tightly-contending writers so they do not
                # keep colliding on the same optimistic round.
                time.sleep(min(0.005, 0.0005 * (attempt + 1)))
                continue

            self._maybe_enforce_cap()
            return

        raise RateLimitStoreUnavailable(
            f"could not atomically update rate-limit bucket {key!r}"
        )

    def delete_bucket(self, key: str) -> bool:
        """Delete a bucket."""
        cursor = self._db.execute("DELETE FROM ratelimit_buckets WHERE key = ?", (key,))
        return cursor.rowcount > 0

    def get_keys_by_prefix(self, prefix: str) -> List[str]:
        """Get keys by prefix."""
        rows = self._db.fetch_all(
            "SELECT key FROM ratelimit_buckets WHERE key LIKE ? ESCAPE '\\'",
            (f"{_escape_like_literal(prefix)}%",),
        )
        return [row["key"] for row in rows]

    def delete_by_prefix(self, prefix: str) -> int:
        """Delete keys by prefix."""
        cursor = self._db.execute(
            "DELETE FROM ratelimit_buckets WHERE key LIKE ? ESCAPE '\\'",
            (f"{_escape_like_literal(prefix)}%",),
        )
        return cursor.rowcount

    def clear_all(self) -> None:
        """Clear all buckets."""
        self._db.execute("DELETE FROM ratelimit_buckets")

    # SECURITY: these public mutators used to do a plain get->mutate->set. Like
    # the DB backend's ``acquire_lock`` (a constant token), that cannot
    # serialise workers: two concurrent increments of a shared abuse counter
    # (upload bytes, sticker/friend-request quotas, ...) read the same value
    # and the later write clobbered the earlier one, under-counting usage and
    # multiplying an attacker's budget by the number of workers. The memory
    # and Valkey backends already serialise these; route them through the
    # CAS-based, fail-closed ``update_bucket`` so all three agree. The value
    # returned is the one committed by the winning CAS round, never a stale
    # snapshot.
    def increment(self, key: str, field: str, amount: int = 1) -> int:
        """Atomically increment a field (CAS with bounded retries)."""
        outcome: Dict[str, Any] = {}

        def mutate(state: Dict[str, Any]) -> None:
            new_value = state.get(field, 0) + amount
            state[field] = new_value
            outcome["value"] = new_value

        self.update_bucket(key, mutate)
        return outcome["value"]

    def get_and_set(self, key: str, field: str, value: Any, default: Any = None) -> Any:
        """Atomically get a field's previous value and set a new one."""
        outcome: Dict[str, Any] = {}

        def mutate(state: Dict[str, Any]) -> None:
            outcome["previous"] = state.get(field, default)
            state[field] = value

        self.update_bucket(key, mutate)
        return outcome["previous"]

    def add_to_list(
        self, key: str, field: str, value: Any, max_size: int = 1000
    ) -> int:
        """Atomically append to a list field, maintaining max size."""
        outcome: Dict[str, Any] = {}

        def mutate(state: Dict[str, Any]) -> None:
            lst = state.get(field, [])
            if not isinstance(lst, list):
                lst = []
            lst.append(value)
            if len(lst) > max_size:
                lst = lst[-max_size:]
            state[field] = lst
            outcome["size"] = len(lst)

        self.update_bucket(key, mutate)
        return int(outcome["size"])

    def trim_list(self, key: str, field: str, min_value: Any) -> int:
        """Atomically drop list items below ``min_value``."""
        outcome: Dict[str, Any] = {}

        def mutate(state: Dict[str, Any]) -> None:
            lst = state.get(field, [])
            if not isinstance(lst, list):
                outcome["removed"] = 0
                return
            original_len = len(lst)
            trimmed = [v for v in lst if v >= min_value]
            state[field] = trimmed
            outcome["removed"] = original_len - len(trimmed)

        self.update_bucket(key, mutate)
        return int(outcome["removed"])

    def acquire_lock(self, key: str, timeout: float = 1.0) -> Optional[str]:
        """Database handles concurrency via its own locking mechanisms."""
        return f"{self._db.type}-lock"

    def release_lock(self, key: str, token: Optional[str] = None) -> None:
        """Release lock."""
        pass

    def eval_token_bucket(
        self, key: str, capacity: int, refill_rate: float, cost: int, ttl: int = 86400
    ) -> tuple:
        """Atomically evaluate token bucket using a transaction.

        Transient ``database is locked`` errors (a normal SQLite occurrence
        when many requests write the bucket table concurrently) are retried a
        few times before the request is denied. This prevents a busy-but-healthy
        database from turning into spurious 429 responses.
        """
        max_attempts = 3
        for attempt in range(max_attempts):
            try:
                result = self._eval_token_bucket_once(
                    key, capacity, refill_rate, cost, ttl
                )
                # F8: bound table growth on the write path (never raises).
                self._maybe_enforce_cap()
                return result
            except Exception as exc:
                self._rollback_safely()
                if attempt + 1 < max_attempts and _is_lock_error(exc):
                    time.sleep(0.05 * (attempt + 1))
                    continue
                return self._fail_closed(exc, capacity)
        # Unreachable: the loop returns on every path above.
        return False, 0, 60.0

    def _eval_token_bucket_once(
        self, key: str, capacity: int, refill_rate: float, cost: int, ttl: int
    ) -> tuple:
        """Perform a single token-bucket evaluation.

        SECURITY (F6): the previous SELECT-then-UPDATE inside one
        transaction lost updates under concurrent consumers (multi-worker
        when Valkey is absent): two workers read the same ``tokens``
        value, both deducted from that stale snapshot, and the last
        writer won — a 5-token bucket admitted ~10 parallel requests.
        A follow-up compare-and-set attempt (``SET tokens = <stale-1>
        ... WHERE tokens >= cost``) did NOT fix it: the predicate only
        checks that *some* token remains, so two workers holding the
        same stale balance both land their absolute write and one
        deduction is still lost.

        The deduction is therefore a single RELATIVE statement —
        ``UPDATE ... SET tokens = tokens - ? ... WHERE key = ? AND
        tokens >= ?`` — so the database itself serializes concurrent
        spends and ``cursor.rowcount`` tells exactly whether *this*
        worker got the tokens. Refill accrual is likewise applied as a
        relative, capacity-clamped add (portable ``CASE`` instead of
        ``LEAST``/``min()``, which differ between PostgreSQL and
        SQLite) guarded by ``last_update <= ?`` so a refill computed
        from a stale read can never clobber a concurrent spend; on
        ``rowcount == 0`` we re-read and retry. Denied requests write
        nothing (refill is formula-based from ``last_update``, so no
        accrual is lost). ``?`` placeholders are converted to ``%s``
        for PostgreSQL by the Database layer, keeping this portable
        across both dialects without ``SELECT FOR UPDATE``.
        """
        max_cas_attempts = 10
        for _ in range(max_cas_attempts):
            # Fresh clock per attempt: a stale ``now`` carried across
            # retries would under-compute refill and could move
            # ``last_update`` backwards past a concurrent worker's write.
            now = time.time()
            expires_at = now + ttl

            # Read first: in steady state the row exists and the old
            # unconditional insert-or-ignore (fresh FULL bucket) was a
            # guaranteed no-op statement on every check. Only insert on
            # a miss, with the same full-bucket defaults as before; a
            # concurrent creator is handled by OR IGNORE and the
            # relative spend below still serialises racers.
            row = self._db.fetch_one(
                "SELECT tokens, last_update FROM ratelimit_buckets WHERE key = ?",
                (key,),
            )
            if not row:
                self._db.insert_or_ignore(
                    "ratelimit_buckets",
                    ["key", "tokens", "last_update", "expires_at"],
                    (key, float(capacity), float(now), float(expires_at)),
                )
                row = self._db.fetch_one(
                    "SELECT tokens, last_update FROM ratelimit_buckets WHERE key = ?",
                    (key,),
                )
                if not row:
                    # Row vanished between insert and select (cleanup
                    # race): treat as a fresh full bucket without
                    # spending tokens.
                    return True, capacity, 0.0

            try:
                stored = float(row["tokens"])
            except (TypeError, ValueError):
                stored = float(capacity)

            if row["last_update"] is None:
                # Legacy row with no clock: normalize it under an
                # ``IS NULL`` guard (portable across SQLite/PostgreSQL)
                # so a concurrent spend that set the clock makes us
                # retry instead of clobbering it.
                refilled_legacy = min(float(capacity), stored)
                cursor = self._db.execute(
                    """
                    UPDATE ratelimit_buckets
                    SET tokens = ?, last_update = ?, expires_at = ?
                    WHERE key = ? AND last_update IS NULL
                    """,
                    (refilled_legacy, now, expires_at, key),
                )
                if cursor.rowcount == 0:
                    continue
                stored = refilled_legacy
                last_update = now
            else:
                try:
                    last_update = float(row["last_update"])
                except (TypeError, ValueError):
                    last_update = now

            elapsed = max(0.0, now - last_update)
            refilled = min(
                float(capacity),
                stored + elapsed * refill_rate,
            )

            if refilled > stored:
                # Persist accrual as a RELATIVE clamped add so a
                # concurrent relative spend is preserved (both are
                # order-independent increments), never overwritten.
                # The ``last_update <= ?`` guard makes a stale refill
                # back off (rowcount 0 -> re-read) instead of double
                # -applying accrual another worker already persisted.
                # Inequality (not equality) keeps this robust to REAL
                # float4 rounding on PostgreSQL.
                delta = refilled - stored
                cap = float(capacity)
                cursor = self._db.execute(
                    """
                    UPDATE ratelimit_buckets
                    SET tokens = CASE WHEN tokens + ? > ?
                                        THEN ? ELSE tokens + ? END,
                        last_update = ?, expires_at = ?
                    WHERE key = ? AND last_update <= ?
                    """,
                    (delta, cap, cap, delta, now, expires_at, key, last_update),
                )
                if cursor.rowcount == 0:
                    # Another worker touched the row after our read:
                    # re-read and recompute instead of spending stale.
                    continue
                row = self._db.fetch_one(
                    "SELECT tokens FROM ratelimit_buckets WHERE key = ?",
                    (key,),
                )
                if not row:
                    return True, capacity, 0.0
                stored = float(row["tokens"])

            if stored >= cost:
                # ATOMIC SPEND: relative decrement guarded by the
                # balance predicate in the SAME statement. Concurrent
                # spends serialize in the database; exactly one worker
                # wins each token and rowcount reports who.
                # CAS hardening: the spend must never move ``last_update``
                # BACKWARDS. Between our refill re-read and this spend another
                # worker may have persisted a later clock (its own ``now``).
                # Writing our older ``now`` here would regress the refill
                # clock, so the next request would re-accrue the same elapsed
                # time and mint free tokens -- a budget multiplier under
                # concurrent workers. Keep the GREATEST clock instead (portable
                # CASE, mirroring the refill's clamped add) so a spend is
                # order-independent with a concurrent refill/spend.
                cursor = self._db.execute(
                    """
                    UPDATE ratelimit_buckets
                    SET tokens = tokens - ?,
                        last_update = CASE WHEN last_update > ? THEN last_update ELSE ? END,
                        expires_at = ?
                    WHERE key = ? AND tokens >= ?
                    """,
                    (float(cost), now, now, expires_at, key, float(cost)),
                )
                if cursor.rowcount == 0:
                    # Another worker spent the tokens first: re-read
                    # and retry.
                    continue
                # The spend landed (rowcount > 0): the database applied
                # exactly one ``cost`` decrement. Report remaining from
                # the balance this spend was computed against — the same
                # contract as before (a re-SELECT here would race a
                # concurrent spend and attribute *its* deduction to us).
                return True, max(0, int(stored - cost)), 0.0

            # Denied: persist nothing. Refill accrues from last_update
            # by formula, so skipping the write loses no accrual and —
            # critically — cannot overwrite a concurrent spend.
            remaining = int(stored)
            if refill_rate > 0:
                reset_after = max(0.0, (cost - stored) / refill_rate)
            else:
                reset_after = float(ttl)
            return False, remaining, reset_after

        # CAS contention did not settle after retries: fail closed.
        raise RuntimeError(f"token bucket CAS did not converge for key {key!r}")

    def eval_token_bucket_with_secondary(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        hourly_limit: Optional[int],
        daily_limit: Optional[int],
        unix_now: float,
        effective_limit: int,
        ttl: int = 86400,
        apply_secondary: Optional[Callable[[Dict[str, Any]], Optional[float]]] = None,
    ) -> tuple:
        """Spend a token AND apply hourly/daily quotas in ONE CAS pass.

        This backend was the last one still on the composing fallback in
        :class:`~.base.RateLimitStorage`: the relative-update token spend
        (insert + SELECT + refill UPDATE + SELECT + spend UPDATE), then a
        second ``update_bucket`` CAS pass (insert + SELECT + UPDATE) for
        the quota counters in the ``data`` blob -- eight statements and
        two cap-prune counts per check under the default configs, which
        always carry both quotas. One read-modify-write here computes
        refill/spend, runs the secondary callback on the same snapshot
        (it may refund the token in place), and lands a single UPDATE
        guarded by the exact ``tokens``/``last_update``/``data`` read --
        the CAS ``update_bucket`` already uses, so a concurrent writer
        forces a re-read/recompute and no spend or quota unit is lost
        or doubled. ``remaining`` is taken before any refund, exactly
        as the composing path reports it; a missing callback fails
        closed with ``applied=False`` (spend still installed, as the
        composing path leaves it), and a raising callback installs
        nothing (mirroring MemoryStorage's fused pass). Transient
        ``database is locked`` errors retry like ``eval_token_bucket``;
        other errors propagate for the manager to fail closed on, as
        the composing secondary pass already did.
        """
        max_attempts = 3
        for attempt in range(max_attempts):
            try:
                result = self._eval_token_bucket_with_secondary_once(
                    key,
                    capacity,
                    refill_rate,
                    cost,
                    hourly_limit,
                    daily_limit,
                    unix_now,
                    effective_limit,
                    ttl,
                    apply_secondary,
                )
            except Exception as exc:
                self._rollback_safely()
                if attempt + 1 < max_attempts and _is_lock_error(exc):
                    time.sleep(0.05 * (attempt + 1))
                    continue
                raise
            # F8: bound table growth on the write path (never raises),
            # once per check -- the composing path paid it twice.
            self._maybe_enforce_cap()
            return result
        raise RateLimitStoreUnavailable(
            f"could not atomically update rate-limit bucket {key!r}"
        )

    def _eval_token_bucket_with_secondary_once(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        hourly_limit: Optional[int],
        daily_limit: Optional[int],
        unix_now: float,
        effective_limit: int,
        ttl: Optional[int],
        apply_secondary: Optional[Callable[[Dict[str, Any]], Optional[float]]],
    ) -> tuple:
        """Perform a single fused token-bucket + secondary evaluation."""
        ttl_seconds = float(ttl) if ttl is not None else self.DEFAULT_BUCKET_TTL
        has_secondary = bool(hourly_limit or daily_limit)
        for attempt in range(self.MAX_CAS_ATTEMPTS):
            now = time.time()
            expires_at = now + ttl_seconds

            # Read first: in steady state the row exists and the old
            # unconditional insert-or-ignore (fresh FULL bucket) was a
            # guaranteed no-op statement on every fused check. Only insert
            # on a miss, with the same full-bucket defaults as before.
            row = self._db.fetch_one(
                "SELECT tokens, last_update, data FROM ratelimit_buckets WHERE key = ?",
                (key,),
            )
            if not row:
                self._db.insert_or_ignore(
                    "ratelimit_buckets",
                    ["key", "tokens", "last_update", "expires_at"],
                    (key, float(capacity), float(now), float(expires_at)),
                )
                row = self._db.fetch_one(
                    "SELECT tokens, last_update, data FROM ratelimit_buckets WHERE key = ?",
                    (key,),
                )
                if not row:
                    # Vanished between insert and select (cleanup race): retry.
                    continue

            old_tokens = row["tokens"]
            old_last_update = row["last_update"]
            old_data = row["data"]
            if old_tokens is None or old_last_update is None:
                # Normalize legacy NULL clocks under an exact-key guard, then
                # retry so the CAS compares concrete values (portable COALESCE).
                self._db.execute(
                    """UPDATE ratelimit_buckets
                       SET tokens = COALESCE(tokens, 0), last_update = COALESCE(last_update, ?)
                       WHERE key = ?""",
                    (now, key),
                )
                continue

            try:
                stored = float(old_tokens)
            except (TypeError, ValueError):
                stored = float(capacity)
            try:
                last_update = float(old_last_update)
            except (TypeError, ValueError):
                last_update = now

            elapsed = max(0.0, now - last_update)
            refilled = min(float(capacity), stored + elapsed * refill_rate)

            where = "key = ? AND tokens = ? AND last_update = ?"
            where_params: List[Any] = [key, old_tokens, old_last_update]
            if old_data is None:
                where += " AND data IS NULL"
            else:
                where += " AND data = ?"
                where_params.append(old_data)

            if refilled < cost:
                # Denied: secondary quotas are not consulted (composing
                # contract). Persist refill accrual only -- the relative
                # spend path does the same -- leaving ``data`` untouched.
                if refilled > stored:
                    stamp = max(last_update, now)
                    cursor = self._db.execute(
                        """UPDATE ratelimit_buckets
                           SET tokens = ?, last_update = ?, expires_at = ?
                           WHERE """
                        + where,
                        tuple([refilled, stamp, expires_at] + where_params),
                    )
                    if cursor.rowcount == 0:
                        time.sleep(min(0.005, 0.0005 * (attempt + 1)))
                        continue
                remaining = int(refilled)
                if refill_rate > 0:
                    reset_after = max(0.0, (cost - refilled) / refill_rate)
                else:
                    reset_after = ttl_seconds
                return False, remaining, reset_after, True

            try:
                data = (
                    decode_database_bucket_state(old_data)
                    if old_data is not None and str(old_data).strip()
                    else {}
                ) or {}
            except (TypeError, ValueError):
                data = {}
            state: Dict[str, Any] = dict(data) if isinstance(data, dict) else {}
            spent = refilled - cost
            # ``remaining`` is reported before any secondary refund.
            remaining = max(0, int(spent))
            state["tokens"] = spent
            # Greatest clock: the quota clock must read the same
            # high-water mark the composing second pass would have read.
            state["last_update"] = max(last_update, now)

            applied = True
            denied_reset: Optional[float] = None
            if has_secondary:
                if apply_secondary is None:
                    # Cannot verify the quota mutation -> fail closed,
                    # as the composing implementation does. The spend
                    # below is still installed, matching it.
                    applied = False
                else:
                    # A raising callback propagates before any write:
                    # nothing is installed.
                    denied_reset = apply_secondary(state)

            tokens_after = float(state.pop("tokens", spent))
            last_after = float(state.pop("last_update", max(last_update, now)))
            last_after = max(last_after, last_update)
            bucket_type = state.get("bucket_type", "route")
            new_data = json.dumps(state)

            cursor = self._db.execute(
                """UPDATE ratelimit_buckets
                   SET tokens = ?, last_update = ?, expires_at = ?, bucket_type = ?, data = ?
                   WHERE """
                + where,
                tuple(
                    [tokens_after, last_after, expires_at, bucket_type, new_data]
                    + where_params
                ),
            )
            if cursor.rowcount == 0:
                # Another worker changed this bucket after our read: re-read
                # and recompute rather than clobber its deduction/quota.
                time.sleep(min(0.005, 0.0005 * (attempt + 1)))
                continue

            allowed = denied_reset is None
            reset_after = float(denied_reset) if denied_reset is not None else 0.0
            return allowed, remaining, max(0.0, reset_after), applied

        raise RateLimitStoreUnavailable(
            f"could not atomically update rate-limit bucket {key!r}"
        )

    async def aeval_token_bucket_with_secondary(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        hourly_limit: Optional[int],
        daily_limit: Optional[int],
        unix_now: float,
        effective_limit: int,
        ttl: int = 86400,
        apply_secondary: Optional[Callable[[Dict[str, Any]], Optional[float]]] = None,
    ) -> tuple:
        """Awaitable counterpart: one thread hop for the whole fused pass
        (the inherited composing form hops twice -- spend, then quota)."""
        return await asyncio.to_thread(
            self.eval_token_bucket_with_secondary,
            key,
            capacity,
            refill_rate,
            cost,
            hourly_limit,
            daily_limit,
            unix_now,
            effective_limit,
            ttl,
            apply_secondary,
        )

    def _rollback_safely(self) -> None:
        """Roll back any open transaction without masking the original error."""
        try:
            self._db.rollback()
        except Exception as rollback_error:
            import utils.logger as logger

            logger.debug(f"rate limit storage rollback failed: {rollback_error}")

    def _fail_closed(self, exc: Exception, capacity: int) -> tuple:
        """Deny the request after a non-retryable backend error."""
        # SECURITY: the previous ``except Exception: return
        # (True, capacity, 0.0)`` FAIL-OPENED the bucket on any
        # DB error. A buggy or under-attack database turned into
        # an unlimited-rate bypass. We now FAIL-CLOSED: deny the
        # request and surface the error. Operators can opt-in to
        # fail-open via configuration for dev/test environments.
        import os as _os
        import utils.config as _cfg

        try:
            fail_open = bool(
                _cfg.get("rate_limiting", {}).get("fail_open_on_backend_error", False)
            )
        except Exception:
            fail_open = False

        if fail_open and not _os.environ.get("PLEXICHAT_REQUIRE_FAIL_CLOSED", ""):
            from utils import logger as _log

            _log.error(
                "rate-limit DB backend error, FAIL-OPEN (insecure): %s",
                exc,
            )
            return True, capacity, 0.0

        from utils import logger as _log

        _log.critical(
            "rate-limit DB backend error, FAIL-CLOSED (denying request): %s",
            exc,
        )
        return False, 0, 60.0
