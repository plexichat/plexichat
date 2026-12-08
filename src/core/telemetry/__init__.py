"""
Telemetry module - Collects anonymized response time data from clients.
"""

from typing import Optional, List, Dict, Any, Callable
from dataclasses import dataclass
import math
import time
import logging
import re

from src.core.bounded_lru import BoundedLRU
from src.core.security.hardening import (
    SNOWFLAKE_MAX,
    HardeningViolation,
    bounded_int,
    reject_control_characters,
)

from .audit import (
    GENESIS_HASH,
    AuditChain,
    AuditChainError,
    verify_audit_chain,
    PRIVILEGED_ACTIONS,
    record_privileged_action,
    missing_privileged_actions,
)
from .scrubbing import (
    REDACTED,
    redact_secrets,
    scrub_control_characters,
    scrub_text,
)

logger = logging.getLogger(__name__)

_db: Any = None
_setup_complete = False


def _escape_like(text: str) -> str:
    """Escape LIKE metacharacters so stored endpoints match literally.

    The admin endpoint filter is parameterized, but parameterization does not
    stop ``%``/``_`` from acting as wildcards, so a bare ``%`` would match every
    endpoint (``docs/admin-hardening.md``: treat ``%``, ``_`` and ``\\``
    literally). The escape character is declared via ``ESCAPE '\\'``.
    """
    return str(text).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@dataclass
class ResponseTimeEntry:
    """A single response time measurement."""

    id: int
    endpoint: str
    method: str
    response_time_ms: float
    status_code: int
    timestamp: int
    client_id: Optional[str] = None
    db_queries: int = 0
    db_time_ms: float = 0.0


@dataclass
class EndpointStats:
    """Aggregated statistics for an endpoint."""

    endpoint: str
    method: str
    count: int
    avg_response_time_ms: float
    min_response_time_ms: float
    max_response_time_ms: float
    p50_response_time_ms: float
    p95_response_time_ms: float
    p99_response_time_ms: float
    error_rate: float
    last_updated: int
    avg_queries: float = 0.0
    avg_query_time_ms: float = 0.0
    error_count: int = 0


def setup(db: Any) -> None:
    """Initialize the telemetry module."""
    global _db, _setup_complete
    _db = db
    _setup_complete = True


def create_tables(db: Any) -> None:
    """Create telemetry tables."""
    schema = """
    CREATE TABLE IF NOT EXISTS telemetry_response_times (
        id BIGINT PRIMARY KEY,
        endpoint TEXT NOT NULL,
        method TEXT NOT NULL,
        response_time_ms REAL NOT NULL,
        status_code INTEGER NOT NULL,
        timestamp BIGINT NOT NULL,
        client_id TEXT,
        db_queries INTEGER DEFAULT 0,
        db_time_ms REAL DEFAULT 0.0
    )
    """
    convert_schema: Optional[Callable[[str], str]] = getattr(db, "convert_schema", None)
    db.execute(convert_schema(schema) if convert_schema else schema)
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_telemetry_endpoint ON telemetry_response_times(endpoint)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_telemetry_timestamp ON telemetry_response_times(timestamp)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_telemetry_method_endpoint ON telemetry_response_times(method, endpoint)"
    )
    # Time-series queries filter method + endpoint and order by timestamp.
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_telemetry_method_endpoint_timestamp "
        "ON telemetry_response_times(method, endpoint, timestamp)"
    )


def _create_tables() -> None:
    """Create telemetry tables."""
    if _db is None:
        raise RuntimeError("Telemetry database not set")
    create_tables(_db)


def is_setup() -> bool:
    """Check if the telemetry module is initialized."""
    return _setup_complete


def _get_db():
    if not _setup_complete:
        raise RuntimeError("Telemetry not initialized.")
    return _db


_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-]{16,}$")
_SEGMENT_PLACEHOLDERS = {
    "channels": "channel_id",
    "messages": "message_id",
    "users": "user_id",
    "servers": "server_id",
    "webhooks": "webhook_id",
    "relationships": "relationship_id",
    "roles": "role_id",
    "emojis": "emoji_id",
    "members": "user_id",
    "avatars": "avatar_id",
}


# ---------------------------------------------------------------------------
# Cardinality controls (client-supplied endpoints are untrusted).
#
# Endpoints that survive normalization but do not match a registered route
# template are collapsed into a single overflow bucket so attacker-chosen
# strings can never mint new GROUP BY keys. A config-driven cap on distinct
# endpoint keys and a hard cap on total stored rows bound table growth even
# when templates are unavailable; redirected/rejected entries are counted so
# operators can see the abuse instead of it silently inflating storage.
# ---------------------------------------------------------------------------

OVERFLOW_BUCKET = "_other"

# ``method`` is the second GROUP BY dimension (alongside ``endpoint``) in
# ``get_endpoint_stats``. The endpoint allowlist/overflow bucket above only
# bounds *endpoint* keys: leaving the method client-controlled let a single 100
# entry flush mint 100 brand new ``(endpoint, method)`` aggregation keys even
# when every endpoint was collapsed into ``_other``. HTTP methods are a small,
# closed set, so anything outside it is folded into one overflow method instead
# of becoming a new metric key. This keeps cardinality bounded no matter what a
# hostile client puts in the field.
KNOWN_HTTP_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"}
)
OVERFLOW_METHOD = "OTHER"

_route_templates: List[str] = []
_templates_registered = False
_seen_endpoints: set = set()
_cardinality_rejections = 0

# ``_seen_endpoints`` is process-local, but the rows it protects live in the
# one shared telemetry table. With N workers each process kept its own set, so
# ``telemetry.max_distinct_endpoints`` was effectively N x the configured cap
# and the admin GROUP BY cardinality grew with the replica count. New keys are
# therefore checked against the stored rows too. The verdict "the fleet is
# full" is cached for a short window: without it a hostile flush of fresh
# endpoint strings could force one COUNT per entry on the unauthenticated sink.
_SHARED_CAP_RECHECK_SECONDS = 5.0
_shared_cap_full_until = 0.0

# Cheap indexed probe first; the COUNT(DISTINCT endpoint) (served by
# ``idx_telemetry_endpoint``) runs only for a key that is not stored yet.
_KNOWN_ENDPOINT_SQL = (
    "SELECT 1 AS known FROM telemetry_response_times WHERE endpoint = ? LIMIT 1"
)
_DISTINCT_ENDPOINT_COUNT_SQL = (
    "SELECT COUNT(DISTINCT endpoint) AS c FROM telemetry_response_times"
)


# ---------------------------------------------------------------------------
# Bounded memoization of the pure endpoint-key computation.
#
# ``submit_response_times`` runs on an unauthenticated sink and normalizes +
# allowlists every submitted endpoint. Normalization walks each path segment
# with regexes; the allowlist scans *every* registered route template. With a
# few hundred routes that is ~70us per entry, paid again and again for the same
# handful of endpoints in a flush. Both computations are pure functions of a
# short string plus module constants, so memoize them in bounded L0 caches:
#
# * hard entry/byte caps stop a flood of distinct (hostile) endpoint strings
#   from growing the caches without limit;
# * a TTL bounds staleness even if a registration hook is missed; and
# * ``register_route_templates`` clears the allowlist cache, so a template
#   reload can never leave a stale accept/reject verdict behind.
#
# Neither cache holds user data or gates a decision: the endpoint string is
# already a shared metric key persisted in the DB, and the cardinality gate
# below still runs on every entry. Caching only removes repeated CPU work.
# ---------------------------------------------------------------------------

_ENDPOINT_CACHE_MAX_ENTRIES = 512
_ENDPOINT_CACHE_MAX_BYTES = 128 * 1024
_ENDPOINT_CACHE_TTL_SECONDS = 300.0

_MISS = object()

_normalized_endpoint_cache = BoundedLRU(
    max_entries=_ENDPOINT_CACHE_MAX_ENTRIES,
    max_bytes=_ENDPOINT_CACHE_MAX_BYTES,
    ttl_seconds=_ENDPOINT_CACHE_TTL_SECONDS,
)
_template_match_cache = BoundedLRU(
    max_entries=_ENDPOINT_CACHE_MAX_ENTRIES,
    max_bytes=_ENDPOINT_CACHE_MAX_BYTES,
    ttl_seconds=_ENDPOINT_CACHE_TTL_SECONDS,
)


def clear_endpoint_caches() -> None:
    """Drop both memo tiers (registration hook, tests, out-of-band reloads)."""
    _normalized_endpoint_cache.clear()
    _template_match_cache.clear()


def get_endpoint_cache_stats() -> Dict[str, Dict[str, Any]]:
    """Counters/size for both tiers (regression tests and observability)."""
    return {
        "normalized": _normalized_endpoint_cache.stats(),
        "template": _template_match_cache.stats(),
    }


def _cfg(key: str, default):
    try:
        import utils.config as config

        return config.get(key, default)
    except Exception:
        return default


#: Retention/cardinality settings are integers read from config and then used
#: as buffer sizes and ``LIMIT`` clauses. A non-integer or an arbitrary-large
#: value (e.g. ``10**30``) is a misconfiguration, not a request to retain
#: unlimited data, and is rejected at the point of use.
MAX_DISTINCT_ENDPOINTS = 100_000
MAX_TOTAL_ROWS = 10_000_000
MAX_PERCENTILE_SAMPLE_ROWS = 1_000_000


def _bounded_cfg(key: str, default: int, minimum: int, maximum: int) -> int:
    """Read an integer config value, refusing out-of-range/overflow values."""
    return bounded_int(_cfg(key, default), key, minimum=minimum, maximum=maximum)


# ── Event payload / field-size caps ─────────────────────────────────────────
# A batch is untrusted client data. Bound both the number of events and the
# size of every field before anything is normalised, stored or logged, so a
# single hostile flush cannot allocate an arbitrary buffer or mint giant
# GROUP BY keys.
MAX_BATCH_ENTRIES = 100
MAX_ENDPOINT_CHARS = 255
MAX_METHOD_CHARS = 10
MAX_CLIENT_ID_CHARS = 96
MAX_TOTAL_PAYLOAD_CHARS = 16 * 1024
MAX_RESPONSE_TIME_MS = 24 * 60 * 60 * 1000
MAX_DB_TIME_MS = 24 * 60 * 60 * 1000
MAX_DB_QUERIES = 1_000_000
MAX_STATUS_CODE = 999

# ── Query-window / aggregation bounds ───────────────────────────────────────
# The admin surface bounds these in the route layer; the same limits must hold
# for every internal caller of the core functions so a wide window or tiny
# bucket cannot force an unbounded aggregation/scan.
MAX_QUERY_HOURS = 8760  # one year
MAX_BUCKET_MINUTES = 1440
# The admin history query aggregates in SQL; cap the buckets it returns
# (and therefore the rows fetched) so one request cannot scan the window.
_MAX_HISTORY_BUCKETS = 1000
MAX_ENDPOINT_FILTER_CHARS = 256
MAX_CLIENT_FILTER_CHARS = 64
MAX_PER_ENDPOINT_SAMPLES = 5000
MAX_CLEANUP_DAYS = 36500


def _bounded_metric(value: Any, field: str, maximum: float) -> float:
    """Return a non-negative metric bounded by ``maximum``."""
    number = float(value)
    if number < 0 or number > maximum:
        raise HardeningViolation(f"{field} is outside the allowed range")
    return number


def _bounded_window(hours: Any) -> int:
    """Return a query window in hours, capped at one year."""
    return bounded_int(hours, "hours", minimum=1, maximum=MAX_QUERY_HOURS)


def _bounded_filter(value: Any, field: str, maximum: int) -> Optional[str]:
    """Return a length-bounded, control-character-free query filter."""
    if value is None:
        return None
    text = reject_control_characters(value, field)
    if len(text) > maximum:
        raise HardeningViolation(f"{field} exceeds the length limit")
    return text


def register_route_templates(paths) -> None:
    """Register server route templates used to allowlist client endpoints."""
    global _templates_registered
    _route_templates.clear()
    for path in paths:
        cleaned = str(path).split("?", 1)[0].rstrip("/") or "/"
        if cleaned not in _route_templates:
            _route_templates.append(cleaned)
    _templates_registered = True
    # The allowlist verdict depends on this list; no old verdict may survive a
    # reload. Normalization depends only on constants, but clearing both keeps
    # the invalidation hook simple and cheap (startup/test only).
    clear_endpoint_caches()


def _matches_registered_template_uncached(endpoint: str) -> bool:
    ep_parts = endpoint.split("/")
    for tpl in _route_templates:
        tp_parts = tpl.split("/")
        if len(tp_parts) != len(ep_parts):
            continue
        if all(tp.startswith("{") or tp == ep for tp, ep in zip(tp_parts, ep_parts)):
            return True
    return False


def _matches_registered_template(endpoint: str) -> bool:
    cached = _template_match_cache.get(endpoint, _MISS)
    if cached is not _MISS:
        return cached  # type: ignore[return-value]
    verdict = _matches_registered_template_uncached(endpoint)
    _template_match_cache.set(endpoint, verdict)
    return verdict


def get_cardinality_stats() -> Dict[str, Any]:
    """Expose cardinality-cap counters for admin dashboards/tests."""
    return {
        "distinct_endpoints": len(_seen_endpoints),
        "max_distinct_endpoints": _bounded_cfg(
            "telemetry.max_distinct_endpoints", 500, 1, MAX_DISTINCT_ENDPOINTS
        ),
        "cardinality_rejections": _cardinality_rejections,
        "overflow_bucket": OVERFLOW_BUCKET,
    }


def _row_field(row: Any, key: str, index: int, default: Any) -> Any:
    """Read one column from a dict-like or tuple-like DB row."""
    if row is None:
        return default
    if isinstance(row, dict):
        return row.get(key, default)
    try:
        return row[index]
    except (TypeError, IndexError, KeyError):
        return default


def _shared_endpoint_allowed(db: Any, endpoint: str, max_distinct: int) -> bool:
    """Whether the FLEET still has room for ``endpoint`` as a metric key.

    The distinct-endpoint cap bounds the cardinality of the one shared
    telemetry table, not of a single process. Each worker used to decide it
    from its own ``_seen_endpoints`` set, so ``--scale backend=N`` multiplied
    the configured cap by N. Decide against the stored rows instead:

    * a key that is already stored adds no new GROUP BY key, so it is allowed
      at any count (one indexed existence probe);
    * a genuinely new key pays one bounded ``COUNT(DISTINCT endpoint)`` and is
      admitted only while the fleet is below ``max_distinct``.

    A read error keeps the previous local-only behaviour (allow): the insert
    that follows surfaces a real database failure, and dropping the sample
    here would be a loss the old check never caused.
    """
    global _shared_cap_full_until

    now = time.monotonic()
    if now < _shared_cap_full_until:
        return False
    try:
        if db.fetch_one(_KNOWN_ENDPOINT_SQL, (endpoint,)) is not None:
            return True
        row = db.fetch_one(_DISTINCT_ENDPOINT_COUNT_SQL)
    except Exception:
        return True
    try:
        distinct = int(_row_field(row, "c", 0, 0))
    except (TypeError, ValueError):
        return True
    if distinct >= max_distinct:
        # Cache the full verdict for a short window so fresh (hostile)
        # endpoint strings cannot each force the COUNT.
        _shared_cap_full_until = now + _SHARED_CAP_RECHECK_SECONDS
        return False
    return True


def _normalize_endpoint_uncached(endpoint: str) -> str:
    if not endpoint:
        return endpoint
    endpoint = endpoint.split("?", 1)[0].rstrip("/") or "/"
    if "{" in endpoint and "}" in endpoint:
        return endpoint
    parts = endpoint.split("/")
    normalized = []
    for i, part in enumerate(parts):
        if i == 0:
            normalized.append("")
            continue
        if not part:
            continue
        if part.startswith("{") and part.endswith("}"):
            normalized.append(part)
            continue
        prev_part = parts[i - 1] if i > 0 else ""
        replacement = None
        if _UUID_RE.match(part):
            replacement = "{id}"
        elif part.isdigit() and len(part) >= 6:
            placeholder = _SEGMENT_PLACEHOLDERS.get(prev_part)
            replacement = f"{{{placeholder}}}" if placeholder else "{id}"
        elif _TOKEN_RE.match(part) and i >= 2 and parts[i - 2] == "webhooks":
            replacement = "{token}"
        normalized.append(replacement or part)
    return "/".join(normalized)


def _normalize_endpoint(endpoint: str) -> str:
    cached = _normalized_endpoint_cache.get(endpoint, _MISS)
    if cached is not _MISS:
        return cached  # type: ignore[return-value]
    normalized = _normalize_endpoint_uncached(endpoint)
    _normalized_endpoint_cache.set(endpoint, normalized)
    return normalized


def submit_response_times(
    entries: List[Dict[str, Any]], client_id: Optional[str] = None
) -> int:
    """
    Record multiple response time measurements in the database.

    Automatically normalizes endpoints and generates unique IDs. Entries
    missing ``timestamp`` default to server-now. Client-supplied endpoints
    are allowlisted against registered route templates and collapsed into an
    overflow bucket once the distinct-key cap is reached.
    """
    global _cardinality_rejections

    db = _get_db()
    now = int(time.time() * 1000)
    batch_data = []
    max_distinct = _bounded_cfg(
        "telemetry.max_distinct_endpoints", 500, 1, MAX_DISTINCT_ENDPOINTS
    )

    # Batch-level caps run before the per-entry loop so a hostile flush fails
    # fast instead of building an arbitrarily large list of normalized keys.
    if len(entries) > MAX_BATCH_ENTRIES:
        raise HardeningViolation(f"telemetry batch exceeds {MAX_BATCH_ENTRIES} entries")
    total_chars = sum(
        len(str(entry.get("endpoint", ""))) + len(str(entry.get("method", "")))
        for entry in entries
    )
    if total_chars > MAX_TOTAL_PAYLOAD_CHARS:
        raise HardeningViolation("telemetry payload exceeds the size limit")
    if client_id is not None:
        client_id = reject_control_characters(client_id, "client_id")[
            :MAX_CLIENT_ID_CHARS
        ]

    try:
        from src.utils.encryption import generate_snowflake_id

        gen_id = generate_snowflake_id
    except ImportError:

        def gen_id():
            return int(time.time() * 1000000)

    for entry in entries:
        try:
            endpoint = reject_control_characters(
                str(entry.get("endpoint", "")).strip(), "endpoint"
            )
            if not endpoint:
                continue
            if len(endpoint) > MAX_ENDPOINT_CHARS:
                raise HardeningViolation("endpoint exceeds the length limit")
            response_time_ms = float(entry.get("response_time_ms", 0))
            if response_time_ms < 0:
                continue
            if response_time_ms > MAX_RESPONSE_TIME_MS:
                raise HardeningViolation("response_time_ms is out of range")
            method = reject_control_characters(
                str(entry.get("method", "GET")).strip().upper(), "method"
            )
            if len(method) > MAX_METHOD_CHARS:
                raise HardeningViolation("method exceeds the length limit")
            # A client-chosen method is a free-form metric label, not a trusted
            # enum. Collapse anything outside the known HTTP method set into a
            # single bucket so it cannot multiply the GROUP BY cardinality.
            if method not in KNOWN_HTTP_METHODS:
                method = OVERFLOW_METHOD
                _cardinality_rejections += 1

            # Parse numeric status codes; fall back to a leading numeric
            # prefix, else classify as an error (>=400 semantics preserved)
            # so string codes like "MESSAGE_BLOCKED" are not undercounted
            # as successes.
            status_code_raw = entry.get("status_code", 0)
            try:
                status_code = int(status_code_raw)
            except (ValueError, TypeError):
                prefix_match = re.match(r"\s*(\d{3})", str(status_code_raw))
                status_code = int(prefix_match.group(1)) if prefix_match else 500
            status_code = bounded_int(
                status_code, "status_code", minimum=0, maximum=MAX_STATUS_CODE
            )

            normalized = _normalize_endpoint(endpoint)[:255]
            # Allowlist: when route templates are registered, anything that
            # does not match a known template goes to the overflow bucket so
            # attacker-chosen strings cannot create new metric keys.
            if _templates_registered and not _matches_registered_template(normalized):
                normalized = OVERFLOW_BUCKET
                _cardinality_rejections += 1
            elif normalized not in _seen_endpoints and not _shared_endpoint_allowed(
                db, normalized, max_distinct
            ):
                normalized = OVERFLOW_BUCKET
                _cardinality_rejections += 1
            elif len(_seen_endpoints) < max_distinct:
                # Fast path only: the shared check above is authoritative for
                # new keys, and the local set stays hard-bounded.
                _seen_endpoints.add(normalized)

            # Missing timestamp defaults to server-now (documented) instead
            # of silently dropping the entry.
            raw_ts = entry.get("timestamp")
            ts_val = (
                now
                if raw_ts is None
                else bounded_int(raw_ts, "timestamp", minimum=0, maximum=SNOWFLAKE_MAX)
            )
            db_queries = bounded_int(
                entry.get("db_queries", 0),
                "db_queries",
                minimum=0,
                maximum=MAX_DB_QUERIES,
            )
            db_time_ms = _bounded_metric(
                entry.get("db_time_ms", 0.0), "db_time_ms", MAX_DB_TIME_MS
            )

            batch_data.append(
                (
                    gen_id(),
                    normalized,
                    method or "GET",
                    response_time_ms,
                    status_code,
                    ts_val,
                    client_id,
                    db_queries,
                    db_time_ms,
                )
            )
        except Exception as sample_error:
            # A dropped sample's exception message can carry raw control
            # characters from a hostile value. Logged verbatim, those would
            # forge new lines / escape sequences in the file the admin viewer
            # later reads. Keep secrets and controls out of the log sink just
            # as they are kept out of the stored metrics.
            logger.debug(
                "telemetry sample dropped: %s",
                scrub_control_characters(redact_secrets(str(sample_error))),
            )
            continue

    if not batch_data:
        return 0

    _enforce_total_row_cap(db, len(batch_data))

    db.execute_many(
        """INSERT INTO telemetry_response_times 
           (id, endpoint, method, response_time_ms, status_code, timestamp, client_id, db_queries, db_time_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        batch_data,
    )
    return len(batch_data)


def _enforce_total_row_cap(db: Any, incoming: int) -> None:
    """Hard-cap total stored rows by trimming the oldest measurements."""
    max_rows = _bounded_cfg("telemetry.max_total_rows", 100000, 0, MAX_TOTAL_ROWS)
    if max_rows <= 0:
        return
    try:
        row = db.fetch_one("SELECT COUNT(*) AS c FROM telemetry_response_times")
        current = int(row["c"]) if row else 0
        overflow = current + incoming - max_rows
        if overflow > 0:
            db.execute(
                "DELETE FROM telemetry_response_times WHERE id IN "
                "(SELECT id FROM telemetry_response_times ORDER BY timestamp ASC LIMIT ?)",
                (overflow,),
            )
            logger.warning(
                f"telemetry: trimmed {overflow} oldest rows to enforce "
                f"max_total_rows={max_rows}"
            )
    except Exception:
        logger.warning("telemetry: total row cap check failed", exc_info=True)


def get_endpoint_stats(
    hours: int = 24,
    endpoint_filter: Optional[str] = None,
    client_id_filter: Optional[str] = None,
) -> List[EndpointStats]:
    """Get aggregated statistics using optimized SQL GROUP BY."""
    hours = _bounded_window(hours)
    endpoint_filter = _bounded_filter(
        endpoint_filter, "endpoint_filter", MAX_ENDPOINT_FILTER_CHARS
    )
    client_id_filter = _bounded_filter(
        client_id_filter, "client_id_filter", MAX_CLIENT_FILTER_CHARS
    )
    db = _get_db()
    cutoff = int((time.time() - hours * 3600) * 1000)

    query = """
        SELECT 
            endpoint, method, COUNT(*) as count,
            AVG(response_time_ms) as avg_ms, MIN(response_time_ms) as min_ms, MAX(response_time_ms) as max_ms,
            AVG(db_queries) as avg_q, AVG(db_time_ms) as avg_dt,
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) as err_count,
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) * 100.0 / COUNT(*) as err_rate
        FROM telemetry_response_times 
        WHERE timestamp > ?
    """
    params: List[Any] = [cutoff]
    if endpoint_filter:
        query += " AND endpoint LIKE ? ESCAPE '\\'"
        params.append(f"%{_escape_like(endpoint_filter)}%")
    if client_id_filter:
        query += " AND client_id = ?"
        params.append(client_id_filter)

    query += " GROUP BY endpoint, method ORDER BY count DESC"

    rows = db.fetch_all(query, tuple(params))
    if not rows:
        return []
    aggregated: Dict[tuple, Dict[str, Any]] = {}
    now = int(time.time() * 1000)

    for r in rows:
        endpoint = _normalize_endpoint(r["endpoint"])
        key = (endpoint, r["method"])
        count = int(r["count"] or 0)
        if count <= 0:
            continue
        avg_ms = float(r["avg_ms"] or 0.0)
        avg_q = float(r["avg_q"] or 0.0)
        avg_dt = float(r["avg_dt"] or 0.0)
        err_count = int(r["err_count"] or 0)
        min_ms = r["min_ms"]
        max_ms = r["max_ms"]
        agg = aggregated.get(key)
        if not agg:
            agg = {
                "count": 0,
                "avg_ms_sum": 0.0,
                "avg_q_sum": 0.0,
                "avg_dt_sum": 0.0,
                "min_ms": None,
                "max_ms": None,
                "err_count": 0,
            }
            aggregated[key] = agg
        agg["count"] += count
        agg["avg_ms_sum"] += avg_ms * count
        agg["avg_q_sum"] += avg_q * count
        agg["avg_dt_sum"] += avg_dt * count
        if min_ms is not None:
            agg["min_ms"] = (
                min(min_ms, agg["min_ms"]) if agg["min_ms"] is not None else min_ms
            )
        if max_ms is not None:
            agg["max_ms"] = (
                max(max_ms, agg["max_ms"]) if agg["max_ms"] is not None else max_ms
            )
        agg["err_count"] += err_count

    # ---- second pass: pull raw response_time_ms samples so the
    # percentiles below can be computed correctly.  Gated by a
    # per-endpoint sample cap to bound memory on busy instances; if more
    # than MAX_PER_ENDPOINT_SAMPLES events landed in the window the
    # percentile distribution is still representative but we emit a
    # one-shot warning so operators know the cap was hit.
    raw_lookup = """
        SELECT endpoint, method, response_time_ms
        FROM telemetry_response_times
        WHERE timestamp > ?
    """
    raw_params: List[Any] = [cutoff]
    if endpoint_filter:
        raw_lookup += " AND endpoint LIKE ? ESCAPE '\\'"
        raw_params.append(f"%{_escape_like(endpoint_filter)}%")
    if client_id_filter:
        raw_lookup += " AND client_id = ?"
        raw_params.append(client_id_filter)
    # Bound the second pass in SQL so a busy window cannot materialize every
    # raw row in memory; the per-endpoint cap below still applies on top.
    sample_budget = _bounded_cfg(
        "telemetry.percentile_sample_rows", 25000, 1, MAX_PERCENTILE_SAMPLE_ROWS
    )
    raw_lookup += f" LIMIT {sample_budget}"

    by_key: Dict[tuple, List[float]] = {}
    cap_hit = False
    try:
        for raw in db.fetch_all(raw_lookup, tuple(raw_params)):
            try:
                ms = float(raw["response_time_ms"])
            except (TypeError, ValueError):
                continue
            key = (
                _normalize_endpoint(raw["endpoint"]),
                raw["method"],
            )
            bucket = by_key.setdefault(key, [])
            if len(bucket) < MAX_PER_ENDPOINT_SAMPLES:
                bucket.append(ms)
            else:
                cap_hit = True
    except Exception:
        # The aggregate row above is still useful when the raw
        # pull fails (driver-specific quoting, permission errors etc).
        logger.warning("telemetry: raw request metrics pull failed", exc_info=True)

    if cap_hit:
        logger.warning(
            "telemetry: per-endpoint sample cap (%d) reached; "
            "p50/p95/p99 are computed over the first %d samples "
            "in the window",
            MAX_PER_ENDPOINT_SAMPLES,
            MAX_PER_ENDPOINT_SAMPLES,
        )

    stats = []
    for (endpoint, method), agg in sorted(
        aggregated.items(), key=lambda item: item[1]["count"], reverse=True
    ):
        count = agg["count"]
        avg_ms = (agg["avg_ms_sum"] / count) if count else 0.0
        avg_q = (agg["avg_q_sum"] / count) if count else 0.0
        avg_dt = (agg["avg_dt_sum"] / count) if count else 0.0
        min_ms = agg["min_ms"] if agg["min_ms"] is not None else avg_ms
        max_ms = agg["max_ms"] if agg["max_ms"] is not None else avg_ms
        # CORRECTNESS FIX: ``p50 = avg_ms; p95 = avg_ms * 1.2; p99 = max_ms``
        # was a structural lie — every "percentile" was a synthetic
        # transformation of the average that completely ignored the
        # distribution of response times.  We now compute real
        # nearest-rank percentiles against the raw samples pulled
        # from the second query above.  Falls back to the aggregate
        # min/avg/max only when raw samples are unavailable (the DB
        # returned zero rows for the second pass).
        samples = sorted(by_key.get((endpoint, method), []) or [])
        if samples:
            p50 = _percentile(samples, 50.0)
            p95 = _percentile(samples, 95.0)
            p99 = _percentile(samples, 99.0)
        else:
            p50 = avg_ms
            p95 = avg_ms
            p99 = max_ms
        err_count = agg["err_count"]
        err_rate = (err_count * 100.0 / count) if count else 0.0
        stats.append(
            EndpointStats(
                endpoint=endpoint,
                method=method,
                count=count,
                avg_response_time_ms=avg_ms,
                min_response_time_ms=min_ms,
                max_response_time_ms=max_ms,
                p50_response_time_ms=p50,
                p95_response_time_ms=p95,
                p99_response_time_ms=p99,
                error_rate=err_rate,
                last_updated=now,
                avg_queries=avg_q,
                avg_query_time_ms=avg_dt,
                error_count=err_count,
            )
        )
    return stats


def _percentile(sorted_samples: List[float], pct: float) -> float:
    """Return the ``pct`` percentile using the nearest-rank method.

    ``sorted_samples`` MUST be ascending (callers pass ``sorted()``).
    ``pct`` is the percentile in [0, 100].  Returns 0.0 when the
    input list is empty.

    Method: ``rank = ceil(p / 100 * n)`` — the smallest 1-based rank
    at or above the percentile cutoff (the nearest-rank definition).
    It deliberately does not interpolate between samples; inventing
    values that were never observed would falsify SLO math.
    """
    if not sorted_samples:
        return 0.0
    if pct <= 0:
        return float(sorted_samples[0])
    if pct >= 100:
        return float(sorted_samples[-1])
    n = len(sorted_samples)
    # Smallest index k (0-based) such that (k + 1) >= p/100 * n.
    # ``ceil`` (not ``round``) is required: for n whose cutoff lands on a
    # ``.5`` fraction, banker's rounding would pick the sample *below* the
    # rank the nearest-rank definition asks for (e.g. p50 of 5 samples
    # must be the 3rd, not the 2nd).
    rank = max(1, math.ceil(pct / 100.0 * n))
    return float(sorted_samples[rank - 1])


def get_response_time_history(
    endpoint: str, method: str = "GET", hours: int = 24, bucket_minutes: int = 5
) -> List[Dict[str, Any]]:
    """
    Retrieve historical performance data for a specific endpoint.

    Aggregates measurements into time-based buckets for trend visualization.
    """
    hours = _bounded_window(hours)
    bucket_minutes = bounded_int(
        bucket_minutes, "bucket_minutes", minimum=1, maximum=MAX_BUCKET_MINUTES
    )
    endpoint = _bounded_filter(endpoint, "endpoint", MAX_ENDPOINT_FILTER_CHARS) or ""
    method = _bounded_filter(method, "method", MAX_METHOD_CHARS) or "GET"
    db = _get_db()
    cutoff = int((time.time() - hours * 3600) * 1000)
    bucket_ms = bucket_minutes * 60 * 1000

    normalized_endpoint = _normalize_endpoint(endpoint)
    if "{" in normalized_endpoint and "}" in normalized_endpoint:
        # Escape the literal path segments so ``%``/``_`` inside a route are
        # matched literally, then swap the ``{param}`` placeholders for the
        # intended ``%`` wildcard (docs/admin-hardening.md).
        like_pattern = re.sub(r"\{[^/]+\}", "%", _escape_like(normalized_endpoint))
        where = "endpoint LIKE ? ESCAPE '\\' AND method = ? AND timestamp > ?"
        scope = like_pattern
    else:
        where = "endpoint = ? AND method = ? AND timestamp > ?"
        scope = normalized_endpoint

    # One bounded aggregate pass replaces the old raw-row pull: SQL groups the
    # measurements into time buckets and returns at most _MAX_HISTORY_BUCKETS
    # rows, so a busy window can no longer materialize every telemetry row in
    # Python. DESC + LIMIT keeps the most recent buckets; reversed() below
    # restores ascending chart order.
    sql = (
        "SELECT (timestamp / ?) * ? AS bucket, "
        "COUNT(*) AS count, AVG(response_time_ms) AS avg_ms, "
        "SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS errors "
        "FROM telemetry_response_times WHERE "
        + where
        + " GROUP BY bucket ORDER BY bucket DESC LIMIT ?"
    )
    params = (
        bucket_ms,
        bucket_ms,
        scope,
        method,
        cutoff,
        _MAX_HISTORY_BUCKETS,
    )
    rows = db.fetch_all(sql, params)
    if not rows:
        return []
    return [
        {
            "timestamp": int(r["bucket"]),
            "avg_ms": float(r["avg_ms"] or 0.0),
            "count": int(r["count"] or 0),
            "error_count": int(r["errors"] or 0),
        }
        for r in reversed(list(rows))
    ]


def reset_all_stats() -> int:
    """
    Delete all recorded telemetry data.
    """
    db = _get_db()
    db.execute("DELETE FROM telemetry_response_times")
    return 0


def cleanup_old_data(days: int = 30) -> int:
    """
    Remove telemetry measurements older than the specified number of days.
    """
    days = bounded_int(days, "days", minimum=0, maximum=MAX_CLEANUP_DAYS)
    db = _get_db()
    cutoff = int((time.time() - days * 86400) * 1000)
    cursor = db.execute(
        "DELETE FROM telemetry_response_times WHERE timestamp < ?", (cutoff,)
    )
    return getattr(cursor, "rowcount", 0) or 0


__all__ = [
    "setup",
    "is_setup",
    "submit_response_times",
    "get_endpoint_stats",
    "get_response_time_history",
    "reset_all_stats",
    "cleanup_old_data",
    "register_route_templates",
    "get_cardinality_stats",
    "clear_endpoint_caches",
    "get_endpoint_cache_stats",
    "EndpointStats",
    "GENESIS_HASH",
    "AuditChain",
    "AuditChainError",
    "verify_audit_chain",
    "PRIVILEGED_ACTIONS",
    "record_privileged_action",
    "missing_privileged_actions",
    "REDACTED",
    "redact_secrets",
    "scrub_text",
]
