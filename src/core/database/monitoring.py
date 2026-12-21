import threading
import time
from typing import Any, Optional, Dict
from datetime import datetime, timezone
import utils.config as config
import utils.logger as logger

from src.core.security.hardening import bounded_int

from .pool_budget import resolve_max_connection_age_seconds

#: Slow-query threshold used when neither the database-specific block nor the
#: request-side monitoring block supplies one.
DEFAULT_SLOW_QUERY_THRESHOLD_MS = 5000
#: Bounds for the resolved slow-query threshold: below 1 ms every query warns,
#: and an enormous value can never fire. These mirror the bounds the value was
#: previously clamped to inline in ``Database._init_once``.
MIN_SLOW_QUERY_THRESHOLD_MS = 1
MAX_SLOW_QUERY_THRESHOLD_MS = 3_600_000


def database_monitoring_block(db_config: Any) -> Dict[str, Any]:
    """Return ``database.monitoring`` as a dict, or ``{}`` when absent/malformed."""
    if not isinstance(db_config, dict):
        return {}
    block = db_config.get("monitoring", {})
    return block if isinstance(block, dict) else {}


def resolve_slow_query_threshold_ms(db_config: Any) -> int:
    """Resolve the database slow-query gate in milliseconds.

    ``database.monitoring.slow_query_threshold_ms`` is the documented
    database-specific switch (docs/performance.md and
    docs/deployment/configuration/config-database.md). The request-side
    ``monitoring.alert_thresholds.query_time_ms`` is only a fallback for
    installs that predate the database block -- it is not a database setting.

    The value is bounded at the config boundary so a malformed or out-of-range
    entry cannot make every query warn (0/negative) or disable the gate.
    """
    block = database_monitoring_block(db_config)
    value = block.get("slow_query_threshold_ms")
    if value is None:
        monitoring_config = config.get("monitoring", {})
        if not isinstance(monitoring_config, dict):
            monitoring_config = {}
        thresholds = monitoring_config.get("alert_thresholds", {})
        if not isinstance(thresholds, dict):
            thresholds = {}
        value = thresholds.get("query_time_ms", DEFAULT_SLOW_QUERY_THRESHOLD_MS)
    return bounded_int(
        value,
        "slow_query_threshold_ms",
        minimum=MIN_SLOW_QUERY_THRESHOLD_MS,
        maximum=MAX_SLOW_QUERY_THRESHOLD_MS,
    )


def resolve_alert_on_slow_queries(db_config: Any) -> bool:
    """Whether slow queries should be logged.

    ``database.monitoring.alert_on_slow_queries`` is the documented switch.
    Only an explicit boolean ``False`` disables it: an absent key, a missing
    block or a malformed value keeps the documented default (enabled), so a
    bad config cannot silently turn the gate off.
    """
    return (
        database_monitoring_block(db_config).get("alert_on_slow_queries", True)
        is not False
    )


class DatabaseMonitor:
    """Handles database monitoring, metrics collection, and background logging."""

    def __init__(self, db_config: Dict[str, Any], db_type: str):
        self.db_config = db_config
        self.db_type = db_type
        self._lock = threading.RLock()

        # Metrics state
        self._connection_acquisitions = []  # List of (timestamp, duration) tuples
        self._connection_pool_waits = []  # List of (timestamp, wait_duration) tuples
        self._connection_metadata = {}  # Track connection creation times and info
        self._query_execution_times = []  # List of (timestamp, execution_time_ms) tuples
        self._error_counts = {}  # Dictionary of {error_type: [(timestamp, error_type)]}

        # Threading state
        self._periodic_logging_thread = None
        self._stop_logging = False
        self._stop_event = threading.Event()

        # Rate-limited alert state (record only on state transitions).
        self._alert_state: dict[str, bool] = {}  # alert_key → currently_firing

        # Configuration
        monitoring_config = config.get("monitoring", {})
        alert_thresholds = monitoring_config.get("alert_thresholds", {})

        # Bound the recycle threshold at the config boundary: keep parity with
        # ``Database._max_connection_age_seconds`` so a mis-set value cannot
        # churn the pool or pin stale connections forever.
        self._max_connection_age_seconds = resolve_max_connection_age_seconds(
            self.db_config
        )
        self._periodic_log_interval = monitoring_config.get(
            "log_interval", monitoring_config.get("log_interval_seconds", 30)
        )
        self._slow_query_threshold_ms = resolve_slow_query_threshold_ms(self.db_config)
        self._alert_on_slow_queries = resolve_alert_on_slow_queries(self.db_config)
        self._error_rate_window_seconds = 60
        self._error_rate_threshold = alert_thresholds.get("db_errors_per_minute", 10)
        self._pool_saturation_threshold_percent = alert_thresholds.get(
            "db_pool_saturation_percent", 75
        )

    def record_acquisition(self, duration: float):
        with self._lock:
            self._connection_acquisitions.append((time.time(), duration))

    def record_pool_wait(self, duration: float):
        with self._lock:
            self._connection_pool_waits.append((time.time(), duration))

    def record_query_execution(self, execution_time_ms: float):
        with self._lock:
            self._query_execution_times.append((time.time(), execution_time_ms))

    def record_error(self, error_type: str):
        with self._lock:
            if error_type not in self._error_counts:
                self._error_counts[error_type] = []
            self._error_counts[error_type].append((time.time(), error_type))

    def add_connection_metadata(self, conn_id: int, metadata: Dict[str, Any]):
        with self._lock:
            self._connection_metadata[conn_id] = metadata

    def remove_connection_metadata(self, conn_id: int):
        with self._lock:
            if conn_id in self._connection_metadata:
                del self._connection_metadata[conn_id]

    def get_connection_metadata(self, conn_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._connection_metadata.get(conn_id)

    def update_connection_last_used(self, conn_id: int):
        with self._lock:
            if conn_id in self._connection_metadata:
                self._connection_metadata[conn_id]["last_used"] = time.time()

    def get_pool_stats(self, engine_stats: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            stats = {
                **engine_stats,
                "avg_acquisition_time": 0.0,
                "max_acquisition_time": 0.0,
                "avg_pool_wait_time": 0.0,
                "total_acquisitions": len(self._connection_acquisitions),
                "total_pool_waits": len(self._connection_pool_waits),
                "old_connections": [],
                "status": engine_stats.get("status", "healthy"),
                "database_type": self.db_type,
                # Pool stats are returned verbatim by
                # GET /admin/database/pool-health; stamp UTC so the admin
                # surface matches the other UTC timestamps.
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

            # Acquisition time metrics
            if self._connection_acquisitions:
                acq_times = [
                    duration for _, duration in self._connection_acquisitions[-100:]
                ]
                stats["avg_acquisition_time"] = sum(acq_times) / len(acq_times)
                stats["max_acquisition_time"] = max(acq_times)

            # Pool wait metrics
            if self._connection_pool_waits:
                wait_times = [
                    duration for _, duration in self._connection_pool_waits[-100:]
                ]
                stats["avg_pool_wait_time"] = sum(wait_times) / len(wait_times)

            # Check for old connections
            current_time = time.time()
            for conn_id, metadata in self._connection_metadata.items():
                if "created_at" in metadata:
                    age_seconds = current_time - metadata["created_at"]
                    if (
                        self._max_connection_age_seconds > 0
                        and age_seconds > self._max_connection_age_seconds
                    ):
                        stats["old_connections"].append(
                            {
                                "connection_id": conn_id,
                                "age_seconds": age_seconds,
                                "thread_id": metadata.get("thread_id"),
                            }
                        )

            # Status determination
            util = engine_stats.get("utilization_percent", 0)
            if isinstance(util, (int, float)):
                if util >= 90:
                    stats["status"] = "critical"
                elif util >= 75:
                    stats["status"] = "warning"

            return stats

    def calculate_error_rate(self) -> float:
        """Calculate current error rate (errors per minute)."""
        with self._lock:
            window_start = time.time() - self._error_rate_window_seconds
            recent_errors = 0
            for error_list in self._error_counts.values():
                recent_errors += sum(1 for ts, _ in error_list if ts >= window_start)

            return (recent_errors / self._error_rate_window_seconds) * 60

    def start_pool_monitoring(self, get_stats_cb, reap_cb=None):
        """Start the background logging thread."""
        with self._lock:
            if (
                self._periodic_logging_thread
                and self._periodic_logging_thread.is_alive()
            ):
                return

            self._stop_logging = False
            self._stop_event.clear()
            self._periodic_logging_thread = threading.Thread(
                target=self._periodic_logging_loop,
                args=(get_stats_cb, reap_cb),
                name="DatabasePoolMonitor",
                daemon=True,
            )
            self._periodic_logging_thread.start()
            logger.info(
                f"Started pool monitoring thread (interval: {self._periodic_log_interval}s)"
            )

    def stop_pool_monitoring(self, timeout: float = 5.0):
        """Stop the background logging thread.

        Signals the loop via ``_stop_event`` and then joins the thread so
        ``stop`` is synchronous: when this returns the thread is no longer
        alive (or the join timed out). The join happens outside ``_lock``
        because the loop acquires the same lock in ``_cleanup_metrics`` /
        ``calculate_error_rate`` — joining while holding it could deadlock.
        Safe to call when monitoring was never started.
        """
        with self._lock:
            self._stop_logging = True
            self._stop_event.set()
            thread = self._periodic_logging_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
            with self._lock:
                if not thread.is_alive():
                    self._periodic_logging_thread = None

    def _format_log_context(self, **kwargs) -> str:
        """Internal helper for structured logging context."""
        pairs = [f"{k}={v}" for k, v in kwargs.items() if v is not None]
        return f"[{' '.join(pairs)}]" if pairs else ""

    def _periodic_logging_loop(self, get_stats_cb, reap_cb=None):
        """Main loop for the periodic logging thread."""
        while not self._stop_event.is_set():
            try:
                # 1. Proactively reap leaked connections if callback provided
                if reap_cb:
                    try:
                        reaped = reap_cb()
                        if reaped > 0:
                            logger.info(
                                f"Pool maintenance: reaped {reaped} leaked/idle connections"
                            )
                    except Exception as reap_err:
                        logger.error(f"Error during connection reaping: {reap_err}")

                # 2. Collect and log statistics
                stats = get_stats_cb()
                error_rate = self.calculate_error_rate()

                context = self._format_log_context(
                    active_connections=stats.get("active_connections"),
                    idle_connections=stats.get("idle_connections"),
                    total_connections=stats.get("total_connections"),
                    max_connections=stats.get("max_connections"),
                    utilization_percent=f"{stats.get('utilization_percent', 0):.1f}"
                    if isinstance(stats.get("utilization_percent"), (int, float))
                    else stats.get("utilization_percent"),
                    avg_acquisition_time_ms=f"{stats.get('avg_acquisition_time', 0) * 1000:.2f}",
                    error_rate_per_minute=f"{error_rate:.2f}",
                )

                logger.info(f"Pool monitoring statistics {context}")

                # Check for high utilization or error rate
                util = stats.get("utilization_percent", 0)
                if (
                    isinstance(util, (int, float))
                    and util > self._pool_saturation_threshold_percent
                ):
                    logger.warning(
                        f"High pool utilization detected {self._format_log_context(utilization_percent=f'{util:.1f}', threshold=self._pool_saturation_threshold_percent)}"
                    )
                    # Only record on transition (healthy → warning).
                    if not self._alert_state.get("high_utilization"):
                        self._alert_state["high_utilization"] = True
                        try:
                            from src.utils.system_alerts import record_system_alert

                            record_system_alert(
                                "high_utilization",
                                {
                                    "utilization_percent": round(util, 1),
                                    "threshold_percent": self._pool_saturation_threshold_percent,
                                    "active_connections": stats.get(
                                        "active_connections"
                                    ),
                                    "max_connections": stats.get("max_connections"),
                                },
                                source="db_pool",
                                severity="warning",
                                target_path="#alerts",
                            )
                        except Exception as alert_error:
                            # Alert delivery is a side channel; sampling continues.
                            logger.debug(
                                f"high utilization alert failed: {alert_error}"
                            )
                elif isinstance(util, (int, float)) and self._alert_state.get(
                    "high_utilization"
                ):
                    # Utilization dropped below threshold — record recovery.
                    self._alert_state["high_utilization"] = False
                    try:
                        from src.utils.system_alerts import record_system_alert

                        record_system_alert(
                            "utilization_normal",
                            {
                                "utilization_percent": round(util, 1),
                                "threshold_percent": self._pool_saturation_threshold_percent,
                            },
                            source="db_pool",
                            severity="info",
                            target_path="#alerts",
                        )
                    except Exception as alert_error:
                        logger.debug(
                            f"utilization recovery alert failed: {alert_error}"
                        )

                if error_rate > self._error_rate_threshold:
                    logger.warning(
                        f"High error rate detected {self._format_log_context(error_rate=f'{error_rate:.2f}', threshold=self._error_rate_threshold)}"
                    )
                    # Only record on transition (healthy → warning).
                    if not self._alert_state.get("high_error_rate"):
                        self._alert_state["high_error_rate"] = True
                        try:
                            from src.utils.system_alerts import record_system_alert

                            record_system_alert(
                                "high_error_rate",
                                {
                                    "error_rate_per_minute": round(error_rate, 2),
                                    "threshold": self._error_rate_threshold,
                                },
                                source="db_pool",
                                severity="warning",
                                target_path="#alerts",
                            )
                        except Exception as alert_error:
                            logger.debug(f"high error rate alert failed: {alert_error}")
                elif isinstance(error_rate, (int, float)) and self._alert_state.get(
                    "high_error_rate"
                ):
                    # Error rate dropped below threshold — record recovery.
                    self._alert_state["high_error_rate"] = False
                    try:
                        from src.utils.system_alerts import record_system_alert

                        record_system_alert(
                            "error_rate_normal",
                            {
                                "error_rate_per_minute": round(error_rate, 2),
                                "threshold": self._error_rate_threshold,
                            },
                            source="db_pool",
                            severity="info",
                            target_path="#alerts",
                        )
                    except Exception as alert_error:
                        logger.debug(f"error rate recovery alert failed: {alert_error}")

                # Old connections warning
                for old in stats.get("old_connections", []):
                    logger.warning(
                        f"Long-lived connection detected - ID: {old['connection_id']}, Age: {old['age_seconds']:.1f}s"
                    )

                self._cleanup_metrics()

            except Exception as e:
                logger.error(f"Error in pool monitoring loop: {e}")

            self._stop_event.wait(self._periodic_log_interval)

    def _cleanup_metrics(self):
        """Clean up old metrics to prevent memory growth."""
        with self._lock:
            now = time.time()
            window_start = now - self._error_rate_window_seconds

            # Trim error counts
            for error_type in list(self._error_counts.keys()):
                self._error_counts[error_type] = [
                    (ts, et)
                    for ts, et in self._error_counts[error_type]
                    if ts >= window_start
                ]
                if not self._error_counts[error_type]:
                    del self._error_counts[error_type]

            # Trim other metrics to last 1000
            if len(self._query_execution_times) > 1000:
                self._query_execution_times = self._query_execution_times[-1000:]
            if len(self._connection_acquisitions) > 1000:
                self._connection_acquisitions = self._connection_acquisitions[-1000:]
            if len(self._connection_pool_waits) > 1000:
                self._connection_pool_waits = self._connection_pool_waits[-1000:]

    def check_connection_age(self, conn_id: int) -> None:
        """Check if a connection has exceeded its maximum age."""
        with self._lock:
            metadata = self._connection_metadata.get(conn_id)
            if metadata and "created_at" in metadata:
                age = time.time() - metadata["created_at"]
                if (
                    self._max_connection_age_seconds > 0
                    and age > self._max_connection_age_seconds
                ):
                    logger.warning(
                        f"Connection {conn_id} has exceeded max age threshold ({age:.1f}s)"
                    )
