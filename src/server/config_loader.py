"""Configuration loader with environment variable overrides.

Reads the YAML/JSON config file, deep-merges it with programmatic defaults,
and applies environment-variable overrides for database, monitoring, media,
Valkey, and search settings.
"""

import os
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

import utils.config as config

from src.runtime_paths import (
    config_base_dir,
    config_file_candidates,
    harden_loaded_config,
)


# ``setup_config`` runs before ``setup_logging`` (the log directory and level
# come from the config it loads), so anything it reports -- an ignored env
# override, a literal secret, an unreadable node overlay -- cannot go through
# ``utils.logger`` yet: that raises "Logger not configured" until
# ``logger.setup()`` runs, which turned a startup warning into a crash at
# boot. Queue the lines here and let the caller flush them once logging is
# live, exactly like the CLI's own ``early_logs`` buffer.
_early_messages: List[Tuple[str, str]] = []


def _note(level: str, message: str) -> None:
    """Queue a log line emitted before the logger has been configured."""
    _early_messages.append((level, message))


def drain_early_messages() -> List[Tuple[str, str]]:
    """Return and clear the lines queued before logging was configured."""
    messages = list(_early_messages)
    _early_messages.clear()
    return messages


def _as_bool(raw: str) -> bool:
    """Coerce an environment variable string to a boolean.

    Args:
        raw: The raw string value. Truthy values are ``"true"``, ``"1"``,
            and ``"yes"`` (case-insensitive).

    Returns:
        ``True`` if the string matches a truthy value, ``False`` otherwise.
    """
    return raw.lower() in ("true", "1", "yes")


def _apply_int(
    target: dict,
    key: str,
    raw: Optional[str],
    env_name: str,
    *,
    min_value: Optional[int] = None,
    max_value: Optional[int] = None,
) -> bool:
    """Assign an integer value from an environment variable into a target dict.

    Args:
        target: The dictionary to update.
        key: The key to set in *target*.
        raw: The raw string from ``os.getenv()``. If ``None`` or empty, the
            call is a no-op.
        env_name: The environment variable name, used for log messages.
        min_value: Optional lower bound (inclusive). Values below this are
            rejected.
        max_value: Optional upper bound (inclusive). Values above this are
            rejected.

    Returns:
        ``True`` if a value was assigned, ``False`` otherwise.
    """
    if not raw:
        return False
    try:
        value = int(raw)
    except ValueError:
        _note("warning", f"Invalid {env_name} value: {raw}")
        return False
    if min_value is not None and value < min_value:
        _note("warning", f"Invalid {env_name} value: {raw} (must be >= {min_value})")
        return False
    if max_value is not None and value > max_value:
        _note("warning", f"Invalid {env_name} value: {raw} (must be <= {max_value})")
        return False
    target[key] = value
    return True


def _apply_float(target: dict, key: str, raw: Optional[str], env_name: str) -> bool:
    """Assign a float value from an environment variable into a target dict.

    Args:
        target: The dictionary to update.
        key: The key to set in *target*.
        raw: The raw string from ``os.getenv()``. If ``None`` or empty, the
            call is a no-op.
        env_name: The environment variable name, used for log messages.

    Returns:
        ``True`` if a value was assigned, ``False`` otherwise.
    """
    if not raw:
        return False
    try:
        target[key] = float(raw)
    except ValueError:
        _note("warning", f"Invalid {env_name} value: {raw}")
        return False
    return True


def _apply_bool(target: dict, key: str, raw: Optional[str]) -> bool:
    """Assign a boolean value from an environment variable into a target dict.

    Args:
        target: The dictionary to update.
        key: The key to set in *target*.
        raw: The raw string from ``os.getenv()``. If ``None`` or empty, the
            call is a no-op.

    Returns:
        ``True`` if a value was assigned, ``False`` otherwise.
    """
    if not raw:
        return False
    target[key] = _as_bool(raw)
    return True


def _apply_env_overrides() -> None:
    """Apply environment-variable overrides to the in-memory configuration.

    Reads ``DATABASE_URL``, ``POSTGRES_*``, ``DB_POOL_*``, ``MONITORING_*``,
    ``LOG_LEVEL``, ``SCANNER_*``, ``VALKEY_*``, and ``SEARCH_*`` environment
    variables and patches the corresponding config sections. Scalar mappings are
    driven by :data:`ENV_OVERRIDE_TABLE`; the blocks with special validation
    (DATABASE_URL, the DB pool validation query, and the search backend enum /
    aliases) stay explicit.
    """
    _apply_database_env_overrides()
    _apply_table_env_overrides()
    _apply_search_env_overrides()


@dataclass(frozen=True)
class EnvRule:
    """Declarative mapping from an env var to a (possibly nested) config path."""

    env: str
    path: tuple[str, ...]
    kind: str
    min_value: Optional[int] = None
    max_value: Optional[int] = None

    @property
    def dotted(self) -> str:
        return ".".join(self.path)


# Sections written back unconditionally (historical behaviour: a no-op write when
# no env var is set). Database is handled by its own explicit function.
_ALWAYS_WRITE_SECTIONS = frozenset({"monitoring", "media"})

# Scalar env overrides. Order is irrelevant; rules are grouped by section.
ENV_OVERRIDE_TABLE: tuple[EnvRule, ...] = (
    # Monitoring
    EnvRule("MONITORING_ENABLED", ("monitoring", "enabled"), "bool"),
    EnvRule("MONITORING_LOG_INTERVAL", ("monitoring", "log_interval"), "int"),
    EnvRule("MONITORING_METRICS_ENABLED", ("monitoring", "metrics_enabled"), "bool"),
    EnvRule(
        "MONITORING_ALERT_CPU_THRESHOLD",
        ("monitoring", "alert_thresholds", "cpu_percent"),
        "float",
    ),
    EnvRule(
        "MONITORING_ALERT_MEMORY_THRESHOLD",
        ("monitoring", "alert_thresholds", "memory_percent"),
        "float",
    ),
    EnvRule(
        "MONITORING_ALERT_DB_POOL_THRESHOLD",
        ("monitoring", "alert_thresholds", "db_pool_saturation_percent"),
        "float",
    ),
    EnvRule(
        "MONITORING_ALERT_QUERY_TIME_MS",
        ("monitoring", "alert_thresholds", "query_time_ms"),
        "int",
    ),
    EnvRule(
        "MONITORING_ALERT_DB_ERRORS_PER_MINUTE",
        ("monitoring", "alert_thresholds", "db_errors_per_minute"),
        "int",
    ),
    EnvRule(
        "MONITORING_ALERT_API_RESPONSE_TIME_MS",
        ("monitoring", "alert_thresholds", "api_response_time_ms"),
        "int",
    ),
    EnvRule(
        "MONITORING_ALERT_ERROR_RATE_PERCENT",
        ("monitoring", "alert_thresholds", "error_rate_percent"),
        "float",
    ),
    EnvRule(
        "MONITORING_ALERT_ACTIVE_CONNECTIONS",
        ("monitoring", "alert_thresholds", "active_connections"),
        "int",
    ),
    # Logging
    EnvRule("LOG_LEVEL", ("logging", "level"), "upper"),
    # Media / scanning
    EnvRule("SCANNER_ENABLED", ("media", "scanner_enabled"), "bool"),
    EnvRule("SCANNER_HOST", ("media", "scanner_host"), "str"),
    EnvRule("SCANNER_PORT", ("media", "scanner_port"), "int", 1, 65535),
    # Valkey
    EnvRule("VALKEY_ENABLED", ("valkey", "enabled"), "bool_notnone"),
    EnvRule("VALKEY_HOST", ("valkey", "host"), "str"),
    EnvRule("VALKEY_PORT", ("valkey", "port"), "int", 1, 65535),
    EnvRule("VALKEY_DB", ("valkey", "db"), "int"),
    EnvRule(
        "VALKEY_CONNECTION_POOL",
        ("valkey", "connection_pool", "max_connections"),
        "int",
    ),
)

# Paths that only the explicit (non-table) override blocks may introduce.
_EXTRA_ENV_PATHS = (
    "database.type",
    "database.path",
    "database.postgres.host",
    "database.postgres.port",
    "database.postgres.user",
    "database.postgres.password",
    "database.postgres.dbname",
    "database.postgres.sslmode",
    "database.connection_pool.min_connections",
    "database.connection_pool.max_connections",
    "database.connection_pool.connect_timeout",
    "database.connection_pool.max_idle_time",
    "database.connection_pool.validation_interval",
    "database.connection_pool.enable_validation",
    "database.connection_pool.validation_query",
    "search.backend",
    "search.enabled",
    "search.result_limit",
    "search.batch_size",
    "search.write_time_indexing",
    "search.meilisearch.host",
    "search.meilisearch.api_key",
    "search.elasticsearch.hosts",
)


def _apply_database_env_overrides() -> None:
    """Database connection + pool overrides (DATABASE_URL / POSTGRES_* / DB_POOL_*)."""
    db_config = config.get("database", {}) or {}

    database_url = os.getenv("DATABASE_URL")
    if database_url:
        if database_url.startswith("postgres://") or database_url.startswith(
            "postgresql://"
        ):
            parsed = urllib.parse.urlparse(database_url)
            db_config["type"] = "postgres"
            db_config["postgres"] = {
                "host": parsed.hostname or "localhost",
                "port": parsed.port or 5432,
                "user": parsed.username or "postgres",
                "password": parsed.password or "",
                "dbname": parsed.path.lstrip("/") if parsed.path else "plexichat",
                "sslmode": "prefer",
            }
            if parsed.query:
                params = urllib.parse.parse_qs(parsed.query)
                if "sslmode" in params:
                    db_config["postgres"]["sslmode"] = params["sslmode"][0]
        elif database_url.startswith("sqlite:///"):
            db_config["type"] = "sqlite"
            db_config["path"] = database_url[10:]
    else:
        if not db_config.get("postgres"):
            db_config["postgres"] = {}

        postgres_config = db_config["postgres"]

        postgres_host = os.getenv("POSTGRES_HOST")
        if postgres_host:
            postgres_config["host"] = postgres_host

        _apply_int(
            postgres_config,
            "port",
            os.getenv("POSTGRES_PORT"),
            "POSTGRES_PORT",
            min_value=1,
            max_value=65535,
        )

        postgres_user = os.getenv("POSTGRES_USER")
        if postgres_user:
            postgres_config["user"] = postgres_user

        postgres_password = os.getenv("POSTGRES_PASSWORD")
        if postgres_password:
            postgres_config["password"] = postgres_password

        postgres_dbname = os.getenv("POSTGRES_DBNAME")
        if postgres_dbname:
            postgres_config["dbname"] = postgres_dbname

        postgres_sslmode = os.getenv("POSTGRES_SSLMODE")
        if postgres_sslmode:
            postgres_config["sslmode"] = postgres_sslmode

    if "connection_pool" not in db_config:
        db_config["connection_pool"] = {}

    pool_config = db_config["connection_pool"]

    _apply_int(
        pool_config,
        "min_connections",
        os.getenv("DB_POOL_MIN_CONNECTIONS"),
        "DB_POOL_MIN_CONNECTIONS",
        min_value=0,
    )
    _apply_int(
        pool_config,
        "max_connections",
        os.getenv("DB_POOL_MAX_CONNECTIONS"),
        "DB_POOL_MAX_CONNECTIONS",
        min_value=0,
    )
    _apply_int(
        pool_config,
        "connect_timeout",
        os.getenv("DB_POOL_CONNECT_TIMEOUT"),
        "DB_POOL_CONNECT_TIMEOUT",
        min_value=0,
    )
    _apply_int(
        pool_config,
        "max_idle_time",
        os.getenv("DB_POOL_MAX_IDLE_TIME"),
        "DB_POOL_MAX_IDLE_TIME",
    )
    _apply_int(
        pool_config,
        "validation_interval",
        os.getenv("DB_POOL_VALIDATION_INTERVAL"),
        "DB_POOL_VALIDATION_INTERVAL",
    )
    _apply_bool(
        pool_config,
        "enable_validation",
        os.getenv("DB_POOL_ENABLE_VALIDATION"),
    )

    db_pool_validation_query = os.getenv("DB_POOL_VALIDATION_QUERY")
    if db_pool_validation_query:
        allowed_queries = ["SELECT 1", "SELECT 1;", "SELECT version();"]
        if db_pool_validation_query.strip().upper() in [
            q.upper() for q in allowed_queries
        ]:
            pool_config["validation_query"] = db_pool_validation_query
        else:
            _note(
                "warning",
                f"Blocked potentially unsafe DB_POOL_VALIDATION_QUERY: {db_pool_validation_query}",
            )
            pool_config["validation_query"] = "SELECT 1"

    config.set("database", db_config)


def _apply_search_env_overrides() -> None:
    """Search overrides (backend enum with aliases, limits, meili/es endpoints)."""
    search_config = config.get("search", {}) or {}
    search_changed = False
    backend_env = os.getenv("SEARCH_BACKEND")
    if backend_env:
        be = backend_env.strip().lower()
        if be in (
            "sqlite_fts5",
            "sqlite",
            "postgres",
            "meilisearch",
            "elasticsearch",
            "es",
        ):
            if be == "sqlite":
                be = "sqlite_fts5"
            if be == "es":
                be = "elasticsearch"
            search_config["backend"] = be
            search_changed = True
        else:
            # Queued, not logged: this runs before ``setup_logging`` and
            # ``utils.logger`` raises until it is configured (see _note).
            _note("warning", f"Invalid SEARCH_BACKEND value: {backend_env}")
    enabled = os.getenv("SEARCH_ENABLED")
    if enabled is not None:
        search_config["enabled"] = _as_bool(enabled)
        search_changed = True
    search_changed |= _apply_int(
        search_config,
        "result_limit",
        os.getenv("SEARCH_RESULT_LIMIT"),
        "SEARCH_RESULT_LIMIT",
        min_value=1,
        max_value=1000,
    )
    search_changed |= _apply_int(
        search_config,
        "batch_size",
        os.getenv("SEARCH_BATCH_SIZE"),
        "SEARCH_BATCH_SIZE",
        min_value=1,
        max_value=1000,
    )
    wti_raw = os.getenv("SEARCH_WRITE_TIME_INDEXING")
    if wti_raw is not None:
        search_config["write_time_indexing"] = _as_bool(wti_raw)
        search_changed = True
    meili_host = os.getenv("SEARCH_MEILISEARCH_HOST") or os.getenv("MEILISEARCH_HOST")
    meili_key = os.getenv("SEARCH_MEILISEARCH_API_KEY") or os.getenv(
        "MEILISEARCH_API_KEY"
    )
    if meili_host or meili_key is not None:
        ms = search_config.setdefault("meilisearch", {})
        if meili_host:
            ms["host"] = meili_host
            search_changed = True
        if meili_key is not None:
            ms["api_key"] = meili_key or None
            search_changed = True
    es_hosts = os.getenv("SEARCH_ELASTICSEARCH_HOSTS") or os.getenv(
        "ELASTICSEARCH_HOSTS"
    )
    if es_hosts:
        es = search_config.setdefault("elasticsearch", {})
        hosts = [h.strip() for h in es_hosts.split(",") if h.strip()]
        if hosts:
            es["hosts"] = hosts
            search_changed = True
    if search_changed:
        config.set("search", search_config)


def _apply_table_env_overrides() -> None:
    """Apply the scalar env overrides declared in :data:`ENV_OVERRIDE_TABLE`.

    Rules are grouped by their top-level config section; a section is written
    back once (via ``config.set``) if any of its rules applied. ``monitoring``
    and ``media`` are always written to preserve the historical behaviour (a
    no-op write when nothing is set).
    """
    section_cfg: dict[str, dict] = {}
    changed: set[str] = set()

    def cfg_for(section: str) -> dict:
        if section not in section_cfg:
            section_cfg[section] = config.get(section, {}) or {}
        return section_cfg[section]

    for rule in ENV_OVERRIDE_TABLE:
        section = rule.path[0]
        target = cfg_for(section)
        if _apply_rule(target, rule, os.getenv(rule.env)):
            changed.add(section)

    # Preserve the historical unconditional writes for these sections.
    changed.update(_ALWAYS_WRITE_SECTIONS)

    for section in changed:
        config.set(section, section_cfg.get(section, config.get(section, {})))


def _apply_rule(target: dict, rule: "EnvRule", raw: Optional[str]) -> bool:
    """Apply a single :class:`EnvRule` into *target*; return True if it set a value."""
    parent = target
    for key in rule.path[1:-1]:
        nxt = parent.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            parent[key] = nxt
        parent = nxt
    key = rule.path[-1]
    kind = rule.kind
    if kind == "int":
        return _apply_int(
            parent,
            key,
            raw,
            rule.env,
            min_value=rule.min_value,
            max_value=rule.max_value,
        )
    if kind == "float":
        return _apply_float(parent, key, raw, rule.env)
    if kind == "bool":
        return _apply_bool(parent, key, raw)
    if kind == "bool_notnone":
        if raw is None:
            return False
        parent[key] = _as_bool(raw)
        return True
    if kind == "str":
        if not raw:
            return False
        parent[key] = raw
        return True
    if kind == "upper":
        if not raw:
            return False
        parent[key] = raw.upper()
        return True
    return False


def env_override_paths() -> list[str]:
    """Dotted config paths that environment overrides may introduce.

    Used by config validation so an env-injected key (which the programmatic
    defaults do not declare) is not misreported as an unknown/typo key.
    """
    paths = {rule.dotted for rule in ENV_OVERRIDE_TABLE}
    paths.update(_EXTRA_ENV_PATHS)
    return sorted(paths)


def setup_config(
    project_root: str,
    default_config: dict,
    config_path_arg: Optional[str] = None,
) -> str:
    """Initialize configuration from file and environment.

    Searches for an existing ``config.yaml`` in the user config directory
    first, then the read-only system directory (``/etc/plexichat``), then the
    project directory as a development fallback. ``--config`` and
    ``PLEXICHAT_CONFIG`` always win. Directory-producing values are resolved
    and source-tree-guarded after loading and env overrides.

    Args:
        project_root: Absolute path to the project root directory.
        default_config: The default configuration dictionary (typically
            produced by ``config_defaults.get_default_config``).
        config_path_arg: Optional explicit path to a config file. When
            provided, this path takes precedence over the search order.

    Returns:
        The resolved path to the config file that was loaded.
    """
    user_config = config_base_dir() / "config.yaml"
    explicit = config_path_arg or os.environ.get("PLEXICHAT_CONFIG")
    if explicit:
        config_path = str(Path(explicit).expanduser())
    else:
        config_path = None
        for candidate in config_file_candidates(user_config, project_root):
            if os.path.isfile(candidate):
                config_path = str(candidate)
                break
        if config_path is None:
            config_path = str(user_config)

    config.setup(config_path=config_path, default_config=default_config)

    _apply_node_overlay(config_path)
    _apply_valkey_snapshot()
    _apply_env_overrides()
    harden_loaded_config(config)
    _enforce_literal_guard()
    _validate_fleet_config()

    return config_path


def _validate_fleet_config() -> None:
    """Warn on multi-worker misconfigurations that silently degrade safety.

    * ``BACKEND_REPLICAS > 1`` without Valkey: cross-worker events, shared
      sessions, rate limiting and Snowflake leases are process-local, so real
      time diverges and rate limits become per-worker.
    * A non-positive / unparseable ``BACKEND_REPLICAS``.
    """
    raw = os.environ.get("BACKEND_REPLICAS")
    if raw is None:
        return
    try:
        replicas = int(raw)
    except (TypeError, ValueError):
        _note("warning", f"Ignoring invalid BACKEND_REPLICAS={raw!r} (must be an int)")
        return
    if replicas <= 0:
        _note("warning", f"BACKEND_REPLICAS={replicas} is not positive; using 1")
        return
    if replicas > 1:
        try:
            from src.core.database import valkey_available

            available = bool(valkey_available())
        except Exception:
            available = False
        if not available:
            _note(
                "warning",
                f"BACKEND_REPLICAS={replicas} but Valkey is unavailable: "
                "cross-worker events, shared sessions, rate limiting and "
                "Snowflake leases will be process-local (real-time divergence, "
                "per-worker rate limits). Enable Valkey before scaling.",
            )


def _apply_valkey_snapshot() -> None:
    """Overlay the authoritative Valkey config snapshot, when enabled.

    Disabled by default (``application.config_source`` / ``PLEXICHAT_CONFIG_SOURCE``
    must be ``"valkey"``). Best effort: if Valkey is not reachable yet (config
    loads before the broker is wired) the file/node config stands. A snapshot
    whose sha or signature does not verify is ignored (fail closed).
    """
    source = (os.environ.get("PLEXICHAT_CONFIG_SOURCE") or "").strip().lower()
    if source != "valkey":
        return
    try:
        from src.core.database import get_valkey_client, valkey_available

        if not valkey_available():
            return
        client = get_valkey_client()
        if client is None:
            return
        from utils.config.snapshot import fetch_snapshot

        sign_key = os.environ.get("PLEXICHAT_CONFIG_SNAPSHOT_SIGN_KEY") or None
        snapshot = fetch_snapshot(client, sign_key=sign_key)
        if snapshot is not None:
            config.merge_overlay(snapshot.doc)
            _note(
                "info",
                f"Applied authoritative config snapshot v{snapshot.version} "
                f"(sha={snapshot.sha[:12]})",
            )
    except Exception as exc:  # pragma: no cover - defensive
        _note("warning", f"Config snapshot load skipped: {exc}")


def _enforce_literal_guard() -> None:
    """Fail closed (production) / warn (dev) on literal secrets in the config."""
    try:
        from src.config_schema import is_production
        from utils.secretrefs import enforce_literal_guard
        from utils.secretrefs.base import SecretResolutionError
    except Exception as exc:  # pragma: no cover - defensive
        _note("warning", f"Literal-secret guard unavailable: {exc}")
        return
    document = config.get_all()

    class _QueuedWarning:
        """Route the guard's own warnings into the pre-logging queue."""

        def warning(self, message: str, *args: object, **kwargs: object) -> None:
            _note("warning", message % args if args else message)

    try:
        enforce_literal_guard(
            document, production=is_production(document), logger=_QueuedWarning()
        )
    except SecretResolutionError:
        # Production misconfiguration must abort startup.
        raise
    except Exception as exc:  # pragma: no cover - defensive
        _note("warning", f"Literal-secret guard skipped: {exc}")


def _apply_node_overlay(config_path: str) -> None:
    """Merge a per-node overlay over the base config (not persisted).

    Overlay resolution order: ``PLEXICHAT_CONFIG_OVERLAY`` (explicit path), then
    ``<config_dir>/node.yaml``. A missing overlay is a no-op. Overlays let a fleet
    share one base config and override only host-specific keys (snowflake ids,
    advertised URL, ...).
    """
    overlay_path: Optional[str] = os.environ.get("PLEXICHAT_CONFIG_OVERLAY")
    if not overlay_path:
        candidate = config_base_dir() / "node.yaml"
        overlay_path = str(candidate) if candidate.is_file() else None
    if not overlay_path:
        return
    overlay_path = str(Path(overlay_path).expanduser())
    if not os.path.isfile(overlay_path):
        return
    try:
        with open(overlay_path, "rb") as handle:
            overlay = config.safe_load_bounded(handle)
    except Exception as exc:
        _note("warning", f"Ignoring unreadable config overlay {overlay_path}: {exc}")
        return
    if isinstance(overlay, dict) and overlay:
        config.merge_overlay(overlay)
        _note("info", f"Applied config overlay: {overlay_path}")
