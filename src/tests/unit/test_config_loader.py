"""Tests for ``src.server.config_loader`` env-var coercion and overrides."""

import pytest

import utils.config as config
from src.server.config_loader import (
    ENV_OVERRIDE_TABLE,
    _apply_bool,
    _apply_env_overrides,
    _apply_float,
    _apply_int,
    _as_bool,
    _enforce_literal_guard,
    _note,
    drain_early_messages,
    env_override_paths,
)


@pytest.fixture
def fresh_config(tmp_path):
    """Point the global config at a fresh temp file with minimal defaults."""
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "data.db"),
                "postgres": {},
                "connection_pool": {},
            },
            "monitoring": {},
            "media": {},
            "valkey": {},
            "logging": {"level": "DEBUG"},
            "search": {
                "backend": "sqlite_fts5",
                "enabled": True,
                "result_limit": 100,
                "batch_size": 100,
                "write_time_indexing": True,
            },
        },
    )
    yield


class TestCoercionHelpers:
    def test_as_bool_true_values(self):
        for raw in ("true", "True", "TRUE", "1", "yes", "YES"):
            assert _as_bool(raw) is True

    def test_as_bool_false_values(self):
        for raw in ("false", "False", "0", "no", "off", "on", "", "garbage"):
            assert _as_bool(raw) is False

    def test_apply_int_sets_value(self):
        target = {}
        assert _apply_int(target, "port", "5432", "TEST_PORT") is True
        assert target["port"] == 5432

    def test_apply_int_skips_falsy(self):
        target = {"port": 5432}
        assert _apply_int(target, "port", "", "TEST_PORT") is False
        assert _apply_int(target, "port", None, "TEST_PORT") is False
        assert target["port"] == 5432

    def test_apply_int_rejects_unparseable(self):
        target = {}
        assert _apply_int(target, "port", "abc", "TEST_PORT") is False
        assert "port" not in target

    def test_apply_int_rejects_out_of_range(self):
        target = {}
        assert (
            _apply_int(target, "port", "70000", "TEST_PORT", max_value=65535) is False
        )
        assert _apply_int(target, "port", "0", "TEST_PORT", min_value=1) is False
        assert "port" not in target

    def test_apply_float_sets_and_rejects(self):
        target = {}
        assert _apply_float(target, "rate", "2.5", "TEST_RATE") is True
        assert target["rate"] == 2.5
        assert _apply_float(target, "rate", "abc", "TEST_RATE") is False
        assert target["rate"] == 2.5

    def test_apply_bool_sets(self):
        target = {}
        assert _apply_bool(target, "enabled", "true") is True
        assert target["enabled"] is True
        assert _apply_bool(target, "enabled", "false") is True
        assert target["enabled"] is False


class TestApplyEnvOverrides:
    def test_postgres_env_overrides(self, fresh_config, monkeypatch):
        monkeypatch.setenv("POSTGRES_HOST", "db.internal")
        monkeypatch.setenv("POSTGRES_PORT", "5433")
        monkeypatch.setenv("POSTGRES_USER", "pguser")
        monkeypatch.setenv("POSTGRES_SSLMODE", "require")

        _apply_env_overrides()

        pg = config.get("database")["postgres"]
        assert pg["host"] == "db.internal"
        assert pg["port"] == 5433
        assert pg["user"] == "pguser"
        assert pg["sslmode"] == "require"

    def test_database_url_takes_precedence(self, fresh_config, monkeypatch):
        monkeypatch.setenv(
            "DATABASE_URL", "postgresql://u:p@dbhost:5433/mydb?sslmode=require"
        )
        # These are ignored when DATABASE_URL is set.
        monkeypatch.setenv("POSTGRES_HOST", "should-not-win")

        _apply_env_overrides()

        db = config.get("database")
        assert db["type"] == "postgres"
        assert db["postgres"]["host"] == "dbhost"
        assert db["postgres"]["port"] == 5433
        assert db["postgres"]["dbname"] == "mydb"
        assert db["postgres"]["sslmode"] == "require"

    def test_pool_and_monitoring_overrides(self, fresh_config, monkeypatch):
        monkeypatch.setenv("DB_POOL_MAX_CONNECTIONS", "42")
        monkeypatch.setenv("DB_POOL_ENABLE_VALIDATION", "true")
        monkeypatch.setenv("MONITORING_ENABLED", "false")
        monkeypatch.setenv("MONITORING_ALERT_CPU_THRESHOLD", "92.5")
        monkeypatch.setenv("SCANNER_ENABLED", "1")

        _apply_env_overrides()

        pool = config.get("database")["connection_pool"]
        assert pool["max_connections"] == 42
        assert pool["enable_validation"] is True
        assert config.get("monitoring")["enabled"] is False
        assert config.get("monitoring")["alert_thresholds"]["cpu_percent"] == 92.5
        assert config.get("media")["scanner_enabled"] is True

    def test_invalid_values_keep_defaults(self, fresh_config, monkeypatch):
        monkeypatch.setenv("POSTGRES_PORT", "70000")  # out of range
        monkeypatch.setenv("DB_POOL_MIN_CONNECTIONS", "-5")  # below min
        monkeypatch.setenv("MONITORING_ALERT_CPU_THRESHOLD", "not-a-float")

        _apply_env_overrides()

        assert "port" not in config.get("database")["postgres"]
        assert "min_connections" not in config.get("database")["connection_pool"]
        assert "cpu_percent" not in config.get("monitoring")["alert_thresholds"]

    def test_valkey_enabled_applies_empty_string_as_false(
        self, fresh_config, monkeypatch
    ):
        monkeypatch.setenv("VALKEY_ENABLED", "")
        monkeypatch.setenv("VALKEY_PORT", "6380")

        _apply_env_overrides()

        valkey = config.get("valkey")
        assert valkey["enabled"] is False
        assert valkey["port"] == 6380


class TestEarlyLogQueue:
    """Config loading runs before ``setup_logging``.

    ``utils.logger`` raises "Logger not configured" until ``logger.setup()``
    runs, so a message logged from the config loader used to abort startup: the
    literal-secret guard warning was enough to crash the server at boot. Lines
    are queued and replayed once logging is live.
    """

    def test_invalid_env_override_is_queued(self, fresh_config, monkeypatch):
        drain_early_messages()
        monkeypatch.setenv("POSTGRES_PORT", "not-an-int")

        _apply_env_overrides()

        messages = drain_early_messages()
        assert any("Invalid POSTGRES_PORT value" in text for _, text in messages)
        assert all(level == "warning" for level, _ in messages)

    def test_draining_empties_the_queue(self):
        drain_early_messages()
        _note("info", "queued before logging")

        assert drain_early_messages() == [("info", "queued before logging")]
        assert drain_early_messages() == []

    def test_literal_guard_reports_through_the_queue(self, fresh_config):
        drain_early_messages()
        config.set("rate_limiting", {"bypass_secret": "a-literal-secret"})

        _enforce_literal_guard()

        messages = [text for _, text in drain_early_messages()]
        assert any("Literal secret values found" in text for text in messages)


class TestTableEnvOverrides:
    def test_valkey_overrides(self, fresh_config, monkeypatch):
        monkeypatch.setenv("VALKEY_HOST", "cache.internal")
        monkeypatch.setenv("VALKEY_PORT", "6380")
        monkeypatch.setenv("VALKEY_DB", "3")
        monkeypatch.setenv("VALKEY_CONNECTION_POOL", "7")

        _apply_env_overrides()

        valkey = config.get("valkey")
        assert valkey["host"] == "cache.internal"
        assert valkey["port"] == 6380
        assert valkey["db"] == 3
        assert valkey["connection_pool"]["max_connections"] == 7

    def test_log_level_is_uppercased(self, fresh_config, monkeypatch):
        monkeypatch.setenv("LOG_LEVEL", "debug")

        _apply_env_overrides()

        assert config.get("logging")["level"] == "DEBUG"

    @pytest.mark.parametrize("raw", ["0", "65536", "not-a-port"])
    def test_scanner_port_out_of_range_is_ignored(self, fresh_config, monkeypatch, raw):
        monkeypatch.setenv("SCANNER_PORT", raw)

        _apply_env_overrides()

        assert "scanner_port" not in config.get("media")

    def test_scanner_port_in_range_applies(self, fresh_config, monkeypatch):
        monkeypatch.setenv("SCANNER_PORT", "3311")

        _apply_env_overrides()

        assert config.get("media")["scanner_port"] == 3311

    def test_monitoring_threshold_rules_apply(self, fresh_config, monkeypatch):
        monkeypatch.setenv("MONITORING_ALERT_QUERY_TIME_MS", "1234")
        monkeypatch.setenv("MONITORING_ALERT_MEMORY_THRESHOLD", "91.5")
        monkeypatch.setenv("MONITORING_ALERT_ACTIVE_CONNECTIONS", "99")

        _apply_env_overrides()

        thresholds = config.get("monitoring")["alert_thresholds"]
        assert thresholds["query_time_ms"] == 1234
        assert thresholds["memory_percent"] == 91.5
        assert thresholds["active_connections"] == 99


class TestDatabaseUrlOverrides:
    def test_sqlite_url_sets_type_and_path(self, fresh_config, monkeypatch):
        monkeypatch.setenv("DATABASE_URL", "sqlite:///relative.db")

        _apply_env_overrides()

        db = config.get("database")
        assert db["type"] == "sqlite"
        assert db["path"] == "relative.db"

    def test_postgres_url_fills_missing_parts_with_defaults(
        self, fresh_config, monkeypatch
    ):
        monkeypatch.setenv("DATABASE_URL", "postgresql://dbhost")

        _apply_env_overrides()

        assert config.get("database")["postgres"] == {
            "host": "dbhost",
            "port": 5432,
            "user": "postgres",
            "password": "",
            "dbname": "plexichat",
            "sslmode": "prefer",
        }

    def test_postgres_url_with_every_part_and_sslmode_query(
        self, fresh_config, monkeypatch
    ):
        monkeypatch.setenv("DATABASE_URL", "postgres://u:p@h:5999/mydb?sslmode=disable")

        _apply_env_overrides()

        assert config.get("database")["postgres"] == {
            "host": "h",
            "port": 5999,
            "user": "u",
            "password": "p",
            "dbname": "mydb",
            "sslmode": "disable",
        }

    def test_individual_postgres_credentials_apply(self, fresh_config, monkeypatch):
        monkeypatch.setenv("POSTGRES_PASSWORD", "pw")
        monkeypatch.setenv("POSTGRES_DBNAME", "db2")

        _apply_env_overrides()

        postgres = config.get("database")["postgres"]
        assert postgres["password"] == "pw"
        assert postgres["dbname"] == "db2"


class TestPoolValidationQuery:
    @pytest.mark.parametrize("raw", ["SELECT 1", "SELECT 1;", " select version(); "])
    def test_allowlisted_query_is_kept(self, fresh_config, monkeypatch, raw):
        monkeypatch.setenv("DB_POOL_VALIDATION_QUERY", raw)

        _apply_env_overrides()

        pool = config.get("database")["connection_pool"]
        assert pool["validation_query"] == raw

    def test_unsafe_query_falls_back_and_warns(self, fresh_config, monkeypatch):
        drain_early_messages()
        monkeypatch.setenv("DB_POOL_VALIDATION_QUERY", "DROP TABLE users")

        _apply_env_overrides()

        pool = config.get("database")["connection_pool"]
        assert pool["validation_query"] == "SELECT 1"
        messages = [text for _, text in drain_early_messages()]
        assert any(
            "Blocked potentially unsafe DB_POOL_VALIDATION_QUERY" in text
            for text in messages
        )


class TestSearchEnvOverrides:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("sqlite", "sqlite_fts5"),
            ("ES", "elasticsearch"),
            ("Meilisearch", "meilisearch"),
            ("postgres", "postgres"),
        ],
    )
    def test_backend_aliases(self, fresh_config, monkeypatch, raw, expected):
        monkeypatch.setenv("SEARCH_BACKEND", raw)

        _apply_env_overrides()

        assert config.get("search")["backend"] == expected

    def test_invalid_backend_warns_without_crashing(self, fresh_config, monkeypatch):
        # Regression: this used utils.logger directly, which raises before
        # setup_logging and aborted startup on a typo'd SEARCH_BACKEND.
        drain_early_messages()
        monkeypatch.setenv("SEARCH_BACKEND", "bogus")

        _apply_env_overrides()

        assert config.get("search")["backend"] == "sqlite_fts5"
        messages = [text for _, text in drain_early_messages()]
        assert any("Invalid SEARCH_BACKEND value: bogus" in text for text in messages)

    @pytest.mark.parametrize("raw", ["0", "1001", "not-an-int"])
    def test_result_limit_out_of_bounds_is_ignored(
        self, fresh_config, monkeypatch, raw
    ):
        monkeypatch.setenv("SEARCH_RESULT_LIMIT", raw)

        _apply_env_overrides()

        assert config.get("search")["result_limit"] == 100

    def test_limits_apply_in_range(self, fresh_config, monkeypatch):
        monkeypatch.setenv("SEARCH_RESULT_LIMIT", "250")
        monkeypatch.setenv("SEARCH_BATCH_SIZE", "50")

        _apply_env_overrides()

        search = config.get("search")
        assert search["result_limit"] == 250
        assert search["batch_size"] == 50

    def test_enabled_flags_accept_falsey_values(self, fresh_config, monkeypatch):
        monkeypatch.setenv("SEARCH_ENABLED", "0")
        monkeypatch.setenv("SEARCH_WRITE_TIME_INDEXING", "no")

        _apply_env_overrides()

        search = config.get("search")
        assert search["enabled"] is False
        assert search["write_time_indexing"] is False

    def test_meilisearch_aliases_and_api_key(self, fresh_config, monkeypatch):
        monkeypatch.setenv("MEILISEARCH_HOST", "http://meili:7700")
        monkeypatch.setenv("MEILISEARCH_API_KEY", "key")

        _apply_env_overrides()

        assert config.get("search")["meilisearch"] == {
            "host": "http://meili:7700",
            "api_key": "key",
        }

    def test_search_specific_meilisearch_env_wins(self, fresh_config, monkeypatch):
        monkeypatch.setenv("MEILISEARCH_HOST", "http://old:7700")
        monkeypatch.setenv("SEARCH_MEILISEARCH_HOST", "http://new:7700")

        _apply_env_overrides()

        assert config.get("search")["meilisearch"]["host"] == "http://new:7700"

    def test_empty_api_key_is_treated_as_unset(self, fresh_config, monkeypatch):
        monkeypatch.setenv("SEARCH_MEILISEARCH_HOST", "http://meili:7700")
        monkeypatch.setenv("SEARCH_MEILISEARCH_API_KEY", "")

        _apply_env_overrides()

        assert config.get("search")["meilisearch"] == {"host": "http://meili:7700"}

    def test_elasticsearch_hosts_are_split_and_trimmed(self, fresh_config, monkeypatch):
        monkeypatch.setenv("ELASTICSEARCH_HOSTS", "http://a:9200, http://b:9200,,")

        _apply_env_overrides()

        assert config.get("search")["elasticsearch"]["hosts"] == [
            "http://a:9200",
            "http://b:9200",
        ]


class TestEnvOverridePaths:
    def test_paths_are_sorted_unique_and_cover_the_table(self):
        paths = env_override_paths()

        assert paths == sorted(set(paths))
        assert {rule.dotted for rule in ENV_OVERRIDE_TABLE} <= set(paths)
        for expected in (
            "database.postgres.host",
            "database.connection_pool.validation_query",
            "search.backend",
            "search.elasticsearch.hosts",
        ):
            assert expected in paths
