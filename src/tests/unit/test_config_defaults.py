"""Regression tests for branding-sensitive configuration defaults."""

import json
import os
from pathlib import Path


def test_default_config_version_matches_the_running_server():
    """A generated config must advertise the version the server actually runs.

    Regression: build 132 bumped ``VERSION`` in src/server/lifecycle.py in a
    commit that did not touch this module's own version literal, so the two
    drifted and every generated config claimed 1.0.0a131 while the running
    process (and /api/v1/version) reported 1.0.0a132.
    """
    from src.config_defaults import get_default_config
    from src.server.lifecycle import VERSION

    config = get_default_config()

    assert config["application"]["version"] == VERSION
    assert config["versioning"]["min_supported_version"] == VERSION
    # Callers that pin a version (deployment tooling, tests) still win.
    assert get_default_config(version="1.0.0a1")["application"]["version"] == "1.0.0a1"


def test_default_config_uses_expected_branding_and_paths():
    """Default config should keep case-sensitive values stable."""
    from src.config_defaults import get_default_config

    config = get_default_config()

    assert config["application"]["name"] == "Plexichat"
    from src.runtime_paths import data_base_dir

    assert config["database"]["path"] == str(data_base_dir() / "plexichat.db")
    # dbname uses interpolation: ${POSTGRES_DBNAME:-plexichat}
    assert config["database"]["postgres"]["dbname"] == "${POSTGRES_DBNAME:-plexichat}"
    assert config["valkey"]["key_prefix"] == "plexichat:"
    assert config["authentication"]["totp"]["issuer"] == "Plexichat"
    assert config["api"]["title"] == "Plexichat API"
    assert config["docs"]["title"] == "Plexichat API Documentation"
    assert config["email"]["from_email"] == "noreply@plexichat.internal"
    assert config["api"]["cors_origins"] == [
        "http://localhost:5000",
        "http://127.0.0.1:5000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "https://plexichat.com",
        "https://app.plexichat.com",
        "https://api.plexichat.com",
        "http://localhost:8443",
    ]


def test_main_source_uses_uppercase_env_vars_and_lowercase_home_dir():
    """src/cli/main.py should keep env var names uppercase and paths lowercase."""
    main_source = Path("src/cli/main.py").read_text(encoding="utf-8")

    assert "PLEXICHAT_CONFIG" in main_source
    assert "PLEXICHAT_SYSTEM_KEY" in main_source
    assert "PLEXICHAT_MESSAGE_KEY" in main_source
    assert ".plexichat" in main_source

    assert "Plexichat_CONFIG" not in main_source
    assert "Plexichat_SYSTEM_KEY" not in main_source
    assert "Plexichat_MESSAGE_KEY" not in main_source
    assert ".Plexichat" not in main_source


def test_default_config_matches_its_own_schema():
    from src.config_defaults import get_default_config
    from src.config_schema import build_schema, validate

    defaults = get_default_config()

    assert validate(defaults, build_schema(defaults)).ok


def test_default_config_accepts_remote_search_blocks():
    """A config carrying the search.elasticsearch/meilisearch blocks must validate.

    Both blocks are documented (docs/deployment/configuration/config-search.md)
    and read by ``src/core/search/manager/base.py``. An existing install that
    still lists them -- even with ``search.backend: sqlite_fts5`` -- used to fail
    startup in production with "Unknown configuration keys" and crash-loop.
    """
    from src.config_defaults import get_default_config
    from src.config_schema import build_schema, validate

    defaults = get_default_config()
    doc = get_default_config()
    doc["search"]["elasticsearch"]["hosts"] = ["http://elasticsearch:9200"]
    doc["search"]["meilisearch"] = {
        "host": "http://meilisearch:7700",
        "api_key": None,
        "index_prefix": "plexichat",
    }

    assert validate(doc, build_schema(defaults)).ok


def test_default_config_is_independent_per_call():
    from src.config_defaults import get_default_config

    first = get_default_config()
    second = get_default_config()
    first["api"]["cors_origins"].append("https://mutated.example")
    first["database"]["postgres"]["host"] = "mutated"
    first["media"]["allowed_types"]["image"].append("image/mutated")

    assert "https://mutated.example" not in second["api"]["cors_origins"]
    assert second["database"]["postgres"]["host"] != "mutated"
    assert "image/mutated" not in second["media"]["allowed_types"]["image"]


def test_default_config_is_json_serializable():
    from src.config_defaults import get_default_config

    # Plain data only (no Path objects): generated configs are written as
    # YAML/JSON and shipped through the config API.
    assert json.loads(json.dumps(get_default_config()))


def test_pinned_version_applies_to_every_version_field():
    from src.config_defaults import get_default_config

    defaults = get_default_config(version="9.9.9")

    assert defaults["application"]["version"] == "9.9.9"
    assert defaults["api"]["version"] == "9.9.9"
    assert defaults["versioning"]["min_supported_version"] == "9.9.9"


def test_directory_defaults_are_absolute_and_pass_the_source_tree_guard(
    monkeypatch, tmp_path
):
    from src.config_defaults import get_default_config
    from src.runtime_paths import harden_loaded_config

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    for name in (
        "PLEXICHAT_DATA_DIR",
        "PLEXICHAT_CONFIG_DIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
    ):
        monkeypatch.delenv(name, raising=False)

    defaults = get_default_config()
    expected = {
        "media": ("data_dir", "logs_dir", "media_dir", "temp_dir", "local_path"),
        "database": ("path",),
        "tls": ("cert_path", "key_path"),
    }
    for section, keys in expected.items():
        for key in keys:
            assert os.path.isabs(defaults[section][key]), f"{section}.{key}"
    # Resolving them is a no-op and none points into the checkout.
    harden_loaded_config(defaults)
