"""Tests for the pluggable secretref layer and literal-secret guard."""

import pytest
import yaml

import utils.secretrefs as secretrefs
from src.utils.common_utils.utils.config.core import ConfigLoader
from utils.secretrefs.base import SecretProvider, SecretResolutionError


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------


def test_env_backend_resolves(monkeypatch):
    monkeypatch.setenv("PX_SECRETREF_PW", "s3cr3t-value")
    assert secretrefs.resolve("secretref:env:PX_SECRETREF_PW") == "s3cr3t-value"


def test_env_backend_missing_raises(monkeypatch):
    monkeypatch.delenv("PX_SECRETREF_MISSING", raising=False)
    with pytest.raises(SecretResolutionError):
        secretrefs.resolve("secretref:env:PX_SECRETREF_MISSING")


def test_file_backend_strips_trailing_newline(tmp_path):
    path = tmp_path / "db_password"
    path.write_text("hunter2\n")
    assert secretrefs.resolve(f"secretref:file:{path}") == "hunter2"


def test_file_backend_missing_raises(tmp_path):
    with pytest.raises(SecretResolutionError):
        secretrefs.resolve(f"secretref:file:{tmp_path / 'nope'}")


def test_non_secretref_passthrough():
    assert secretrefs.resolve("plain-value") == "plain-value"
    assert secretrefs.resolve("${NOT_EXPANDED_HERE}") == "${NOT_EXPANDED_HERE}"


def test_malformed_secretref_raises():
    with pytest.raises(SecretResolutionError):
        secretrefs.resolve("secretref:env")


def test_unknown_backend_raises():
    with pytest.raises(SecretResolutionError):
        secretrefs.resolve("secretref:nope:whatever")


# ---------------------------------------------------------------------------
# Registry: custom backend + TTL caching
# ---------------------------------------------------------------------------


def test_register_backend_and_cache():
    calls = {"n": 0}

    class CountingProvider(SecretProvider):
        name = "counting"
        ttl_seconds = 60.0

        def fetch(self, reference: str) -> str:
            calls["n"] += 1
            return f"{reference}-{calls['n']}"

    secretrefs.register_backend("counting", CountingProvider)
    secretrefs.clear_cache()
    first = secretrefs.resolve("secretref:counting:x")
    second = secretrefs.resolve("secretref:counting:x")
    assert first == second == "x-1"
    assert calls["n"] == 1


# ---------------------------------------------------------------------------
# ConfigLoader integration
# ---------------------------------------------------------------------------


def test_config_loader_resolves_secretref(tmp_path, monkeypatch):
    monkeypatch.setenv("PX_CF_PW", "resolved-db-password")
    path = tmp_path / "c.yaml"
    with open(path, "w") as f:
        yaml.dump({"database": {"password": "secretref:env:PX_CF_PW"}}, f)
    loader = ConfigLoader(str(path), default_config={"database": {"password": ""}})
    assert loader.get("database")["password"] == "resolved-db-password"


def test_config_loader_secretref_typed_default(tmp_path, monkeypatch):
    monkeypatch.setenv("PX_CF_PORT", "6543")
    path = tmp_path / "c.yaml"
    with open(path, "w") as f:
        yaml.dump({"database": {"port": "secretref:env:PX_CF_PORT"}}, f)
    loader = ConfigLoader(str(path), default_config={"database": {"port": 5432}})
    assert loader.get("database")["port"] == 6543


# ---------------------------------------------------------------------------
# Literal-secret guard
# ---------------------------------------------------------------------------


def test_literal_guard_flags_secret_shaped_literal():
    doc = {"database": {"postgres": {"password": "a-very-real-looking-secret"}}}
    findings = secretrefs.find_literal_secrets(doc)
    assert "database.postgres.password" in findings


def test_literal_guard_ignores_references_and_placeholders():
    doc = {
        "database": {
            "postgres": {
                "password": "secretref:env:PG_PW",
                "user": "postgres",
            }
        },
        "media": {"signing_key": "deadbeef" * 8},
    }
    assert secretrefs.find_literal_secrets(doc) == []


def test_literal_guard_production_raises():
    doc = {"smtp": {"password": "a-very-real-looking-secret"}}
    with pytest.raises(SecretResolutionError):
        secretrefs.enforce_literal_guard(doc, production=True)


def test_literal_guard_dev_warns_only():
    doc = {"smtp": {"password": "a-very-real-looking-secret"}}
    # No logger -> returns findings without raising.
    assert secretrefs.enforce_literal_guard(doc, production=False)
