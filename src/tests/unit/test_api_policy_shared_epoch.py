"""Sibling config changes must rebuild the API/policy snapshots (cross-worker).

``src.api.config`` keyed its snapshot only on loader id + local file
mtime/size, and ``policy_cache`` keyed its derived snapshots (static
policy, admin paths, rate-limit bypass secret, CORS origins) on the same
local token plus ``repr(api_cfg)`` -- which does not cover a revoked
``rate_limiting.bypass_secret``.  A ``config.set()`` committed on another
worker publishes through the shared epoch, not through this worker's file
copy, so those warm values were replayed indefinitely (until restart)
while the sibling worker already enforced the new gate.

These tests simulate the sibling with the in-memory stub bus used by
``test_config_source_version_shared_epoch``: mutate the live loader
document (as a reload after the epoch bump would surface it), bump the
bus, lapse the snapshot staleness ceiling, and require a rebuild.  No
Valkey, sleeps or wall-clock waits.
"""

from __future__ import annotations

import time

import pytest

import utils.config as config
from src.api import config as api_config
from src.api.middleware import policy_cache
from src.utils.config import SharedConfigEpoch


class StubBus:
    def __init__(self):
        self.value = 0

    def bump(self):
        self.value += 1
        return self.value

    def read(self):
        return self.value


@pytest.fixture
def restore_config():
    """Restore the process-wide config globals after a test calls setup()."""
    saved_instance = config._config_instance
    saved_setup = config._setup_called
    yield
    config._config_instance = saved_instance
    config._setup_called = saved_setup
    api_config.clear_api_config_cache()
    policy_cache.clear_static_policy_cache()


def _expire(snap) -> None:
    """Lapse a snapshot's staleness ceiling so the next access re-checks."""
    if snap._version_checked_at is not None:
        snap._version_checked_at = time.monotonic() - 1000.0


def _setup_with_sibling_epoch(monkeypatch, tmp_path, body: str, default: dict):
    bus = StubBus()
    epoch = SharedConfigEpoch(backend=bus, ttl_seconds=0)
    monkeypatch.setattr("utils.config.get_config_epoch", lambda: epoch)
    path = tmp_path / "config.yaml"
    path.write_text(body)
    config.setup(config_path=str(path), default_config=default)
    loader = config._config_instance
    # This test mutates the loaded document directly (the reloaded source);
    # keep the loader itself from reloading the on-disk copy over it.
    loader._refresh_max_age = 3600.0
    api_config.clear_api_config_cache()
    policy_cache.clear_static_policy_cache()
    return bus, loader


def test_api_config_rebuilds_on_sibling_epoch_bump(
    monkeypatch, restore_config, tmp_path
):
    bus, loader = _setup_with_sibling_epoch(
        monkeypatch,
        tmp_path,
        "api:\n"
        "  title: One\n"
        "  cors_origins: ['https://old.example']\n"
        "  access_token_required: false\n",
        {
            "api": {
                "title": "One",
                "cors_origins": ["https://old.example"],
                "access_token_required": False,
            }
        },
    )

    warmed = api_config.get_api_config()
    assert warmed.title == "One"
    assert warmed.cors_origins == ["https://old.example"]
    assert warmed.access_token_required is False

    # Sibling worker commits a new api section: local file metadata and
    # loader identity are unchanged, only the shared epoch moves.
    loader.config["api"]["title"] = "Two"
    loader.config["api"]["cors_origins"] = ["https://new.example"]
    loader.config["api"]["access_token_required"] = True
    bus.bump()

    _expire(api_config._api_config_snapshot)
    rebuilt = api_config.get_api_config()
    assert rebuilt.title == "Two"
    assert rebuilt.cors_origins == ["https://new.example"], (
        "revoked CORS origin must not survive a sibling config change"
    )
    assert rebuilt.access_token_required is True


def test_bypass_secret_revocation_reaches_sibling_worker(
    monkeypatch, restore_config, tmp_path
):
    bus, loader = _setup_with_sibling_epoch(
        monkeypatch,
        tmp_path,
        "api:\n  api_prefix: /api/v1\nrate_limiting:\n  bypass_secret: old-secret\n",
        {
            "api": {"api_prefix": "/api/v1"},
            "rate_limiting": {"bypass_secret": "old-secret"},
        },
    )

    assert policy_cache.get_rate_limit_bypass_secret() == "old-secret"

    # Sibling rotates the secret, then revokes it outright. Neither change
    # touches the api section or this worker's file metadata.
    loader.config["rate_limiting"]["bypass_secret"] = "new-secret"
    bus.bump()
    _expire(policy_cache._rate_limit_bypass_snapshot)
    assert policy_cache.get_rate_limit_bypass_secret() == "new-secret"

    loader.config["rate_limiting"]["bypass_secret"] = ""
    bus.bump()
    _expire(policy_cache._rate_limit_bypass_snapshot)
    assert policy_cache.get_rate_limit_bypass_secret() == "", (
        "revoked bypass secret must not keep gating rate-limit bypass here"
    )
