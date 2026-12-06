"""Tests for per-node config overlays (merge_overlay + setup_config)."""

import yaml

from src.server.config_loader import setup_config
from src.utils.common_utils.utils.config.core import ConfigLoader


def test_merge_overlay_overrides_without_persisting(tmp_path):
    path = tmp_path / "config.yaml"
    defaults = {"server": {"host": "127.0.0.1", "port": 8000}}
    loader = ConfigLoader(str(path), default_config=defaults)

    loader.merge_overlay({"server": {"port": 9000}, "node": {"id": "a1"}})

    assert loader.get("server")["port"] == 9000
    assert loader.get("node")["id"] == "a1"
    # The base file must be untouched (overlay is runtime-only).
    with open(path) as f:
        on_disk = yaml.safe_load(f)
    assert on_disk["server"]["port"] == 8000
    assert "node" not in on_disk


def test_setup_config_applies_overlay(tmp_path, monkeypatch):
    base = tmp_path / "base.yaml"
    overlay = tmp_path / "overlay.yaml"
    with open(base, "w") as f:
        yaml.dump({"application": {"environment": "development"}}, f)
    with open(overlay, "w") as f:
        yaml.dump({"server": {"port": 7777}}, f)

    monkeypatch.setenv("PLEXICHAT_CONFIG", str(base))
    monkeypatch.setenv("PLEXICHAT_CONFIG_OVERLAY", str(overlay))

    import utils.config as config

    setup_config(str(tmp_path), {"application": {"environment": "development"}})
    assert config.get("server", {}).get("port") == 7777
