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


def test_precedence_defaults_then_file_then_overlay_then_env(tmp_path, monkeypatch):
    """The documented layering: env > node overlay > file > defaults."""
    import utils.config as config

    base = tmp_path / "base.yaml"
    overlay = tmp_path / "overlay.yaml"
    base.write_text(
        "server:\n  port: 1111\nmedia:\n  scanner_host: file-host\n",
        encoding="utf-8",
    )
    overlay.write_text(
        "server:\n  port: 2222\nmedia:\n  scanner_host: overlay-host\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PLEXICHAT_CONFIG", str(base))
    monkeypatch.setenv("PLEXICHAT_CONFIG_OVERLAY", str(overlay))
    monkeypatch.setenv("SCANNER_HOST", "env-host")

    setup_config(
        str(tmp_path),
        {
            "application": {"environment": "development"},
            "server": {"port": 8000},
            "media": {"scanner_host": "default-host"},
        },
    )

    # A defaults-only key survives; file < overlay < env for the rest.
    assert config.get("application")["environment"] == "development"
    assert config.get("server")["port"] == 2222
    assert config.get("media")["scanner_host"] == "env-host"


def test_node_yaml_overlay_is_discovered_from_config_dir(tmp_path, monkeypatch):
    import utils.config as config

    config_dir = tmp_path / "cfg"
    config_dir.mkdir()
    (config_dir / "node.yaml").write_text("server:\n  port: 3333\n", encoding="utf-8")
    base = tmp_path / "base.yaml"
    base.write_text("server:\n  port: 1111\n", encoding="utf-8")
    monkeypatch.setenv("PLEXICHAT_CONFIG", str(base))
    monkeypatch.setenv("PLEXICHAT_CONFIG_DIR", str(config_dir))
    monkeypatch.delenv("PLEXICHAT_CONFIG_OVERLAY", raising=False)

    setup_config(str(tmp_path), {"server": {"port": 8000}})

    assert config.get("server")["port"] == 3333


def test_explicit_config_argument_beats_env_config(tmp_path, monkeypatch):
    import utils.config as config

    arg = tmp_path / "arg.yaml"
    env = tmp_path / "env.yaml"
    arg.write_text("server:\n  port: 1111\n", encoding="utf-8")
    env.write_text("server:\n  port: 2222\n", encoding="utf-8")
    monkeypatch.setenv("PLEXICHAT_CONFIG", str(env))

    path = setup_config(
        str(tmp_path), {"server": {"port": 8000}}, config_path_arg=str(arg)
    )

    assert path == str(arg)
    assert config.get("server")["port"] == 1111


def test_user_config_beats_project_fallback(tmp_path, monkeypatch):
    import utils.config as config

    config_dir = tmp_path / "cfg"
    config_dir.mkdir()
    (config_dir / "config.yaml").write_text("server:\n  port: 4444\n", encoding="utf-8")
    project = tmp_path / "project"
    (project / "config").mkdir(parents=True)
    (project / "config" / "config.yaml").write_text(
        "server:\n  port: 5555\n", encoding="utf-8"
    )
    monkeypatch.setenv("PLEXICHAT_CONFIG_DIR", str(config_dir))
    monkeypatch.delenv("PLEXICHAT_CONFIG", raising=False)

    path = setup_config(str(project), {"server": {"port": 8000}})

    assert path == str(config_dir / "config.yaml")
    assert config.get("server")["port"] == 4444


def test_project_config_is_the_development_fallback(tmp_path, monkeypatch):
    import utils.config as config

    config_dir = tmp_path / "cfg"
    config_dir.mkdir()
    project = tmp_path / "project"
    (project / "config").mkdir(parents=True)
    project_config = project / "config" / "config.yaml"
    project_config.write_text("server:\n  port: 5555\n", encoding="utf-8")
    monkeypatch.setenv("PLEXICHAT_CONFIG_DIR", str(config_dir))
    monkeypatch.delenv("PLEXICHAT_CONFIG", raising=False)

    path = setup_config(str(project), {"server": {"port": 8000}})

    assert path == str(project_config)
    assert config.get("server")["port"] == 5555
