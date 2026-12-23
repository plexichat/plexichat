"""Targeted coverage for runtime path anchoring and the source-tree guard."""

import os
import stat
from pathlib import Path

import pytest

from src import runtime_paths as rp


def _isolated(monkeypatch, tmp_path):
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
    monkeypatch.setattr(rp, "_LEGACY_WARNING_EMITTED", False)
    return home


def test_relative_media_path_anchors_to_data_dir(monkeypatch, tmp_path):
    _isolated(monkeypatch, tmp_path)
    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(tmp_path / "data"))
    resolved = rp.resolve_config_path("media.local_path", "uploads")
    assert resolved == (tmp_path / "data" / "uploads").resolve()
    assert rp.data_base_dir() == (tmp_path / "data").resolve()


def test_relative_tls_path_anchors_to_config_dir(monkeypatch, tmp_path):
    _isolated(monkeypatch, tmp_path)
    monkeypatch.setenv("PLEXICHAT_CONFIG_DIR", str(tmp_path / "cfg"))
    assert (
        rp.resolve_config_path("tls.cert_path", "cert.pem")
        == (tmp_path / "cfg" / "cert.pem").resolve()
    )


def test_source_tree_and_git_worktree_are_rejected(monkeypatch, tmp_path):
    _isolated(monkeypatch, tmp_path)
    repo = Path(__file__).resolve().parents[3]
    for key, value in (
        ("media.local_path", str(repo / "uploads")),
        ("plexisum.storage_dir", str(repo / "src" / "data")),
    ):
        with pytest.raises(rp.RuntimePathError, match=key):
            rp.resolve_config_path(key, value)
    checkout = tmp_path / "checkout"
    (checkout / ".git").mkdir(parents=True)
    with pytest.raises(rp.RuntimePathError, match="database.path"):
        rp.resolve_config_path("database.path", str(checkout / "db.sqlite"))


def test_xdg_defaults_and_fallbacks(monkeypatch, tmp_path):
    home = _isolated(monkeypatch, tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))
    assert rp.config_base_dir() == (tmp_path / "xdg-config" / "plexichat").resolve()
    assert rp.data_base_dir() == (tmp_path / "xdg-data" / "plexichat").resolve()
    monkeypatch.delenv("XDG_CONFIG_HOME")
    assert rp.config_base_dir() == (home / ".config" / "plexichat").resolve()


def test_legacy_install_is_reused_with_warning(monkeypatch, tmp_path):
    home = _isolated(monkeypatch, tmp_path)
    legacy = home / ".plexichat"
    (legacy / "config").mkdir(parents=True)
    with pytest.warns(UserWarning, match="plexichat"):
        assert rp.data_base_dir() == (legacy / "data").resolve()


def test_system_config_is_read_only_and_lower_priority(monkeypatch, tmp_path):
    _isolated(monkeypatch, tmp_path)
    assert rp.system_config_dir() == Path("/etc/plexichat")
    order = rp.config_file_candidates(tmp_path / "user.yaml", tmp_path / "checkout")
    assert order[0] == tmp_path / "user.yaml"
    assert order[1] == Path("/etc/plexichat/config.yaml")
    assert Path("/etc/plexichat") not in rp.writable_config_dirs()


def test_harden_loaded_config_resolves_and_guards(monkeypatch, tmp_path):
    home = _isolated(monkeypatch, tmp_path)
    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(tmp_path / "data"))
    provider = {"media": {"local_path": "uploads", "logs_dir": "logs"}}
    rp.harden_loaded_config(provider)
    assert provider["media"]["local_path"] == str(
        (tmp_path / "data" / "uploads").resolve()
    )
    assert provider["media"]["logs_dir"] == str(
        (home / ".local" / "state" / "plexichat" / "logs" / "logs").resolve()
    )
    repo = Path(__file__).resolve().parents[3]
    with pytest.raises(rp.RuntimePathError, match="media.local_path"):
        rp.harden_loaded_config({"media": {"local_path": str(repo)}})


def _checkout(tmp_path):
    checkout = tmp_path / "checkout"
    (checkout / ".git").mkdir(parents=True)
    return checkout


def test_is_inside_source_tree_classifies_nested_and_unrelated_paths(
    monkeypatch, tmp_path
):
    _isolated(monkeypatch, tmp_path)
    checkout = _checkout(tmp_path)

    assert rp.is_inside_source_tree(checkout)
    assert rp.is_inside_source_tree(checkout / "nested" / "deeper" / "file.txt")
    assert not rp.is_inside_source_tree(tmp_path / "sibling" / "file.txt")


def test_symlink_resolution_into_checkout_is_rejected(monkeypatch, tmp_path):
    _isolated(monkeypatch, tmp_path)
    checkout = _checkout(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "link").symlink_to(checkout)

    assert rp.is_inside_source_tree(outside / "link" / "file.txt")
    with pytest.raises(rp.RuntimePathError, match="media.local_path"):
        rp.guard_path("media.local_path", outside / "link" / "uploads")


def test_relative_path_anchored_into_checkout_is_rejected(monkeypatch, tmp_path):
    _isolated(monkeypatch, tmp_path)
    checkout = _checkout(tmp_path)

    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(checkout))
    with pytest.raises(rp.RuntimePathError, match="media.local_path"):
        rp.resolve_config_path("media.local_path", "uploads")

    monkeypatch.setenv("PLEXICHAT_CONFIG_DIR", str(checkout))
    with pytest.raises(rp.RuntimePathError, match="tls.cert_path"):
        rp.resolve_config_path("tls.cert_path", "cert.pem")


def test_runtime_dirs_rejects_checkout_base(monkeypatch, tmp_path):
    _isolated(monkeypatch, tmp_path)
    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(_checkout(tmp_path)))

    with pytest.raises(rp.RuntimePathError, match="runtime.data_dir"):
        rp.runtime_dirs()


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_ensure_runtime_dirs_is_private_under_permissive_umask(monkeypatch, tmp_path):
    """A fresh runtime tree is 0700 even when the process umask is 000.

    ``mkdir`` without an explicit, pinned mode left config/data/media/logs/
    cache world-writable under a permissive umask.
    """
    _isolated(monkeypatch, tmp_path)

    old_umask = os.umask(0)
    try:
        created = rp.ensure_runtime_dirs()
    finally:
        os.umask(old_umask)

    assert created == rp.runtime_dirs()
    for directory in created:
        mode = stat.S_IMODE(os.stat(directory).st_mode)
        assert mode == 0o700, f"{directory} is {oct(mode)}, expected 0o700"


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_ensure_runtime_dirs_leaves_existing_directory_mode_alone(
    monkeypatch, tmp_path
):
    """An operator-managed existing directory is never chmod'ed."""
    _isolated(monkeypatch, tmp_path)
    target = tmp_path / "shared-data"
    target.mkdir()
    os.chmod(target, 0o750)

    rp.ensure_runtime_dirs([target])

    assert stat.S_IMODE(os.stat(target).st_mode) == 0o750


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits only")
def test_ensure_runtime_dirs_refuses_symlink(monkeypatch, tmp_path):
    """A symlink at a runtime path is refused, never followed/chmod'ed."""
    _isolated(monkeypatch, tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)

    with pytest.raises(rp.RuntimePathError, match="not a real directory"):
        rp.ensure_runtime_dirs([link])


def test_harden_loaded_config_covers_sections_and_skips_non_strings(
    monkeypatch, tmp_path
):
    _isolated(monkeypatch, tmp_path)
    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("PLEXICHAT_CONFIG_DIR", str(tmp_path / "cfg"))
    provider = {
        "media": {"local_path": "uploads", "media_dir": 7, "logs_dir": None},
        "database": {"path": "db.sqlite"},
        "tls": {"cert_path": "cert.pem"},
        "other": {"path": "untouched"},
    }

    rp.harden_loaded_config(provider)

    assert provider["media"]["local_path"] == str(
        (tmp_path / "data" / "uploads").resolve()
    )
    assert provider["media"]["media_dir"] == 7
    assert provider["media"]["logs_dir"] is None
    assert provider["database"]["path"] == str(
        (tmp_path / "data" / "db.sqlite").resolve()
    )
    assert provider["tls"]["cert_path"] == str(
        (tmp_path / "cfg" / "cert.pem").resolve()
    )
    assert provider["other"]["path"] == "untouched"
    # A config without guarded sections is a no-op.
    rp.harden_loaded_config({})
