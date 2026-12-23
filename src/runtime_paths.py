"""Authoritative runtime-path resolution for directory-producing config keys.

Every directory-producing configuration value is resolved through this module.
A relative value is anchored to the platform data/config base directory -- never
to the process working directory -- and a resolved path that would land inside
the source checkout is rejected with :class:`RuntimePathError`.

Defaults follow the XDG Base Directory Specification on Linux.  An existing
``~/.plexichat`` directory is kept for that install (with a one-time warning)
so upgrades never lose data.  ``PLEXICHAT_CONFIG`` / ``--config`` remain
authoritative for the config file itself, and ``/etc/plexichat`` is a read-only
system-config search location.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Any, Optional, cast

__all__ = [
    "RuntimePathError",
    "cache_base_dir",
    "config_base_dir",
    "config_file_candidates",
    "data_base_dir",
    "ensure_runtime_dirs",
    "guard_path",
    "harden_loaded_config",
    "is_inside_source_tree",
    "logs_base_dir",
    "resolve_config_path",
    "runtime_dirs",
    "state_base_dir",
    "system_config_dir",
    "writable_config_dirs",
]

_LEGACY_WARNING_EMITTED = False


class RuntimePathError(RuntimeError):
    """Raised when a runtime path is unsafe or cannot be resolved."""


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _legacy_dir() -> Path:
    return Path.home() / ".plexichat"


def _legacy_install() -> bool:
    """macOS/Windows keep the historic ``~/.plexichat`` layout."""
    if not _is_linux():
        return True
    return _legacy_dir().exists()


def _warn_legacy_once() -> None:
    global _LEGACY_WARNING_EMITTED
    if _LEGACY_WARNING_EMITTED:
        return
    _LEGACY_WARNING_EMITTED = True
    import warnings

    warnings.warn(
        "~/.plexichat is deprecated: new installs use the XDG directories "
        "($XDG_CONFIG_HOME/plexichat and $XDG_DATA_HOME/plexichat). Move the "
        "config and data there, then remove ~/.plexichat to switch.",
        stacklevel=2,
    )


def _maybe_warn_legacy() -> None:
    if _is_linux() and _legacy_dir().exists():
        _warn_legacy_once()


def _env_dir(name: str) -> Optional[Path]:
    raw = os.environ.get(name)
    if not raw:
        return None
    value = Path(raw).expanduser()
    if not value.is_absolute():
        value = Path.home() / value
    return value.resolve()


def _xdg_dir(name: str, fallback: str) -> Path:
    raw = os.environ.get(name)
    if raw and os.path.isabs(raw):
        return Path(raw).expanduser().resolve()
    return (Path.home() / fallback).resolve()


def config_base_dir() -> Path:
    """User config directory (XDG on Linux, legacy layout elsewhere)."""
    override = _env_dir("PLEXICHAT_CONFIG_DIR")
    if override is not None:
        return override
    if _legacy_install():
        _maybe_warn_legacy()
        return (_legacy_dir() / "config").resolve()
    return (_xdg_dir("XDG_CONFIG_HOME", ".config") / "plexichat").resolve()


def data_base_dir() -> Path:
    """User data directory (XDG on Linux, legacy layout elsewhere)."""
    override = _env_dir("PLEXICHAT_DATA_DIR")
    if override is not None:
        return override
    if _legacy_install():
        _maybe_warn_legacy()
        return (_legacy_dir() / "data").resolve()
    return (_xdg_dir("XDG_DATA_HOME", ".local/share") / "plexichat").resolve()


def state_base_dir() -> Path:
    """XDG state directory; legacy installs keep ~/.plexichat/data."""
    if _legacy_install():
        _maybe_warn_legacy()
        return (_legacy_dir() / "data").resolve()
    return (_xdg_dir("XDG_STATE_HOME", ".local/state") / "plexichat").resolve()


def logs_base_dir() -> Path:
    """Log directory under XDG state; legacy installs keep ~/.plexichat/logs."""
    if _legacy_install():
        _maybe_warn_legacy()
        return (_legacy_dir() / "logs").resolve()
    return (state_base_dir() / "logs").resolve()


def cache_base_dir() -> Path:
    """Temp/cache directory (XDG cache; legacy installs keep ~/.plexichat/temp)."""
    if _legacy_install():
        _maybe_warn_legacy()
        return (_legacy_dir() / "temp").resolve()
    return (_xdg_dir("XDG_CACHE_HOME", ".cache") / "plexichat").resolve()


def system_config_dir() -> Optional[Path]:
    """Read-only system config location (Linux only)."""
    return Path("/etc/plexichat") if _is_linux() else None


def config_file_candidates(user_config_path: Any, project_root: Any) -> list[Path]:
    """Config search order, highest priority first.

    Explicit ``PLEXICHAT_CONFIG`` / ``--config`` is handled by callers and is
    always authoritative.  The rest: user config, read-only system config,
    then the checkout as a last development-only resort.
    """
    candidates = [Path(user_config_path).expanduser()]
    system_dir = system_config_dir()
    if system_dir is not None:
        candidates.append(system_dir / "config.yaml")
    candidates.append(Path(project_root) / "config" / "config.yaml")
    return candidates


def writable_config_dirs() -> list[Path]:
    """Directories ``create-config`` may write: never /etc or the checkout."""
    return [config_base_dir()]


def is_inside_source_tree(path: Any) -> bool:
    """True when *path* is inside a .git worktree or this module's checkout."""
    target = Path(path).resolve()
    for ancestor in (target, *target.parents):
        if (ancestor / ".git").exists():
            return True
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / ".git").exists():
            return target == parent or parent in target.parents
    return False


def guard_path(key: str, path: Any) -> Path:
    """Fail closed when *path* would land inside the source checkout."""
    raw = os.fspath(path)
    candidate = Path(os.path.abspath(raw))
    if is_inside_source_tree(candidate):
        raise RuntimePathError(
            "%s = %r resolves to %s, which is inside the source checkout. "
            "Configure a path outside the repository; the platform runtime "
            "directories are used by default." % (key, raw, candidate)
        )
    return candidate


_BASE_FOR_KEY = {
    "media.local_path": data_base_dir,
    "media.data_dir": data_base_dir,
    "media.media_dir": data_base_dir,
    "media.logs_dir": logs_base_dir,
    "media.temp_dir": cache_base_dir,
    "database.path": data_base_dir,
    "tls.cert_path": config_base_dir,
    "tls.key_path": config_base_dir,
    "tls.path": config_base_dir,
    "plexisum.storage_dir": data_base_dir,
}

_SECTION_KEYS = {
    "media": {
        "data_dir": "media.data_dir",
        "logs_dir": "media.logs_dir",
        "media_dir": "media.media_dir",
        "temp_dir": "media.temp_dir",
        "local_path": "media.local_path",
    },
    "database": {"path": "database.path"},
    "tls": {"cert_path": "tls.cert_path", "key_path": "tls.key_path"},
}


def resolve_config_path(key: str, value: Any, *, base: Any = None) -> Path:
    """Resolve *value* to an absolute runtime path and guard the source tree.

    Absolute values (including ``~`` expansion) are preserved; relative values
    are joined to *base* or to the key's platform base, never to the CWD.
    """
    raw = os.fspath(value) if value is not None else ""
    expanded = os.path.expanduser(raw)
    if os.path.isabs(expanded):
        candidate = os.path.abspath(expanded)
    else:
        root = base if base is not None else _BASE_FOR_KEY.get(key, data_base_dir)()
        root_path = cast(Path, root() if callable(root) else Path(root))
        candidate = os.path.abspath(str(root_path / expanded))
    return guard_path(key, candidate)


def harden_loaded_config(provider: Any) -> None:
    """Resolve and guard every known directory-producing key, in place."""
    for section, keys in _SECTION_KEYS.items():
        values = provider.get(section)
        if not isinstance(values, dict):
            continue
        for key, full_key in keys.items():
            current = values.get(key)
            if isinstance(current, str):
                values[key] = str(resolve_config_path(full_key, current))


def runtime_dirs() -> list[Path]:
    """Directories created at startup; all guarded to be outside the checkout."""
    return [
        guard_path("runtime.config_dir", config_base_dir()),
        guard_path("runtime.data_dir", data_base_dir()),
        guard_path("runtime.media_dir", data_base_dir() / "media"),
        guard_path("runtime.logs_dir", logs_base_dir()),
        guard_path("runtime.temp_dir", cache_base_dir()),
    ]


def _make_private_directory(path: Path) -> None:
    """Create *path* and any missing parents owner-only (0700).

    ``mkdir`` without a mode is filtered by the process umask, so a
    permissive umask (000) left the runtime directories -- config, data,
    media, logs, cache -- world-writable, and ``parents=True`` gives the
    mode only to the final component. Every missing directory is therefore
    created one level at a time with an explicit 0700: the umask can only
    clear bits from that, never add group/other access. A directory that
    already exists is left untouched: an operator may point a runtime path at
    a shared/system location, and tightening that would be destructive. A
    symlink or a non-directory at a runtime path is refused rather than
    followed.
    """
    chain: list[Path] = []
    probe = path
    while True:
        chain.append(probe)
        if probe.parent == probe:
            break
        probe = probe.parent
    for directory in reversed(chain):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            info = os.lstat(directory)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise RuntimePathError(
                    f"runtime directory {directory} exists but is not a real directory"
                )


def ensure_runtime_dirs(directories: Optional[list[Path]] = None) -> list[Path]:
    """Create the runtime directories with private (0700) permissions.

    Returns the directories that were ensured. See
    :func:`_make_private_directory` for the umask and pre-existing-directory
    rules.
    """
    targets = list(runtime_dirs() if directories is None else directories)
    for directory in targets:
        _make_private_directory(Path(directory))
    return targets
