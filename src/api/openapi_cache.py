"""Persist the generated OpenAPI schema so restarts do not rebuild it.

FastAPI builds the schema lazily on the first ``GET /openapi.json``. With 300+
routes and large Pydantic models that first request cost 12-24s on a cold boot,
which is slow enough to time out self-test route discovery. The schema only
changes when routes or models change, so it is safe to cache on disk and reload
on the next boot.

The cache key includes the app version and a digest of the registered route
paths, so adding/removing/renaming a route naturally misses the cache instead of
serving a stale document.

The cache is written with ``mkstemp`` + ``os.replace`` inside a private
directory: a fixed temp filename under the shared system temp dir let a local
user redirect the write through a planted symlink (or clobber a concurrent
writer's file), and a leftover temp file survived failed saves.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any, Optional

import utils.logger as logger
from src.runtime_paths import cache_base_dir


def _cache_path(app: Any) -> Path:
    version = str(getattr(app, "version", "unknown"))
    routes = sorted(str(getattr(route, "path", "")) for route in app.routes)
    digest = hashlib.sha256("\n".join(routes).encode("utf-8")).hexdigest()[:16]
    base = Path(os.environ.get("PLEXICHAT_CACHE_DIR", str(cache_base_dir())))
    return base / f"openapi-{version}-{digest}.json"


def _prepare_cache_dir(directory: Path) -> Path:
    """Create *directory* if needed and require a private, non-symlink dir.

    The cache is written by the service account, so a symlink -- or a
    directory owned by another local user -- at this path could redirect the
    atomic replace at an arbitrary file. Refuse either instead of writing
    through it, and tighten a directory we own that was created with a looser
    mode.
    """
    os.makedirs(directory, mode=0o700, exist_ok=True)
    info = os.lstat(directory)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RuntimeError("OpenAPI cache path is not a real directory")
    if hasattr(os, "geteuid"):
        if info.st_uid != os.geteuid():
            raise RuntimeError("OpenAPI cache directory is owned by another user")
        if stat.S_IMODE(info.st_mode) & 0o077:
            os.chmod(directory, 0o700)
    return directory


def _read_cache_file(path: Path) -> Any:
    """Read *path* without following a symlink at the final component."""
    if not hasattr(os, "O_NOFOLLOW"):
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise OSError("OpenAPI cache is not a regular file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_cached_openapi(app: Any) -> bool:
    """Populate ``app.openapi_schema`` from disk when a matching cache exists."""
    path = _cache_path(app)
    try:
        schema = _read_cache_file(path)
    except FileNotFoundError:
        logger.debug(f"OpenAPI cache miss (no file): {path}")
        return False
    except Exception as e:
        logger.debug(f"OpenAPI cache load failed: {e}")
        return False
    try:
        if not isinstance(schema, dict) or "paths" not in schema:
            return False
        app.openapi_schema = schema
        # FastAPI (>= 0.140) rebuilds the schema whenever the router's
        # route-version counter differs from ``app._openapi_routes_version``.
        # The cache key already folds in the app version and every registered
        # route path, so a hit means the document on disk matches these routes.
        # Record the current counter too, otherwise the first ``app.openapi()``
        # sees the default ``None`` and regenerates the whole schema, making
        # the disk cache pointless. Guarded so older/newer FastAPI releases
        # that don't track route versions still load normally.
        router = getattr(app, "router", None)
        get_version = getattr(router, "_get_routes_version", None)
        if callable(get_version):
            app._openapi_routes_version = get_version()
        logger.info(f"OpenAPI cache hit: {path}")
        return True
    except Exception as e:
        logger.debug(f"OpenAPI cache load failed: {e}")
        return False


def save_cached_openapi(app: Any) -> None:
    """Write the generated schema to disk, atomically, best-effort."""
    schema = getattr(app, "openapi_schema", None)
    if not isinstance(schema, dict):
        return
    path = _cache_path(app)
    tmp_path: Optional[str] = None
    try:
        directory = _prepare_cache_dir(path.parent)
        # A unique O_EXCL file in the target directory: never a fixed name
        # another process or a planted symlink can occupy.
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(directory)
        )
        tmp_path = tmp_name
        try:
            handle = os.fdopen(fd, "w", encoding="utf-8")
        except Exception:
            os.close(fd)
            raise
        with handle:
            json.dump(schema, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        tmp_path = None
    except Exception as e:
        logger.debug(f"OpenAPI cache save failed: {e}")
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
