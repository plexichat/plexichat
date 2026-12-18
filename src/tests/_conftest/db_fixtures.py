"""Session template + function-scoped database fixtures."""

import pytest
import contextlib
import os
import sqlite3
import tempfile
from unittest.mock import patch

from src.utils import encryption

import utils.config as config


# Standard per-test SQLite pool: tiny per-connection caches (the production
# defaults reserve ~32MB page cache + 256MB mmap PER connection; with
# thousands of per-test pools that fills RAM/swap) but a generous
# max_connections — API/route tests and the threaded race tests exercise
# concurrent connections (test client + app + rate limiter + ...), so a
# small max makes them exhaust the pool.
#
# ``min_connections`` is 1, not 2: the pool creates its ``min_size``
# connections eagerly on construction, and opening a connection against the
# migrated template (~730 schema objects) costs a full schema parse — the
# single most expensive part of the per-test ``db`` fixture. The second
# eager connection was never used by the vast majority of tests (they open
# one connection from the pool at a time), yet every one of them paid for
# it. ``max_connections`` is unchanged, so tests that really do use
# concurrent connections (threaded races, API test client + rate limiter)
# still grow the pool on demand exactly as before — the only difference is
# that the extra handle is created when a second thread asks for it instead
# of before the test starts.
_TEST_DB_POOL_CONFIG = {
    "min_connections": 1,
    "max_connections": 16,
    "connect_timeout": 10,
    "cache_size_kb": -1024,
    "mmap_size": 1048576,
    "journal_size_limit": 1048576,
    "temp_store": "MEMORY",
}


@pytest.fixture(scope="session", autouse=True)
def setup_config(tmpdir_factory):
    """Initialize global configuration for tests (already done at import time)."""
    # Config is already setup at import time above
    # This fixture exists for backward compatibility
    yield


@pytest.fixture(autouse=True)
def _isolate_global_config(_global_singleton_guard):
    """Restore the shared config after every test.

    Several test fixtures call ``config.setup()`` with partial configs
    (e.g. only a ``database`` section), which replaces the ENTIRE global
    config and leaks to later tests/files — silently breaking suites that
    depend on other sections (auth lockout thresholds, search discovery
    limits, media compression defaults, ...). Snapshotting here keeps every
    test's config changes fully contained.

    The restore swaps the loader's config dict directly instead of doing a
    YAML round-trip through ``config.setup()`` — the full-file dump/reload
    was the dominant per-test fixture cost (thousands of tests) and the
    snapshot dict is private to this fixture, so no other code can observe
    the swap. The loader is re-fetched in teardown because a test may have
    called ``config.setup()`` and replaced the module-level instance.
    """
    import copy
    from utils.config import _config_instance as _config_loader

    snapshot = copy.deepcopy(_config_loader.config)
    snapshot_path = getattr(_config_loader, "config_path", None)
    snapshot_setup_called = config._setup_called
    try:
        yield
    finally:
        # Restore the module-level singleton identity as well as its contents.
        # A test that calls ``config.setup()`` replaces ``_config_instance``;
        # restoring only the dict would leave that replacement (and its path /
        # setup flag) in place for every later test in the worker. Put the
        # original instance back and re-apply the snapshot to it.
        config._config_instance = _config_loader
        config._setup_called = snapshot_setup_called
        if _config_loader is not None:
            _config_loader.config = snapshot
            # Keep the loader pointed at the pre-test path so stray config.set()
            # writes don't land in a test's temp file.
            if snapshot_path is not None and hasattr(_config_loader, "config_path"):
                _config_loader.config_path = snapshot_path
            _config_loader._invalidate_cache()

        # A test or skipped PostgreSQL fixture can leave the process-wide
        # ``Database`` singleton bound to PostgreSQL (or to a stubbed
        # engine). The next sqlite test must never inherit that engine: a
        # shuffled run where a postgres test happened to precede an API test
        # made ``db.connect()`` try localhost:5432 and fail the suite. Reset
        # only non-sqlite instances so the common sqlite path keeps reusing
        # its singleton and stays fast.
        try:
            from src.core.database.core import Database

            inst = Database._instance
            if inst is not None:
                engine_name = type(getattr(inst, "engine", None)).__name__
                if (
                    getattr(inst, "type", None) != "sqlite"
                    or engine_name != "SqliteEngine"
                ):
                    Database.reset()
        except Exception:
            pass


@pytest.fixture(autouse=True)
def _isolate_decorator_cache():
    """Clear the ``@cached`` in-memory tier around every test.

    ``@cached`` keeps its L1 results in the module-global ``_mem_cache``
    (``src/core/database/cache/base.py``) keyed by the decorated method's
    arguments with the bound instance dropped so entries are shared across
    instances. The ``db`` fixture hands every test a fresh copy of the
    migrated database, but that shared L1 survives across tests — unlike the
    per-instance ``Database._query_cache`` the ``db`` fixture already clears.
    A row cached from one test's database is then served to the next test
    whose fresh copy no longer contains it (e.g. ``member_data`` for a
    (server, user) pair the previous test created, which made a later
    "cannot use another server's sticker" assertion see a phantom member).
    Clearing the L1 around each test keeps cached reads from leaking across
    the per-test databases.
    """
    from src.core.database.cache.base import mem_cache_clear_pattern

    mem_cache_clear_pattern("*")
    try:
        yield
    finally:
        mem_cache_clear_pattern("*")


@pytest.fixture(autouse=True)
def _isolate_process_globals():
    """Reset process-global module graphs pinned to a previous test's DB.

    ``src.api.setup`` stores the entire module graph in module globals, and
    the suite domain ``setup`` helpers keep a single process-wide manager
    (``src.core.suite.sum._manager`` / ``src.core.suite.stash._manager``).
    Both are bound to whichever database was current when they ran, so a test
    that installs them — directly, or implicitly through a route's
    ``setup`` fallback — leaves every later test in the same worker holding a
    manager over that test's deleted temp database. That is the source of the
    intermittent "Auth module not available" (a standalone app ran
    ``api.setup(db=db)`` with no auth module, pinning ``api._auth`` to
    ``None`` with ``_setup_complete`` true so the lazy import fallback in
    ``api.get_auth()`` never ran) and "no such table: artifacts" (a stale
    PlexiSum manager) failures. Reset them after each test so the next one
    starts from the same un-setup state a fresh process would.
    """
    try:
        yield
    finally:
        import sys

        # src.api is heavy: importing it here registers every FastAPI route and
        # runs Pydantic model-field creation, which can deadlock an xdist
        # execnet worker mid-teardown. Only touch it if already imported AND
        # setup ran -- the same defensive pattern already used for the suite
        # managers below, so a teardown glitch never fails a passing test.
        api = sys.modules.get("src.api")
        if api is not None and getattr(api, "_setup_complete", False):
            with contextlib.suppress(Exception):
                api._setup_complete = False
                api._internal_secret = None
                for name in (
                    "_db",
                    "_auth",
                    "_messaging",
                    "_servers",
                    "_relationships",
                    "_presence",
                    "_reactions",
                    "_embeds",
                    "_notifications",
                    "_webhooks",
                    "_threads",
                    "_media",
                    "_settings",
                    "_features",
                    "_avatars",
                    "_reports",
                    "_feedback",
                    "_admin",
                    "_search",
                    "_events",
                    "_polls",
                    "_stickers",
                    "_soundboard",
                    "_telemetry",
                    "_applications",
                ):
                    setattr(api, name, None)

        # The servers module also keeps a single process-wide manager bound to
        # whichever database was current when setup() ran.  Unlike the api
        # globals above it was never reset, so a test that wired it left every
        # later test in the worker holding a manager over a deleted temp DB.
        # Messaging's channel-alias read/view gates consult that manager to
        # decide whether a conversation backs a server channel; on a stale
        # manager the reverse lookup raises "no such table: srv_channels" and
        # the gates fail closed even for genuine DMs.  Reset it here so each
        # test starts with an uninitialised store, where the gates correctly
        # fall back to the participation-only path.  Only touch it when the
        # module is already imported, so tests that never wire it pay nothing.
        servers = sys.modules.get("src.core.servers")
        if servers is not None:
            with contextlib.suppress(Exception):
                servers._manager = None
                servers._setup_complete = False

        # Suite domain managers. Only reset the modules that are already
        # imported so the ~10k tests that never touch the suite pay nothing.
        for module_name in ("src.core.suite.sum", "src.core.suite.stash"):
            domain = sys.modules.get(module_name)
            if domain is not None:
                domain._manager = None


# =============================================================================
# Database Fixture (Function-Scoped for Isolation)
# =============================================================================


# Bump when the template-building code changes in a way the content hash
# below cannot see (the hash covers every file under ``src``).
_TEMPLATE_CACHE_VERSION = 1
# Templates are cheap to rebuild and every distinct source state produces a
# new key, so entries are only kept for a day (a pytest run never lives that
# long, and this keeps a busy shared checkout from growing the cache forever).
_TEMPLATE_CACHE_MAX_AGE_SECONDS = 24 * 60 * 60


def _repo_root() -> str:
    return os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    )


def _template_cache_key() -> str:
    """Content hash of everything the migrated template is built from.

    The template embeds the schema produced by the migration chain, which
    imports schema modules from across ``src``. Hashing file contents (rather
    than HEAD or mtimes) means uncommitted edits -- this workspace is shared
    by several sessions -- can never be served a stale template, while an
    unchanged checkout hits the cache from every xdist worker and every run.
    """
    import hashlib

    root = _repo_root()
    digest = hashlib.sha256()
    digest.update(
        f"plexichat-test-template-v{_TEMPLATE_CACHE_VERSION}|"
        f"sqlite={sqlite3.sqlite_version}".encode()
    )
    for dirpath, dirnames, filenames in os.walk(os.path.join(root, "src")):
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir == os.path.join("src", "tests"):
            # Test bodies cannot change the schema; only the conftest package
            # that installs the config can.
            dirnames[:] = [d for d in dirnames if d == "_conftest"]
            filenames = [f for f in filenames if f in ("conftest.py", "__init__.py")]
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            if name.endswith(".pyc"):
                continue
            path = os.path.join(dirpath, name)
            digest.update(os.fsencode(os.path.relpath(path, root)))
            digest.update(b"\0")
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
            digest.update(b"\0")
    return digest.hexdigest()


def _prune_template_cache(cache_dir: str, keep: str) -> None:
    """Best-effort removal of cache entries no run has touched recently."""
    import time

    cutoff = time.time() - _TEMPLATE_CACHE_MAX_AGE_SECONDS
    try:
        names = os.listdir(cache_dir)
    except OSError:
        return
    for name in names:
        path = os.path.join(cache_dir, name)
        if path == keep:
            continue
        try:
            if os.path.getmtime(path) < cutoff:
                os.unlink(path)
        except OSError:
            pass


def _ensure_cached_template():
    """Return ``(template_path, shared)`` for the migrated template.

    The template is a read-only artifact: every test copies it, so sharing it
    across workers/processes keeps full isolation. ``shared`` is false when
    the checkout changed mid-build and the freshly built template must not be
    published under a key it no longer matches; the caller then owns the file.
    Returns ``None`` when the cache cannot be used (e.g. a read-only
    checkout), in which case the caller builds a private template instead.
    """
    try:
        import fcntl
    except ImportError:  # pragma: no cover - the suite targets POSIX
        return None

    cache_dir = os.path.join(_repo_root(), "test_artifacts", "migrated-db-templates")
    try:
        os.makedirs(cache_dir, exist_ok=True)
        key = _template_cache_key()
        lock_file = open(os.path.join(cache_dir, f"{key}.lock"), "w")
    except OSError:
        return None

    cache_path = os.path.join(cache_dir, f"{key}.db")
    with lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
        except OSError:
            return None
        if os.path.isfile(cache_path) and os.path.getsize(cache_path) > 0:
            _prune_template_cache(cache_dir, keep=cache_path)
            return cache_path, True

        # Build beside the final path and publish atomically: readers never
        # see a half-written template and a crashed build leaves only a
        # temporary file behind.
        build_path = f"{cache_path}.{os.getpid()}.tmp"
        try:
            _build_migrated_template(build_path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(build_path)
            raise
        # The checkout may have changed while the template was being built
        # (other sessions share this worktree). Only publish when the content
        # still matches the key it was built from; otherwise hand the built
        # file to this session without caching it under a wrong key.
        if _template_cache_key() != key:
            return build_path, False
        os.replace(build_path, cache_path)
        _prune_template_cache(cache_dir, keep=cache_path)
        return cache_path, True


@pytest.fixture(scope="session")
def migrated_db_template():
    """Fully-migrated empty test database, built once per checkout.

    The function-scoped ``db`` fixture copies this template file instead of
    re-running the full migration chain for every test (measured ~560 ms/test
    — the suite's dominant fixture cost). Isolation is preserved because
    each test connects to its own fresh copy of the template.

    Building the template itself costs several seconds per worker (mostly
    importing the schema modules the migration chain validates), so it is
    cached under ``test_artifacts/`` by a content hash of the source tree and
    shared by every xdist worker and every run of the same checkout.

    Test-friendly crypto/encryption state is also initialised here, once per
    worker, rather than per test (~175 ms/test) — no test mutates the
    encryption module singletons, so the state is identical either way.
    """
    # Test-friendly crypto + keyring state, once per worker.
    encryption.setup(
        worker_id=1,
        argon2_time_cost=1,
        argon2_memory_cost=8,
        argon2_parallelism=1,
    )

    cached = _ensure_cached_template()
    if cached is not None:
        template_path, shared = cached
        try:
            yield template_path
        finally:
            if not shared:
                with contextlib.suppress(OSError):
                    os.unlink(template_path)
        return

    with tempfile.TemporaryDirectory(prefix="plexichat_template_") as temp_dir:
        yield _build_migrated_template(os.path.join(temp_dir, "template.db"))


def _build_migrated_template(template_path):
    """Build the migrated template at ``template_path`` and return the path."""
    from src.core.database import Database
    from src.core.migrations import run_migrations

    old_db_conf = config.get("database", None)
    # Every per-test pool copies these settings from the singleton engine.
    # The production defaults reserve ~32MB page cache + 256MB mmap PER
    # connection; with thousands of per-test pools that fills RAM/swap. Use
    # tiny caches + a 1MB WAL cap instead. Keep a generous max_connections:
    # API/route tests exercise concurrent connections (test client + app +
    # rate limiter + ...), so a small max makes them exhaust the pool.
    # (Values live in _TEST_DB_POOL_CONFIG so the per-test fixture below
    # can re-apply them to the reused singleton.)
    config.set(
        "database",
        {
            "type": "sqlite",
            "path": template_path,
            "connection_pool": dict(_TEST_DB_POOL_CONFIG),
        },
    )

    # A test that ran before this session-scoped fixture (e.g. the
    # transaction tests, which call ``Database.reset()`` and re-bind the
    # singleton to their own file) may have left the singleton pointing at
    # some other database. ``Database()`` below would then return that
    # stale instance and the migrations would be applied to the WRONG file,
    # leaving ``template_path`` empty — and every later ``db`` fixture
    # copies an empty template ("no such table"). Force a rebuild so the
    # singleton is bound to the template path. Runs once per worker, so the
    # cost is negligible.
    Database.reset()

    template_db = Database()
    template_db.connect()

    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        with patch.object(encryption, "verify_password", return_value=True):
            # Apply all migrations (including irreversible ones) for tests
            run_migrations(template_db)

            # Insert system user (ID 0) for system messages
            template_db.execute(
                "INSERT INTO auth_users (id, account_type, username, password_hash, permissions, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (0, "system", "system", "!", "{}", 0, 0),
            )

            # Setup reports and feedback tables
            try:
                from src.core import reports, feedback

                reports.setup(template_db)
                feedback.setup(template_db)
            except (ImportError, RuntimeError):
                # If reports/feedback setup fails, create minimal tables manually
                pass  # Tables will be created by migrations or not needed

            # Ensure required tables exist (workarounds for migration issues)
            template_db.execute("""
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    id INTEGER PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    token_hash TEXT NOT NULL,
                    device_id INTEGER,
                    ip_index TEXT,
                    ip_encrypted TEXT,
                    ua_index TEXT,
                    ua_encrypted TEXT,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    last_activity INTEGER NOT NULL,
                    revoked INTEGER DEFAULT 0,
                    FOREIGN KEY (user_id) REFERENCES auth_users(id) ON DELETE CASCADE
                )
            """)

            template_db.execute("""
                CREATE TABLE IF NOT EXISTS auth_api_access_tokens (
                    id INTEGER PRIMARY KEY,
                    name TEXT,
                    description TEXT,
                    token_index TEXT UNIQUE NOT NULL,
                    token_encrypted TEXT NOT NULL,
                    created_by INTEGER,
                    created_at INTEGER NOT NULL,
                    first_used_at INTEGER,
                    last_used_at INTEGER,
                    last_used_ip_index TEXT,
                    last_used_ip_encrypted TEXT,
                    ua_index TEXT,
                    ua_encrypted TEXT,
                    last_used_path TEXT,
                    expires_at INTEGER,
                    scope_mode TEXT NOT NULL DEFAULT 'none',
                    use_count_total INTEGER NOT NULL DEFAULT 0,
                    revoked INTEGER DEFAULT 0,
                    revoked_at INTEGER,
                    revoked_by INTEGER
                )
            """)

            template_db.execute("""
                CREATE TABLE IF NOT EXISTS auth_ip_blacklist (
                    ip_index TEXT PRIMARY KEY,
                    ip_encrypted TEXT,
                    reason TEXT,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER
                )
            """)

            # Admin dashboard bearer sessions. Account lock/delete paths clear
            # them by admin_id, so the fixture schema has to carry the table or
            # those paths fail with "no such table: admin_sessions" here while
            # working against a migrated database.
            template_db.execute("""
                CREATE TABLE IF NOT EXISTS admin_sessions (
                    id INTEGER PRIMARY KEY,
                    admin_id INTEGER NOT NULL,
                    token TEXT,
                    created_at INTEGER,
                    expires_at INTEGER
                )
            """)

            template_db.execute("""
                CREATE TABLE IF NOT EXISTS srv_servers (
                    id INTEGER PRIMARY KEY,
                    owner_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    description TEXT,
                    icon TEXT,
                    banner TEXT,
                    invite_code TEXT UNIQUE,
                    region TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    member_count INTEGER DEFAULT 0,
                    max_members INTEGER DEFAULT 100,
                    is_nsfw INTEGER DEFAULT 0,
                    is_public INTEGER DEFAULT 1,
                    verification_level INTEGER DEFAULT 0,
                    default_channel_id INTEGER,
                    FOREIGN KEY (owner_id) REFERENCES auth_users(id) ON DELETE CASCADE
                )
            """)

    template_db.close()

    # ``close()`` only releases the calling thread's connection; the pool
    # still holds the ``min_connections`` handles it opened, and switching the
    # journal mode for the page-size rebuild needs exclusive access ("database
    # is locked" otherwise). Tear the singleton down so the file is quiescent
    # before compacting; the function-scoped ``db`` fixture builds a fresh
    # engine against its own per-test config below.
    Database.reset()

    # Compact the template so per-test copies are fast. The migrated
    # database is ~3MB mostly because of the 4KB default page size
    # (hundreds of tables/indexes each occupy at least one page); the
    # function-scoped ``db`` fixture copies this file for every test
    # (~4000+ copies per run). Rebuild it on 1KB pages via VACUUM, which
    # shrinks the file ~3.4x (3096576 -> 923648 bytes) and keeps identical
    # content.
    #
    # ``PRAGMA page_size`` has no effect while the database is in WAL mode:
    # WAL only supports the existing page size, so the VACUUM would rebuild
    # the file at 4096-byte pages and the previous code silently paid the
    # VACUUM without shrinking anything. Switching the template's journal
    # mode to DELETE first (no other connection is open) lets the page size
    # change take effect; the per-test connections switch the copy back to
    # WAL when the engine opens it.
    import sqlite3 as _sqlite3

    _compact_conn = _sqlite3.connect(template_path)
    try:
        _compact_conn.execute("PRAGMA journal_mode=DELETE")
        _compact_conn.execute("PRAGMA page_size=1024")
        _compact_conn.execute("VACUUM")
    finally:
        _compact_conn.close()

    if old_db_conf:
        config.set("database", old_db_conf)

    return template_path


@pytest.fixture
def db(setup_config, migrated_db_template):
    """
    Create a clean database for each test.

    Uses a fresh copy of the migrated template file for each test for
    complete isolation without re-running the migration chain.
    """
    import shutil
    from src.core.database import Database

    # Create a temporary database file for this test from the template.
    # ``copyfile`` rather than ``copy2``: the copy's timestamps/mode are
    # irrelevant (it is an anonymous temp file that is deleted minutes
    # later) and ``copy2`` pays an extra stat/chmod/utime round trip on
    # every one of the thousands of per-test copies.
    temp_db = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
    temp_db.close()
    shutil.copyfile(migrated_db_template, temp_db.name)

    # Point the live config at this test's database without a YAML write.
    # ``config.set()`` would dump the whole file per test; swapping the
    # loader's dict directly is equivalent (cache is invalidated) and cheap.
    import copy
    from utils.config import _config_instance as _config_loader

    old_db_conf = copy.deepcopy(_config_loader.config.get("database"))
    # Include the small per-connection caches in the replaced config too:
    # when the singleton must be rebuilt (rare postgres-bound path below),
    # ``_init_once`` reads THIS dict — without ``connection_pool`` it would
    # fall back to the production 32MB cache + 256MB mmap defaults.
    _config_loader.config["database"] = {
        "type": "sqlite",
        "path": temp_db.name,
        "connection_pool": dict(_TEST_DB_POOL_CONFIG),
    }
    _config_loader._invalidate_cache()

    # ``Database`` is a process-wide singleton (``__new__`` returns the
    # cached ``_instance`` and ``__init__`` runs only once), so the first
    # construction — inside ``migrated_db_template`` — permanently binds the
    # engine to the *template* path. Every later ``Database()`` returned that
    # same instance, so all tests silently wrote into the shared template:
    # any test registering a hardcoded username (e.g. presence
    # ``test_edge_cases`` registering ``"testuser"``) then saw the previous
    # test's row and failed with UserExistsError.
    #
    # Instead of resetting the singleton per test (which would spin up a
    # fresh connection pool + pool-monitor thread per test and OOM the
    # ~6800-test suite), reuse the single instance and re-point it at this
    # test's fresh copy: update the engine config in place, drop the
    # previous test's thread-local connection, close the previous pool's
    # connections, and let ``connect()`` rebuild the pool against the new
    # path.
    db = Database()
    # A prior test (e.g. the PostgreSQL recovery fixtures) may have
    # re-bound the singleton to a postgres engine via ``Database.reset()``.
    # This fixture can only re-point a *sqlite* engine, so force a rebuild
    # whenever the singleton is bound to anything else. This is rare (only
    # postgres fixtures trigger it), so the per-test cost is negligible.
    if (
        getattr(db, "type", "sqlite") != "sqlite"
        or type(getattr(db, "engine", None)).__name__ != "SqliteEngine"
    ):
        Database.reset()
        db = Database()
    if db.engine is not None:
        try:
            db.config["path"] = temp_db.name
            # ``connect()`` sizes the rebuilt pool from the singleton's OWN
            # config dict — not the loader dict swapped above. A prior test
            # in this worker that rebuilt the singleton with a smaller pool
            # (e.g. pool-sizing tests using max_connections=5) would
            # otherwise leak that size into every later test, starving
            # concurrent tests with "connection pool exhausted" failures.
            # Force the standard per-test pool config back on every test.
            db.config["connection_pool"] = dict(_TEST_DB_POOL_CONFIG)
            if isinstance(db.engine.config, dict):
                db.engine.config["path"] = temp_db.name
                db.engine.config["connection_pool"] = dict(_TEST_DB_POOL_CONFIG)
        except (AttributeError, KeyError, TypeError):
            pass
    if getattr(db, "_local", None) is not None:
        old_conn = getattr(db._local, "connection", None)
        if old_conn is not None:
            try:
                old_conn.close()
            except (OSError, RuntimeError, sqlite3.Error):
                pass
        db._local.connection = None
    pool = getattr(db, "_pool", None)
    if pool is not None:
        try:
            with pool._lock:
                # Close connections that were checked out during the test
                # but never returned (the source of ResourceWarning about
                # unclosed sqlite3.Connection objects). _in_use holds IDs,
                # _by_id maps IDs to the actual connection objects.
                by_id = getattr(pool, "_by_id", {})
                for conn_id in list(pool._in_use):
                    conn = by_id.get(conn_id)
                    if conn is not None:
                        try:
                            conn.close()
                        except (OSError, RuntimeError, sqlite3.Error):
                            pass
                for conn in list(pool._available):
                    try:
                        conn.close()
                    except (OSError, RuntimeError, sqlite3.Error):
                        pass
                pool._available.clear()
                pool._in_use.clear()
                by_id.clear()
                getattr(pool, "_checked_out", {}).clear()
                pool._total_created = 0
                # Wake any worker threads blocked in ``get_connection`` on
                # THIS pool (e.g. an anyio ``run_in_threadpool`` query leaked
                # from the previous test). Without a notify they sleep the
                # full ``connect_timeout`` (30s default) while holding an
                # anyio thread-limiter slot — a later test's
                # ``run_in_threadpool`` call then queues behind them for 30s
                # (the "slow" websocket identify test was this exact case).
                # After the wake they re-check the (now reset) counters and
                # build a fresh connection against the re-pointed path.
                pool._condition.notify_all()
        except (AttributeError, RuntimeError):
            pass
        db._pool = None
    try:
        db.monitor._connection_metadata.clear()
    except (AttributeError, RuntimeError):
        pass
    # The singleton's query cache keys do not include the database path, so
    # cached SELECT results from the previous test's DB file would be served
    # to this test's fresh copy (e.g. a stale ``webhook_retries_dead_letter``
    # count). Drop it whenever we re-point the shared instance.
    try:
        with db._query_cache_lock:
            db._query_cache.clear()
    except (AttributeError, RuntimeError):
        pass
    db.connect()

    # REAL hashing/verification runs for every test: the session template
    # pins test-friendly Argon2id cost parameters (time_cost=1,
    # memory_cost=8KiB), so a real hash costs well under a millisecond and
    # the suite exercises the actual Argon2 implementation instead of a
    # fake. Tests that need the historical deterministic behaviour opt in
    # explicitly via the ``fake_crypto`` fixture below.
    yield db

    # Cleanup
    try:
        db.close()
    except (OSError, RuntimeError, sqlite3.Error):
        pass

    # Close ANY other connections the singleton still tracks — e.g. ones
    # checked out into AnyIO worker-thread locals by ``run_in_threadpool``
    # queries that outlived the test (identify's READY payload used to do
    # exactly this via the global servers module). ``db.close()`` above
    # only releases the CURRENT thread's connection; without this pass the
    # worker-thread sqlite3 handles stay open against the (soon-to-be-
    # deleted) temp file for the rest of the process, accumulating fds and
    # deleted-inode references across the suite. Closing is safe:
    # ``_get_conn`` detects a closed connection and transparently
    # reconnects on the worker's next use.
    try:
        for _conn_id, _meta in list(db.monitor._connection_metadata.items()):
            _conn = _meta.get("connection")
            if _conn is not None and _conn is not getattr(
                db._local, "connection", None
            ):
                try:
                    _conn.close()
                except (OSError, RuntimeError, sqlite3.Error):
                    pass
        db.monitor._connection_metadata.clear()
    except (AttributeError, RuntimeError):
        pass

    # Drop any cached workbook sessions left behind by the SumManager.
    # These hold live sqlite3.Connection objects in the module-level
    # _WORKBOOK_SESSIONS cache; without cleanup they trigger
    # ResourceWarning: unclosed database when the process exits.
    try:
        from src.core.suite.sum import manager as _sum_manager

        with _sum_manager._SESSION_GUARD:
            for _session in _sum_manager._WORKBOOK_SESSIONS.values():
                try:
                    _session.connection.close()
                except (OSError, RuntimeError, sqlite3.Error):
                    pass
            _sum_manager._WORKBOOK_SESSIONS.clear()
        # Also clean up any orphaned temp files from sessions that were
        # evicted but whose temp files were not removed.
        _tmp_paths = getattr(_sum_manager, "_SESSION_TMP_PATHS", {})
        for _path in list(_tmp_paths.values()):
            try:
                os.unlink(_path)
            except OSError:
                pass
        _tmp_paths.clear()
        # Clear any per-workbook session locks to prevent stale references.
        _wb_locks = getattr(_sum_manager, "_WORKBOOK_SESSION_LOCKS", {})
        _wb_locks.clear()
    except (AttributeError, RuntimeError):
        pass

    # Remove the temp copy AND its WAL/SHM sidecars so /tmp (tmpfs —
    # RAM-backed) doesn't accumulate thousands of files across the run.
    for _path in (temp_db.name, f"{temp_db.name}-wal", f"{temp_db.name}-shm"):
        try:
            os.unlink(_path)
        except OSError:
            pass

    # Restore the database config
    if old_db_conf is not None:
        _config_loader.config["database"] = old_db_conf
        _config_loader._invalidate_cache()


@pytest.fixture
def test_db(db):
    """Alias for db fixture for backward compatibility."""
    return db


@pytest.fixture
def fake_crypto():
    """Explicit opt-in: deterministic fake hashing/verification.

    Request this fixture ONLY in tests that need the historical
    ``fake_hash_$test`` semantics (e.g. asserting hash round-trips without
    real Argon2). Every other test runs the real (test-cost) Argon2
    implementation.
    """
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        with patch.object(encryption, "verify_password", return_value=True):
            yield


@pytest.fixture
def lenient_email_validation():
    """Explicit opt-in: reserved-TLD email whitelist accommodation.

    Patches ``auth.passwords.validate_email`` AND the registration
    manager's imported reference so addresses on RFC 6761 reserved TLDs
    (``.test``/``.local``/``.example``/``.invalid``) pass after the real
    validator rejects them. The production validator is untouched for
    every test that does not request this fixture.
    """
    from src.core.auth import passwords as _auth_passwords
    from src.core.auth.managers import registration as _reg_module

    import src.tests._conftest.config_env as _config_env

    with patch.object(
        _auth_passwords, "validate_email", _config_env._test_always_valid_email
    ):
        with patch.object(
            _reg_module, "validate_email", _config_env._test_always_valid_email
        ):
            yield
