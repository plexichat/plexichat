"""
Validation utilities for migrations.

This module provides validators for migration files, checksums, and safety checks.
"""

import hashlib
import os
from pathlib import Path
import stat
import logging
import importlib.util
import inspect
import re
import threading
from typing import Dict, List, Tuple, Optional, Iterable

logger = logging.getLogger(__name__)

# Directory scans are the hot path for admin migration status/detail/rollback
# endpoints: every call used to re-list and re-sort the migrations directory.
# The file list only changes when entries are added/removed/renamed, which
# updates the directory mtime, so cache by that stamp. File *content* changes
# (checksums) are still read fresh by callers and never served from here.
_FILES_CACHE: Dict[str, Tuple[Optional[int], Tuple[Tuple[str, str], ...]]] = {}
_FILES_CACHE_LOCK = threading.Lock()


def _clear_files_cache() -> None:
    """Drop cached migration file listings (used by tests and tooling)."""
    with _FILES_CACHE_LOCK:
        _FILES_CACHE.clear()


# These versions were consolidated into migration 000. Their history records
# remain valid evidence of an older installation and must not make integrity
# checks fail merely because the retired source files are intentionally gone.
# Canonical home is validator.py; manager.py re-exports the name.
RETIRED_MIGRATIONS = {"002", "003", "004"}

_METADATA_RE = re.compile(r"MIGRATION_METADATA:\s*\n(\{.*?\})", re.DOTALL)

_SQL_LINE_COMMENT_RE = re.compile(r"--.*?$", re.MULTILINE)
_SQL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def _strip_sql_comments(sql: str) -> str:
    """Collapse SQL comments to whitespace before keyword screening.

    The destructive-SQL gate matches keyword pairs with ``\\bDROP\\s+TABLE\\b``
    style regexes. An inline comment between the keywords (``DROP/**/TABLE``)
    or a line comment (``DROP--note\\nTABLE``) breaks the ``\\s+`` match and
    would otherwise slip a destructive statement past the gate. Replacing
    comments with a single space restores the keyword adjacency the regexes
    rely on without altering any actual SQL token.
    """
    # Screening runs on inspect.getsource(), where a Python ``\\n`` escape is
    # two literal characters, not a newline. Decode the whitespace escapes so a
    # ``--`` line comment terminated by ``\\n`` is seen the same way the SQL
    # engine sees it at runtime (the escape becomes a real newline there).
    decoded = (
        sql.replace("\\r\\n", "\n")
        .replace("\\n", "\n")
        .replace("\\r", "\n")
        .replace("\\t", " ")
    )
    return _SQL_BLOCK_COMMENT_RE.sub(" ", _SQL_LINE_COMMENT_RE.sub(" ", decoded))


def migration_metadata_from_docstring(docstring: Optional[str]) -> dict:
    """Parse the MIGRATION_METADATA JSON block from a migration docstring."""
    if not docstring:
        return {}
    match = _METADATA_RE.search(docstring)
    if not match:
        return {}
    try:
        import json

        metadata = json.loads(match.group(1))
        return metadata if isinstance(metadata, dict) else {}
    except (ValueError, TypeError):
        return {}


def migration_is_irreversible(module) -> bool:
    """True when a loaded migration module declares itself irreversible."""
    return bool(
        migration_metadata_from_docstring(getattr(module, "__doc__", None)).get(
            "irreversible"
        )
    )


def warn_stale_pycache(migrations_dir: str) -> None:
    """Warn about compiled artifacts of retired migrations.

    Deleted migration sources can leave stale ``__pycache__`` entries behind;
    they are never loaded by this loader (only explicit ``.py`` paths are),
    but on upgraded databases their history rows still exist. Operators
    should remove them to avoid confusion:
    ``rm -rf src/core/migrations/migrations/__pycache__``
    """
    try:
        cache_dir = os.path.join(migrations_dir, "__pycache__")
        if not os.path.isdir(cache_dir):
            return
        stale = [
            name
            for name in os.listdir(cache_dir)
            if name.endswith(".pyc")
            and name.split("_", 1)[0][:3] in RETIRED_MIGRATIONS
            and any(name.startswith(v + "_") for v in RETIRED_MIGRATIONS)
        ]
        if stale:
            logger.warning(
                "Stale compiled artifacts for retired migrations found in %s (%s). "
                "They are ignored by the migration loader but should be cleaned "
                "up: delete the __pycache__ directory.",
                cache_dir,
                ", ".join(sorted(stale)),
            )
    except Exception as e:  # pragma: no cover - diagnostics only
        logger.debug(f"pycache staleness check failed: {e}")


def validate_migration_order(
    pending_versions: List[str], applied_versions: List[str]
) -> bool:
    """
    Validate that pending migration versions form a valid sequence.

    Handles complex migration states where versions may have been applied
    non-sequentially (e.g., 038 applied while 037 is still pending).
    A gap in pending versions is only treated as an error if the missing
    version is NEITHER pending NOR already applied.

    Args:
        pending_versions: List of pending migration versions to apply
        applied_versions: List of already applied migration versions

    Returns:
        True if order is valid

    Raises:
        ValueError: If there is a genuine gap (a version is neither
                    pending nor applied)
    """
    if not pending_versions:
        return True

    # Extract numeric prefixes from version strings
    def _extract_numeric(v: str) -> Optional[int]:
        match = re.match(r"^(\d+)", v)
        if match:
            return int(match.group(1))
        return None

    applied_nums = sorted(
        n for n in (_extract_numeric(v) for v in applied_versions) if n is not None
    )
    applied_set = set(applied_nums)
    pending_nums = sorted(
        n for n in (_extract_numeric(v) for v in pending_versions) if n is not None
    )

    if not pending_nums:
        return True

    # Log (but do not block) gaps in already-applied migrations
    if len(applied_nums) > 1:
        for i in range(1, len(applied_nums)):
            if applied_nums[i] != applied_nums[i - 1] + 1:
                logger.warning(
                    "Gap in applied migration versions: missing version between "
                    "%03d and %03d. This is informational only and will not "
                    "block new migrations.",
                    applied_nums[i - 1],
                    applied_nums[i],
                )

    # Check pending versions for gaps. A gap is only an error if the missing
    # version(s) are NEITHER pending NOR already applied.
    #
    # Examples of VALID states:
    #   - pending=[037, 039], applied={038}  -> 038 fills the gap
    #   - pending=[039],     applied={035}    -> nothing missing between
    #   - pending=[037, 038, 039]             -> fully sequential, no gap
    #
    # Examples of INVALID states:
    #   - pending=[037, 039], applied={}      -> 038 is truly missing
    #   - pending=[035, 040], applied={}      -> 036-039 are truly missing
    for i in range(1, len(pending_nums)):
        if pending_nums[i] != pending_nums[i - 1] + 1:
            missing = set(range(pending_nums[i - 1] + 1, pending_nums[i]))
            truly_missing = missing - applied_set
            if truly_missing:
                msg = (
                    "Gap in pending migration version sequence: missing version between "
                    f"{pending_nums[i - 1]:03d} and {pending_nums[i]:03d}. "
                    f"Neither pending nor applied: {sorted(truly_missing)}"
                )
                logger.error(msg)
                raise ValueError(msg)
            else:
                logger.info(
                    "Gap between pending migrations %03d and %03d is filled by "
                    "already-applied version(s): %s. Continuing.",
                    pending_nums[i - 1],
                    pending_nums[i],
                    sorted(missing),
                )

    # Log when first pending version is behind highest applied (common in
    # skip-and-catch-up scenarios), but don't treat it as a warning.
    if applied_nums:
        highest_applied = max(applied_nums)
        first_pending = pending_nums[0]
        if first_pending != highest_applied + 1:
            if first_pending < highest_applied:
                logger.info(
                    "First pending migration (%03d) is behind highest applied (%03d). "
                    "This is expected when migrations were applied non-sequentially.",
                    first_pending,
                    highest_applied,
                )
            else:
                logger.info(
                    "First pending migration (%03d) does not immediately follow "
                    "highest applied (%03d). Continuing.",
                    first_pending,
                    highest_applied,
                )

    return True


def _confined_migration_file(migrations_dir: str, filename: str) -> Optional[str]:
    """Return a discovered migration's real path, confined to ``migrations_dir``.

    Resolving both sides (rather than a string prefix check) defeats ``..``
    traversal, absolute components and symlinks planted inside the directory.
    None means the entry must never be opened or imported.
    """
    try:
        root = os.path.realpath(migrations_dir)
        candidate = os.path.realpath(os.path.join(root, filename))
        if not Path(candidate).is_relative_to(root):
            return None
        return candidate
    except (OSError, ValueError, RuntimeError):
        return None


def get_migration_files(migrations_dir: str) -> List[Tuple[str, str]]:
    """
    Scan migrations directory and return sorted migration files.

    Args:
        migrations_dir: Path to migrations directory

    Returns:
        List of tuples (version, file_path) sorted by version

    Raises:
        NotADirectoryError: If migrations directory doesn't exist
    """
    # One stat serves both the directory check and the cache version key.
    # ``os.path.isdir`` used to stat ``migrations_dir`` for the existence gate,
    # then the explicit ``os.stat`` below stat'd the same path again on every
    # admin migration status/detail poll.
    try:
        dir_stat = os.stat(migrations_dir)
    except OSError:
        logger.error(f"Migrations directory not found: {migrations_dir}")
        raise NotADirectoryError(f"Migrations directory not found: {migrations_dir}")
    if not stat.S_ISDIR(dir_stat.st_mode):
        logger.error(f"Migrations directory not found: {migrations_dir}")
        raise NotADirectoryError(f"Migrations directory not found: {migrations_dir}")
    stamp = dir_stat.st_mtime_ns
    with _FILES_CACHE_LOCK:
        cached = _FILES_CACHE.get(migrations_dir)
        if cached is not None and cached[0] == stamp:
            return list(cached[1])

    warn_stale_pycache(migrations_dir)

    migrations = []
    # The version prefix is the key migrations_history uses for BOTH the
    # applied-state record and the checksum baseline. Two files claiming one
    # number are therefore not cosmetic: on a shared database only one can
    # ever be recorded, and the other is either silently skipped forever or
    # wedges the next startup with "BLOCKED: checksum mismatch". The CI gate
    # (ci-tooling/check_migration_versions.py) rejects this in a single tree,
    # but it cannot see a rolling/blue-green deploy where two nodes carry
    # different files for the same version. Reject it here as well so every
    # node fails closed at discovery instead of applying an ambiguous set.
    # Group by the numeric value so differing zero-padding (015_ vs 15_)
    # cannot slip through as two distinct string versions.
    by_version: Dict[int, List[str]] = {}

    for filename in os.listdir(migrations_dir):
        if filename.endswith(".py") and filename != "__init__.py":
            # Extract version from filename (e.g., "001_description.py" -> "001")
            parts = filename.split("_")
            if not parts[0].isdigit():
                logger.warning(f"Skipping invalid migration filename: {filename}")
                continue

            version = parts[0]
            # ``filename`` comes from a directory listing, not a trusted
            # caller. A plain join lets a symlink (or a crafted name from a
            # hostile listing) resolve outside the migrations root, and the
            # loader later opens -- and imports -- the joined path. Confine
            # it with realpath + is_relative_to before any caller can use it.
            file_path = _confined_migration_file(migrations_dir, filename)
            if file_path is None:
                logger.warning(f"Skipping unsafe migration filename: {filename}")
                continue
            by_version.setdefault(int(version), []).append(filename)
            migrations.append((version, file_path))
            logger.debug(f"Discovered migration: {version} -> {filename}")

    collisions = {
        version: names
        for version, names in by_version.items()
        if len(names) > 1
    }
    if collisions:
        details = "; ".join(
            f"{version:03d}: {', '.join(sorted(names))}"
            for version, names in sorted(collisions.items())
        )
        raise ValueError(
            "Duplicate migration versions are not allowed: each version must "
            f"be owned by exactly one migration file ({details})"
        )

    # Sort by version number
    migrations.sort(key=lambda x: int(x[0]))

    logger.info(f"Found {len(migrations)} migration files in {migrations_dir}")
    result = tuple(migrations)
    with _FILES_CACHE_LOCK:
        _FILES_CACHE[migrations_dir] = (stamp, result)
    return list(result)


def calculate_checksum(content: bytes) -> str:
    """
    Calculate SHA256 checksum of file content.

    Args:
        content: File content as bytes

    Returns:
        Hex digest of SHA256 hash
    """
    if isinstance(content, str):
        content = content.encode("utf-8")
    sha256_hash = hashlib.sha256(content)
    return sha256_hash.hexdigest()


def validate_migration_file(file_path: str) -> bool:
    """
    Validate that a migration file has required structure.

    Args:
        file_path: Path to migration file

    Returns:
        True if valid

    Raises:
        ValueError: If file is invalid
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(file_path)

    spec = importlib.util.spec_from_file_location("migration_module", file_path)
    if not spec or not spec.loader:
        raise ValueError(f"Could not load migration file: {file_path}")

    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except FileNotFoundError:
        raise
    except Exception as e:
        raise ValueError(f"Error loading migration file {file_path}: {e}")

    if not hasattr(module, "up"):
        raise ValueError(f"Migration file {file_path} missing required up function")

    if not hasattr(module, "down"):
        # Irreversible migrations are documented as down-less: they must NOT
        # ship a fake/destructive no-op rollback. Requiring down() here would
        # contradict that contract, so the documented metadata is validated
        # instead.
        if migration_is_irreversible(module):
            logger.info(
                f"Migration file {file_path} has no down() - allowed because "
                "metadata marks it irreversible"
            )
        else:
            raise ValueError(
                f"Migration file {file_path} missing required down function "
                "(declare MIGRATION_METADATA with irreversible=true to opt out)"
            )

    # M5: screen the forward migration's SQL before it can ever execute.
    # validate_sql_safety alone is dead code unless something on the apply
    # path invokes it, so validation fails closed here when up() contains
    # destructive statements (DROP TABLE, TRUNCATE, DELETE without WHERE,
    # DROP DATABASE/SCHEMA). Only up() is screened strictly: down()
    # legitimately reverses DDL (e.g. dropping a table created by up()).
    try:
        up_source = inspect.getsource(module.up)
    except Exception as e:
        raise ValueError(
            f"Migration file {file_path} up() SQL safety screening failed: {e}"
        )
    try:
        _, up_warnings = validate_migration_up_sql(up_source)
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(
            f"Migration file {file_path} up() SQL safety screening failed: {e}"
        )
    for warning in up_warnings:
        logger.warning(f"Migration file {file_path} up(): {warning}")

    return True


def validate_checksum(
    file_path: str,
    expected_checksum: str,
    actual_checksum: Optional[str] = None,
) -> bool:
    """
    Validate that file content matches expected checksum.

    Args:
        file_path: Path to file (or identifier for test assertions)
        expected_checksum: Expected SHA256 checksum
        actual_checksum: Actual checksum to compare (optional)

    Returns:
        True if matches

    Raises:
        ValueError: If checksum mismatch
    """
    if actual_checksum is None:
        with open(file_path, "rb") as f:
            content = f.read()
        actual_checksum = calculate_checksum(content)

    if actual_checksum != expected_checksum:
        raise ValueError(
            f"Checksum mismatch for {file_path}. Expected {expected_checksum}, got {actual_checksum}"
        )

    return True


_DANGEROUS_SQL_PATTERNS: Iterable[tuple[re.Pattern[str], str]] = (
    (re.compile(r"\bDROP\s+DATABASE\b", re.IGNORECASE), "DROP DATABASE"),
    (re.compile(r"\bDROP\s+SCHEMA\b", re.IGNORECASE), "DROP SCHEMA"),
    (
        re.compile(r"\bTRUNCATE\s+(?:TABLE\s+)?migrations_history\b", re.IGNORECASE),
        "TRUNCATE migrations_history",
    ),
)

_WARNING_SQL_PATTERNS: Iterable[tuple[re.Pattern[str], str]] = (
    (re.compile(r"\bTRUNCATE\b", re.IGNORECASE), "TRUNCATE"),
    (re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE), "DROP TABLE"),
    (re.compile(r"\bALTER\s+TABLE\b", re.IGNORECASE), "ALTER TABLE"),
)


def validate_sql_safety(sql: str) -> tuple[bool, list[str]]:
    """
    Validate SQL safety for migration content.

    Args:
        sql: Raw SQL content

    Returns:
        (is_safe, warnings)

    Raises:
        ValueError: If dangerous SQL is detected
    """
    normalized_sql = _strip_sql_comments(sql).strip()

    for pattern, label in _DANGEROUS_SQL_PATTERNS:
        if pattern.search(normalized_sql):
            raise ValueError(f"Dangerous SQL detected: {label}")

    warnings: list[str] = []
    for pattern, label in _WARNING_SQL_PATTERNS:
        if pattern.search(normalized_sql):
            warnings.append(f"Potentially destructive SQL detected: {label}")

    return True, warnings


# M5: forward migrations (up()) must never silently destroy data. These
# patterns are hard blocks on the up() path only. down() is intentionally
# excluded: rollbacks legitimately reverse DDL (e.g. dropping a table that
# up() created), and the 000 rollback carries its own documented
# MIGRATIONS_ALLOW_DESTRUCTIVE_ROLLBACK guard.
_FORWARD_DANGEROUS_SQL_PATTERNS: Iterable[tuple[re.Pattern[str], str]] = (
    (re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE), "DROP TABLE"),
    (re.compile(r"\bTRUNCATE\b", re.IGNORECASE), "TRUNCATE"),
)

_DELETE_FROM_RE = re.compile(r"\bDELETE\s+FROM\b", re.IGNORECASE)
_WHERE_RE = re.compile(r"\bWHERE\b", re.IGNORECASE)


def _contains_bare_delete(sql: str) -> bool:
    """True when any statement DELETEs without a WHERE clause."""
    stripped = _strip_sql_comments(sql)
    for statement in stripped.split(";"):
        if _DELETE_FROM_RE.search(statement) and not _WHERE_RE.search(statement):
            return True
    return False


def validate_migration_up_sql(sql: str) -> tuple[bool, list[str]]:
    """
    Strict SQL safety gate for a forward migration (up()).

    Blocks destructive statements that must never run implicitly against
    production data: DROP TABLE, TRUNCATE, DELETE without WHERE, plus
    everything validate_sql_safety already rejects (DROP DATABASE/SCHEMA,
    TRUNCATE of the migrations history table).

    Args:
        sql: Source text of the migration's up() function

    Returns:
        (is_safe, warnings) for non-blocking observations (e.g. ALTER TABLE)

    Raises:
        ValueError: If destructive SQL is detected
    """
    _, warnings = validate_sql_safety(sql)

    # Screen the comment-stripped form so an inline/line comment cannot split
    # a keyword pair (DROP/**/TABLE) and evade the forward-migration gate.
    normalized_sql = _strip_sql_comments(sql)
    for pattern, label in _FORWARD_DANGEROUS_SQL_PATTERNS:
        if pattern.search(normalized_sql):
            raise ValueError(
                f"Dangerous SQL detected in migration up(): {label} - "
                "forward migrations must not drop or truncate tables"
            )

    if _contains_bare_delete(sql):
        raise ValueError(
            "Dangerous SQL detected in migration up(): DELETE without WHERE - "
            "forward migrations must not delete unscoped rows"
        )

    return True, warnings
