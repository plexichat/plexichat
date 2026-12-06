"""Regression: the admin banned-username writer must canonicalize its pattern.

``BlacklistManager.add_pattern`` stores ``pattern.lower().strip()`` and its
derived plan folds stored literal patterns the same way before comparing to a
normalized username. ``admin.add_banned_username`` -- the writer behind
``POST /admin/security/banned-usernames`` and forced username changes -- stored
the raw pattern. Because ``username_blacklist.pattern`` carries a
case-/whitespace-sensitive ``UNIQUE`` constraint, a case or whitespace variant
of an existing ban inserted a SECOND addressable row that blocks the same
canonical username: deleting one row leaves the ban live, and an exact-spelling
duplicate that is cleanly rejected is indistinguishable from a variant that
silently succeeds.

Non-vacuous: the exact-spelling control proves the UNIQUE guard is reached;
both variant assertions fail on the unpatched tree.
"""

import sqlite3

from src.core.admin.users import add_banned_username


class _BlacklistDB:
    """Minimal DB double enforcing UNIQUE(pattern) like the SQLite table."""

    def __init__(self):
        self.rows = []
        self._seen = set()

    def execute(self, query, params=()):
        if "INSERT INTO username_blacklist" not in query:
            return None
        pattern = params[0]
        if pattern in self._seen:
            raise sqlite3.IntegrityError(
                "UNIQUE constraint failed: username_blacklist.pattern"
            )
        self._seen.add(pattern)
        self.rows.append(
            {"pattern": pattern, "reason": params[2], "created_by": params[3]}
        )
        return None

    def patterns(self):
        return [row["pattern"] for row in self.rows]


def test_admin_ban_pattern_is_stored_in_canonical_form():
    db = _BlacklistDB()
    assert add_banned_username(db, "  Admin  ", "reason", 1) is True
    assert db.patterns() == ["admin"]


def test_case_and_whitespace_variants_cannot_create_second_ban_row():
    db = _BlacklistDB()
    assert add_banned_username(db, "admin", "first", 1) is True
    # Exact spelling takes the UNIQUE guard and is rejected on both trees.
    assert add_banned_username(db, "admin", "duplicate", 1) is False
    # Variant spellings name the SAME canonical ban; pre-fix both INSERT a
    # second row that blocks the same principal under a different spelling.
    assert add_banned_username(db, "ADMIN", "variant", 1) is False
    assert add_banned_username(db, "  admin\t", "variant", 1) is False
    assert db.patterns() == ["admin"]
