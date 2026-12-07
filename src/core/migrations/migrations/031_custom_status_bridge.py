"""
Migration 31: bridge for the pruned migration series.

Version 031 no longer has a migration file: the custom-status work that once
lived here was folded into 032, and older migrations were pruned away. The
order validator only tolerates a gap when the missing version is already
recorded as applied, so a database created after the prune (every fresh
install, and every test fixture that builds a new database) refused to migrate
at all with ``Gap in pending migration version sequence: missing version
between 030 and 032``. Long-lived databases were unaffected because they still
carry an applied row for 031.

This file exists only to make the sequence contiguous again. It changes no
schema, so applying it to an old database is a no-op beyond recording the
version it already implies, and a fresh database simply runs it in order.
"""

import utils.logger as logger


def up(db):
    """Record version 31; the custom-status column lives in migration 32."""
    logger.info("Migration 31: bridge migration, no schema change")


def down(db):
    """Nothing to undo: this migration never touched the schema."""
