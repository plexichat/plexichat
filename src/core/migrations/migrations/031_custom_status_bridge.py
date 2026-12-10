"""
Migration 031: custom-status bridge.

Version 031 carried the custom-status schema work before it was folded into
migration 032; nothing schema-related remains at this version. The order
validator only tolerates a gap when the missing version is already recorded
as applied, so fresh databases refuse to migrate past 030. This bridge records
version 031 again without touching the schema, keeping the sequence contiguous
on both fresh and already-migrated installations. No tables, columns or
indexes belong to it, so there is nothing to create or drop.
"""

import utils.logger as logger


def up(db):
    """Record version 031 without changing the schema."""
    logger.info("Migration 031: custom-status bridge (no schema change)")


def down(db):
    """No-op rollback - the bridge owns no schema objects."""
