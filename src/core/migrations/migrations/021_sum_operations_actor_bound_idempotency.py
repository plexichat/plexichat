"""
Migration 021: scope PlexiSum operation-id idempotency to the actor.

``operation_id`` is chosen by the client. Keying it only by workbook let one
editor of a shared workbook replay or suppress another editor's operation.
Replace the workbook-only unique index with one that also carries actor_id;
existing rows cannot collide under the new key because the old index already
made (workbook_id, operation_id) unique.
"""

import logging

logger = logging.getLogger(__name__)

OLD_INDEX = "idx_sum_operations_workbook_operation"
NEW_INDEX = "idx_sum_operations_workbook_actor_operation"


def up(db):
    db.execute(f"DROP INDEX IF EXISTS {OLD_INDEX}")
    db.execute(
        f"CREATE UNIQUE INDEX IF NOT EXISTS {NEW_INDEX} "
        "ON sum_operations(workbook_id, actor_id, operation_id)"
    )
    logger.info("Migration 021: operation-id idempotency is now actor-bound")


def down(db):
    db.execute(f"DROP INDEX IF EXISTS {NEW_INDEX}")
    db.execute(
        f"CREATE UNIQUE INDEX IF NOT EXISTS {OLD_INDEX} "
        "ON sum_operations(workbook_id, operation_id)"
    )
