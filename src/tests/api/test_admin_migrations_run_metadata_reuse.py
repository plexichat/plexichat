"""Regression: run_migration reuses the metadata it already parsed.

The irreversible-delay gate must not re-scan the migration version list / re-parse
the same migration file a second time for a value the route already has in hand.
"""

import asyncio
from unittest.mock import MagicMock, patch

from src.api.routes.admin import migrations as migrations_route
from src.api.routes.admin.migrations import MigrationRunRequest


def _run(manager, body):
    with (
        patch.object(migrations_route, "check_host_restriction"),
        patch.object(migrations_route, "require_admin_permission", return_value=1),
        patch.object(migrations_route, "require_approved_request"),
        patch.object(migrations_route, "log_admin_mutation"),
    ):
        return asyncio.run(
            migrations_route.run_migration(
                MagicMock(), "025", body, manager=manager
            )
        )


def test_run_migration_reuses_parsed_metadata_for_gate():
    manager = MagicMock()
    metadata = {"irreversible": True, "depends_on": ["024"]}
    manager.tracker.get_migration_metadata.return_value = metadata
    manager.tracker.can_run_irreversible_migration.return_value = (True, "ok")
    manager.apply_migration.return_value = {
        "success": True,
        "version": "025",
        "message": "OK",
        "dry_run": True,
    }

    result = _run(manager, MigrationRunRequest(dry_run=True))

    assert result.success is True
    # Metadata is resolved exactly once; the gate reuses it via the metadata=
    # kwarg instead of re-reading the migration version list/file for the same
    # version (all other gate call sites already do this).
    assert manager.tracker.get_migration_metadata.call_count == 1
    gate = manager.tracker.can_run_irreversible_migration.call_args
    assert gate.kwargs.get("metadata") is metadata
