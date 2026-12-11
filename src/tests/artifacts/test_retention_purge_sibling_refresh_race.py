"""Sibling-refresh races in the artifact retention purge.

``purge_expired`` used to SELECT artifacts past ``expires_at``, then call
``ArtifactManager.delete`` unconditionally -- erasing the row, its cascade
children and (best-effort) its media. Every worker runs this sweep against
the same shared table, and a sibling can refresh a due artifact's retention
after the snapshot: a policy update recomputing ``expires_at`` (to a future
deadline or ``None``) or a per-server override change. The old sweep then
permanently deleted a just-refreshed, live artifact.

The purge now claims each due row first with a conditional
``rev = rev + 1`` UPDATE restating the snapshot expiry, and the delete
restates the claimed revision + snapshot expiry in SQL, so a refresh
landing before the claim or between claim and row delete wins the row.
These tests splice the sibling writes between the sweep's phases against
the real test database (the ``db`` fixture is a shared migrated SQLite).
"""

import time

import pytest

from src.core.artifacts.manager import ArtifactManager
from src.core.artifacts.repository import (
    append_artifact_op,
    get_artifact,
    list_artifact_ops,
)
from src.core.artifacts.retention import _apply_retention_windows, purge_expired

pytestmark = pytest.mark.unit


def _past_ms() -> int:
    return int(time.time() * 1000) - 100_000


def _future_ms() -> int:
    return int(time.time() * 1000) + 100_000_000


class _SplicingDB:
    """Delegate to the real db, firing a one-shot sibling write mid-sweep.

    ``hook`` runs (against the real db) immediately before the first
    statement matching ``predicate`` is delegated -- e.g. the purge claim
    UPDATE, or the guarded row DELETE.
    """

    def __init__(self, real):
        self._real = real
        self.predicate = None
        self.hook = None

    def __getattr__(self, name):
        return getattr(self._real, name)

    def _maybe_fire(self, sql):
        if self.hook is None or self.predicate is None:
            return
        if self.predicate(sql):
            hook, self.hook = self.hook, None
            hook()

    def execute(self, sql, params=()):
        self._maybe_fire(sql)
        return self._real.execute(sql, params)

    def execute_many(self, sql, params=()):
        self._maybe_fire(sql)
        return self._real.execute_many(sql, params)


def test_refresh_between_snapshot_and_claim_survives(db, artifact_builder):
    expired = artifact_builder(db, author_id=1, expires_at=_past_ms(), title="due")
    append_artifact_op(db, expired.id, "edit", 1, {"delta": "x"})

    splicing = _SplicingDB(db)
    splicing.predicate = lambda sql: sql.startswith(
        "UPDATE artifacts SET rev = rev + 1"
    )

    def sibling_refresh():
        # A sibling worker clears the retention policy after our snapshot:
        # the real refresh path recomputes expires_at -> NULL.
        ArtifactManager(db, {}).update(expired.id, retention_policy=None)

    splicing.hook = sibling_refresh

    assert purge_expired(splicing) == 0

    survivor = get_artifact(db, expired.id)
    assert survivor is not None
    assert survivor.expires_at is None
    assert list_artifact_ops(db, expired.id) != []


def test_refresh_between_claim_and_row_delete_survives(db, artifact_builder):
    expired = artifact_builder(db, author_id=1, expires_at=_past_ms(), title="due")
    append_artifact_op(db, expired.id, "edit", 1, {"delta": "x"})

    splicing = _SplicingDB(db)
    splicing.predicate = lambda sql: sql.startswith("DELETE FROM artifacts")

    def sibling_refresh():
        # A sibling extends the expiry after our claim but before the
        # guarded row delete: the delete must restate the claim and lose.
        db.execute(
            "UPDATE artifacts SET expires_at = ? WHERE id = ?",
            (_future_ms(), expired.id),
        )

    splicing.hook = sibling_refresh

    assert purge_expired(splicing) == 0

    survivor = get_artifact(db, expired.id)
    assert survivor is not None
    assert survivor.expires_at is not None and survivor.expires_at > _past_ms()
    # The losing sweep must not have touched the cascade children either.
    assert list_artifact_ops(db, expired.id) != []


def test_unrefreshed_expired_artifact_is_purged(db, artifact_builder):
    expired = artifact_builder(db, author_id=1, expires_at=_past_ms(), title="due")
    append_artifact_op(db, expired.id, "edit", 1, {"delta": "x"})

    assert purge_expired(db) == 1
    assert get_artifact(db, expired.id) is None
    assert list_artifact_ops(db, expired.id) == []


def test_guarded_delete_rejects_stale_snapshot_directly(db, artifact_builder):
    # The manager-level guard, exercised without the sweep: a delete bound
    # to a snapshot the row no longer carries must not remove anything.
    artifact = artifact_builder(db, author_id=1, expires_at=_past_ms())
    append_artifact_op(db, artifact.id, "edit", 1, {"delta": "x"})
    future = _future_ms()
    db.execute(
        "UPDATE artifacts SET expires_at = ? WHERE id = ?", (future, artifact.id)
    )

    manager = ArtifactManager(db, {})
    assert (
        manager.delete(
            artifact.id,
            purge_media=True,
            expected_expires_at=_past_ms(),
            expected_rev=artifact.rev,
        )
        is False
    )
    survivor = get_artifact(db, artifact.id)
    assert survivor is not None
    assert survivor.expires_at == future
    assert list_artifact_ops(db, artifact.id) != []


def test_retention_window_apply_does_not_overwrite_sibling_expiry(db, artifact_builder):
    # _apply_retention_windows SELECTs rows with NULL expires_at and a
    # policy; its UPDATE must restate that so a sibling-set expiry survives.
    artifact = artifact_builder(
        db,
        author_id=1,
        expires_at=None,
        retention_policy={"days": 1},
        title="windowed",
    )
    future = _future_ms()

    splicing = _SplicingDB(db)
    splicing.predicate = lambda sql: "SET expires_at" in sql

    def sibling_sets_expiry():
        db.execute(
            "UPDATE artifacts SET expires_at = ? WHERE id = ?",
            (future, artifact.id),
        )

    splicing.hook = sibling_sets_expiry

    _apply_retention_windows(splicing, {})

    survivor = get_artifact(db, artifact.id)
    assert survivor is not None
    assert survivor.expires_at == future
