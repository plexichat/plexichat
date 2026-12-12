"""Sibling-refresh race for SUM artifacts in the retention purge.

``ArtifactManager.delete`` with retention guards (``expected_expires_at`` /
``expected_rev``) used to purge the linked Sum workbook BEFORE the guarded
row delete: ``_purge_sum_workbook`` erased the workbook blobs and, via
Sum's own unguarded internal artifact delete, the artifact row itself. A
sibling refresh (a retention policy update recomputing ``expires_at``)
landing after the manager's snapshot check but before that purge was
therefore lost twice over: the refreshed artifact's workbook was already
gone, and its row was deleted by the unguarded Sum-internal delete even
though the manager's guarded delete then correctly affected zero rows.

The guarded path now only validates the Sum link read-only up front, runs
the guarded row delete first, and purges the workbook (blobs/metadata
only) only when that delete provably won the row -- the same
delete-then-unlink ordering as the chunked-upload and media-proxy expiry
sweeps. These tests splice the sibling refresh between the snapshot and
the guarded DELETE against the real test database, with a recording stub
for the Sum domain manager (mirroring
``test_sum_workbook_id_strict_boundary``).
"""

import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.artifacts.manager import ArtifactManager
from src.core.artifacts.repository import get_artifact
from src.core.suite import sum as sum_domain

pytestmark = pytest.mark.unit


def _past_ms() -> int:
    return int(time.time() * 1000) - 100_000


def _future_ms() -> int:
    return int(time.time() * 1000) + 100_000_000


class _SplicingDB:
    """Delegate to the real db, firing a one-shot sibling write mid-delete."""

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


class _SumDomainStub:
    """Record purge attempts; report a consistent artifact/workbook link."""

    def __init__(self, artifact_id):
        self.purges = []
        self.manager = SimpleNamespace(
            _db=SimpleNamespace(
                fetch_one=lambda sql, params: {"artifact_id": artifact_id}
            ),
            purge_workbook_by_id=self._purge,
        )

    def _purge(self, workbook_id, purge_artifact=True):
        self.purges.append((workbook_id, purge_artifact))
        return True


def _sum_artifact(db, artifact_builder):
    return artifact_builder(
        db,
        author_id=1,
        artifact_type="sum",
        title="wb",
        payload={"workbook_id": "55"},
        expires_at=_past_ms(),
    )


def test_guarded_sum_delete_losing_to_sibling_refresh_never_purges_workbook(
    db, artifact_builder
):
    artifact = _sum_artifact(db, artifact_builder)
    stub = _SumDomainStub(artifact_id=artifact.id)
    future = _future_ms()

    splicing = _SplicingDB(db)
    splicing.predicate = lambda sql: sql.startswith("DELETE FROM artifacts")

    def sibling_refresh():
        # A sibling extends the expiry after the sweep's snapshot but
        # before the guarded row delete: the delete must lose, and the
        # workbook purge must never run for a row this delete did not win.
        db.execute(
            "UPDATE artifacts SET expires_at = ? WHERE id = ?",
            (future, artifact.id),
        )

    splicing.hook = sibling_refresh

    with patch.object(sum_domain, "get_manager", return_value=stub.manager):
        result = ArtifactManager(splicing, {}).delete(
            artifact.id,
            purge_media=False,
            emit_event=False,
            expected_expires_at=artifact.expires_at,
            expected_rev=artifact.rev,
        )

    assert result is False
    assert stub.purges == []
    survivor = get_artifact(db, artifact.id)
    assert survivor is not None
    assert survivor.expires_at == future


def test_guarded_sum_delete_winning_purges_workbook_blobs_only(
    db, artifact_builder
):
    artifact = _sum_artifact(db, artifact_builder)
    stub = _SumDomainStub(artifact_id=artifact.id)

    with patch.object(sum_domain, "get_manager", return_value=stub.manager):
        result = ArtifactManager(db, {}).delete(
            artifact.id,
            purge_media=False,
            emit_event=False,
            expected_expires_at=artifact.expires_at,
            expected_rev=artifact.rev,
        )

    assert result is True
    assert get_artifact(db, artifact.id) is None
    # The artifact row was removed by the guarded delete itself, so the
    # deferred workbook purge must not attempt a second artifact delete.
    assert stub.purges == [(55, False)]
