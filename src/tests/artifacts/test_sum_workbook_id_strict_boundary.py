"""Strict-id gate for the linked PlexiSum workbook id on artifact deletion.

SUM artifact payloads are user-editable metadata. ``ArtifactManager.delete()``
routes a SUM artifact through ``_purge_sum_workbook``, which normalised
``payload["workbook_id"]`` with a bare ``int()`` before two decisive hops: a DB
lookup (``SELECT ... FROM sum_workbooks WHERE id = ?``) and a destructive
``purge_workbook_by_id(...)`` that erases the workbook, its blob, and its linked
artifact. ``int()`` launders coercible tokens into a *different* workbook id
(``"1_2"``->12, ``"٤٢"``->42, ``True``->1, ``5.9``->5, oversized, negatives), so
deleting one artifact could look up and purge somebody else's workbook. These
tests pin a strict snowflake gate on that metadata field.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.artifacts.manager import ArtifactManager
from src.core.artifacts.models import Artifact, ArtifactStatus, ArtifactType
from src.core.suite import sum as sum_domain


class _SumDomainStub:
    """Record the exact workbook id the purge path looks up and deletes."""

    def __init__(self, artifact_id):
        self.lookups = []
        self.purges = []
        self._artifact_id = artifact_id
        self.manager = SimpleNamespace(
            _db=SimpleNamespace(fetch_one=self._fetch_one),
            purge_workbook_by_id=self._purge,
        )

    def _fetch_one(self, sql, params):
        self.lookups.append(params[0])
        # A consistent link so the guard proceeds to the purge hop.
        return {"artifact_id": self._artifact_id}

    def _purge(self, workbook_id, purge_artifact=True):
        self.purges.append(workbook_id)
        return True


def _sum_artifact(workbook_id):
    return Artifact(
        id=100,
        conversation_id=None,
        channel_id=None,
        server_id=None,
        author_id=7,
        artifact_type=ArtifactType.SUM,
        title="wb",
        summary=None,
        status=ArtifactStatus.LIVE,
        recorded=False,
        has_transcript=False,
        payload={"workbook_id": workbook_id},
        created_at=0,
        updated_at=0,
    )


# (raw payload value, id a bare int() would hand to the DB lookup / purge)
_HOSTILE_IDS = [
    ("1_2", 12),  # PEP-515 underscore -> a different workbook
    ("٤٢", 42),  # Arabic-Indic digits -> 42
    ("４２", 42),  # fullwidth digits -> 42
    (True, 1),  # bool -> workbook 1
    (5.9, 5),  # truncated fraction -> 5
    (2**70, 2**70),  # beyond the snowflake ceiling
    ("-5", -5),  # negative workbook id
]


@pytest.mark.parametrize("raw,laundered", _HOSTILE_IDS)
def test_hostile_workbook_id_never_reaches_lookup_or_purge(raw, laundered):
    stub = _SumDomainStub(artifact_id=100)
    mgr = ArtifactManager(db=SimpleNamespace())

    with patch.object(sum_domain, "get_manager", return_value=stub.manager):
        with pytest.raises(ValueError):
            mgr._purge_sum_workbook(_sum_artifact(raw))

    assert stub.lookups == [], (
        f"workbook_id {raw!r} reached the sum_workbooks DB lookup as {laundered!r}"
    )
    assert stub.purges == [], (
        f"workbook_id {raw!r} reached the destructive purge as {laundered!r}"
    )


def test_canonical_workbook_id_still_reaches_lookup_and_purge():
    """Non-vacuous control: the harness really exercises both decisive hops."""
    stub = _SumDomainStub(artifact_id=100)
    mgr = ArtifactManager(db=SimpleNamespace())

    with patch.object(sum_domain, "get_manager", return_value=stub.manager):
        assert mgr._purge_sum_workbook(_sum_artifact("55")) is True

    assert stub.lookups == [55]
    assert stub.purges == [55]
