"""SEC-247: bound the caller-supplied recording_file_ids fan-out.

Artifact payloads are user-editable; ``recording_file_ids`` is walked for
per-item media deletes/transcodes when the artifact is purged. Without a cap,
one small create/update request can persist an arbitrarily long id list and
amplify into unbounded per-item work. The over-cap canary below fails on the
pre-fix tree (no exception raised) and passes once the cap lands.
"""

import pytest
from pydantic import ValidationError

from src.api.schemas.artifacts import (
    MAX_RECORDING_FILE_IDS,
    ArtifactCreateRequest,
    ArtifactUpdateRequest,
)


def _ids(n):
    return [str(1000 + i) for i in range(n)]


def test_over_cap_recording_file_ids_is_rejected():
    over_cap = _ids(MAX_RECORDING_FILE_IDS + 1)
    with pytest.raises(ValidationError, match="recording_file_ids"):
        ArtifactCreateRequest(
            artifact_type="upload",
            title="canary",
            payload={"recording_file_ids": over_cap},
        )


def test_at_cap_recording_file_ids_is_accepted():
    at_cap = _ids(MAX_RECORDING_FILE_IDS)
    req = ArtifactCreateRequest(
        artifact_type="upload",
        title="canary",
        payload={"recording_file_ids": at_cap},
    )
    assert len(req.payload["recording_file_ids"]) == MAX_RECORDING_FILE_IDS


def test_update_request_also_enforces_cap():
    over_cap = _ids(MAX_RECORDING_FILE_IDS + 2)
    with pytest.raises(ValidationError, match="recording_file_ids"):
        ArtifactUpdateRequest(payload={"recording_file_ids": over_cap})


def test_cap_is_a_positive_module_constant():
    assert isinstance(MAX_RECORDING_FILE_IDS, int)
    assert 0 < MAX_RECORDING_FILE_IDS <= 1000
