"""Core artifact deletes must leave a tamper-evident audit row.

The REST export/upload paths now record privileged actions through the shared
admin audit sink, but ``ArtifactManager.delete`` — the core choke point used by
the delete route, retention cleanup and internal callers — erased the row
without any attributable entry. A successful delete now emits
``log_admin_action`` with the (server-authenticated) actor and the deleted
artifact; a delete that removed nothing emits nothing.

Run with::

    pytest -n 0 -q src/tests/artifacts/test_manager_delete_audit.py
"""

import pytest

import src.core.admin.permissions as admin_perms
from src.core.artifacts.manager import ArtifactManager

pytestmark = pytest.mark.unit


@pytest.fixture
def audit_calls(monkeypatch):
    calls = []

    def _sink(
        db, admin_id, action, target_type, target_id=None, details=None, *a, **kw
    ):
        calls.append(
            {
                "actor": admin_id,
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "details": details,
            }
        )
        return True

    monkeypatch.setattr(admin_perms, "log_admin_action", _sink)
    return calls


def test_successful_delete_is_audited_with_actor_and_artifact(
    db, artifact_builder, audit_calls
):
    artifact = artifact_builder(db, author_id=1)
    assert ArtifactManager(db, {}).delete(artifact.id, purging_user_id=4242) is True

    assert len(audit_calls) == 1
    row = audit_calls[0]
    assert row["actor"] == 4242
    assert row["action"] == "artifact.delete"
    assert row["target_type"] == "artifact"
    assert row["target_id"] == artifact.id
    assert row["details"]["artifact_type"] == "whiteboard"


def test_delete_without_actor_uses_system_identity(db, artifact_builder, audit_calls):
    artifact = artifact_builder(db, author_id=1)
    assert ArtifactManager(db, {}).delete(artifact.id) is True
    # ``admin_id`` is an integer column; 0 is its "no resolvable actor" value.
    assert audit_calls[0]["actor"] == 0


def test_failed_delete_is_not_audited(db, audit_calls):
    assert ArtifactManager(db, {}).delete(9_400_001) is False
    assert audit_calls == []
