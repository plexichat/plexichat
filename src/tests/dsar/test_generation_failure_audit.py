"""A failed manual DSAR generation must leave an auditable FAILED event."""

from __future__ import annotations

import json
import uuid
from unittest.mock import patch

import pytest

pytestmark = pytest.mark.integration


def _entries(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_generate_logs_failed(db, auth_manager, pii_gen, tmp_path, monkeypatch):
    from src.core.dsar import setup as dsar_setup
    from src.core.dsar import request_data_export
    from src.core.dsar.audit_log import DSARLog
    from src.core.dsar.manager import DSARManager
    from src.utils import encryption

    dsar_setup(db)
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=f"failaudit_{uuid.uuid4().hex[:10]}",
            email=pii_gen.email(),
            password="TestPass123!",
        )
    req = request_data_export(user.id, format="json")
    db.execute(
        "UPDATE dsar_requests SET status = 'approved' WHERE id = ?", (req["id"],)
    )

    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(
        DSARManager,
        "_get_audit_log",
        lambda self: DSARLog(file_path=str(path)),
    )

    with patch(
        "src.core.dsar.collector.DataCollector.collect_all",
        side_effect=RuntimeError("collector exploded"),
    ):
        with pytest.raises(RuntimeError, match="collector exploded"):
            DSARManager(db).generate_manual(req["id"], admin_id=1)

    entries = _entries(path)
    failed = [e for e in entries if e["action"] == "FAILED"]
    assert len(failed) == 1
    assert failed[0]["user_id"] == user.id
    assert failed[0]["metadata"]["request_id"] == req["id"]
    assert failed[0]["metadata"]["admin_id"] == 1
    assert "collector exploded" in failed[0]["metadata"]["error"]
    assert not any(e["action"] in ("READY", "EXPORTED") for e in entries)
    assert DSARLog(file_path=str(path)).verify_chain()[0] is True
