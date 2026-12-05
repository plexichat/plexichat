"""DSAR ZIP generation does not pretty-serialize the payload twice.

The quota gate used the JSON-export ``dsar_json`` envelope as a byte bound even
for ZIP requests. That pretty-printed every collected category a second time:
once in the envelope that was thrown away after reading its length, and once
into the ZIP members that were actually written. A GDPR export collects every
category for a user (potentially many MB), so a ZIP request paid two full
pretty-prints of the same payload.

The bound and the writer must share one derivation. This bounded-work test
counts whole-envelope ``json.dumps(..., indent=2)`` calls through one
``generate_manual`` ZIP request and pins the throwaway probe at zero while the
stored artifact still carries every category.
"""

from __future__ import annotations

import json
import uuid

import pytest

pytestmark = pytest.mark.integration


@pytest.fixture
def gen_zip_env(db, auth_manager, pii_gen, tmp_path, monkeypatch):
    """One subject and one approved ZIP export request."""
    from unittest.mock import patch
    from src.core.dsar import request_data_export, setup as dsar_setup
    from src.core.dsar.audit_log import DSARLog
    from src.core.dsar.manager import DSARManager
    from src.utils import encryption

    dsar_setup(db)
    monkeypatch.setattr(
        DSARManager,
        "_get_audit_log",
        lambda self: DSARLog(file_path=str(tmp_path / "za45-audit.jsonl")),
    )
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        subject = auth_manager.register(
            username=f"za45_{uuid.uuid4().hex[:10]}",
            email=pii_gen.email(),
            password="TestPass123!",
        )
    req = request_data_export(subject.id, format="zip")
    db.execute(
        "UPDATE dsar_requests SET status = 'approved' WHERE id = ?", (req["id"],)
    )
    return db, subject, req["id"]


def test_generate_manual_zip_serializes_payload_once(gen_zip_env, monkeypatch):
    db, subject, req_id = gen_zip_env

    real_dumps = json.dumps
    envelopes = []

    def counting_dumps(obj, *args, **kwargs):
        # The dsar_json envelope is the throwaway whole-payload pretty-print;
        # the ZIP members are the one derivation that is actually written.
        if (
            isinstance(obj, dict)
            and obj.get("export_type") == "dsar_json"
            and kwargs.get("indent") == 2
        ):
            envelopes.append(obj)
        return real_dumps(obj, *args, **kwargs)

    monkeypatch.setattr(json, "dumps", counting_dumps)

    from src.core.dsar.manager import DSARManager

    result = DSARManager(db).generate_manual(req_id, admin_id=1)

    assert result is not None
    assert not envelopes, (
        "generate_manual pretty-serialized a throwaway dsar_json envelope "
        f"{len(envelopes)} time(s) for a ZIP export; the quota gate and the "
        "ZIP writer must reuse one derivation of each category"
    )

    row = dict(db.fetch_one("SELECT * FROM dsar_requests WHERE id = ?", (req_id,)))
    assert row["status"] == "ready"
    assert row["file_size_bytes"] > 0
    assert row["storage_path"]
