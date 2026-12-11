"""Regression: DSAR expired-export cleanup must stay inside the export root.

``dsar_requests.storage_path`` is read back from a table shared with other
workers. The expiry sweep feeds it to a scrub whose legacy local fallback
deletes absolute paths verbatim, so a tampered row must not turn TTL cleanup
into an arbitrary-file delete or into deletion of another subject's export.
"""

from __future__ import annotations

import time

import pytest

import utils.config as config
from src.core.dsar.harvester import DSARHarvester
from src.core.dsar.manager import DSARManager


class _AuditStub:
    def log_deletion_event(self, *args, **kwargs):
        return None


class _FakeCursor:
    rowcount = 1

    def close(self):
        pass


class _FakeDB:
    def __init__(self, rows):
        self._rows = rows
        self.updated = []

    def fetch_all(self, sql, params=()):
        if "dsar_requests" in sql and "status = 'ready'" in sql:
            return self._rows
        # The multi-node sweep identifies its claimed rows by per-cycle token.
        if "claim_token" in sql and "dsar_requests" in sql:
            return [{"id": row["id"]} for row in self._rows]
        return []

    def execute(self, sql, params=()):
        self.updated.append((sql, params))
        return _FakeCursor()


@pytest.fixture
def export_env(tmp_path, monkeypatch):
    root = tmp_path / "exports" / "dsar"
    root.mkdir(parents=True)
    cfg = {
        "media": {"storage_backend": "local"},
        "dsar": {"local_path": str(root)},
    }
    monkeypatch.setattr(config, "get", lambda key, default=None: cfg.get(key, default))
    monkeypatch.setattr(DSARHarvester, "_sweep_orphaned_files", lambda self: None)
    monkeypatch.setattr(DSARManager, "_get_audit_log", lambda self: _AuditStub())
    return root


def _row(request_id, path, *, user_id=1):
    return {
        "id": request_id,
        "user_id": user_id,
        "status": "ready",
        "expires_at": int(time.time()) - 60,
        "storage_backend": "local",
        "storage_path": path,
    }


def _cleanup(rows):
    db = _FakeDB(rows)
    DSARHarvester(db)._cleanup_expired()
    return db


def test_expired_sweep_ignores_absolute_path_outside_export_root(export_env, tmp_path):
    victim = tmp_path / "outside-absolute-victim.txt"
    victim.write_text("keep me")
    db = _cleanup([_row(9300000001, str(victim))])
    assert victim.exists(), "TTL cleanup must not delete a file outside the export root"
    assert not db.updated, "an unsafe row must not be flipped to expired"


def test_expired_sweep_ignores_traversal_path(export_env, tmp_path):
    victim = tmp_path / "outside-traversal-victim.txt"
    victim.write_text("keep me")
    _cleanup([_row(9300000002, "../../outside-traversal-victim.txt")])
    assert victim.exists()


def test_expired_sweep_still_deletes_in_root_export(export_env):
    rid = 9300000003
    artifact = export_env / "dsar" / "2026" / "11" / f"dsar_{rid}.json"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("{}")
    db = _cleanup([_row(rid, f"dsar/2026/11/dsar_{rid}.json")])
    assert not artifact.exists(), "a legitimate in-root export must still be scrubbed"
    assert db.updated, "a safe row must still be flipped to expired"


def test_expired_sweep_rejects_symlink_alias_to_other_subjects_in_root_export(
    export_env,
):
    """Expiry binding must apply to the resolved name, not only the link name.

    An innocuous in-root link resolving to another subject's
    ``dsar_<victim_id>.json`` is inside the root, so containment plus a
    stored-name check would claim and scrub it as this row's export.
    """
    victim_id = 9300000005
    victim = export_env / "dsar" / "2026" / "11" / f"dsar_{victim_id}.json"
    victim.parent.mkdir(parents=True, exist_ok=True)
    victim.write_text("{}")
    link = export_env / "escape.json"
    try:
        link.symlink_to(victim)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    db = _cleanup([_row(9300000099, str(link))])
    assert victim.exists(), (
        "expiry sweep must not scrub another subject's artifact via a symlink alias"
    )
    assert not db.updated, "an unsafe row must not be flipped to expired"


def test_expired_sweep_rejects_guessed_cross_subject_id(export_env):
    victim_id = 9300000004
    victim = export_env / "dsar" / "2026" / "11" / f"dsar_{victim_id}.json"
    victim.parent.mkdir(parents=True, exist_ok=True)
    victim.write_text("{}")
    _cleanup([_row(9300000099, f"dsar/2026/11/dsar_{victim_id}.json")])
    assert victim.exists(), "a row must not delete another subject's artifact"
