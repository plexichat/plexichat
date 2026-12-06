"""Downloaded DSAR exports must still expire and be scrubbed at retention.

The expiry sweep selected only ``status = 'ready'`` rows, so an export the
user had downloaded escaped the sweep entirely: its row stayed
``downloaded`` and the PII file stayed on disk past ``expires_at``
indefinitely (the orphan sweep also skips every still-referenced path).
Retention applies whether or not the artifact was retrieved.
"""

import time

import pytest

pytestmark = pytest.mark.integration


@pytest.fixture
def dsar_setup(db):
    from src.core.dsar import setup as dsar_setup

    dsar_setup(db)
    return db


@pytest.fixture
def dsar_export_root(tmp_path, monkeypatch):
    import utils.config as config

    root = tmp_path / "exports" / "dsar"
    root.mkdir(parents=True)
    real_get = config.get
    monkeypatch.setattr(
        config,
        "get",
        lambda key, default=None: (
            {"local_path": str(root)} if key == "dsar" else real_get(key, default)
        ),
    )
    return root


@pytest.fixture
def seeded_user(dsar_setup, auth_manager, pii_gen):
    from unittest.mock import patch
    from src.utils import encryption

    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=f"dluser_{time.time_ns()}",
            email=pii_gen.email(),
            password="TestPass123!",
        )
    return user


def _insert_export(db, dsar_export_root, seeded_user, req_id, status, expires_at):
    rel_path = f"dsar/2026/11/dsar_{req_id}.json"
    f = dsar_export_root / rel_path
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text('{"pii": true}')
    past = int(time.time()) - 100
    db.execute(
        "INSERT INTO dsar_requests (id, user_id, status, requested_at,"
        " completed_at, expires_at, format, storage_backend, storage_path)"
        " VALUES (?, ?, ?, ?, ?, ?, 'json', 'local', ?)",
        (req_id, seeded_user.id, status, past, past, expires_at, rel_path),
    )
    return f


def test_expired_downloaded_export_is_swept_and_file_deleted(
    dsar_setup, dsar_export_root, seeded_user
):
    from src.core.dsar.harvester import DSARHarvester

    db = dsar_setup
    req_id = int(time.time_ns() % 10**12) + 7
    past = int(time.time()) - 100
    f = _insert_export(
        db, dsar_export_root, seeded_user, req_id, "downloaded", past - 10
    )

    DSARHarvester(db)._cleanup_expired()

    row = db.fetch_one("SELECT status FROM dsar_requests WHERE id = ?", (req_id,))
    assert row["status"] == "expired"
    assert not f.exists()


def test_unexpired_downloaded_export_is_left_alone(
    dsar_setup, dsar_export_root, seeded_user
):
    from src.core.dsar.harvester import DSARHarvester

    db = dsar_setup
    req_id = int(time.time_ns() % 10**12) + 8
    future = int(time.time()) + 10_000
    f = _insert_export(db, dsar_export_root, seeded_user, req_id, "downloaded", future)

    DSARHarvester(db)._cleanup_expired()

    row = db.fetch_one("SELECT status FROM dsar_requests WHERE id = ?", (req_id,))
    assert row["status"] == "downloaded"
    assert f.exists()
