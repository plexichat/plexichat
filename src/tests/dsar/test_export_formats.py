"""ExportFormatGenerator — JSON + ZIP, storage round-trip, manifest."""

from __future__ import annotations

import json
import zipfile
import io
import pytest

pytestmark = pytest.mark.integration


@pytest.fixture
def seeded_user(auth_manager, pii_gen):
    from unittest.mock import patch
    from src.utils import encryption

    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username="exportuser",
            email=pii_gen.email(),
            password="TestPass123!",
        )
    return user


class TestExportGenerator:
    def test_generate_json(self, db, seeded_user):
        from src.core.dsar.export_formats import ExportFormatGenerator

        sample = {"identity": {"id": seeded_user.id}}
        path, checksum, size = ExportFormatGenerator(db=db).generate_json(
            sample, request_id=123, user_id=seeded_user.id
        )
        assert path
        assert size > 0
        assert len(checksum) == 64

        bytes_ = ExportFormatGenerator(db=db).retrieve(path)
        envelope = json.loads(bytes_)
        assert envelope["export_type"] == "dsar_json"
        assert envelope["data"]["identity"]["id"] == seeded_user.id

    def test_generate_zip(self, db, seeded_user):
        try:
            from src.core.dsar.export_formats import ExportFormatGenerator
        except ImportError:
            pytest.skip("ExportFormatGenerator not available")

        sample = {"identity": {"id": seeded_user.id}, "profile": {"x": 1}}
        path, checksum, size = ExportFormatGenerator(db=db).generate_zip(
            sample, request_id=124, user_id=seeded_user.id
        )
        assert size > 0

        bytes_ = ExportFormatGenerator(db=db).retrieve(path)
        archive = zipfile.ZipFile(io.BytesIO(bytes_))
        names = archive.namelist()
        assert "manifest.json" in names
        assert "identity.json" in names
        manifest = json.loads(archive.read("manifest.json"))
        assert manifest["export_type"] == "dsar_zip"


def test_claim_scoped_storage_paths_do_not_collide():
    """Two generation claims for one request must not share an object path.

    A worker whose generation lease lapsed can be re-claimed by a sibling;
    both attempts then generate the same request id. If the path only carried
    the request id, one attempt would truncate the other's bytes and the
    loser's cleanup would delete the winner's artifact.
    """
    from src.core.dsar.export_formats import ExportFormatGenerator

    # ``_build_storage_path`` only reads the claim tag; bypass ``__init__`` so
    # the test does not depend on the process-wide media config.
    generator = ExportFormatGenerator.__new__(ExportFormatGenerator)
    generator._dsar_claim_tag = "1000-aaaa"
    first = generator._build_storage_path(123, "json")
    generator._dsar_claim_tag = "2000-bbbb"
    second = generator._build_storage_path(123, "json")

    assert first != second
    # The object NAME keeps the request-id binding the download/expiry
    # confinement checks rely on.
    assert first.endswith("/dsar_123.json")
    assert second.endswith("/dsar_123.json")


class TestExportStorageEncryption:
    """DSAR exports must go through the media encryption wrapper at rest."""

    _MEDIA_CFG = {
        "storage_backend": "local",
        "encrypt_at_rest": True,
        "signing_key": "dsar-tests-real-signing-key-2026",
    }

    @staticmethod
    def _generator(monkeypatch, tmp_path, **overrides):
        from unittest.mock import patch

        import utils.config as config
        from src.core.dsar.export_formats import ExportFormatGenerator

        media_cfg = dict(TestExportStorageEncryption._MEDIA_CFG)
        media_cfg.update(overrides)
        real_get = config.get

        def fake_get(key, *args, **kwargs):
            if key == "media":
                return media_cfg
            return real_get(key, *args, **kwargs)

        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.delenv("PLEXICHAT_MEDIA_KEY", raising=False)
        with patch.object(config, "get", side_effect=fake_get):
            return ExportFormatGenerator(
                config_override={"local_path": str(tmp_path / "exports")}
            )

    def test_wrapped_when_enabled(self, monkeypatch, tmp_path):
        import os

        from src.core.media.storage import EncryptedStorage

        generator = self._generator(monkeypatch, tmp_path)
        assert isinstance(generator._backend, EncryptedStorage)
        assert generator._backend._enabled is True
        assert os.environ.get("PLEXICHAT_MEDIA_KEY")

        path, checksum, size = generator.generate_json(
            {"identity": {"id": 7}}, request_id=7, user_id=7
        )
        on_disk = (tmp_path / "exports" / (path + ".enc")).read_bytes()
        assert b"dsar_json" not in on_disk
        assert json.loads(generator.retrieve(path))["data"]["identity"]["id"] == 7

    def test_unwrapped_when_disabled(self, monkeypatch, tmp_path):
        from src.core.media.storage import EncryptedStorage

        generator = self._generator(monkeypatch, tmp_path, encrypt_at_rest=False)
        assert not isinstance(generator._backend, EncryptedStorage)
        path, checksum, size = generator.generate_json(
            {"identity": {"id": 8}}, request_id=8, user_id=8
        )
        on_disk = (tmp_path / "exports" / path).read_bytes()
        assert b"dsar_json" in on_disk
