"""HEAD on the attachment route must answer without transferring a body.

FastAPI 0.140+/Starlette 1.3 no longer add HEAD implicitly to a GET route, so
the attachment endpoint used to answer HEAD with 405. These tests pin both
method support and the performance property: a HEAD response carries the same
status/Content-Length/Content-Range/Accept-Ranges/ETag metadata as the matching
GET, but never creates or iterates the streaming body iterator.
"""

from __future__ import annotations

import io
import uuid
from unittest.mock import patch

import pytest

import utils.config as config
from src.api import media_serving
from src.utils import encryption

ATTACHMENTS_URL = "/api/v1/media/attachments"


def _invalidate_config_cache(instance: object) -> None:
    # The shipped utils/config.pyi stub omits this private ConfigLoader method.
    getattr(instance, "_invalidate_cache")()


@pytest.fixture
def attachment_media_dir(tmp_path):
    instance = config._config_instance
    assert instance is not None
    original_media = instance.config.get("media")
    media_cfg = dict(original_media or {})
    media_cfg.update(
        {
            "storage_backend": "local",
            "local_path": str(tmp_path / "uploads"),
            "local_url": "/media",
            "compression": {"enabled": False},
            "signing_key": "head-test-signing-key",
            "signing_expiry": 3600,
            "scanner_enabled": False,
            "proxy_enabled": False,
        }
    )
    instance.config["media"] = media_cfg
    _invalidate_config_cache(instance)
    try:
        yield tmp_path / "uploads"
    finally:
        if original_media is None:
            instance.config.pop("media", None)
        else:
            instance.config["media"] = original_media
        _invalidate_config_cache(instance)


def _signed_attachment(test_client, db, media_manager, auth_manager):
    unique = uuid.uuid4().hex[:8]
    username = f"attachhead_{unique}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    Image = pytest.importorskip("PIL.Image")
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), color=(1, 2, 3)).save(buffer, format="PNG")
    payload = buffer.getvalue()

    result = media_manager.upload_file(
        user_id=user.id,
        file_data=payload,
        filename="head_test.png",
        content_type="image/png",
    )
    db.execute(
        "UPDATE media_files SET scan_status = 'clean' WHERE id = ?",
        (result.file_id,),
    )
    row = db.fetch_one(
        "SELECT filename FROM media_files WHERE id = ?", (result.file_id,)
    )
    signed = media_manager.sign_url(
        result.file_id,
        url=f"{ATTACHMENTS_URL}/{row['filename']}",
        expires_in=600,
    )
    return signed.url, payload


def test_head_matches_get_headers_without_body_iterator(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)

    with patch.object(
        media_serving, "iter_bounded_chunks", wraps=media_serving.iter_bounded_chunks
    ) as chunks:
        head = test_client.head(url)
    # A 405 (old GET-only route) fails here; so does a fix that still builds
    # the streaming iterator for HEAD.
    assert head.status_code == 200
    assert head.content == b""
    assert head.headers["accept-ranges"] == "bytes"
    assert head.headers["content-length"] == str(len(payload))
    assert head.headers["etag"]
    chunks.assert_not_called()

    get = test_client.get(url)
    assert get.status_code == 200
    assert get.content == payload
    assert get.headers["etag"] == head.headers["etag"]


def test_head_range_reports_partial_metadata_without_body(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)

    with patch.object(
        media_serving, "iter_bounded_chunks", wraps=media_serving.iter_bounded_chunks
    ) as chunks:
        head = test_client.head(url, headers={"Range": "bytes=0-7"})

    assert head.status_code == 206
    assert head.content == b""
    assert head.headers["content-range"] == f"bytes 0-7/{len(payload)}"
    assert head.headers["content-length"] == "8"
    assert head.headers["accept-ranges"] == "bytes"
    chunks.assert_not_called()
