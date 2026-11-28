"""Signed-URL media bodies must not be cached or cross-origin readable.

GET /api/v1/media/attachments/{filename} serves a body gated by a signed URL,
which is a bearer credential carrying one-time/secret data. The response used
to declare ``Cache-Control: private, max-age=3600`` (client caches retained the
secret body past the URL lifetime) and hand-build CORS headers that emitted
``Access-Control-Allow-Origin: *`` for a wildcard configuration. A shared or
client cache could then re-serve the body and another origin could read it.
These tests drive the real handler through the app test client, so they fail
against the original headers and pass only with no-store and CORS owned by
the configured middleware policy.
"""

from __future__ import annotations

import uuid
from unittest.mock import patch

import pytest

from src.api import media_serving
from src.utils import encryption

ATTACHMENTS_URL = "/api/v1/media/attachments"
SIGNING_KEY = "test-secret-key-for-signed-media-policy"
FILE_BYTES = b"one-time signed attachment body"


def _is_reusable(value: str) -> bool:
    """True when any cache is permitted to store/reuse the response body."""
    directives = {part.strip().lower() for part in value.split(",")}
    if {"no-store", "no-cache"} & directives:
        return False
    if {"max-age=0", "s-maxage=0"} & directives:
        return False
    return True


@pytest.fixture
def attachment_media_dir(tmp_path):
    """Point media storage at a per-test dir before ``test_client`` boots."""
    import utils.config as config

    assert config._config_instance is not None
    upload_dir = tmp_path / "uploads"
    config._config_instance.config["media"] = {
        "storage_backend": "local",
        "local_path": str(upload_dir),
        "local_url": "/media",
        "compression": {"enabled": False},
        "signing_key": SIGNING_KEY,
        "signing_expiry": 3600,
        "scanner_enabled": False,
        "proxy_enabled": False,
        "size_limits": {
            "image": 10 * 1024 * 1024,
            "video": 100 * 1024 * 1024,
            "audio": 50 * 1024 * 1024,
            "document": 25 * 1024 * 1024,
            "other": 10 * 1024 * 1024,
        },
        "thumbnail_sizes": [64, 128, 256, 512],
        "rate_limit": {
            "enabled": True,
            "uploads_per_minute": 1000,
            "uploads_per_hour": 10000,
            "max_total_size_per_day": 10 * 1024 * 1024 * 1024,
        },
    }
    getattr(config._config_instance, "_invalidate_cache")()
    return upload_dir


def _register_and_login(auth_manager):
    unique = uuid.uuid4().hex[:8]
    username = f"policy_{unique}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username, email=f"{username}@test.local", password="TestPass123!"
        )
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    return user, result.token


def _signed_response(attachment_media_dir, test_client, db, media_manager, auth_manager):
    user, _token = _register_and_login(auth_manager)
    result = media_manager.upload_file(
        user_id=user.id,
        file_data=FILE_BYTES,
        filename="policy.txt",
        content_type="text/plain",
    )
    row = db.fetch_one(
        "SELECT filename, scan_status FROM media_files WHERE id = ?",
        (result.file_id,),
    )
    if row and row["scan_status"] == "pending":
        db.execute(
            "UPDATE media_files SET scan_status = 'clean' WHERE id = ?",
            (result.file_id,),
        )
    signed = media_manager.sign_url(
        result.file_id,
        url=f"{ATTACHMENTS_URL}/{row['filename']}",
        expires_in=600,
    )
    resp = test_client.get(signed.url, headers={"Origin": "https://evil.example"})
    assert resp.status_code == 200, resp.text
    assert resp.content == FILE_BYTES
    return resp


def test_signed_media_body_is_never_cacheable(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    resp = _signed_response(
        attachment_media_dir, test_client, db, media_manager, auth_manager
    )
    value = str(resp.headers.get("cache-control", "")).lower()
    assert not _is_reusable(value), (
        "a body behind a signed bearer URL must not be cacheable, "
        f"got {value!r}"
    )
    assert "no-store" in value, f"expected no-store, got {value!r}"


def test_signed_media_handler_does_not_hand_out_cors(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """The handler must not build its own CORS grant for a signed body."""

    def _forbidden(*args, **kwargs):
        raise AssertionError("handler must delegate CORS to configured middleware")

    with patch.object(media_serving, "_cors_headers", side_effect=_forbidden):
        resp = _signed_response(
            attachment_media_dir, test_client, db, media_manager, auth_manager
        )
    assert resp.headers.get("access-control-allow-origin") != "*"


def test_cache_policy_helper_rejects_the_vulnerable_header():
    """Self-test: the assertion above would have caught the original header."""
    assert _is_reusable("private, max-age=3600") is True
    assert _is_reusable("public, max-age=86400") is True
    assert _is_reusable("s-maxage=600") is True
    assert _is_reusable("no-store") is False
    assert _is_reusable("no-cache, private") is False
