"""The attachment route must not verify one bearer token twice.

``AuthenticationMiddleware`` already verifies the request's bearer/cookie
token and stores the verdict in the request-scoped context. The serving route
still called ``auth.verify_token`` again in its own auth block, re-running the
malformed/IP-User-Agent binding checks and charging the token-verify
rate-limit bucket a second time for the same credential on every request. The
route now reuses the already-resolved ``token_info`` and keeps the
admin-session fallback for credentials the user verifier does not resolve.

These tests pin the single verification and the preserved fallback.
"""

from __future__ import annotations

import io
import uuid
from unittest.mock import patch

import pytest

import utils.config as config
import src.api as api
from src.api import media_serving
from src.utils import encryption

ATTACHMENTS_URL = "/api/v1/media/attachments"


def _invalidate_config_cache(instance: object) -> None:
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
            "signing_key": "verify-once-test-signing-key",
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


@pytest.fixture(autouse=True)
def _clear_serving_caches():
    caches = (
        media_serving._media_metadata_cache,
        media_serving._media_response_meta_cache,
        media_serving._media_body_cache,
    )
    for cache in caches:
        cache.clear()
        cache.reset_stats()
    yield
    for cache in caches:
        cache.clear()
        cache.reset_stats()


def _register_and_login(auth_manager):
    unique = uuid.uuid4().hex[:8]
    username = f"verifyonce_{unique}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        token = auth_manager.login(username, "TestPass123!").token
    return user, token


def _upload_servable(db, user_id, label: str = "verify.png") -> str:
    media = api.get_media()
    assert media is not None
    Image = pytest.importorskip("PIL.Image")
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), color=(4, 5, 6)).save(buffer, format="PNG")
    result = media.upload_file(
        user_id=user_id,
        file_data=buffer.getvalue(),
        filename=label,
        content_type="image/png",
    )
    db.execute(
        "UPDATE media_files SET scan_status = 'clean' WHERE id = ?",
        (result.file_id,),
    )
    row = db.fetch_one(
        "SELECT filename FROM media_files WHERE id = ?", (result.file_id,)
    )
    return row["filename"]


def _counting_verifier(auth_manager):
    calls = {"n": 0}
    real = auth_manager.verify_token

    def counting(*args, **kwargs):
        calls["n"] += 1
        return real(*args, **kwargs)

    return calls, counting


def test_bearer_attachment_request_verifies_token_once(
    attachment_media_dir, test_client, db, auth_manager
):
    user, token = _register_and_login(auth_manager)
    filename = _upload_servable(db, user.id)

    calls, counting = _counting_verifier(auth_manager)
    with patch.object(auth_manager, "verify_token", counting):
        resp = test_client.get(
            f"{ATTACHMENTS_URL}/{filename}",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert resp.status_code == 200, resp.text
    # Exactly one verification: the auth middleware's. Before the fix the
    # serving route verified the same credential a second time.
    assert calls["n"] == 1


def test_signed_uid_url_with_bearer_still_serves(
    attachment_media_dir, test_client, db, auth_manager
):
    user, token = _register_and_login(auth_manager)
    media = api.get_media()
    assert media is not None
    filename = _upload_servable(db, user.id, "verify-signed.png")
    row = db.fetch_one("SELECT id FROM media_files WHERE filename = ?", (filename,))
    signed = media.sign_url(
        row["id"],
        user_id=user.id,
        url=f"{ATTACHMENTS_URL}/{filename}",
        expires_in=600,
    )

    calls, counting = _counting_verifier(auth_manager)
    with patch.object(auth_manager, "verify_token", counting):
        resp = test_client.get(signed.url, headers={"Authorization": f"Bearer {token}"})

    assert resp.status_code == 200, resp.text
    # The signed path only needs the middleware's verification; the route
    # never re-verifies.
    assert calls["n"] == 1


def test_unresolved_bearer_still_consults_admin_fallback(
    attachment_media_dir, test_client, db, auth_manager
):
    """A token the user verifier rejects must still reach the admin probe."""
    admin_calls: list[str] = []

    class _Admin:
        def validate_session(self, token):
            admin_calls.append(token)
            return None  # no matching admin session

    with patch("src.api.get_admin", return_value=_Admin()):
        resp = test_client.get(
            f"{ATTACHMENTS_URL}/anything.png",
            headers={"Authorization": "Bearer not-a-user-token"},
        )

    assert resp.status_code == 401
    assert admin_calls == ["not-a-user-token"]
