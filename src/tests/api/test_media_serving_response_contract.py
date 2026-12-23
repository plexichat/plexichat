"""End-to-end contract for the attachment-serving surface.

``GET/HEAD /api/v1/media/attachments/{filename}`` was already pinned
piecemeal for Range, If-Range, HEAD, cache policy and signed-URL auth. The
tests here close the remaining contract gaps that only the real route (with
the real media manager, DB rows and HTTP stack) can prove:

* an unknown file and a soft-deleted file answer with the *same* 404 -- the
  response must not reveal whether a filename ever existed;
* a bearer token only unlocks its own user's files: another user gets 403 for
  both a plain bearer request and a uid-bound signed URL;
* the stored content type drives both ``Content-Type`` and the
  ``Content-Disposition`` verdict (inline for renderable media, attachment for
  everything else), ``?download=1`` forces the attachment form, and a hostile
  original filename is ASCII-folded/sanitised before it reaches the header;
* HEAD repeats exactly those representation headers without a body.
"""

from __future__ import annotations

import io
import uuid

import pytest

import utils.config as config
from src.api import media_serving
from src.utils import encryption

ATTACHMENTS_URL = "/api/v1/media/attachments"
SIGNING_KEY = "attachment-contract-signing-key"


def _invalidate_config_cache(instance: object) -> None:
    # The shipped utils/config.pyi stub omits this private ConfigLoader method.
    getattr(instance, "_invalidate_cache")()


@pytest.fixture
def attachment_media_dir(tmp_path):
    """Point media storage at a per-test temp dir, before ``test_client`` boots."""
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
            "signing_key": SIGNING_KEY,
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
    """The serving LRUs are process-global; never let one test seed another."""
    caches = (
        media_serving._media_metadata_cache,
        media_serving._media_response_meta_cache,
        media_serving._media_body_cache,
    )
    for cache in caches:
        cache.clear()
    yield
    for cache in caches:
        cache.clear()


def _register_user(auth_manager, label: str = "contract"):
    unique = uuid.uuid4().hex[:8]
    username = f"{label}_{unique}"
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(encryption, "hash_password", lambda *a, **k: "fake_hash_$test")
        user = auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    return user


def _login_token(auth_manager, username: str) -> str:
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(encryption, "verify_password", lambda *a, **k: True)
        return auth_manager.login(username, "TestPass123!").token


def _png_payload() -> bytes:
    Image = pytest.importorskip("PIL.Image")
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), color=(7, 8, 9)).save(buffer, format="PNG")
    return buffer.getvalue()


def _upload(
    media_manager,
    db,
    user_id,
    payload,
    filename="contract.png",
    content_type="image/png",
):
    result = media_manager.upload_file(
        user_id=user_id,
        file_data=payload,
        filename=filename,
        content_type=content_type,
    )
    # The background scanner is disabled in tests; settle the gate explicitly.
    db.execute(
        "UPDATE media_files SET scan_status = 'clean' WHERE id = ?",
        (result.file_id,),
    )
    row = db.fetch_one(
        "SELECT filename FROM media_files WHERE id = ?", (result.file_id,)
    )
    return row["filename"], result.file_id


def _sign(media_manager, file_id, filename, **kwargs) -> str:
    return media_manager.sign_url(
        file_id, url=f"{ATTACHMENTS_URL}/{filename}", **kwargs
    ).url


# --- 404 parity: unknown vs deleted ----------------------------------------


def test_unknown_and_soft_deleted_files_share_the_same_404(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """Both misses answer identically; the status must not leak existence."""
    user = _register_user(auth_manager)
    filename, file_id = _upload(
        media_manager, db, user.id, b"404-parity-body", "parity.txt", "text/plain"
    )
    url = _sign(media_manager, file_id, filename, expires_in=600)
    assert test_client.get(url).status_code == 200  # control: the row is servable

    unknown = _sign(media_manager, file_id, "never-uploaded.txt", expires_in=600)
    unknown_get = test_client.get(unknown)
    unknown_head = test_client.head(unknown)

    db.execute("UPDATE media_files SET deleted = 1 WHERE id = ?", (file_id,))
    deleted_get = test_client.get(url)
    deleted_head = test_client.head(url)

    assert unknown_get.status_code == 404
    assert deleted_get.status_code == 404
    assert unknown_head.status_code == 404
    assert deleted_head.status_code == 404

    assert unknown_get.json() == deleted_get.json()
    assert unknown_get.headers["content-type"] == deleted_get.headers["content-type"]
    # Neither body names the file nor distinguishes the two misses.
    assert filename not in unknown_get.text
    assert "never-uploaded" not in unknown_get.text
    assert unknown_head.content == deleted_head.content == b""


# --- Cross-user authorization ---------------------------------------------


def test_bearer_cross_user_access_is_denied(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    owner = _register_user(auth_manager, "owner")
    other = _register_user(auth_manager, "other")
    owner_token = _login_token(auth_manager, owner.username)
    other_token = _login_token(auth_manager, other.username)
    filename, _file_id = _upload(media_manager, db, owner.id, _png_payload())
    url = f"{ATTACHMENTS_URL}/{filename}"

    owner_get = test_client.get(url, headers={"Authorization": f"Bearer {owner_token}"})
    assert owner_get.status_code == 200  # control: bearer auth alone can serve

    denied = test_client.get(url, headers={"Authorization": f"Bearer {other_token}"})
    assert denied.status_code == 403, denied.text

    denied_head = test_client.head(
        url, headers={"Authorization": f"Bearer {other_token}"}
    )
    assert denied_head.status_code == 403


def test_uid_bound_signed_url_is_denied_to_another_bearer(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """A valid signature bound to the owner must not admit a different user."""
    owner = _register_user(auth_manager, "owner")
    other = _register_user(auth_manager, "other")
    owner_token = _login_token(auth_manager, owner.username)
    other_token = _login_token(auth_manager, other.username)
    filename, file_id = _upload(media_manager, db, owner.id, _png_payload())
    url = _sign(media_manager, file_id, filename, user_id=owner.id, expires_in=600)

    owner_get = test_client.get(url, headers={"Authorization": f"Bearer {owner_token}"})
    assert owner_get.status_code == 200  # control: the URL itself is valid

    denied = test_client.get(url, headers={"Authorization": f"Bearer {other_token}"})
    assert denied.status_code == 403, denied.text


# --- Content-Type / Content-Disposition ------------------------------------


def test_renderable_image_is_inline_with_the_stored_content_type(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user = _register_user(auth_manager)
    payload = _png_payload()
    filename, file_id = _upload(media_manager, db, user.id, payload)
    url = _sign(media_manager, file_id, filename, expires_in=600)

    resp = test_client.get(url)

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("image/png")
    assert resp.headers["content-disposition"] == "inline"


def test_non_renderable_type_is_an_attachment_named_after_the_original(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user = _register_user(auth_manager)
    filename, file_id = _upload(
        media_manager, db, user.id, b"plain notes", "notes.txt", "text/plain"
    )
    url = _sign(media_manager, file_id, filename, expires_in=600)

    resp = test_client.get(url)

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain")
    assert resp.headers["content-disposition"] == 'attachment; filename="notes.txt"'


def test_download_query_forces_attachment_for_an_inline_type(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user = _register_user(auth_manager)
    filename, file_id = _upload(
        media_manager, db, user.id, _png_payload(), "forced.png", "image/png"
    )
    url = _sign(media_manager, file_id, filename, expires_in=600)
    # ``download`` is caller-controlled but covered by the HMAC (only fid/exp/
    # sig/uid are stripped before verification), so it must be signed in.
    forced_url = media_manager.sign_url(
        file_id,
        url=f"{ATTACHMENTS_URL}/{filename}?download=1",
        expires_in=600,
    ).url

    inline = test_client.get(url)
    forced = test_client.get(forced_url)

    assert inline.headers["content-disposition"] == "inline"
    assert forced.status_code == 200
    assert forced.headers["content-disposition"] == 'attachment; filename="forced.png"'
    assert forced.content == inline.content


def test_hostile_original_filename_is_sanitised_in_content_disposition(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """Unicode/bidi/quotes are folded and sanitised before the header."""
    user = _register_user(auth_manager)
    filename, file_id = _upload(
        media_manager,
        db,
        user.id,
        b"hostile name body",
        'he"llo w\u00f6rld\u202e.txt',
        "text/plain",
    )
    url = _sign(media_manager, file_id, filename, expires_in=600)

    resp = test_client.get(url)

    assert resp.status_code == 200
    assert (
        resp.headers["content-disposition"] == 'attachment; filename="he_llo_world.txt"'
    )


def test_head_repeats_get_representation_headers(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user = _register_user(auth_manager)
    filename, file_id = _upload(
        media_manager, db, user.id, b"head parity", "parity.txt", "text/plain"
    )
    url = _sign(media_manager, file_id, filename, expires_in=600)

    get = test_client.get(url)
    head = test_client.head(url)

    assert head.status_code == get.status_code == 200
    for header in (
        "content-type",
        "content-disposition",
        "content-length",
        "cache-control",
        "accept-ranges",
        "etag",
    ):
        assert head.headers[header] == get.headers[header], header
    assert head.content == b""


def test_conditional_get_short_circuits_before_opening_storage(
    attachment_media_dir, test_client, db, media_manager, auth_manager, monkeypatch
):
    """A matching If-None-Match answers 304 without opening the stored object.

    The ETag is derived from the file id and the plaintext size, both already
    carried by the media_files row. Opening the encrypted stream first (the
    old order) decrypts the whole payload for files at or below the storage
    streaming threshold, so every revalidation paid a full decrypt for a
    response that carries no body. The post-open check stays as a fallback for
    a stored object whose size disagrees with the row.
    """
    from src.core.media.manager import MediaManager

    user = _register_user(auth_manager)
    payload = bytes(range(256)) * ((2 * 1024 * 1024) // 256)
    filename, file_id = _upload(
        media_manager,
        db,
        user.id,
        payload,
        "conditional.dat",
        "application/octet-stream",
    )
    url = _sign(media_manager, file_id, filename, expires_in=600)

    first = test_client.get(url)
    assert first.status_code == 200
    assert first.content == payload
    etag = first.headers["etag"]
    # The row's plaintext size is what the served representation reports.
    assert etag == f'"{file_id}-{len(payload)}"'

    opens = []
    original = MediaManager.get_file_stream_optimized

    def counting_open(self, *args, **kwargs):
        opens.append(args)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(MediaManager, "get_file_stream_optimized", counting_open)

    revalidated = test_client.get(url, headers={"If-None-Match": etag})
    assert revalidated.status_code == 304
    assert revalidated.content == b""
    assert revalidated.headers["etag"] == etag
    assert revalidated.headers["cache-control"] == "no-store"
    assert revalidated.headers["vary"] == "Authorization, Cookie, Origin, Range"
    # Pre-fix this was one open, which decrypted the entire 2 MiB payload.
    assert opens == []

    head = test_client.head(url, headers={"If-None-Match": etag})
    assert head.status_code == 304
    assert head.content == b""
    assert opens == []

    # A non-matching validator still serves the exact bytes.
    stale = test_client.get(url, headers={"If-None-Match": '"stale"'})
    assert stale.status_code == 200
    assert stale.content == payload
    assert len(opens) == 1

    # Range semantics are untouched.
    partial = test_client.get(url, headers={"Range": "bytes=10-19"})
    assert partial.status_code == 206
    assert partial.content == payload[10:20]
    assert partial.headers["content-range"] == f"bytes 10-19/{len(payload)}"

    # Fallback: when the row size disagrees with the stored object, the
    # post-open check still revalidates the ETag the client actually holds.
    db.execute("UPDATE media_files SET size = size + 1 WHERE id = ?", (file_id,))
    media_serving._media_metadata_cache.clear()
    fallback = test_client.get(url, headers={"If-None-Match": etag})
    assert fallback.status_code == 304
