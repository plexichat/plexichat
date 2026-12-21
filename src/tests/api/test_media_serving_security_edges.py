"""Regression coverage for attachment-serving security edges.

``GET/HEAD /api/v1/media/attachments/{filename}`` is the boundary between a
bearer credential (signed URL, session token or cookie) and raw file bytes.
The tests here pin four edges that have historically been easy to regress:

* HEAD must run every authentication/access gate GET runs and answer with
  metadata only -- never a body and never a short-circuit around auth.
* Range handling must stay bounded and must never let a range header win over
  ``If-None-Match`` or force seeking on a non-seekable stream.
* A signed URL's ``exp`` is a signed, absolute timestamp: the route enforces a
  hard lifetime ceiling on it and reads the same first ``exp`` value the
  verifier validated.
* Cache keys (ETag, derived response-metadata LRU, HTTP ``Vary``) must separate
  files, credential carriers and content types so one request can never be
  answered from another's cached entry.
"""

from __future__ import annotations

import io
import time
import uuid
from urllib.parse import parse_qs

import pytest
from starlette.datastructures import QueryParams

import utils.config as config
from src.api import media_serving
from src.core.media.security import signing as signing_module
from src.utils import encryption

ATTACHMENTS_URL = "/api/v1/media/attachments"
SIGNING_KEY = "edge-test-signing-key"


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


# --- helpers ---------------------------------------------------------------


def _register_user(auth_manager, label: str = "edge"):
    unique = uuid.uuid4().hex[:8]
    username = f"{label}_{unique}"
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(encryption, "hash_password", lambda *a, **k: "fake_hash_$test")
        user = auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    return user, username


def _login_token(auth_manager, username: str) -> str:
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(encryption, "verify_password", lambda *a, **k: True)
        return auth_manager.login(username, "TestPass123!").token


def _png_payload() -> bytes:
    Image = pytest.importorskip("PIL.Image")
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), color=(1, 2, 3)).save(buffer, format="PNG")
    return buffer.getvalue()


def _upload(media_manager, db, user_id, payload, filename="edge.png"):
    result = media_manager.upload_file(
        user_id=user_id,
        file_data=payload,
        filename=filename,
        content_type="image/png",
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


def _assert_private_cache_key(response) -> None:
    """The response is uncacheable and, if ever cached, keyed by identity."""
    cache_control = str(response.headers.get("cache-control", "")).lower()
    assert "no-store" in cache_control, cache_control
    vary = {
        token.strip().lower()
        for token in str(response.headers.get("vary", "")).split(",")
        if token.strip()
    }
    assert {"authorization", "cookie", "origin", "range"} <= vary, sorted(vary)


# --- HEAD ------------------------------------------------------------------


def test_head_runs_the_same_auth_gates_as_get(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """A HEAD shortcut must never be reachable before auth/access checks."""
    user, _username = _register_user(auth_manager)
    filename, file_id = _upload(media_manager, db, user.id, _png_payload())

    # No credential at all: HEAD fails exactly like GET.
    assert test_client.get(f"{ATTACHMENTS_URL}/{filename}").status_code == 401
    assert test_client.head(f"{ATTACHMENTS_URL}/{filename}").status_code == 401

    # Expired signature: HEAD must not serve metadata for it either.
    expired = _sign(media_manager, file_id, filename, expires_in=-1)
    assert test_client.head(expired).status_code == 401

    # Tampered signature: no signature-derived access on HEAD.
    valid = _sign(media_manager, file_id, filename, expires_in=600)
    tampered = valid.replace("sig=", "sig=A")
    assert tampered != valid
    assert test_client.head(tampered).status_code == 401


def test_head_if_none_match_returns_304_without_body(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user, _username = _register_user(auth_manager)
    filename, file_id = _upload(media_manager, db, user.id, _png_payload())
    url = _sign(media_manager, file_id, filename, expires_in=600)

    head = test_client.head(url)
    assert head.status_code == 200
    etag = head.headers["etag"]

    revalidated = test_client.head(url, headers={"If-None-Match": etag})
    assert revalidated.status_code == 304
    assert revalidated.content == b""


def test_head_unsatisfiable_range_falls_back_to_full_metadata(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user, _username = _register_user(auth_manager)
    payload = _png_payload()
    filename, file_id = _upload(media_manager, db, user.id, payload)
    url = _sign(media_manager, file_id, filename, expires_in=600)

    head = test_client.head(url, headers={"Range": f"bytes={len(payload) + 1000}-"})

    # The parser deliberately clamps to a full-body 200 (mirroring the static
    # client); HEAD must report that honestly instead of a bogus 206.
    assert head.status_code == 200
    assert head.content == b""
    assert head.headers["content-length"] == str(len(payload))
    assert "content-range" not in head.headers
    assert head.headers["accept-ranges"] == "bytes"


# --- Range -----------------------------------------------------------------


def test_get_suffix_range_serves_tail(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user, _username = _register_user(auth_manager)
    payload = _png_payload()
    filename, file_id = _upload(media_manager, db, user.id, payload)
    url = _sign(media_manager, file_id, filename, expires_in=600)

    resp = test_client.get(url, headers={"Range": "bytes=-8"})

    assert resp.status_code == 206
    assert resp.content == payload[-8:]
    assert resp.headers["content-range"] == (
        f"bytes {len(payload) - 8}-{len(payload) - 1}/{len(payload)}"
    )
    assert resp.headers["content-length"] == "8"


def test_get_single_byte_range(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user, _username = _register_user(auth_manager)
    payload = _png_payload()
    filename, file_id = _upload(media_manager, db, user.id, payload)
    url = _sign(media_manager, file_id, filename, expires_in=600)

    resp = test_client.get(url, headers={"Range": "bytes=0-0"})

    assert resp.status_code == 206
    assert resp.content == payload[:1]
    assert resp.headers["content-range"] == f"bytes 0-0/{len(payload)}"
    assert resp.headers["content-length"] == "1"


def test_if_none_match_takes_precedence_over_range(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """A matching validator wins over Range (RFC 9110 evaluation order)."""
    user, _username = _register_user(auth_manager)
    payload = _png_payload()
    filename, file_id = _upload(media_manager, db, user.id, payload)
    url = _sign(media_manager, file_id, filename, expires_in=600)
    etag = test_client.get(url).headers["etag"]

    resp = test_client.get(url, headers={"If-None-Match": etag, "Range": "bytes=0-1"})

    assert resp.status_code == 304
    assert resp.content == b""
    assert "content-range" not in resp.headers


@pytest.mark.parametrize("range_header", ["bytes=999999-", "bytes=0-1,4-5"])
def test_unsupported_ranges_fall_back_to_full_200(
    attachment_media_dir, test_client, db, media_manager, auth_manager, range_header
):
    user, _username = _register_user(auth_manager)
    payload = _png_payload()
    filename, file_id = _upload(media_manager, db, user.id, payload)
    url = _sign(media_manager, file_id, filename, expires_in=600)

    resp = test_client.get(url, headers={"Range": range_header})

    assert resp.status_code == 200
    assert resp.content == payload
    assert "content-range" not in resp.headers
    assert resp.headers["content-length"] == str(len(payload))


def test_range_is_ignored_for_non_seekable_stream(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """A push stream must serve the full body rather than seek/skip bytes."""
    user, _username = _register_user(auth_manager)
    payload = _png_payload()
    filename, file_id = _upload(media_manager, db, user.id, payload)
    url = _sign(media_manager, file_id, filename, expires_in=600)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(media_serving, "is_seekable_stream", lambda _stream: False)
        resp = test_client.get(url, headers={"Range": "bytes=0-1"})

    assert resp.status_code == 200
    assert resp.content == payload
    assert "content-range" not in resp.headers


# --- Signed-URL expiry -----------------------------------------------------


def test_signed_exp_helper_matches_verifier_first_value_semantics():
    query = "fid=42&exp=111111&exp=999999&sig=abc"
    assert media_serving._signed_exp_from_query(query) == "111111"
    assert media_serving._signed_exp_from_query(query) == parse_qs(query)["exp"][0]
    # Starlette's QueryParams is last-value; the helper must not match it.
    assert QueryParams(query).get("exp") == "999999"


def test_signed_url_beyond_ttl_ceiling_is_rejected(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """A valid HMAC must still be refused when its lifetime is absurd.

    The signer clamps its own output to 24h, so the test simulates a leaked or
    legacy signer by raising the clamp: the URL below is genuinely signed and
    the verifier itself accepts it, but the serving route applies its own hard
    ceiling and must fall back to authentication (401 anonymously).
    """
    user, _username = _register_user(auth_manager)
    filename, file_id = _upload(media_manager, db, user.id, _png_payload())

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(signing_module, "MAX_SIGNED_URL_EXPIRY_SECONDS", 10 * 86400)
        url = _sign(media_manager, file_id, filename, expires_in=48 * 3600)

    exp_ms = int(parse_qs(url.split("?", 1)[1])["exp"][0])
    assert exp_ms - int(time.time() * 1000) > 24 * 3600 * 1000
    # Non-vacuity: the signature itself is valid, so only the ceiling rejects.
    assert media_manager.verify_signed_url(url) == (True, file_id)

    assert test_client.get(url).status_code == 401
    assert test_client.head(url).status_code == 401


def test_appended_exp_cannot_change_the_verified_lifetime(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """Both verifier and route read the first ``exp``, so appending is inert."""
    user, _username = _register_user(auth_manager)
    payload = _png_payload()
    filename, file_id = _upload(media_manager, db, user.id, payload)
    url = _sign(media_manager, file_id, filename, expires_in=600)

    far_future = int(time.time() * 1000) + 48 * 3600 * 1000
    resp = test_client.get(f"{url}&exp={far_future}")

    assert resp.status_code == 200
    assert resp.content == payload


def test_expired_uid_bound_url_with_other_users_token_is_denied(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """Expiry drops to normal auth, which still enforces per-file access."""
    owner, _owner_name = _register_user(auth_manager, "owner")
    other, other_name = _register_user(auth_manager, "other")
    other_token = _login_token(auth_manager, other_name)
    filename, file_id = _upload(media_manager, db, owner.id, _png_payload())

    expired = _sign(media_manager, file_id, filename, user_id=owner.id, expires_in=-1)

    assert test_client.get(expired).status_code == 401
    denied = test_client.get(
        expired, headers={"Authorization": f"Bearer {other_token}"}
    )
    assert denied.status_code == 403, denied.text


# --- Cache-key separation --------------------------------------------------


def test_etag_separates_identical_bytes_between_files(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """Two files with identical bytes still need distinct validators."""
    user, _username = _register_user(auth_manager)
    payload = _png_payload()
    filename_a, file_id_a = _upload(media_manager, db, user.id, payload, "a.png")
    filename_b, file_id_b = _upload(media_manager, db, user.id, payload, "b.png")
    assert file_id_a != file_id_b
    url_a = _sign(media_manager, file_id_a, filename_a, expires_in=600)
    url_b = _sign(media_manager, file_id_b, filename_b, expires_in=600)

    resp_a = test_client.get(url_a)
    resp_b = test_client.get(url_b)
    etag_a = resp_a.headers["etag"]
    assert etag_a != resp_b.headers["etag"]

    # Control: the file's own validator revalidates.
    assert test_client.get(url_a, headers={"If-None-Match": etag_a}).status_code == 304
    # A validator from A must never mark B as unchanged: a shared cache would
    # otherwise replay A's body for B.
    cross = test_client.get(url_b, headers={"If-None-Match": etag_a})
    assert cross.status_code == 200
    assert cross.content == payload


def test_response_metadata_cache_key_separates_every_input():
    cache = media_serving._media_response_meta_cache
    cache.clear()

    png = media_serving._response_metadata("stored.bin", "same.bin", "image/png")
    html = media_serving._response_metadata("stored.bin", "same.bin", "text/html")
    renamed = media_serving._response_metadata("stored.bin", "other.bin", "image/png")

    # Same filename+original name, different resolved type: no cross-hit.
    assert png[1] is True
    assert html[1] is False
    # Same filename+type, different original name: no cross-hit.
    assert renamed[0] == "other.bin"
    assert renamed[2] == 'attachment; filename="other.bin"'
    assert len(cache) == 3
    cache.clear()


def test_head_and_partial_responses_keep_no_store_and_identity_vary(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user, _username = _register_user(auth_manager)
    payload = _png_payload()
    filename, file_id = _upload(media_manager, db, user.id, payload)
    url = _sign(media_manager, file_id, filename, expires_in=600)

    full = test_client.get(url)
    assert full.status_code == 200
    _assert_private_cache_key(full)

    partial = test_client.get(url, headers={"Range": "bytes=0-7"})
    assert partial.status_code == 206
    _assert_private_cache_key(partial)

    head = test_client.head(url)
    assert head.status_code == 200
    _assert_private_cache_key(head)


def test_304_revalidation_keeps_the_private_cache_policy(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """A 304 is still a bearer-gated response and must not refresh a stored copy.

    The 200/206/HEAD responses are pinned ``no-store`` with an identity
    ``Vary``; the revalidation path answered a bare 304 instead. A cache that
    held an older copy (from before the no-store policy, or one that ignores
    it) was therefore free to treat the private body as freshly validated and
    keep replaying it -- past the signed URL's lifetime, or to another user of
    a shared cache. The 304 must carry the same fail-closed policy.
    """
    user, _username = _register_user(auth_manager)
    filename, file_id = _upload(media_manager, db, user.id, _png_payload())
    url = _sign(media_manager, file_id, filename, expires_in=600)
    etag = test_client.get(url).headers["etag"]

    for method in (test_client.get, test_client.head):
        revalidated = method(url, headers={"If-None-Match": etag})
        assert revalidated.status_code == 304
        assert revalidated.content == b""
        _assert_private_cache_key(revalidated)


def test_soft_deleted_file_is_not_served_from_warm_metadata_cache(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user, _username = _register_user(auth_manager)
    filename, file_id = _upload(media_manager, db, user.id, _png_payload())
    url = _sign(media_manager, file_id, filename, expires_in=600)

    assert test_client.get(url).status_code == 200  # warm the metadata LRU
    db.execute("UPDATE media_files SET deleted = 1 WHERE id = ?", (file_id,))

    assert test_client.get(url).status_code == 404
    assert test_client.head(url).status_code == 404


def test_scan_status_regression_is_not_served_from_warm_body_cache(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    user, _username = _register_user(auth_manager)
    filename, file_id = _upload(media_manager, db, user.id, _png_payload())
    url = _sign(media_manager, file_id, filename, expires_in=600)

    assert test_client.get(url).status_code == 200  # warm the body LRU
    db.execute(
        "UPDATE media_files SET scan_status = 'infected' WHERE id = ?", (file_id,)
    )

    assert test_client.get(url).status_code == 403
