"""HTTP-level Range contract for the attachment-serving route.

``GET/HEAD /api/v1/media/attachments/{filename}`` is a bearer-gated surface
whose body is consumed by media players and resumable downloaders, so the
Range semantics have to be exact and have to compose with the conditional
request and cache policy:

* multi-range requests are ignored (full 200, never multipart/byteranges);
* suffix ranges serve the tail (already pinned in
  ``test_media_serving_security_edges.py``);
* a well-formed range that selects no byte is a ``416`` with
  ``Content-Range: bytes */<size>`` -- not a silent full-body 200;
* ``If-Range`` keeps the Range only for a matching strong validator, and a
  stale/weak/date validator falls back to the full representation;
* ``If-None-Match`` is evaluated before Range/If-Range, and every response
  (200/206/304/416) stays ``Cache-Control: no-store`` with the identity Vary.
"""

from __future__ import annotations

import io
import uuid
from email.utils import formatdate

import pytest

import utils.config as config
from src.api import media_serving
from src.utils import encryption

ATTACHMENTS_URL = "/api/v1/media/attachments"
SIGNING_KEY = "range-contract-signing-key"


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


def _register_user(auth_manager, label: str = "range"):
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


def _png_payload() -> bytes:
    Image = pytest.importorskip("PIL.Image")
    buffer = io.BytesIO()
    Image.new("RGB", (8, 8), color=(1, 2, 3)).save(buffer, format="PNG")
    return buffer.getvalue()


def _upload(media_manager, db, user_id, payload):
    result = media_manager.upload_file(
        user_id=user_id,
        file_data=payload,
        filename="range_contract.png",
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


def _signed_attachment(test_client, db, media_manager, auth_manager):
    user = _register_user(auth_manager)
    payload = _png_payload()
    filename, file_id = _upload(media_manager, db, user.id, payload)
    url = media_manager.sign_url(
        file_id, url=f"{ATTACHMENTS_URL}/{filename}", expires_in=600
    ).url
    return url, payload


def _assert_no_store(response) -> None:
    cache_control = str(response.headers.get("cache-control", "")).lower()
    assert "no-store" in cache_control, cache_control
    vary = {
        token.strip().lower()
        for token in str(response.headers.get("vary", "")).split(",")
        if token.strip()
    }
    assert {"authorization", "cookie", "origin", "range"} <= vary, sorted(vary)


# --- Range forms -----------------------------------------------------------


def test_multi_range_is_ignored_and_full_body_is_served(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)

    resp = test_client.get(url, headers={"Range": "bytes=0-1,5-9"})

    assert resp.status_code == 200
    assert resp.content == payload
    assert "content-range" not in resp.headers
    assert resp.headers["content-length"] == str(len(payload))


def test_unsatisfiable_range_is_416_with_unsatisfied_content_range(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)

    resp = test_client.get(url, headers={"Range": f"bytes={len(payload) + 1000}-"})

    assert resp.status_code == 416
    assert resp.content == b""
    assert resp.headers["content-range"] == f"bytes */{len(payload)}"
    assert resp.headers["content-length"] == "0"
    assert resp.headers["accept-ranges"] == "bytes"
    assert resp.headers["etag"]
    _assert_no_store(resp)


def test_unsatisfiable_range_closes_the_storage_stream(
    attachment_media_dir, test_client, db, media_manager, auth_manager, monkeypatch
):
    """The 416 path opens a stream and must release it, exactly like the 304."""
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)

    seen = []
    real_is_seekable = media_serving.is_seekable_stream

    def spy(stream):
        seen.append(stream)
        return real_is_seekable(stream)

    monkeypatch.setattr(media_serving, "is_seekable_stream", spy)

    resp = test_client.get(url, headers={"Range": f"bytes={len(payload) + 1000}-"})

    assert resp.status_code == 416
    assert seen
    assert all(stream.closed for stream in seen)


# --- If-Range --------------------------------------------------------------


def test_if_range_matching_etag_keeps_the_range(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)
    etag = test_client.get(url).headers["etag"]

    resp = test_client.get(url, headers={"Range": "bytes=0-7", "If-Range": etag})

    assert resp.status_code == 206
    assert resp.content == payload[:8]
    assert resp.headers["content-range"] == f"bytes 0-7/{len(payload)}"


def test_if_range_stale_etag_serves_the_full_representation(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)

    resp = test_client.get(
        url, headers={"Range": "bytes=0-7", "If-Range": '"stale-validator"'}
    )

    assert resp.status_code == 200
    assert resp.content == payload
    assert "content-range" not in resp.headers


def test_if_range_stale_discards_an_otherwise_unsatisfiable_range(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """If-Range is a precondition on Range: stale means no 416 either."""
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)

    resp = test_client.get(
        url,
        headers={
            "Range": f"bytes={len(payload) + 1000}-",
            "If-Range": '"stale-validator"',
        },
    )

    assert resp.status_code == 200
    assert resp.content == payload


def test_if_range_weak_etag_never_matches(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """If-Range requires strong comparison; a weak tag must not select bytes."""
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)
    etag = test_client.get(url).headers["etag"]

    resp = test_client.get(url, headers={"Range": "bytes=0-7", "If-Range": f"W/{etag}"})

    assert resp.status_code == 200
    assert resp.content == payload
    assert "content-range" not in resp.headers


def test_if_range_date_is_ignored_without_last_modified(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)
    # Non-vacuity: the route emits no Last-Modified, so a date validator can
    # never describe this representation and must be treated as stale.
    assert "last-modified" not in test_client.get(url).headers

    resp = test_client.get(
        url,
        headers={"Range": "bytes=0-7", "If-Range": formatdate(0, usegmt=True)},
    )

    assert resp.status_code == 200
    assert resp.content == payload
    assert "content-range" not in resp.headers


# --- Range x conditional / cache policy ------------------------------------


def test_if_none_match_wins_over_range_and_if_range(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    """RFC 9110 evaluation order: If-None-Match is decided before Range."""
    url, _payload = _signed_attachment(test_client, db, media_manager, auth_manager)
    etag = test_client.get(url).headers["etag"]

    resp = test_client.get(
        url,
        headers={"If-None-Match": etag, "Range": "bytes=0-7", "If-Range": etag},
    )

    assert resp.status_code == 304
    assert resp.content == b""
    assert "content-range" not in resp.headers
    assert resp.headers["etag"] == etag
    _assert_no_store(resp)


def test_non_matching_if_none_match_still_allows_a_partial_response(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)
    etag = test_client.get(url).headers["etag"]

    resp = test_client.get(
        url,
        headers={
            "If-None-Match": '"other-validator"',
            "Range": "bytes=0-7",
            "If-Range": etag,
        },
    )

    assert resp.status_code == 206
    assert resp.content == payload[:8]
    _assert_no_store(resp)


def test_partial_response_keeps_no_store_and_identity_vary(
    attachment_media_dir, test_client, db, media_manager, auth_manager
):
    url, payload = _signed_attachment(test_client, db, media_manager, auth_manager)

    resp = test_client.get(url, headers={"Range": "bytes=0-7"})

    assert resp.status_code == 206
    assert resp.content == payload[:8]
    assert resp.headers["accept-ranges"] == "bytes"
    _assert_no_store(resp)
