"""Multipart upload boundaries, pinned end to end.

The upload surfaces hand the multipart body to Starlette/python-multipart and
then to ``MediaManager``. Existing tests cover the size caps with direct
``UploadFile`` doubles and the body cap with oversized bodies only; nothing
pinned the exact-cap edge, the part-count parser limits, truncated bodies,
zero-byte parts or the filename/declared-type handling that only the parser
can produce. These tests POST real multipart bytes to the attachment route so
the boundaries are exercised through the parser, the streaming body cap and
the media sink together.

The observed contract:
* the body cap and the per-user upload cap are inclusive (exactly at the cap
  is accepted, one byte over is a 413);
* a specific declared type must match the bytes' signature, while a generic
  declaration (``text/plain``/``application/octet-stream``) is relabelled from
  the bytes;
* the client filename is reduced to one ASCII-safe component;
* a zero-byte part never becomes typed media;
* at most 1000 file parts and 1000 non-file fields are parsed;
* a truncated body never stores a partially received file.
"""

import dataclasses
import io

import pytest
from PIL import Image

pytestmark = [pytest.mark.api]

_BOUNDARY = "multipart-boundary-probe"


def _png_bytes() -> bytes:
    buffer = io.BytesIO()
    Image.new("RGBA", (8, 8), (0, 255, 0, 255)).save(buffer, format="PNG")
    return buffer.getvalue()


PNG = _png_bytes()


def _file_part(
    data: bytes,
    *,
    name: str = "file",
    filename: str = "payload.png",
    content_type: str = "image/png",
) -> tuple[str, bytes]:
    headers = (
        f'Content-Disposition: form-data; name="{name}"; '
        f'filename="{filename}"\r\n'
        f"Content-Type: {content_type}"
    )
    return headers, data


def _encode(parts, *, closing: bool = True) -> bytes:
    chunks = []
    for headers, data in parts:
        chunks.append(f"--{_BOUNDARY}\r\n{headers}\r\n\r\n".encode())
        chunks.append(data)
        chunks.append(b"\r\n")
    if closing:
        chunks.append(f"--{_BOUNDARY}--\r\n".encode())
    return b"".join(chunks)


def _post_raw(client, token: str, channel_id: int, body: bytes):
    return client.post(
        f"/api/v1/channels/{channel_id}/attachments",
        content=body,
        headers={
            "content-type": f"multipart/form-data; boundary={_BOUNDARY}",
            "Authorization": f"Bearer {token}",
        },
    )


@pytest.fixture
def channel(modules, test_server):
    server, _user = test_server
    return modules.servers.get_channels(server.owner_id, server.id)[0]


_CAP_PREFIX = (
    f"--{_BOUNDARY}\r\n"
    'Content-Disposition: form-data; name="file"; filename="a.png"\r\n'
    "Content-Type: image/png\r\n\r\n"
).encode()
_CAP_SUFFIX = f"\r\n--{_BOUNDARY}--\r\n".encode()
_TINY_BODY_CAP = len(_CAP_PREFIX) + len(PNG) + len(_CAP_SUFFIX)


def test_exact_multipart_body_cap_is_accepted_and_one_byte_over_is_413(
    tiny_multipart_body_cap, test_client, test_user_with_token, channel
):
    token = test_user_with_token["token"]
    exact = _CAP_PREFIX + PNG + _CAP_SUFFIX
    assert len(exact) == tiny_multipart_body_cap

    accepted = _post_raw(test_client, token, channel.id, exact)
    assert accepted.status_code == 200, accepted.text[:300]

    # One extra byte in the file part crosses the streaming body cap.
    over = _post_raw(
        test_client, token, channel.id, _CAP_PREFIX + PNG + b"x" + _CAP_SUFFIX
    )
    assert over.status_code == 413, over.text[:300]
    error = over.json()["error"]
    assert error["code"] == 413
    assert error["max_bytes"] == tiny_multipart_body_cap


@pytest.fixture
def tiny_multipart_body_cap(monkeypatch):
    """Rebuild the shared test app with a body cap matching one exact upload."""
    import src.api.app as app_module
    from src.api.config import get_api_config
    from src.tests._conftest import api_fixtures

    config = dataclasses.replace(get_api_config(), max_request_body_size=_TINY_BODY_CAP)
    monkeypatch.setattr(app_module, "get_api_config", lambda: config)
    api_fixtures._APP_CACHE.clear()
    yield _TINY_BODY_CAP
    # Never leave the tiny-cap app cached for the next test in this worker.
    api_fixtures._APP_CACHE.clear()


def test_multipart_file_cap_is_inclusive(
    monkeypatch, test_client, test_user_with_token, channel
):
    """Exactly the tier cap is stored; one byte more is a 413.

    The part is delivered by the real parser, so ``UploadFile.size`` and the
    spooled bytes are both produced by multipart, not by a test double.
    """
    import src.api.routes.channels.attachments as attachments_mod

    cap = 1024
    monkeypatch.setattr(attachments_mod, "_get_upload_limit", lambda uid: cap)
    token = test_user_with_token["token"]

    at_cap = _post_raw(
        test_client,
        token,
        channel.id,
        _encode(
            [
                _file_part(
                    b"x" * cap,
                    filename="payload.dat",
                    content_type="application/octet-stream",
                )
            ]
        ),
    )
    assert at_cap.status_code == 200, at_cap.text[:300]
    assert at_cap.json()["size"] == cap

    one_over = _post_raw(
        test_client,
        token,
        channel.id,
        _encode(
            [
                _file_part(
                    b"x" * (cap + 1),
                    filename="payload.dat",
                    content_type="application/octet-stream",
                )
            ]
        ),
    )
    assert one_over.status_code == 413, one_over.text[:300]
    assert one_over.json()["error"]["code"] == 413


def test_specific_declared_type_must_match_the_multipart_bytes(
    test_client, test_user_with_token, channel
):
    token = test_user_with_token["token"]

    png_declared_text = _post_raw(
        test_client,
        token,
        channel.id,
        _encode([_file_part(b"<html>hello</html>", content_type="image/png")]),
    )
    assert png_declared_text.status_code == 400, png_declared_text.text[:300]
    assert png_declared_text.json()["error"]["code"] == 400

    jpeg_declared_png = _post_raw(
        test_client,
        token,
        channel.id,
        _encode([_file_part(PNG, filename="a.jpg", content_type="image/jpeg")]),
    )
    assert jpeg_declared_png.status_code == 400, jpeg_declared_png.text[:300]


def test_generic_declared_type_is_relabelled_from_the_multipart_bytes(
    test_client, test_user_with_token, channel
):
    """A generic declaration never decides the stored type: the bytes do."""
    token = test_user_with_token["token"]

    for declared, filename in (
        ("text/plain", "note.txt"),
        ("application/octet-stream", "blob.dat"),
    ):
        response = _post_raw(
            test_client,
            token,
            channel.id,
            _encode([_file_part(PNG, filename=filename, content_type=declared)]),
        )
        assert response.status_code == 200, response.text[:300]
        payload = response.json()
        assert payload["content_type"] == "image/png"
        assert payload["size"] == len(PNG)


def test_multipart_filename_becomes_one_safe_ascii_component(
    test_client, test_user_with_token, channel
):
    """Traversal, header controls and unicode are all reduced to one name."""
    token = test_user_with_token["token"]
    cases = {
        "../../etc/passwd": "passwd",
        "evil\x00name.png": "evil_name.png",
        "h\u00e9llo\u202e\x01\u540d\u524d.png": "h_llo_.png",
    }
    for raw, expected in cases.items():
        response = _post_raw(
            test_client,
            token,
            channel.id,
            _encode([_file_part(PNG, filename=raw)]),
        )
        assert response.status_code == 200, (raw, response.text[:300])
        stored = response.json()["filename"]
        assert stored == expected

    # A CRLF in the filename terminates the header line in the parser itself,
    # so only the prefix becomes the filename; the injected line is never
    # carried into storage or the response.
    injected = _post_raw(
        test_client,
        token,
        channel.id,
        _encode([_file_part(PNG, filename="evil\r\nX-Injected: 1.png")]),
    )
    assert injected.status_code == 200, injected.text[:300]
    stored = injected.json()["filename"]
    assert stored == "evil"
    assert "X-Injected" not in stored

    for stored in list(cases.values()) + ["evil"]:
        assert stored.isascii()
        assert "/" not in stored and "\\" not in stored and ".." not in stored
        assert "\r" not in stored and "\n" not in stored and "\x00" not in stored

    # A pathological length keeps the size bounded and the extension intact.
    long_name = "a" * 300 + ".png"
    response = _post_raw(
        test_client,
        token,
        channel.id,
        _encode([_file_part(PNG, filename=long_name)]),
    )
    assert response.status_code == 200, response.text[:300]
    stored = response.json()["filename"]
    assert len(stored) == 128
    assert stored.endswith(".png")


def test_zero_byte_part_never_becomes_typed_media(
    test_client, test_user_with_token, channel
):
    """An empty part carries no signature.

    A signature-checked declaration is rejected; the opaque fallback is stored
    as a zero-byte file with the neutral type (never as a typed media file).
    """
    token = test_user_with_token["token"]

    typed = _post_raw(
        test_client,
        token,
        channel.id,
        _encode([_file_part(b"", content_type="image/png")]),
    )
    assert typed.status_code == 400, typed.text[:300]

    opaque = _post_raw(
        test_client,
        token,
        channel.id,
        _encode(
            [
                _file_part(
                    b"",
                    filename="empty.dat",
                    content_type="application/octet-stream",
                )
            ]
        ),
    )
    assert opaque.status_code == 200, opaque.text[:300]
    payload = opaque.json()
    assert payload["size"] == 0
    assert payload["content_type"] == "application/octet-stream"


def test_multipart_part_count_limits(test_client, test_user_with_token, channel):
    """The parser accepts 1000 files and rejects the 1001st; fields likewise."""
    token = test_user_with_token["token"]

    at_limit = [("file", ("a.png", PNG, "image/png"))]
    at_limit += [
        ("extra", (f"x{i}.dat", b"x", "application/octet-stream")) for i in range(999)
    ]
    accepted = test_client.post(
        f"/api/v1/channels/{channel.id}/attachments",
        files=at_limit,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert accepted.status_code == 200, accepted.text[:300]

    too_many_files = test_client.post(
        f"/api/v1/channels/{channel.id}/attachments",
        files=at_limit
        + [("extra", ("overflow.dat", b"x", "application/octet-stream"))],
        headers={"Authorization": f"Bearer {token}"},
    )
    assert too_many_files.status_code == 400, too_many_files.text[:300]
    assert "Too many files" in too_many_files.text

    too_many_fields = test_client.post(
        f"/api/v1/channels/{channel.id}/attachments",
        data={f"field{i}": "x" for i in range(1001)},
        files={"file": ("a.png", PNG, "image/png")},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert too_many_fields.status_code == 400, too_many_fields.text[:300]
    assert "Too many fields" in too_many_fields.text


def test_truncated_multipart_body_never_stores_a_partial_file(
    test_client, test_user_with_token, channel
):
    token = test_user_with_token["token"]

    # No closing boundary: the file part never ends, so it is not delivered.
    unterminated = _post_raw(
        test_client,
        token,
        channel.id,
        _encode([_file_part(PNG)], closing=False),
    )
    assert unterminated.status_code == 400, unterminated.text[:300]

    # Cut in the middle of the file data.
    full = _encode([_file_part(PNG)])
    cut_mid_data = _post_raw(test_client, token, channel.id, full[: len(full) // 2])
    assert cut_mid_data.status_code == 400, cut_mid_data.text[:300]

    # A complete part followed by a truncated tail: the stored file is the
    # whole part, never the partially received tail.
    tail = (
        f"--{_BOUNDARY}\r\n"
        'Content-Disposition: form-data; name="extra"; filename="tail.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
    ).encode() + PNG[:10]
    complete_then_cut = _post_raw(
        test_client, token, channel.id, _encode([_file_part(PNG)], closing=False) + tail
    )
    assert complete_then_cut.status_code == 200, complete_then_cut.text[:300]
    assert complete_then_cut.json()["size"] == len(PNG)
