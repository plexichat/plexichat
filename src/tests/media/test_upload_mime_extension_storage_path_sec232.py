"""SEC-232 canary: stored object suffix must not follow the client filename.

A sibling upload surface (soundboard/stickers) confines its stored name from a
server-detected format; the media sink used to take the client filename's
extension verbatim, and used ``mimetypes.guess_type(filename)`` to pick the
MIME type when the client omitted it. Both let a crafted name choose the
stored object key / served type independently of the validated bytes.
"""

import io

from PIL import Image

from src.core.media.models import MediaType


def _tiny_png() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (1, 1), (255, 0, 0)).save(buf, format="PNG")
    return buf.getvalue()


def test_storage_path_extension_is_from_allowlist_not_filename(media_manager):
    path = media_manager._generate_storage_path(
        "payload.html", MediaType.IMAGE, "image/png"
    )
    assert path.endswith(".png")
    assert ".html" not in path
    name = path.rsplit("/", 1)[-1]
    assert ".." not in name
    assert len(name) <= 32
    assert all(c.isalnum() or c == "." for c in name)


def test_storage_path_extension_falls_back_to_media_type(media_manager):
    path = media_manager._generate_storage_path("evil.jsp.exe", MediaType.DOCUMENT)
    assert path.endswith(".bin")
    assert ".jsp" not in path and ".exe" not in path


def test_missing_content_type_is_sniffed_not_guessed_from_filename(media_manager, test_user):
    # A filename that would be guessed as text/html must NOT decide the type.
    result = media_manager.upload_file(
        test_user.id, b"plain bytes, no container", "page.html", None
    )
    assert result.content_type == "application/octet-stream"
    assert result.url.rsplit("/", 1)[-1].endswith(".bin")


def test_real_image_without_declared_type_still_resolves_to_png(media_manager, test_user):
    # Non-vacuous control: server-side sniffing keeps honest uploads working.
    result = media_manager.upload_file(
        test_user.id, _tiny_png(), "picture.html", None
    )
    assert result.content_type == "image/png"
    assert result.url.rsplit("/", 1)[-1].endswith(".png")
