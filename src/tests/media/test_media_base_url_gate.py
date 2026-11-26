"""Configured media base URLs must pass the shared URL shape gate.

``media.local_url`` and ``media.database_url`` are operator configuration, but
each becomes the origin of every client-facing media link returned by the local
and database storage backends' ``get_url`` (upload replies, thumbnails and
signed URLs). The canonical defaults are same-origin relative paths, and an
operator may point a backend at a CDN with an absolute http(s) base URL. A
value with embedded credentials, a backslash authority, control characters, a
non-http(s) scheme or a protocol-relative authority must not reach clients
verbatim, where the browser can read a different host than ``urlparse``. Both
constructors now screen the value through the shared hardening gate before it
is stored.
"""

import pytest

from src.core.media.exceptions import StorageError
from src.core.media.storage.database import DatabaseStorage
from src.core.media.storage.local import LocalStorage

pytestmark = [pytest.mark.unit, pytest.mark.security]


class _FakeDB:
    """Minimal DB double: DatabaseStorage only calls ``execute`` at setup."""

    def execute(self, *args, **kwargs):
        return None


UNSAFE_BASE_URLS = [
    "https://user:pass@cdn.example.com",          # embedded credentials
    "https://169.254.169.254\\@cdn.example.com",  # backslash authority
    "https://cdn.example.com/\nX: 1",             # control characters
    "javascript:alert(1)",                        # non-http scheme
    "//cdn.example.com/assets",                   # protocol-relative authority
    "not-a-url",                                  # not absolute, not a path
]


@pytest.mark.parametrize("base_url", UNSAFE_BASE_URLS)
def test_local_storage_rejects_unsafe_base_url(tmp_path, base_url):
    with pytest.raises(StorageError):
        LocalStorage(base_path=str(tmp_path), base_url=base_url)


@pytest.mark.parametrize("base_url", UNSAFE_BASE_URLS)
def test_database_storage_rejects_unsafe_base_url(base_url):
    with pytest.raises(StorageError):
        DatabaseStorage(db=_FakeDB(), base_url=base_url)


def test_safe_relative_path_default_still_works(tmp_path):
    storage = LocalStorage(base_path=str(tmp_path), base_url="/media")
    assert storage.get_url("images/a.png") == "/media/images/a.png"


def test_safe_cdn_base_url_still_flows_into_get_url(tmp_path):
    storage = LocalStorage(
        base_path=str(tmp_path), base_url="https://cdn.example.com/assets/"
    )
    assert storage.get_url("a.png") == "https://cdn.example.com/assets/a.png"


def test_database_safe_default_still_works():
    storage = DatabaseStorage(db=_FakeDB(), base_url="/api/v1/media/blob")
    assert storage.get_url("a.png") == "/api/v1/media/blob/YS5wbmc="


def test_shared_gate_is_used():
    """Structural: the base-URL boundary delegates to require_http_url."""
    import inspect

    from src.core.media.storage import _base_url

    assert "require_http_url" in inspect.getsource(
        _base_url.validate_media_base_url
    )
