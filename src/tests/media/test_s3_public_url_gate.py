"""Configured S3 public/CDN base URL must pass the shared URL shape gate.

``media.s3_public_url`` is operator configuration, documented as the public
or CDN URL prefix, and becomes the origin of every client-facing media link
returned by ``S3Storage.get_url`` (upload replies, thumbnails and signed
URLs). Embedded credentials, a backslash authority, control characters or a
non-http(s) scheme previously reached clients verbatim, where the browser and
``urlparse`` can disagree about the real host. The value is now screened by
``src.core.security.hardening.require_http_url`` before it is stored.
"""

import sys
import types
from contextlib import contextmanager
from unittest.mock import patch

import pytest

from src.core.media.exceptions import StorageError
from src.core.media.storage import s3 as s3_module
from src.core.media.storage.s3 import S3Storage

pytestmark = [pytest.mark.unit, pytest.mark.security]


@contextmanager
def _fake_boto3(*, reject_client=False):
    """Isolate S3Storage construction from boto3 / network."""
    if reject_client:
        client = lambda **kwargs: pytest.fail(
            "boto3.client must not be called for an unsafe public URL"
        )
    else:
        client = lambda **kwargs: types.SimpleNamespace(head_bucket=lambda **kw: None)
    fake_boto3 = types.ModuleType("boto3")
    fake_boto3.client = client
    botocore = types.ModuleType("botocore")
    cfg = types.ModuleType("botocore.config")
    cfg.Config = lambda **kwargs: object()
    exc = types.ModuleType("botocore.exceptions")
    exc.ClientError = type("ClientError", (Exception,), {})
    botocore.config = cfg
    botocore.exceptions = exc
    with patch.dict(
        sys.modules,
        {
            "boto3": fake_boto3,
            "botocore": botocore,
            "botocore.config": cfg,
            "botocore.exceptions": exc,
        },
    ):
        yield


@pytest.mark.parametrize(
    "public_url",
    [
        "https://cdn.example.com",
        "https://cdn.example.com/assets",
        "http://127.0.0.1:9000/public",  # self-hosted CDN is intentional
    ],
)
def test_safe_public_urls_accepted(public_url):
    assert s3_module._validate_public_url(public_url) == public_url


def test_empty_public_url_stays_disabled():
    assert s3_module._validate_public_url(None) is None
    assert s3_module._validate_public_url("") is None


@pytest.mark.parametrize(
    "public_url",
    [
        "https://user:pass@cdn.example.com",          # embedded credentials
        "https://169.254.169.254\\@cdn.example.com",  # backslash authority
        "https://cdn.example.com/\nX: 1",             # control characters
        "javascript:alert(1)",                        # non-http scheme
        "data:text/html,<script>alert(1)</script>",   # non-http scheme
        "file:///etc/passwd",                         # non-http scheme
        "not-a-url",                                  # not absolute
        "https://[::1",                               # malformed IPv6 literal
    ],
)
def test_unsafe_public_url_rejected(public_url):
    with pytest.raises(StorageError):
        s3_module._validate_public_url(public_url)


def test_constructor_gates_public_url_before_boto3_client():
    """A bad public/CDN URL must fail before boto3.client() is reached."""
    with _fake_boto3(reject_client=True):
        with pytest.raises(StorageError):
            S3Storage(
                bucket="b",
                access_key="a",
                secret_key="s",
                public_url="https://user:pass@cdn.example.com",
            )


def test_safe_public_url_still_flows_into_get_url():
    """Regression guard: a valid CDN prefix is retained and used."""
    with _fake_boto3():
        storage = S3Storage(
            bucket="b",
            access_key="a",
            secret_key="s",
            public_url="https://cdn.example.com/",
        )
    assert storage.get_url("images/a.png") == "https://cdn.example.com/images/a.png"


def test_shared_gate_is_used():
    """Structural: the public-URL boundary delegates to require_http_url."""
    import inspect

    src = inspect.getsource(s3_module._validate_public_url)
    assert "require_http_url" in src
