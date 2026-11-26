"""Configured S3 endpoints must pass the shared URL shape gate before use.

``media.s3_endpoint`` is operator config, but boto3 connects to it (the
constructor issues a HeadBucket probe) and ``S3Storage.get_url`` returns a URL
derived from it to clients. Embedded credentials, non-http schemes, control
characters and a backslash in the authority previously reached both sinks
ungated, where urlparse and the HTTP client disagree about the real host. The
endpoint is now screened by ``src.core.security.hardening.require_http_url``
before boto3 sees it. Private endpoints stay allowed because local
S3-compatible services are a documented deployment mode.
"""

import sys
import types
from unittest.mock import patch

import pytest

from src.core.media.exceptions import StorageError
from src.core.media.storage.s3 import S3Storage, _validate_endpoint_url

pytestmark = [pytest.mark.unit, pytest.mark.security]


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://s3.example.com",
        "http://127.0.0.1:9000",  # local RustFS/MinIO is intentional
        "http://minio.internal:9000",
    ],
)
def test_public_and_local_endpoints_still_accepted(endpoint):
    assert _validate_endpoint_url(endpoint) == endpoint


def test_empty_endpoint_stays_disabled():
    assert _validate_endpoint_url(None) is None
    assert _validate_endpoint_url("") is None


@pytest.mark.parametrize(
    "endpoint",
    [
        "file:///etc/passwd",
        "https://user:pass@s3.example.com",
        "https://169.254.169.254\\@s3.example.com",
        "http://s3.example.com/\nX: 1",
        "not-a-url",
    ],
)
def test_unsafe_endpoint_rejected(endpoint):
    with pytest.raises(StorageError):
        _validate_endpoint_url(endpoint)


def test_constructor_applies_gate_before_boto3_client_created():
    """Wiring: a bad endpoint must fail before boto3.client() is reached."""
    fake_boto3 = types.ModuleType("boto3")
    fake_boto3.client = lambda **kwargs: pytest.fail(
        "boto3.client must not be called for an unsafe endpoint"
    )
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
        with pytest.raises(StorageError):
            S3Storage(
                bucket="b",
                access_key="a",
                secret_key="s",
                endpoint_url="https://user:pass@s3.example.com",
            )
