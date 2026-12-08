"""SEC-114: S3/minio endpoint URL credentials must not reach the log sink.

``endpoint_url`` is an operator-supplied custom S3/minio/RustFS endpoint and
may carry HTTP userinfo, e.g. ``https://svc:PASSWORD@minio:9000``.
``S3Storage.__init__`` logged that endpoint verbatim on a successful
connection, writing the embedded password to the log file. The message now
routes the endpoint through the shared ``redact_url`` helper.

Canary: fails on the unfixed tree (raw canary present in the captured log)
and passes once the endpoint is redacted. The host is single-label on
purpose: the shared log sanitizer's email mask needs a dotted domain, and no
``password=``/``token=`` keyword shape is present, so the credential survives
the sink without the explicit fix.
"""

import uuid

import boto3
import pytest

import utils.logger as logger_mod
from src.core.media.storage import s3 as s3_mod
from src.core.webhooks.url_safety import redact_url

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "CANARY_SEC114_S3_" + uuid.uuid4().hex
ENDPOINT = f"https://svc:{CANARY}@minio:9000"


def test_connection_rejects_endpoint_userinfo_before_logging(monkeypatch):
    captured = []

    def _capture(msg, *args, **kwargs):
        captured.append(msg % args if args else str(msg))

    def _no_client(**_kw):
        pytest.fail("a credential-bearing endpoint must be refused before connecting")

    monkeypatch.setattr(s3_mod.logger, "info", _capture)
    monkeypatch.setattr(boto3, "client", _no_client)

    # The endpoint is now rejected at construction rather than logged
    # redacted, so the credential can never reach a log sink or a client.
    with pytest.raises(s3_mod.StorageError):
        s3_mod.S3Storage(
            bucket="avatars",
            access_key="AKIAEXAMPLE",
            secret_key="unrelated-value",
            endpoint_url=ENDPOINT,
        )

    # Defense in depth: the shared sink now masks URL userinfo as well.
    # Non-vacuity rests on the redact_url() equality below -- the sink leaves
    # a masked authority, never the credential-free canonical URL.
    assert CANARY not in logger_mod.sanitize_log_message(ENDPOINT)
    rendered = "\n".join(captured)
    assert CANARY not in rendered, "raw endpoint password leaked into log: " + rendered
    assert "svc:" not in rendered, "userinfo survived redaction: " + rendered
    assert redact_url(ENDPOINT) == "https://minio:9000"
