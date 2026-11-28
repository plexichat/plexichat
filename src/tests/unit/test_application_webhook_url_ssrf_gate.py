"""Webhook/interaction endpoint config must screen internal targets (SSRF).

``validate_webhook_url`` is the write boundary for an application's
server-to-server callback target. An absolute HTTPS URL can still name
loopback, cloud metadata or private space, so the shape check alone is not
enough: the value must clear the shared outbound SSRF gate before it is stored.
Run with ``pytest -n 0``.
"""

import socket
from unittest.mock import patch

import pytest

from src.core.applications.validation import validate_webhook_url
from src.core.security.hardening import HardeningViolation
from src.utils.security import clear_url_validation_cache

FIELD = "interactions_endpoint_url"
PUBLIC_IP = "93.184.216.34"


@pytest.fixture(autouse=True)
def _fresh_resolution_cache():
    clear_url_validation_cache()
    yield
    clear_url_validation_cache()


def _answers(ip):
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 0))]


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1/admin",
        "https://[::1]/hook",
        "https://10.0.0.5/hook",
        "https://192.168.1.1/hook",
        "https://100.64.0.1/hook",
        "https://169.254.169.254/latest/meta-data/",
    ],
)
def test_internal_literal_targets_are_refused(url):
    with patch(
        "src.utils.security.socket.getaddrinfo",
        return_value=_answers(url.split("//", 1)[1].split("/")[0].strip("[]")),
    ):
        with pytest.raises(HardeningViolation):
            validate_webhook_url(url, field=FIELD)


def test_hostname_resolving_to_internal_address_is_refused():
    with patch(
        "src.utils.security.socket.getaddrinfo",
        return_value=_answers("169.254.169.254"),
    ):
        with pytest.raises(HardeningViolation) as rejection:
            validate_webhook_url("https://hooks.example.com/interactions", field=FIELD)
    assert "169.254.169.254" not in str(rejection.value)
    assert FIELD in str(rejection.value)


def test_public_endpoint_is_still_accepted():
    with patch(
        "src.utils.security.socket.getaddrinfo", return_value=_answers(PUBLIC_IP)
    ):
        url = "https://hooks.example.com/interactions"
        assert validate_webhook_url(url, field=FIELD) == url
