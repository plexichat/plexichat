"""Regression: application interaction webhook URLs must pass the SSRF gate.

``validate_webhook_url`` is the create/update gate for an application's
``interactions_endpoint_url`` -- a server-to-server callback target. It used
to enforce only the URL's shape (HTTPS, no credentials), so a literal metadata
address or a DNS name answering with a private IP could be persisted. The
shared outbound gate now resolves and rejects internal targets before storage.
Run with ``pytest -n 0``.
"""

import socket

import pytest

from src.core.applications.validation import validate_webhook_url
from src.core.security.hardening import HardeningViolation
from src.utils.security import clear_url_validation_cache

PUBLIC_IP = "93.184.216.34"


@pytest.fixture(autouse=True)
def _fresh_resolution_cache():
    clear_url_validation_cache()
    yield
    clear_url_validation_cache()


def _answer(monkeypatch, ip):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 0))
        ]

    monkeypatch.setattr("src.utils.security.socket.getaddrinfo", fake_getaddrinfo)


@pytest.mark.parametrize(
    "ip",
    ["127.0.0.1", "169.254.169.254", "10.0.0.5", "100.64.0.1", "192.168.1.1"],
)
def test_dns_answer_inside_private_space_is_refused(monkeypatch, ip):
    _answer(monkeypatch, ip)
    with pytest.raises(HardeningViolation):
        validate_webhook_url("https://webhook.example.com/interactions")


@pytest.mark.parametrize(
    "url",
    [
        "https://localhost/interactions",
        "https://127.0.0.1/interactions",
        "https://[::1]/interactions",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/interactions",
    ],
)
def test_internal_literal_target_is_refused(url):
    with pytest.raises(HardeningViolation):
        validate_webhook_url(url)


def test_public_dns_answer_is_accepted(monkeypatch):
    asked = []

    def fake_getaddrinfo(host, port, *args, **kwargs):
        asked.append(host)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (PUBLIC_IP, 0))
        ]

    monkeypatch.setattr("src.utils.security.socket.getaddrinfo", fake_getaddrinfo)
    url = "https://webhook.example.com/interactions"
    assert validate_webhook_url(url) == url
    assert asked == ["webhook.example.com"]


def test_embedded_credentials_still_refused():
    with pytest.raises(HardeningViolation):
        validate_webhook_url("https://user:secret@webhook.example.com/interactions")


def test_create_and_update_enforce_the_gate(monkeypatch, app_manager, test_user):
    _answer(monkeypatch, "169.254.169.254")
    with pytest.raises(HardeningViolation):
        app_manager.create_application(
            owner_id=test_user.id,
            name="SSRF Create",
            interactions_endpoint_url="https://ssrf-create.example.com/hook",
        )

    _answer(monkeypatch, PUBLIC_IP)
    app = app_manager.create_application(owner_id=test_user.id, name="Good Endpoint")

    _answer(monkeypatch, "127.0.0.1")
    with pytest.raises(HardeningViolation):
        app_manager.update_application(
            user_id=test_user.id,
            application_id=app.id,
            interactions_endpoint_url="https://ssrf-update.example.com/hook",
        )
