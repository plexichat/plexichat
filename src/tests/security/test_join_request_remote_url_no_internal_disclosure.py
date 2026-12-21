"""``POST /Join/request`` must not echo SSRF resolution detail to the client.

``validate_remote_url`` wraps ``URLValidator``'s ``ValueError`` in a
``RemoteURLBlockedError``. For a hostname that resolves into a private range
that message is ``Hostname <name> resolves to forbidden IP <ip>`` -- returning
``str(e)`` in the 400 body turns the route into an internal-network oracle
(CWE-209). The detail belongs in the server log; the client gets a stable,
non-sensitive message.
"""

import asyncio
import logging
import socket
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import src.api.routes.join as join
from src.utils.security import clear_url_resolution_cache

pytestmark = [pytest.mark.unit, pytest.mark.security]

CANARY_IP = "10.1.2.3"
SAFE = "remote_url is invalid or not allowed"


class _RequestDouble:
    """Minimal Request stand-in: ``_read_join_json`` falls back to ``.json()``."""

    client = SimpleNamespace(host="127.0.0.1")
    headers: dict = {}

    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


def _addresses(*ips):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips]


def test_request_join_blocked_url_hides_resolved_address(monkeypatch, caplog):
    monkeypatch.setattr(join, "_require_manage", lambda request, user: 7)
    clear_url_resolution_cache()
    try:
        with caplog.at_level(logging.WARNING):
            with patch(
                "src.utils.security.socket.getaddrinfo",
                return_value=_addresses(CANARY_IP),
            ):
                with pytest.raises(join.JoinApiError) as exc_info:
                    asyncio.run(
                        join.request_join(
                            _RequestDouble(
                                {"remote_url": "https://internal.corp.example/api"}
                            ),
                            None,
                        )
                    )
    finally:
        clear_url_resolution_cache()

    error = exc_info.value
    assert error.status_code == 400
    assert error.message == SAFE
    assert CANARY_IP not in error.message
    assert "resolves to" not in error.message
    # The diagnostic detail is not dropped: it still reaches the server log.
    assert CANARY_IP in caplog.text
