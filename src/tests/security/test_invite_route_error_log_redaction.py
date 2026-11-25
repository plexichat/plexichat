"""Regression: route error logs must not interpolate the raw invite code.

An invite code is a bearer credential -- whoever holds it can join the server.
The HTTP access-log path is already redacted (see
``test_invite_code_access_log_redaction.py``), but the ``except``/warning paths
in ``src.api.routes.channels.invites`` used to interpolate ``invite_code``
directly, writing a usable credential to ``latest.log`` on every unexpected
storage fault. This test drives those exceptional paths and asserts the raw
code is absent from the captured log lines while a one-way digest reference is
present (so an operator can still correlate the line with the invite row).
"""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.channels import invites as invites_mod
from src.api.routes.channels.invites import ChannelInvitesMixin
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.unit]

CANARY = "RAWCANARYCODE9876"
DIGEST_MARKER = "sha256:"


def _user(user_id: int = 111) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=user_id,
        user_id=user_id,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


@contextmanager
def _captured_logs(sink: list[str]):
    """Capture the exact strings handed to the route's logger calls."""

    def _collect(message, *args, **kwargs):
        sink.append(str(message))

    with (
        patch.object(invites_mod.logger, "error", side_effect=_collect),
        patch.object(invites_mod.logger, "warning", side_effect=_collect),
    ):
        yield


def _assert_no_raw_code(sink: list[str]) -> None:
    """Non-vacuous: a log line was emitted, redacted, and never raw."""
    rendered = "\n".join(sink)
    assert sink, "no log line was emitted (the assertion would be vacuous)"
    assert CANARY not in rendered, "raw invite code leaked into the route error log"
    assert DIGEST_MARKER in rendered, (
        "log line should carry a one-way digest reference, not just be silent: "
        f"{rendered}"
    )


def test_invite_log_ref_is_one_way():
    ref = invites_mod._invite_log_ref(CANARY)
    assert CANARY not in ref
    assert ref == "sha256:" + hashlib.sha256(CANARY.encode("utf-8")).hexdigest()


@pytest.mark.asyncio
async def test_get_invite_info_error_log_redacts_raw_code():
    class FakeServers:
        def get_invite(self, code):
            raise RuntimeError("unexpected storage fault")

    sink: list[str] = []
    with (
        patch.object(api, "get_servers", return_value=FakeServers()),
        _captured_logs(sink),
        pytest.raises(HTTPException),
    ):
        await ChannelInvitesMixin()._get_invite_info(CANARY, _user())
    _assert_no_raw_code(sink)


@pytest.mark.asyncio
async def test_join_server_via_invite_error_log_redacts_raw_code():
    class FakeServers:
        def use_invite(self, user_id, code):
            raise RuntimeError("unexpected redemption fault")

    sink: list[str] = []
    with (
        patch.object(api, "get_servers", return_value=FakeServers()),
        patch.object(
            invites_mod, "_enforce_invite_redeem_guess_limit", lambda *a, **k: None
        ),
        _captured_logs(sink),
        pytest.raises(HTTPException),
    ):
        await ChannelInvitesMixin()._join_server_via_invite(CANARY, _user())
    _assert_no_raw_code(sink)


@pytest.mark.asyncio
async def test_delete_invite_error_log_redacts_raw_code():
    class FakeServers:
        def get_invite(self, code):
            return SimpleNamespace(code=code, server_id=42)

        def delete_invite(self, user_id, code):
            raise RuntimeError("unexpected delete fault")

    sink: list[str] = []
    with (
        patch.object(api, "get_servers", return_value=FakeServers()),
        _captured_logs(sink),
        pytest.raises(HTTPException),
    ):
        await ChannelInvitesMixin()._delete_invite(CANARY, _user())
    _assert_no_raw_code(sink)


@pytest.mark.asyncio
async def test_delete_invite_no_server_id_warning_redacts_raw_code():
    class FakeServers:
        def get_invite(self, code):
            return SimpleNamespace(code=code)  # no server_id -> warning path

        def delete_invite(self, user_id, code):
            return True

    sink: list[str] = []
    with (
        patch.object(api, "get_servers", return_value=FakeServers()),
        patch("src.core.events.gateway_emit.emit_invite_delete"),
        _captured_logs(sink),
    ):
        result = await ChannelInvitesMixin()._delete_invite(CANARY, _user())
    assert result == {"success": True}
    _assert_no_raw_code(sink)
