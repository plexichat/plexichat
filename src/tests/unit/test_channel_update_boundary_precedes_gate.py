"""Channel update must reject malformed input at the request boundary.

``ChannelCRUDMixin._update_channel`` consulted ``api.get_servers()`` -- a
module-state gate that fails closed with 500 -- *before* parsing the
caller-supplied ``channel_id`` and the update body. With the servers module
unwired, a malformed id or an out-of-range field therefore got 500 instead of
the route's documented 400, making the status depend on module state (an
absent-dependency oracle). Pure request-boundary validation has to run first.

This pin makes ``get_servers`` record every consultation and hand back ``None``.
It is non-vacuous: against the unfixed handler the malformed request reaches
the 500 gate first, so both the status assertion and the ordering assertion
fail.
"""

import asyncio

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.channels.crud import ChannelCRUDMixin
from src.api.schemas.servers import ChannelUpdateRequest
from src.core.auth.models import AccountType, TokenInfo

pytestmark = pytest.mark.unit

MALFORMED_IDS = ("99000000000000000000", "-1", "0", "abc")


def _token(uid: int = 1) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=f"user{uid}",
        account_type=AccountType.USER,
    )


def _unwired_servers_recording(gate_calls: list[str]):
    def _get_servers():
        gate_calls.append("get_servers")
        return None

    return _get_servers


@pytest.mark.parametrize("raw_id", MALFORMED_IDS)
def test_malformed_channel_id_rejected_before_module_gate(monkeypatch, raw_id):
    gate_calls: list[str] = []
    monkeypatch.setattr(api, "get_servers", _unwired_servers_recording(gate_calls))

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            ChannelCRUDMixin()._update_channel(
                raw_id, ChannelUpdateRequest(), _token()
            )
        )

    assert exc.value.status_code == 400
    assert exc.value.detail["error"]["code"] == 400
    assert gate_calls == [], "servers-module gate consulted before id validation"


def test_out_of_range_body_field_rejected_before_module_gate(monkeypatch):
    gate_calls: list[str] = []
    monkeypatch.setattr(api, "get_servers", _unwired_servers_recording(gate_calls))
    # Construct directly so Pydantic's own max_length does not pre-empt the
    # route-level length guard this test is pinning.
    body = ChannelUpdateRequest.model_construct(name="a" * 5000)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            ChannelCRUDMixin()._update_channel("123", body, _token())
        )

    assert exc.value.status_code == 400
    assert gate_calls == [], "servers-module gate consulted before body validation"
