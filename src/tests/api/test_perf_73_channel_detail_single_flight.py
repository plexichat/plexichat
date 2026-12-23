"""PERF-73: single-channel detail resolves the channel once per request.

The live access gate and the cached cold-path loader used to each issue
``channel_exists`` + ``get_channel`` for the same (channel, viewer), so a cold
GET paid two full channel-row/membership/view walks. Both now share the
request-local memo already used by read receipts. Call-count and value
assertions only; no wall-clock timing.
"""

import sys
import types

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes.channels import crud as channel_crud
from src.core.database.cache.request_local import request_cache_scope

pytestmark = pytest.mark.unit

CID = 424242
OTHER_CID = 424243
USER = 77
OTHER_USER = 78


@pytest.fixture(autouse=True)
def _no_asgi_context(monkeypatch):
    monkeypatch.setitem(
        sys.modules,
        "src.api.middleware.request_context",
        types.SimpleNamespace(current_context=lambda: None),
    )


class _Channel:
    def __init__(self, cid):
        self.id = cid
        self.server_id = 909
        self.name = "general"
        self.channel_type = "text"
        self.created_at = 1


class _DB:
    def close(self):
        pass


class _Servers:
    def __init__(self, channel=None, exists=True):
        self.channel = channel
        self.exists = exists
        self.get_channel_calls = []
        self.channel_exists_calls = []

    def channel_exists(self, cid, include_deleted=True):
        self.channel_exists_calls.append(int(cid))
        return self.exists

    def get_channel(self, cid, uid):
        self.get_channel_calls.append((int(cid), int(uid)))
        return self.channel


def _token(uid=USER):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=None,
    )


def _mixin():
    obj = object.__new__(channel_crud.ChannelCRUDMixin)
    obj._channel_to_response = lambda ch, uid=None: ch
    return obj


def _wire(monkeypatch, servers):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_db", lambda: _DB())
    monkeypatch.setattr(api, "get_messaging", lambda: None)


@pytest.mark.asyncio
async def test_cold_get_resolves_channel_once(monkeypatch):
    channel = _Channel(CID)
    servers = _Servers(channel=channel)
    _wire(monkeypatch, servers)
    with request_cache_scope():
        result = await _mixin()._get_channel(str(CID), _token())
    assert result is channel
    assert servers.get_channel_calls == [(CID, USER)]
    assert servers.channel_exists_calls == [CID]


@pytest.mark.asyncio
async def test_denied_channel_still_denied_with_one_resolution(monkeypatch):
    servers = _Servers(channel=None, exists=True)
    _wire(monkeypatch, servers)
    with request_cache_scope():
        with pytest.raises(HTTPException) as exc:
            await _mixin()._get_channel(str(CID), _token())
    assert exc.value.status_code == 403
    assert servers.get_channel_calls == [(CID, USER)]


@pytest.mark.asyncio
async def test_gate_failure_propagates_and_is_not_memoised(monkeypatch):
    class Broken:
        def channel_exists(self, cid, include_deleted=True):
            raise RuntimeError("store down")

        def get_channel(self, cid, uid):
            raise AssertionError("must not be reached")

    broken = Broken()
    _wire(monkeypatch, broken)
    for _ in range(2):
        with pytest.raises(HTTPException) as exc:
            await channel_crud._require_channel_access(str(CID), USER)
        assert exc.value.status_code == 500


def test_memo_keys_partition_by_channel_and_viewer():
    assert channel_crud._channel_detail_channel_key(
        CID, USER
    ) != channel_crud._channel_detail_channel_key(OTHER_CID, USER)
    assert channel_crud._channel_detail_channel_key(
        CID, USER
    ) != channel_crud._channel_detail_channel_key(CID, OTHER_USER)
    assert channel_crud._channel_detail_exists_key(
        CID
    ) != channel_crud._channel_detail_exists_key(OTHER_CID)


def test_no_cross_request_leak():
    servers = _Servers(channel=_Channel(CID))
    with request_cache_scope():
        assert (
            channel_crud._resolve_channel_detail_channel(servers, CID, USER) is not None
        )
    with request_cache_scope():
        assert (
            channel_crud._resolve_channel_detail_channel(servers, CID, USER) is not None
        )
    assert servers.get_channel_calls == [(CID, USER), (CID, USER)]


def test_same_request_different_identity_not_shared():
    servers = _Servers(channel=_Channel(CID))
    with request_cache_scope():
        channel_crud._resolve_channel_detail_channel(servers, CID, USER)
        channel_crud._resolve_channel_detail_channel(servers, CID, OTHER_USER)
        channel_crud._resolve_channel_detail_channel(servers, CID, USER)
    assert servers.get_channel_calls == [(CID, USER), (CID, OTHER_USER)]
