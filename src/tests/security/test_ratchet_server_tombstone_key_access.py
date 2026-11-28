"""Regression: ratchet reads deny channels of a deleted (tombstoned) server.

Deleting a server only flips ``srv_servers.deleted``; its channels and linked
messaging conversations stay live. The membership/permission caches behind
``get_channel`` and the participant row behind ``get_conversation`` can keep
granting after the server is gone, and the ratchet endpoints would keep serving
the wrapped interval key. Both grant paths in ``_require_channel_access`` now
probe ``server_exists`` and fail closed for a tombstoned server.
"""

from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.channels import ratchet as ratchet_module

pytestmark = [pytest.mark.unit, pytest.mark.security]


class _Servers:
    def __init__(self, channel=None, server_id=99, server_alive=True, channel_map=None):
        self._channel = channel
        self._server_id = server_id
        self._server_alive = server_alive
        self._channel_map = channel_map or {}

    def get_channel(self, cid, uid):
        return self._channel

    def channel_exists(self, cid):
        return False

    def server_exists(self, sid):
        assert sid == self._server_id
        return self._server_alive

    def get_channel_by_conversation(self, cid):
        return self._channel_map.get(cid)


class _Messaging:
    def __init__(self, conv=None):
        self._conv = conv if conv is not None else {"id": 123}

    def get_conversation(self, cid, uid):
        return self._conv


def _gate(servers, messaging):
    with (
        patch.object(ratchet_module.api, "get_servers", return_value=servers),
        patch.object(ratchet_module.api, "get_messaging", return_value=messaging),
    ):
        return ratchet_module._require_channel_access(123, 7)


def test_deleted_server_channel_denied_even_with_live_view_grant():
    servers = _Servers(channel={"id": 123, "server_id": 99}, server_alive=False)
    with pytest.raises(HTTPException) as exc:
        _gate(servers, _Messaging())
    assert exc.value.status_code == 404


def test_live_server_channel_still_allowed():
    servers = _Servers(channel={"id": 123, "server_id": 99}, server_alive=True)
    assert _gate(servers, _Messaging()) is None


def test_deleted_server_conversation_alias_denied():
    servers = _Servers(
        server_alive=False,
        channel_map={123: {"id": 5, "server_id": 99}},
    )
    with pytest.raises(HTTPException) as exc:
        _gate(servers, _Messaging())
    assert exc.value.status_code == 404


def test_genuine_dm_without_parent_server_still_allowed():
    servers = _Servers(server_alive=False)
    assert _gate(servers, _Messaging()) is None


def test_liveness_probe_failure_fails_closed():
    class Broken(_Servers):
        def server_exists(self, sid):
            raise RuntimeError("db down")

    servers = Broken(channel={"id": 123, "server_id": 99})
    with pytest.raises(HTTPException) as exc:
        _gate(servers, _Messaging())
    assert exc.value.status_code == 500
