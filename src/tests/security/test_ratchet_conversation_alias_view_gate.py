"""Regression: ratchet key reads via a conversation alias re-check channel view.

``_require_channel_access`` gates the direct channel-id spelling with
``get_channel`` (membership + ``channels.view``), but the linked
conversation-id alias only checked messaging participation and server
liveness. Participation is seeded for every server member, so a member denied
``channels.view`` could still fetch the wrapped interval key through the alias
and decrypt historical channel content. The alias path must run the same live
view decision; only a genuine DM (no backing channel) stays
participation-gated.
"""

from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.channels import ratchet as ratchet_module

pytestmark = [pytest.mark.unit, pytest.mark.security]

ALIAS = 123
CHANNEL = 456
SERVER = 99
USER = 7


class _Servers:
    def __init__(self, channel_view, alias=(CHANNEL, SERVER), server_alive=True):
        self._channel_view = channel_view
        self._alias = alias
        self._server_alive = server_alive

    def get_channel(self, cid, uid):
        assert uid == USER
        if cid == ALIAS:
            return None  # the alias is not a channel id
        if cid == CHANNEL:
            if isinstance(self._channel_view, Exception):
                raise self._channel_view
            return self._channel_view
        return None

    def channel_exists(self, cid):
        return cid == CHANNEL

    def server_exists(self, sid):
        assert sid == SERVER
        return self._server_alive

    def get_channel_by_conversation(self, cid):
        if self._alias is None:
            return None
        return {"id": self._alias[0], "server_id": self._alias[1]}


class _Messaging:
    def get_conversation(self, cid, uid):
        return {"id": cid}  # participation is seeded for every server member


def _gate(servers):
    with (
        patch.object(ratchet_module.api, "get_servers", return_value=servers),
        patch.object(ratchet_module.api, "get_messaging", return_value=_Messaging()),
    ):
        return ratchet_module._require_channel_access(ALIAS, USER)


def test_alias_to_hidden_channel_is_denied():
    with pytest.raises(HTTPException) as exc:
        _gate(_Servers(channel_view=None))
    assert exc.value.status_code == 403


def test_alias_to_viewable_channel_is_allowed():
    assert _gate(_Servers(channel_view={"id": CHANNEL})) is None


def test_genuine_dm_without_backing_channel_stays_allowed():
    assert _gate(_Servers(channel_view=None, alias=None)) is None


def test_alias_view_probe_failure_fails_closed():
    with pytest.raises(HTTPException) as exc:
        _gate(_Servers(channel_view=RuntimeError("db down")))
    assert exc.value.status_code == 500
