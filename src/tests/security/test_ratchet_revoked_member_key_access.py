"""Regression: ratchet key reads deny a viewer whose channel grant was revoked.

``_require_channel_access`` is the only gate in front of ``start_key_wrapped``
on both ratchet reads. It used to treat a denied ``get_channel`` as "maybe a
DM" and fall through to ``get_conversation``, whose participation verdict can
stay granted after ``channels.view`` was revoked. A revoked member could keep
fetching the wrapped interval key and decrypt historical messages. The gate
now consults ``channel_exists`` and fails closed for a real channel whenever
the live view probe denies.
"""

from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.channels import ratchet as ratchet_module

pytestmark = [pytest.mark.unit, pytest.mark.security]


class _Servers:
    def __init__(self, channel, exists=True):
        self._channel = channel
        self._exists = exists

    def channel_exists(self, cid):
        return self._exists

    def get_channel(self, cid, uid):
        return self._channel


class _Messaging:
    def get_conversation(self, cid, uid):
        return {"id": cid}  # participation still seeded after view revoke


def _gate(servers, messaging):
    with (
        patch.object(ratchet_module.api, "get_servers", return_value=servers),
        patch.object(ratchet_module.api, "get_messaging", return_value=messaging),
    ):
        return ratchet_module._require_channel_access(123, 7)


def test_revoked_view_denied_even_with_live_participation():
    with pytest.raises(HTTPException) as exc:
        _gate(_Servers(channel=None, exists=True), _Messaging())
    assert exc.value.status_code == 403


def test_current_member_keeps_access():
    assert _gate(_Servers(channel={"id": 123}), _Messaging()) is None


def test_genuine_dm_still_allowed_via_participation():
    assert _gate(_Servers(channel=None, exists=False), _Messaging()) is None


def test_missing_channel_with_no_conversation_is_404():
    class _NoConv:
        def get_conversation(self, cid, uid):
            return None

    with pytest.raises(HTTPException) as exc:
        _gate(_Servers(channel=None, exists=False), _NoConv())
    assert exc.value.status_code == 404


def test_failed_live_probe_fails_closed():
    class _Broken:
        def get_channel(self, cid, uid):
            raise RuntimeError("db down")

    with pytest.raises(HTTPException) as exc:
        _gate(_Broken(), _Messaging())
    assert exc.value.status_code == 500
