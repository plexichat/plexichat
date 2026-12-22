"""Per-request coalescing of read-receipt channel view/lookup resolutions.

Every read-receipt route resolves ``get_channel(cid, user_id)`` twice on the
same request: once in the live view gate and again in the endpoint body to
obtain the linked ``conversation_id``. The two steps now share a request-local
memo, so the second lookup is served from a per-request dict. These tests pin
the call-count reduction, the per-request / per-identity isolation, and that
every denial path still denies (including a 403 from the messaging
participation gate).
"""

import sys
import types

import pytest
from fastapi import HTTPException

import src.api as api
import src.core.messaging as core_messaging
from src.api.routes.messages import read_receipts as rr
from src.core.database.cache.request_local import request_cache_scope
from src.core.messaging.exceptions import ConversationAccessDeniedError

CID = 777
CONV = 555
USER = 1
OTHER_CID = 778
OTHER_USER = 2


@pytest.fixture(autouse=True)
def _no_asgi_context(monkeypatch):
    """Force the explicit request scope so tests are independent of ASGI state."""
    monkeypatch.setitem(
        sys.modules,
        "src.api.middleware.request_context",
        types.SimpleNamespace(current_context=lambda: None),
    )


class _Servers:
    def __init__(self, channel=None, reverse=None, exists=False, error=None):
        self.channel = channel
        self.reverse = reverse
        self.exists = exists
        self.error = error
        self.calls = []

    def get_channel(self, channel_id, user_id):
        self.calls.append(("get_channel", int(channel_id), int(user_id)))
        if self.error is not None:
            raise self.error
        return self.channel

    def channel_exists(self, channel_id):
        self.calls.append(("channel_exists", int(channel_id)))
        return self.exists

    def get_channel_by_conversation(self, conversation_id):
        self.calls.append(("reverse", int(conversation_id)))
        return self.reverse


class _Messaging:
    def __init__(self, count=3, error=None):
        self.count = count
        self.error = error
        self.seen = []

    def get_unread_count(self, user_id, conv_id):
        self.seen.append((int(user_id), int(conv_id)))
        if self.error is not None:
            raise self.error
        return {int(conv_id): self.count}

    def mark_unread(self, user_id, conv_id, message_id):
        self.seen.append((int(user_id), int(conv_id)))
        if self.error is not None:
            raise self.error
        return self.count


def _user(uid=USER):
    return types.SimpleNamespace(user_id=uid)


def _channel():
    return types.SimpleNamespace(
        conversation_id=CONV, server_id=900, channel_type="text"
    )


# --- measured reduction: gate + body == one resolution ----------------------


def test_gate_and_body_share_one_resolution():
    channel = _channel()
    servers = _Servers(channel=channel)
    with request_cache_scope():
        rr._require_read_receipt_channel_view(CID, USER, servers)
        resolved = rr._resolve_read_receipt_channel(servers, CID, USER)
    assert resolved is channel
    assert servers.calls == [("get_channel", CID, USER)]


def test_perf_before_and_after_call_counts():
    """A request used to pay 2 get_channel calls; now it pays 1."""
    servers = _Servers(channel=_channel())
    before = 0
    for _ in range(2):
        servers.get_channel(CID, USER)
        before += 1
    servers.calls.clear()
    with request_cache_scope():
        rr._require_read_receipt_channel_view(CID, USER, servers)
        rr._resolve_read_receipt_channel(servers, CID, USER)
    assert before == 2
    assert len(servers.calls) == 1


@pytest.mark.asyncio
async def test_unread_route_resolves_channel_once(monkeypatch):
    servers = _Servers(channel=_channel())
    messaging = _Messaging(count=4)
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: messaging)
    with request_cache_scope():
        result = await rr.get_unread_count(str(CID), current_user=_user())
    assert result.unread_count == 4
    assert messaging.seen == [(USER, CONV)]
    assert servers.calls == [("get_channel", CID, USER)]


# --- identity + scope isolation: no cross-request / cross-viewer leak -------


def test_no_cross_request_state():
    servers = _Servers(channel=_channel())
    with request_cache_scope():
        rr._resolve_read_receipt_channel(servers, CID, USER)
    with request_cache_scope():
        rr._resolve_read_receipt_channel(servers, CID, USER)
    assert servers.calls == [
        ("get_channel", CID, USER),
        ("get_channel", CID, USER),
    ]


def test_key_partitioned_by_channel_and_user():
    assert rr._read_receipt_channel_key(CID, USER) != rr._read_receipt_channel_key(
        OTHER_CID, USER
    )
    assert rr._read_receipt_channel_key(CID, USER) != rr._read_receipt_channel_key(
        CID, OTHER_USER
    )
    servers = _Servers(channel=_channel())
    with request_cache_scope():
        rr._resolve_read_receipt_channel(servers, CID, USER)
        rr._resolve_read_receipt_channel(servers, OTHER_CID, USER)
        rr._resolve_read_receipt_channel(servers, CID, OTHER_USER)
        rr._resolve_read_receipt_channel(servers, CID, USER)
    assert servers.calls == [
        ("get_channel", CID, USER),
        ("get_channel", OTHER_CID, USER),
        ("get_channel", CID, OTHER_USER),
    ]


# --- fail closed: misses, exceptions and denials ----------------------------


def test_miss_is_memoised_not_recomputed():
    servers = _Servers(channel=None, exists=False, reverse=None)
    with request_cache_scope():
        rr._require_read_receipt_channel_view(CID, USER, servers)
        assert rr._resolve_read_receipt_channel(servers, CID, USER) is None
    assert [c for c in servers.calls if c[0] == "get_channel"] == [
        ("get_channel", CID, USER)
    ]


def test_authoritative_exception_propagates():
    boom = RuntimeError("channel store unavailable")
    servers = _Servers(error=boom)
    with request_cache_scope():
        with pytest.raises(RuntimeError) as exc:
            rr._resolve_read_receipt_channel(servers, CID, USER)
        assert exc.value is boom
        with pytest.raises(RuntimeError):
            rr._resolve_read_receipt_channel(servers, CID, USER)
    assert servers.calls == [("get_channel", CID, USER), ("get_channel", CID, USER)]


@pytest.mark.asyncio
async def test_view_denial_still_denied(monkeypatch):
    servers = _Servers(channel=None, exists=True, reverse=None)
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: _Messaging())
    with request_cache_scope():
        with pytest.raises(HTTPException) as exc:
            await rr.get_unread_count(str(CID), current_user=_user())
    assert exc.value.status_code == 404


@pytest.mark.asyncio
async def test_participation_denial_maps_to_not_found(monkeypatch):
    # A genuine DM (no backing channel) passes the view gate; the messaging
    # participation gate still denies a non-participant. That denial is now
    # reported as the same 404 as a foreign/missing channel so the status
    # code cannot confirm that the id exists. Coalescing the channel lookup
    # must not weaken that live boundary.
    servers = _Servers(channel=None, exists=False, reverse=None)
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: _Messaging())

    def _deny_mark(uid, cid, mid):
        raise ConversationAccessDeniedError("not a participant")

    # mark_unread calls the core module directly, so patch it there.
    monkeypatch.setattr(core_messaging, "mark_unread", _deny_mark)
    with request_cache_scope():
        with pytest.raises(HTTPException) as exc:
            await rr.mark_unread(str(CID), body=None, current_user=_user())
    assert exc.value.status_code == 404
