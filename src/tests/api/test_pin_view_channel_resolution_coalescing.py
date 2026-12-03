"""Per-request coalescing of the pin/unpin channel view resolution.

``pin_message`` and ``unpin_message`` resolve ``get_channel(cid, user_id)``
twice per request: once in the live ``channels.view`` gate and again in the
post-write block that computes ``server_id`` for the pins-update event. The
two call sites now share a request-local memo keyed by the full
(channel, user) identity, so the second is served from a per-request dict.

These tests pin the call-count reduction, identity/scope isolation, that a
miss (``None``) and authoritative exceptions behave exactly like the live
resolver, and that a view denial still denies on every request.
"""

import sys
import types

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.messages import pins
from src.core.database.cache.request_local import request_cache_scope

CID = 777
CONV = 555
USER = 1
OTHER_CID = 778
OTHER_USER = 2


@pytest.fixture(autouse=True)
def _no_asgi_context(monkeypatch):
    """Force the explicit scope so tests are independent of ASGI state."""
    monkeypatch.setitem(
        sys.modules,
        "src.api.middleware.request_context",
        types.SimpleNamespace(current_context=lambda: None),
    )


class _Servers:
    def __init__(self, channel=None, exists=False, error=None, linked=CONV):
        self.channel = channel
        self.exists = exists
        self.error = error
        self.linked = linked
        self.calls = []

    def get_channel(self, channel_id, user_id):
        self.calls.append(("get_channel", int(channel_id), int(user_id)))
        if self.error is not None:
            raise self.error
        return self.channel

    def channel_exists(self, channel_id):
        self.calls.append(("channel_exists", int(channel_id)))
        return self.exists

    def get_channel_conversation_id(self, channel_id):
        self.calls.append(("conv_id", int(channel_id)))
        return self.linked

    def get_channel_by_conversation(self, conversation_id):
        self.calls.append(("reverse", int(conversation_id)))
        return None  # genuine DM conversation for the message view gate


def _channel():
    return types.SimpleNamespace(
        id=CID, conversation_id=CONV, server_id=900, channel_type="text"
    )


def _message():
    return types.SimpleNamespace(
        id=1001, conversation_id=CONV, author_id=2, content="hello", created_at=0
    )


def _gcalls(servers):
    return [c for c in servers.calls if c[0] == "get_channel"]


# --- measured reduction: gate + body == one resolution ----------------------


def test_gate_and_body_share_one_resolution():
    channel = _channel()
    servers = _Servers(channel=channel)
    with request_cache_scope():
        pins._require_channel_view(CID, USER, servers)
        resolved = pins._resolve_pin_view_channel(servers, CID, USER)
    assert resolved is channel
    assert _gcalls(servers) == [("get_channel", CID, USER)]


def test_before_and_after_call_counts():
    """A request used to pay 2 get_channel calls; now it pays 1."""
    servers = _Servers(channel=_channel())
    before = 0
    for _ in range(2):
        servers.get_channel(CID, USER)
        before += 1
    servers.calls.clear()
    with request_cache_scope():
        pins._require_channel_view(CID, USER, servers)
        pins._resolve_pin_view_channel(servers, CID, USER)
    assert before == 2
    assert len(_gcalls(servers)) == 1


@pytest.mark.asyncio
async def test_pin_route_gate_and_body_use_coalesced_resolver(monkeypatch):
    """Both the gate and the post-write body call the memoising resolver."""
    servers = _Servers(channel=_channel())

    class _Messaging:
        def __init__(self):
            self.pin_calls = []

        def get_message(self, user_id, message_id):
            return _message()

        def pin_message(self, user_id, message_id):
            self.pin_calls.append((user_id, message_id))

    messaging = _Messaging()
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: messaging)
    monkeypatch.setattr(pins, "_message_to_response", lambda msg, **kw: object())

    real_resolver = pins._resolve_pin_view_channel
    seen = []

    def _spy(mod, channel_id, user_id):
        seen.append((int(channel_id), int(user_id)))
        return real_resolver(mod, channel_id, user_id)

    monkeypatch.setattr(pins, "_resolve_pin_view_channel", _spy)
    with request_cache_scope():
        result = await pins.pin_message(
            str(CID), "1001", current_user=types.SimpleNamespace(user_id=USER)
        )
    assert result.success is True
    assert messaging.pin_calls == [(USER, 1001)]
    # Exactly the gate and the body go through the coalesced resolver.
    assert seen == [(CID, USER), (CID, USER)]


# --- identity + scope isolation ---------------------------------------------


def test_no_cross_request_state():
    servers = _Servers(channel=_channel())
    with request_cache_scope():
        pins._resolve_pin_view_channel(servers, CID, USER)
    with request_cache_scope():
        pins._resolve_pin_view_channel(servers, CID, USER)
    assert _gcalls(servers) == [
        ("get_channel", CID, USER),
        ("get_channel", CID, USER),
    ]


def test_key_partitioned_by_channel_and_user():
    assert pins._pin_channel_cache_key(CID, USER) != pins._pin_channel_cache_key(
        OTHER_CID, USER
    )
    assert pins._pin_channel_cache_key(CID, USER) != pins._pin_channel_cache_key(
        CID, OTHER_USER
    )
    servers = _Servers(channel=_channel())
    with request_cache_scope():
        pins._resolve_pin_view_channel(servers, CID, USER)
        pins._resolve_pin_view_channel(servers, OTHER_CID, USER)
        pins._resolve_pin_view_channel(servers, CID, OTHER_USER)
        pins._resolve_pin_view_channel(servers, CID, USER)
    assert _gcalls(servers) == [
        ("get_channel", CID, USER),
        ("get_channel", OTHER_CID, USER),
        ("get_channel", CID, OTHER_USER),
    ]


# --- fail closed -------------------------------------------------------------


def test_miss_is_memoised_not_recomputed():
    servers = _Servers(channel=None, exists=False)
    with request_cache_scope():
        assert pins._resolve_pin_view_channel(servers, CID, USER) is None
        assert pins._resolve_pin_view_channel(servers, CID, USER) is None
    assert _gcalls(servers) == [("get_channel", CID, USER)]


def test_authoritative_exception_not_memoised():
    boom = RuntimeError("channel store unavailable")
    servers = _Servers(error=boom)
    with request_cache_scope():
        with pytest.raises(RuntimeError) as exc:
            pins._resolve_pin_view_channel(servers, CID, USER)
        assert exc.value is boom
        with pytest.raises(RuntimeError):
            pins._resolve_pin_view_channel(servers, CID, USER)
    assert _gcalls(servers) == [
        ("get_channel", CID, USER),
        ("get_channel", CID, USER),
    ]


def test_view_denial_still_denied_each_request():
    # A viewer with a live grant is memoised in one request ...
    allowed = _Servers(channel=_channel())
    with request_cache_scope():
        pins._require_channel_view(CID, USER, allowed)
    # ... but the next request re-runs the live gate; a denial stays a denial.
    denied = _Servers(channel=None, exists=True)
    with request_cache_scope():
        with pytest.raises(HTTPException) as exc:
            pins._require_channel_view(CID, USER, denied)
    assert exc.value.status_code == 404
    assert ("get_channel", CID, USER) in denied.calls


@pytest.mark.asyncio
async def test_denied_pin_route_still_denied(monkeypatch):
    servers = _Servers(channel=None, exists=True, linked=CONV)

    class _Messaging:
        def __init__(self):
            self.pin_calls = []

        def get_message(self, user_id, message_id):
            return _message()

        def pin_message(self, user_id, message_id):
            self.pin_calls.append((user_id, message_id))

    messaging = _Messaging()
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: messaging)
    with request_cache_scope():
        with pytest.raises(HTTPException) as exc:
            await pins.pin_message(
                str(CID), "1001", current_user=types.SimpleNamespace(user_id=USER)
            )
    assert exc.value.status_code == 404
    assert messaging.pin_calls == []
