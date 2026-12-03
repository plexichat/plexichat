"""Per-request coalescing of the poll message -> conversation identity.

A poll mutation resolved ``messaging.get_message(user, message)`` three times
in one request: in the live ``channels.view`` gate, in the ``messages.send``
gate, and again in the post-write ``POLL_UPDATE`` event fan-out. Every site
read ``conversation_id`` off the same participant-scoped row. The three call
sites now share a request-local memo keyed by the full (user, message)
identity, so only the first lookup reaches the messaging store.

The memo holds only the authoritative resolver result (including ``None``);
exceptions are never cached and the permission gates still run on every
request. These tests pin the call-count reduction and verify that a view or
send denial still denies on the next request.
"""

import sys
import types

import pytest

from src.core.database.cache.request_local import request_cache_scope
from src.core.polls.manager import lifecycle as lifecycle_module
from src.core.polls.manager import post_gate as post_gate_module
from src.core.polls.manager import reading as reading_module
from src.core.polls.manager.message_identity import (
    _poll_message_identity_key,
    resolve_poll_message,
)

pytestmark = pytest.mark.unit

USER = 42
MSG = 8101
OTHER_USER = 43
OTHER_MSG = 8102
CONV = 8103
CHANNEL = 8104
SERVER = 1


@pytest.fixture(autouse=True)
def _no_asgi_context(monkeypatch):
    """Force the explicit scope so tests are independent of ASGI state."""
    monkeypatch.setitem(
        sys.modules,
        "src.api.middleware.request_context",
        types.SimpleNamespace(current_context=lambda: None),
    )


class _Messaging:
    def __init__(self, message=None, error=None):
        self.message = message
        self.error = error
        self.gets = []

    def get_message(self, user_id, message_id):
        self.gets.append((int(user_id), int(message_id)))
        if self.error is not None:
            raise self.error
        return self.message


class _Servers:
    def __init__(self, viewable=(), backing=True, allow_send=True):
        self.viewable = set(viewable)
        self.backing = backing
        self.allow_send = allow_send
        self.channel_gets = []

    def get_channel_by_conversation(self, conversation_id):
        if not self.backing:
            return None
        return {"id": CHANNEL, "server_id": SERVER}

    def get_channel(self, channel_id, user_id):
        self.channel_gets.append((int(channel_id), int(user_id)))
        return object() if int(channel_id) in self.viewable else None

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        return self.allow_send


class _Poll:
    id = 8000
    message_id = MSG
    is_ended = False


def _message():
    # The production messaging layer returns an object; the fan-out reads
    # ``conversation_id`` as an attribute on it.
    return types.SimpleNamespace(id=MSG, conversation_id=CONV)


def _wire(monkeypatch, servers):
    monkeypatch.setattr(reading_module, "_get_servers_module", lambda: servers)
    monkeypatch.setattr(post_gate_module, "_get_servers_module", lambda: servers)


def _emit(monkeypatch):
    """Replace the event emitter with a recorder (no gateway dependency)."""
    sent = []

    def _fake(**kwargs):
        sent.append(kwargs)

    monkeypatch.setitem(
        sys.modules,
        "src.core.events.gateway_emit",
        types.SimpleNamespace(emit_poll_update=_fake),
    )
    return sent


# --- measured reduction: gate + send gate + fan-out == one resolution -------


def test_gate_send_gate_and_fanout_share_one_resolution(monkeypatch):
    servers = _Servers(viewable={CHANNEL})
    _wire(monkeypatch, servers)
    sent = _emit(monkeypatch)
    messaging = _Messaging(_message())

    with request_cache_scope():
        assert reading_module._can_view_poll_message(messaging, MSG, USER) is True
        assert post_gate_module.can_post_poll_message(messaging, MSG, USER) is True
        lifecycle_module.LifecycleMixin._emit_poll_update(
            types.SimpleNamespace(_messaging=messaging), _Poll(), USER, "vote"
        )

    assert messaging.gets == [(USER, MSG)]
    assert len(sent) == 1
    assert sent[0]["channel_id"] == CONV
    assert sent[0]["action"] == "vote"


def test_before_and_after_call_counts(monkeypatch):
    """A request used to pay 3 get_message reads; now it pays 1."""
    servers = _Servers(viewable={CHANNEL})
    _wire(monkeypatch, servers)
    _emit(monkeypatch)
    messaging = _Messaging(_message())

    before = 0
    for _ in range(3):
        messaging.get_message(USER, MSG)
        before += 1
    messaging.gets.clear()

    with request_cache_scope():
        assert reading_module._can_view_poll_message(messaging, MSG, USER) is True
        assert post_gate_module.can_post_poll_message(messaging, MSG, USER) is True
        lifecycle_module.LifecycleMixin._emit_poll_update(
            types.SimpleNamespace(_messaging=messaging), _Poll(), USER, "vote"
        )
    assert before == 3
    assert messaging.gets == [(USER, MSG)]


# --- identity isolation -----------------------------------------------------


def test_key_partitioned_by_user_and_message():
    assert _poll_message_identity_key(USER, MSG) != _poll_message_identity_key(
        OTHER_USER, MSG
    )
    assert _poll_message_identity_key(USER, MSG) != _poll_message_identity_key(
        USER, OTHER_MSG
    )
    messaging = _Messaging(_message())
    with request_cache_scope():
        resolve_poll_message(messaging, USER, MSG)
        resolve_poll_message(messaging, OTHER_USER, MSG)
        resolve_poll_message(messaging, USER, OTHER_MSG)
        resolve_poll_message(messaging, USER, MSG)
    assert messaging.gets == [
        (USER, MSG),
        (OTHER_USER, MSG),
        (USER, OTHER_MSG),
    ]


def test_native_tuple_key_is_exact_and_coalesces_by_call_count():
    """Tuple key preserves int/str identity; five calls cost three resolves."""
    key = _poll_message_identity_key(USER, MSG)
    assert isinstance(key, tuple)
    # int/str spellings of the same snowflake still map to one entry.
    assert key == _poll_message_identity_key(str(USER), str(MSG))
    # Distinct identities, including delimiter-boundary swaps, stay distinct.
    assert key != _poll_message_identity_key(OTHER_USER, MSG)
    assert key != _poll_message_identity_key(USER, OTHER_MSG)
    assert _poll_message_identity_key(1, 23) != _poll_message_identity_key(12, 3)

    messaging = _Messaging(_message())
    with request_cache_scope():
        resolve_poll_message(messaging, USER, MSG)
        resolve_poll_message(messaging, str(USER), str(MSG))
        resolve_poll_message(messaging, OTHER_USER, MSG)
        resolve_poll_message(messaging, USER, OTHER_MSG)
        resolve_poll_message(messaging, USER, MSG)
    assert messaging.gets == [
        (USER, MSG),
        (OTHER_USER, MSG),
        (USER, OTHER_MSG),
    ]


def test_no_cross_request_state():
    messaging = _Messaging(_message())
    with request_cache_scope():
        resolve_poll_message(messaging, USER, MSG)
    with request_cache_scope():
        resolve_poll_message(messaging, USER, MSG)
    assert messaging.gets == [(USER, MSG), (USER, MSG)]


# --- fail closed ------------------------------------------------------------


def test_miss_is_memoised_and_gate_still_denies(monkeypatch):
    servers = _Servers(viewable={CHANNEL})
    _wire(monkeypatch, servers)
    messaging = _Messaging(None)
    with request_cache_scope():
        assert reading_module._can_view_poll_message(messaging, MSG, USER) is False
        assert reading_module._can_view_poll_message(messaging, MSG, USER) is False
    assert messaging.gets == [(USER, MSG)]


def test_authoritative_exception_not_memoised():
    boom = RuntimeError("messaging store unavailable")
    messaging = _Messaging(error=boom)
    with request_cache_scope():
        with pytest.raises(RuntimeError) as exc:
            resolve_poll_message(messaging, USER, MSG)
        assert exc.value is boom
        with pytest.raises(RuntimeError):
            resolve_poll_message(messaging, USER, MSG)
    assert messaging.gets == [(USER, MSG), (USER, MSG)]


def test_view_denial_still_denied_on_next_request(monkeypatch):
    allowed = _Servers(viewable={CHANNEL})
    _wire(monkeypatch, allowed)
    messaging = _Messaging(_message())
    with request_cache_scope():
        assert reading_module._can_view_poll_message(messaging, MSG, USER) is True

    # A fresh request re-runs the live gate: a revocation is never served
    # from the identity memo (which caches no permission verdict).
    denied = _Servers(viewable=set())
    _wire(monkeypatch, denied)
    with request_cache_scope():
        assert reading_module._can_view_poll_message(messaging, MSG, USER) is False
    assert (CHANNEL, USER) in denied.channel_gets
    assert messaging.gets == [(USER, MSG), (USER, MSG)]


def test_send_denial_still_denied_on_next_request(monkeypatch):
    allowed = _Servers(viewable={CHANNEL}, allow_send=True)
    _wire(monkeypatch, allowed)
    messaging = _Messaging(_message())
    with request_cache_scope():
        assert post_gate_module.can_post_poll_message(messaging, MSG, USER) is True

    denied = _Servers(viewable={CHANNEL}, allow_send=False)
    _wire(monkeypatch, denied)
    with request_cache_scope():
        assert post_gate_module.can_post_poll_message(messaging, MSG, USER) is False
