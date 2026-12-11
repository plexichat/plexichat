"""Alias-send perf regression: reverse-resolve the backing channel once.

A conversation-id alias send resolved ``get_channel_by_conversation`` twice in
one request: once in the alias automod gate and again in the fail-closed
``messages.send`` gate. The per-request channel context now carries that
static mapping through. The live view/timeout/permission checks still run on
every send, so the deny path stays fail closed.

The same send also re-probed ``get_channel`` inside its slowmode gate: the
alias gate had just resolved the backing channel for its live view check but
discarded it, so ``check_channel_slowmode`` re-ran that membership/view probe.
The resolved channel is now handed to the slowmode gate (which still
authoritatively re-resolves any absent/mismatched object, as the real manager
does). These tests pin call counts and values, not timings.

The alias automod gate also re-probed ``get_channel_conversation_id`` for the
backing channel while building its recent-messages context, even though the
reverse lookup it had just run already determines the linked conversation
when the addressed id differs from the backing channel id (the lookup can
only have matched on the conversation link). That known mapping is now
carried through the per-request context; when the addressed id *is* the
backing channel id the linked conversation is not determined by the lookup
and the probe still runs.
"""

import pytest
from fastapi import HTTPException

from src.api.routes.messages.messages_crud.composer import MessagesCRUDRouter


class _Channel:
    def __init__(self, channel_id, server_id, conversation_id):
        self.id = channel_id
        self.server_id = server_id
        self.conversation_id = conversation_id


class _Message:
    id = 7001
    conversation_id = 777
    author_id = 2
    content = "hi"


class _Servers:
    def __init__(self, allow_send=True):
        self.allow_send = allow_send
        self.alias_info = {"id": 10, "server_id": 5}
        self.by_conv_calls = []
        self.get_channel_calls = []
        self.permission_calls = 0
        self.timeout_calls = 0
        self.slowmode_calls = 0
        self.slowmode_channel_ids = []
        self.slowmode_retry = 0
        self.conversation_id_calls = []
        self.linked_conversation_id = 777
        self._setup_complete = True
        self.channel = _Channel(10, 5, 777)

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append(int(channel_id))
        return self.channel if int(channel_id) == 10 else None

    def get_channel_by_conversation(self, conversation_id):
        self.by_conv_calls.append(int(conversation_id))
        return self.alias_info

    def get_channel_conversation_id(self, channel_id):
        self.conversation_id_calls.append(int(channel_id))
        return self.linked_conversation_id

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.permission_calls += 1
        assert permission == "messages.send"
        assert int(channel_id) == 10
        return self.allow_send

    def is_timed_out(self, user_id, server_id):
        self.timeout_calls += 1
        return False

    def check_channel_slowmode(self, user_id, channel_id, channel=None):
        self.slowmode_calls += 1
        self.slowmode_channel_ids.append(getattr(channel, "id", None))
        # Mirror the real manager: an absent/mismatched channel object
        # triggers an authoritative get_channel re-probe (membership +
        # view check); a trusted same-id object skips it.
        if getattr(channel, "id", None) is None or int(channel.id) != int(channel_id):
            self.get_channel(channel_id, user_id)
        return self.slowmode_retry


class _DmServers(_Servers):
    """Genuine DM/group conversation: no backing server channel exists."""

    def get_channel_by_conversation(self, conversation_id):
        self.by_conv_calls.append(int(conversation_id))
        return None


class _Messaging:
    def __init__(self):
        self.send_calls = []
        self.get_messages_calls = 0
        self.get_messages_conversations = []

    def send_message(self, **kwargs):
        self.send_calls.append(kwargs)
        return _Message()

    def get_messages(self, user_id, conversation_id, limit=50):
        self.get_messages_calls += 1
        self.get_messages_conversations.append(int(conversation_id))
        return []


class _FastResult:
    passed = True
    violations = []
    actions_to_take = []


class _Automod:
    def __init__(self):
        self.checks = 0

    def check_message_fast(self, **kwargs):
        self.checks += 1
        return _FastResult()


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
async def test_alias_send_reuses_reverse_lookup_and_keeps_live_authz():
    router = MessagesCRUDRouter()
    servers = _Servers()
    messaging = _Messaging()
    automod = _Automod()
    ctx = {}
    alias = 777

    router._enforce_alias_automod(
        alias, "hello", 2, servers, messaging, automod, _channel_ctx=ctx
    )
    assert automod.checks == 1
    assert servers.by_conv_calls == [alias]
    assert ctx["alias_id"] == alias
    assert ctx["alias_channel_info"]["id"] == 10
    # The reverse lookup already determined the linked conversation (the
    # addressed id 777 differs from backing channel 10, so it matched on the
    # conversation link): building the automod recent-messages context must
    # not re-probe get_channel_conversation_id for the backing channel.
    assert servers.conversation_id_calls == []
    assert messaging.get_messages_conversations == [alias]

    msg, server_id = await router._send_message_with_fallback(
        alias, 2, "hello", None, None, None, servers, messaging, ctx
    )

    assert msg is not None
    # The static reverse lookup happened exactly once for the whole chain.
    assert servers.by_conv_calls == [alias]
    # The live authorization gates were NOT cached away.
    assert servers.get_channel_calls == [alias, 10]
    assert servers.permission_calls == 1
    assert servers.timeout_calls == 1
    assert servers.slowmode_calls == 1
    # The channel the alias gate just live-resolved is handed to slowmode,
    # so slowmode does not re-probe get_channel a second time for id 10.
    assert servers.slowmode_channel_ids == [10]
    assert servers.conversation_id_calls == []
    assert messaging.send_calls[0]["conversation_id"] == alias


def test_alias_automod_id_spelling_still_probes_linked_conversation():
    # When the addressed id IS the backing channel id, the reverse lookup
    # matched on the id branch and says nothing about the linked
    # conversation, so the automod context must still resolve it with the
    # authoritative get_channel_conversation_id probe (no guessing).
    router = MessagesCRUDRouter()
    servers = _Servers()
    servers.linked_conversation_id = 888
    messaging = _Messaging()
    ctx = {}

    router._enforce_alias_automod(
        10, "hello", 2, servers, messaging, _Automod(), _channel_ctx=ctx
    )

    assert servers.conversation_id_calls == [10]
    assert messaging.get_messages_conversations == [888]
    assert "conversation_by_channel" not in ctx


@pytest.mark.asyncio
async def test_cached_alias_mapping_does_not_weaken_denial():
    router = MessagesCRUDRouter()
    servers = _Servers(allow_send=False)
    messaging = _Messaging()
    automod = _Automod()
    ctx = {}
    alias = 777

    router._enforce_alias_automod(
        alias, "hello", 2, servers, messaging, automod, _channel_ctx=ctx
    )
    with pytest.raises(HTTPException) as exc:
        await router._send_message_with_fallback(
            alias, 2, "hello", None, None, None, servers, messaging, ctx
        )

    assert exc.value.status_code == 403
    assert servers.by_conv_calls == [alias]
    assert servers.permission_calls == 1
    assert messaging.send_calls == []


@pytest.mark.asyncio
async def test_alias_slowmode_still_enforced_with_reused_channel():
    # Reusing the resolved channel for slowmode must not weaken it: a
    # nonzero retry still denies the alias send before publishing.
    router = MessagesCRUDRouter()
    servers = _Servers()
    servers.slowmode_retry = 5
    messaging = _Messaging()
    ctx = {}

    router._enforce_alias_automod(
        777, "hello", 2, servers, messaging, _Automod(), _channel_ctx=ctx
    )
    with pytest.raises(HTTPException) as exc:
        await router._send_message_with_fallback(
            777, 2, "hello", None, None, None, servers, messaging, ctx
        )

    assert exc.value.status_code == 429
    assert servers.slowmode_channel_ids == [10]
    assert messaging.send_calls == []


@pytest.mark.asyncio
async def test_dm_send_reuses_negative_reverse_lookup():
    # A genuine DM/group send runs the same chain as an alias send: the
    # alias automod gate reverse-resolves the id, finds no backing channel,
    # and the fail-closed send gate would reverse-resolve it again. The
    # negative verdict is static within the request, so the second probe
    # must be skipped; participation gating still runs in messaging.
    router = MessagesCRUDRouter()
    servers = _DmServers()
    messaging = _Messaging()
    automod = _Automod()
    ctx = {}
    dm_id = 555

    router._enforce_alias_automod(
        dm_id, "hello", 2, servers, messaging, automod, _channel_ctx=ctx
    )
    assert automod.checks == 0
    assert servers.by_conv_calls == [dm_id]
    assert ctx["alias_id"] == dm_id
    assert ctx["alias_channel_info"] is None

    msg, server_id = await router._send_message_with_fallback(
        dm_id, 2, "hello", None, None, None, servers, messaging, ctx
    )

    assert msg is not None
    assert server_id is None
    # One reverse-resolution probe for the whole DM send, not two.
    assert servers.by_conv_calls == [dm_id]
    assert servers.permission_calls == 0
    assert messaging.send_calls[0]["conversation_id"] == dm_id


@pytest.mark.asyncio
async def test_negative_alias_cache_keyed_to_addressed_id():
    # A cached negative verdict for a different id must never satisfy this
    # send's gate: the membership-agnostic probe still runs (fail closed).
    router = MessagesCRUDRouter()
    servers = _DmServers()
    messaging = _Messaging()
    ctx = {"alias_id": 999, "alias_channel_info": None}
    dm_id = 555

    router._require_alias_send_access(dm_id, 2, servers, ctx)

    assert servers.by_conv_calls == [dm_id]
    assert messaging.send_calls == []
