"""Perf guard: reaction add must not re-probe the channel for its timeout check.

``add_reaction`` runs the ``_require_channel_view`` gate, which resolves the
message's backing server channel (``get_channel_by_conversation``) and proves
``messages.read`` on it, including its ``server_id``. The route then
discarded that verdict and re-probed ``get_channel(real_cid, user)`` solely
to derive ``server_id`` for the ``is_timed_out`` check -- a duplicate
channel-row / membership / ``channels.view`` walk for every server-channel
reaction add. This mirrors the edit route, which already shares its gate
verdict with the automod/timeout context instead of re-probing.

When the gate conclusively proved view access on the backing channel whose
id matches the validated real channel id, the route now hands that
``server_id`` scalar to the timeout check and skips the duplicate probe.
DM/group verdicts (no backing channel), unproven verdicts and backing-id
mismatches keep the existing probe exactly as before, so the timeout
decision and its 403 are unchanged. No audience or routing scope changes:
the live gate still runs on every request and every recipient is still
permission-checked downstream.

Measured with counting fakes: a server-channel reaction add paid
``get_channel`` 1x in the timeout block before -> 0x after, with
``is_timed_out`` still consulted on the gate-proved ``server_id``.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.unit, pytest.mark.security]

CHANNEL_ID = "42"
BACKING_CHANNEL_ID = 43
MESSAGE_ID = "99"
CONVERSATION_ID = 77
SERVER_ID = 7
BACKING_SERVER_ID = 9
EMOJI = "%3Asecret%3A"  # ":secret:"
USER_ID = 42


def _token() -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=USER_ID,
        user_id=USER_ID,
        session_id=1,
        permissions={},
        rate_limit_tier="user",
        expires_at=None,
        username="reactor",
        account_type=AccountType.USER,
    )


class _FakeReactions:
    def __init__(self, real_channel_id):
        self.real_channel_id = real_channel_id
        self.add_calls = []

    def resolve_message_channel(self, message_id):
        return {"channel_id": int(self.real_channel_id), "is_server_channel": True}

    def get_conversation_id_from_message(self, message_id):
        return CONVERSATION_ID

    def add_reaction(self, user_id, message_id, emoji):
        self.add_calls.append((user_id, message_id, emoji))
        return object()

    def get_participant_ids(self, conversation_id):
        return []


class _Channel:
    def __init__(self, server_id):
        self.server_id = server_id


class _FakeServers:
    """Counting servers fake.

    ``backing`` is the membership-agnostic reverse lookup result for the
    message's conversation (None for a genuine DM/group). ``probe_server_id``
    is the server of the channel a ``get_channel`` probe would return, or
    None when the probe misses.
    """

    def __init__(self, *, backing, probe_server_id, timed_out=False):
        self.backing = backing
        self.probe_server_id = probe_server_id
        self.timed_out = timed_out
        self.get_channel_calls = []
        self.permission_calls = []
        self.timeout_calls = []

    def get_channel_by_conversation(self, conversation_id):
        return self.backing

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.permission_calls.append((user_id, server_id, permission, channel_id))
        return permission == "messages.read"

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append(int(channel_id))
        if self.probe_server_id is None:
            return None
        return _Channel(self.probe_server_id)

    def is_timed_out(self, user_id, server_id):
        self.timeout_calls.append((user_id, server_id))
        return self.timed_out


@pytest.fixture
def env(monkeypatch):
    from src.api.middleware.authentication import get_current_user
    from src.api.routes import reactions as routes

    async def _allow(**kwargs):
        return SimpleNamespace(allowed=True, retry_after=0)

    monkeypatch.setattr(routes.ratelimit, "acheck_rate_limit", _allow)
    monkeypatch.setattr(routes._reaction_tasks, "spawn", lambda coro: coro.close())

    state = {}

    def _install(*, real_channel_id, backing, probe_server_id, timed_out=False):
        fake_reactions = _FakeReactions(real_channel_id)
        monkeypatch.setattr(routes.api, "get_reactions", lambda: fake_reactions)
        fake_servers = _FakeServers(
            backing=backing, probe_server_id=probe_server_id, timed_out=timed_out
        )
        monkeypatch.setattr(routes.api, "get_servers", lambda: fake_servers)
        state["reactions"] = fake_reactions
        state["servers"] = fake_servers
        return fake_reactions, fake_servers

    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_current_user] = _token
    return TestClient(app), _install


def _put(client, channel_id=CHANNEL_ID):
    return client.put(f"/channels/{channel_id}/messages/{MESSAGE_ID}/reactions/{EMOJI}")


def _direct_backing():
    return {"id": int(CHANNEL_ID), "server_id": SERVER_ID}


def test_server_channel_reaction_reuses_gate_verdict_for_timeout(env):
    client, install = env
    reactions, servers = install(
        real_channel_id=CHANNEL_ID,
        backing=_direct_backing(),
        probe_server_id=SERVER_ID,
    )

    resp = _put(client)

    assert resp.status_code == 200, resp.text
    assert reactions.add_calls == [(USER_ID, int(MESSAGE_ID), ":secret:")]
    assert (USER_ID, SERVER_ID, "messages.read", int(CHANNEL_ID)) in (
        servers.permission_calls
    )
    # The timeout decision still runs, on the gate-proved server...
    assert servers.timeout_calls == [(USER_ID, SERVER_ID)]
    # ...without re-probing get_channel for the same channel.
    assert servers.get_channel_calls == []


def test_server_channel_timed_out_reaction_still_denied_without_probe(env):
    client, install = env
    reactions, servers = install(
        real_channel_id=CHANNEL_ID,
        backing=_direct_backing(),
        probe_server_id=SERVER_ID,
        timed_out=True,
    )

    resp = _put(client)

    assert resp.status_code == 403, resp.text
    assert reactions.add_calls == []
    assert servers.timeout_calls == [(USER_ID, SERVER_ID)]
    assert servers.get_channel_calls == []


def test_dm_reaction_keeps_existing_timeout_probe(env):
    client, install = env
    dm_channel_id = str(CONVERSATION_ID)
    reactions, servers = install(
        real_channel_id=dm_channel_id,
        backing=None,
        probe_server_id=None,
    )

    resp = _put(client, channel_id=dm_channel_id)

    assert resp.status_code == 200, resp.text
    assert reactions.add_calls == [(USER_ID, int(MESSAGE_ID), ":secret:")]
    # No backing channel was proved: the probe is preserved exactly.
    assert servers.get_channel_calls == [CONVERSATION_ID]
    assert servers.timeout_calls == []


def test_backing_mismatch_reaction_keeps_existing_timeout_probe(env):
    client, install = env
    reactions, servers = install(
        real_channel_id=CHANNEL_ID,
        backing={"id": BACKING_CHANNEL_ID, "server_id": BACKING_SERVER_ID},
        probe_server_id=SERVER_ID,
    )

    resp = _put(client)

    assert resp.status_code == 200, resp.text
    assert reactions.add_calls == [(USER_ID, int(MESSAGE_ID), ":secret:")]
    # The gate proved a different channel than the validated real one, so
    # the timeout check keeps deriving its server from the probe of the
    # real channel, exactly as before.
    assert servers.get_channel_calls == [int(CHANNEL_ID)]
    assert servers.timeout_calls == [(USER_ID, SERVER_ID)]
