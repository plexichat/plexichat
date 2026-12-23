"""Bot credentials must not read private conversations or ratchet keys.

A bot token's ``user_id`` is its human owner (the bot account lives in
``account_id``). Every DM/group read is authorized by conversation
participation keyed on that ``user_id``, so without an explicit bot guard a
leaked bot token is served the owner's direct messages, group conversations,
search hits and wrapped ratchet keys (which decrypt those messages) exactly as
if it were the owner's user session.

Server channels stay readable for bot credentials -- there the owner's server
permissions are the authorization boundary -- but only within the bot's
declared ``messages.read`` scope. This module pins both halves over real HTTP:
DM/group content and ratchet keys are user-token only, a scoped bot still reads
a server channel, and an unscoped bot is refused.

Run with::

    pytest src/tests/security/test_bot_private_conversation_access.py -q -n 0
"""

import uuid
from unittest.mock import patch

import pytest

from src.utils import encryption

pytestmark = pytest.mark.api

P = "/api/v1"


def _headers(token):
    return {"Authorization": f"Bearer {token}"}


def _register(modules, name):
    unique = uuid.uuid4().hex[:8]
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return modules.auth.register(
            username=f"{name}_{unique}",
            email=f"{name}_{unique}@example.com",
            password="TestPass123!",
        )


def _login(modules, user):
    with patch.object(encryption, "verify_password", return_value=True):
        return modules.auth.login(user.username, "TestPass123!").token


@pytest.fixture
def wired_messaging(modules):
    """Point the messaging module globals at this test's manager."""
    from src.core import messaging as messaging_module

    saved_manager = getattr(messaging_module, "_manager", None)
    saved_complete = getattr(messaging_module, "_setup_complete", False)
    messaging_module._manager = modules.messaging
    messaging_module._setup_complete = True
    yield modules.messaging
    messaging_module._manager = saved_manager
    messaging_module._setup_complete = saved_complete


@pytest.fixture
def admin_schema(db):
    """Ensure the admin credential tables exist in this test database."""
    from src.core.admin.schema import SCHEMA as ADMIN_SCHEMA
    from src.core.database.core.schema_splitter import split_sql_statements

    for statement in split_sql_statements(ADMIN_SCHEMA):
        try:
            db.execute(statement)
        except Exception:
            # Tables are auto-created by admin.setup(); tolerate indexes or
            # statements already applied by the migrated template.
            pass
    yield db


def test_bot_credentials_are_confined_to_scoped_server_channels(
    test_client, modules, wired_messaging, admin_schema
):
    alice = _register(modules, "alice")
    bob = _register(modules, "bob")
    alice_token = _login(modules, alice)
    bob_token = _login(modules, bob)

    bot = modules.auth.create_bot(
        alice.id, f"probe_bot_{uuid.uuid4().hex[:6]}", "Probe Bot"
    )
    unscoped_bot = modules.auth.create_bot(
        alice.id,
        f"unscoped_bot_{uuid.uuid4().hex[:6]}",
        "Unscoped Bot",
        permissions={},
    )

    # --- Private conversations owned by the bot's human owner -------------
    dm_response = test_client.post(
        f"{P}/users/@me/channels",
        headers=_headers(alice_token),
        json={"recipient_id": str(bob.id)},
    )
    assert dm_response.status_code == 200, dm_response.text
    dm_id = dm_response.json()["id"]

    dm_message = test_client.post(
        f"{P}/channels/{dm_id}/messages",
        headers=_headers(bob_token),
        json={"content": "top secret dm"},
    )
    assert dm_message.status_code == 200, dm_message.text
    dm_message_id = dm_message.json()["id"]

    group = modules.messaging.create_group(alice.id, "probe group", [bob.id])
    modules.messaging.send_message(bob.id, group.id, "secret group dm")

    # --- Server channel (the bot's allowed surface) -----------------------
    server = modules.servers.create_server(alice.id, "probe server")
    channel = modules.servers.create_channel(
        alice.id,
        server.id,
        "general",
        channel_type=modules.servers.ChannelType.TEXT,
    )
    modules.messaging.send_message(alice.id, channel.conversation_id, "server message")

    # Control: the human owner still reads the DM.
    owner_read = test_client.get(
        f"{P}/channels/{dm_id}/messages", headers=_headers(alice_token)
    )
    assert owner_read.status_code == 200, owner_read.text

    # Every private-conversation read rejects a bot credential.
    private_reads = [
        f"{P}/channels/{dm_id}/messages",
        f"{P}/channels/{dm_id}/messages/{dm_message_id}",
        f"{P}/channels/{dm_id}/pins",
        f"{P}/channels/{dm_id}/messages/search?content=secret",
        f"{P}/channels/{group.id}/messages",
        f"{P}/search/messages?query=secret",
        f"{P}/channels/{dm_id}/ratchet",
        f"{P}/channels/{dm_id}/ratchet/intervals",
    ]
    for path in private_reads:
        response = test_client.get(path, headers=_headers(bot.token))
        assert response.status_code == 403, (path, response.status_code, response.text)

    # A scoped bot keeps its server-channel read.
    scoped_read = test_client.get(
        f"{P}/channels/{channel.id}/messages", headers=_headers(bot.token)
    )
    assert scoped_read.status_code == 200, scoped_read.text
    scoped_ratchet = test_client.get(
        f"{P}/channels/{channel.id}/ratchet", headers=_headers(bot.token)
    )
    assert scoped_ratchet.status_code == 200, scoped_ratchet.text

    # ...but a bot without the declared messages.read scope gains nothing.
    unscoped_read = test_client.get(
        f"{P}/channels/{channel.id}/messages", headers=_headers(unscoped_bot.token)
    )
    assert unscoped_read.status_code == 403, unscoped_read.text
    assert "messages.read" in unscoped_read.text

    # The owner-scoped user surface stays bot-denied.
    sessions = test_client.get(f"{P}/auth/sessions", headers=_headers(bot.token))
    assert sessions.status_code == 403, sessions.text

    # Admin surfaces authenticate against admin_sessions, a separate
    # credential store: a bot token never validates as an administrator,
    # even when its owner is one. Prove the store is live with a real admin
    # session first, so the bot denial is not vacuous.
    from src.core.admin.auth import validate_session
    from src.core.admin.auth.helpers import _hash_admin_token

    import time as _time

    now = int(_time.time())
    admin_schema.execute(
        "INSERT OR IGNORE INTO admin_users (id, username, password_hash, created_at) "
        "VALUES (?, ?, ?, ?)",
        (alice.id, f"admin_{uuid.uuid4().hex[:8]}", "x", now),
    )
    admin_token = f"admin-control-{uuid.uuid4().hex}"
    admin_schema.execute(
        "INSERT INTO admin_sessions (id, admin_id, token, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            uuid.uuid4().int >> 65,
            alice.id,
            _hash_admin_token(admin_token),
            now,
            now + 3600,
        ),
    )
    assert validate_session(admin_schema, admin_token) == alice.id
    assert validate_session(admin_schema, bot.token) is None
