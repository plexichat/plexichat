"""Perf guard: a REST send pays AI-pass exemption work only when AI rules exist.

Every send to a server channel schedules an asynchronous AI-moderation pass.
On a server with no AI rules (the default rule set is entirely non-AI) that
pass used to resolve the sender's role set and run every exemption probe
before evaluating zero rules -- a second copy of the synchronous fast pass's
authorization work on every message. It now selects its scoped rule rows
first and returns the same passing verdict when there are none.

The test attributes the role-set reads to their threads: exactly the fast
pass's one read remains, and the AI job is still scheduled and still selects
its rule rows, so the pin cannot be satisfied by dropping phase 2.
"""

import threading
import time

import pytest

pytestmark = pytest.mark.api


def _first_channel(modules, server):
    channels = modules.servers.get_channels(server.owner_id, server.id)
    assert channels, "test server must have at least one channel"
    return channels[0]


def _wait_until(predicate, timeout=5.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def test_send_skips_ai_pass_exemption_without_ai_rules(
    test_client, modules, test_server, test_user_with_token, monkeypatch
):
    from src.core import automod

    automod.setup(db=modules._db, servers_module=modules.servers)
    server, _user = test_server
    channel = _first_channel(modules, server)
    headers = {"Authorization": f"Bearer {test_user_with_token['token']}"}
    manager = automod._manager
    dispatcher = automod._get_ai_dispatcher()

    # Do not attribute a previous test's AI job to this one.
    assert _wait_until(lambda: dispatcher.pending() == 0)

    role_read_threads = []
    ai_rule_read_threads = []
    original_role_read = manager._get_user_role_ids
    original_rules = manager._get_server_rules

    def counting_role_read(server_id, user_id):
        role_read_threads.append(threading.current_thread().name)
        return original_role_read(server_id, user_id)

    def counting_rules(server_id, enabled_only=False, rule_scope="all"):
        if rule_scope == "ai":
            ai_rule_read_threads.append(threading.current_thread().name)
        return original_rules(
            server_id, enabled_only=enabled_only, rule_scope=rule_scope
        )

    monkeypatch.setattr(manager, "_get_user_role_ids", counting_role_read)
    monkeypatch.setattr(manager, "_get_server_rules", counting_rules)

    response = test_client.post(
        f"/api/v1/channels/{channel.id}/messages",
        headers=headers,
        json={"content": "perf-ai-pass"},
    )
    assert response.status_code == 200, response.text

    # The AI pass is detached; wait until it has selected its rules so the
    # thread attribution below is decisive (in the old order the role read
    # happened before that selection).
    assert _wait_until(lambda: bool(ai_rule_read_threads)), "AI pass did not run"
    assert _wait_until(
        lambda: dispatcher.pending() == 0 and dispatcher.active_jobs() == 0
    ), "AI dispatcher did not drain"

    assert len(role_read_threads) == 1, role_read_threads
    assert "ai-check" not in role_read_threads[0], role_read_threads
