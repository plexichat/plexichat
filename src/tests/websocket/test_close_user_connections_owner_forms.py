"""User-wide local socket close must equate int/string owner twins.

``close_user_connections`` int()-coerced only the target and then looked
the owner up in the session manager's ``_user_connections`` dict, keyed by
the stored ``user_id``: a socket bound in string form (``"9401"`` -- the
twin ``close_session_connections`` already canonicalises) survived a
user-wide revoke, while a bool/float target silently coerced onto user 1
(``int(True)``) or a truncated id (``int(9401.9)``) and closed a real
owner's sockets. Both sides are now compared in canonical decimal form
via ``_canonical_decimal_id``, rejecting bools/floats outright -- the same
treatment the single-session close and the local-only session-cache sweep
(``_glob_safe_id``) already apply.
"""

import asyncio
from types import SimpleNamespace

import pytest

from src.api.websocket.dispatcher import GatewayDispatcher

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _RecordingWS:
    def __init__(self):
        self.closed = []

    async def close(self, code=None, reason=None):
        self.closed.append((code, reason))
        return True


def _fake_conn(user_id, name):
    # Deliberately NOT int()-normalised: the stored identity keeps whatever
    # form the binder recorded, including the string twin.
    conn = SimpleNamespace(
        user_id=user_id,
        auth_session_id=None,
        connection_id=name,
        websocket=_RecordingWS(),
    )

    async def _flush():
        return None

    conn.flush_outbound = _flush
    conn.set_disconnecting = lambda: None
    conn.set_disconnected = lambda: None
    return conn


class _FakeSessionManager:
    """Production-shaped manager: exposes every local connection."""

    def __init__(self, conns):
        self._conns = list(conns)

    def get_all_connections(self):
        return list(self._conns)

    def get_user_connections(self, user_id):
        # Mirror the real dict lookup: an int key misses a string-twin
        # binding, which is exactly the survivor this fix removes.
        return [c for c in self._conns if c.user_id == user_id]


class _LegacySessionManager:
    """Test-double shape without ``get_all_connections``."""

    def __init__(self, by_user):
        self._by_user = by_user

    def get_user_connections(self, user_id):
        return list(self._by_user.get(int(user_id), []))


def _close(dispatcher, user_id):
    return asyncio.run(dispatcher.close_user_connections(user_id))


def test_string_form_binding_is_closed_by_int_typed_revoke():
    target = _fake_conn("9401", "conn-string-twin")
    plain = _fake_conn(9401, "conn-plain")
    other_user = _fake_conn("9402", "conn-other-user")
    dispatcher = GatewayDispatcher(
        _FakeSessionManager([target, plain, other_user])
    )

    assert _close(dispatcher, 9401) == 2

    assert len(target.websocket.closed) == 1
    assert len(plain.websocket.closed) == 1
    assert not other_user.websocket.closed, "another owner's socket must stay open"


def test_string_typed_revoke_closes_int_binding():
    plain = _fake_conn(9401, "conn-plain")
    dispatcher = GatewayDispatcher(_FakeSessionManager([plain]))

    assert _close(dispatcher, "9401") == 1
    assert len(plain.websocket.closed) == 1


def test_bool_and_float_targets_never_match():
    # int(True) == 1 and int(9401.9) == 9401: the old target-side coercion
    # would have closed user 1's / user 9401's sockets for malformed
    # targets that never named them.
    user_one = _fake_conn(1, "conn-user-1")
    stamped = _fake_conn(9401, "conn-stamped")
    dispatcher = GatewayDispatcher(_FakeSessionManager([user_one, stamped]))

    assert _close(dispatcher, True) == 0
    assert _close(dispatcher, 9401.9) == 0
    assert _close(dispatcher, 9401.0) == 0
    assert not user_one.websocket.closed
    assert not stamped.websocket.closed


def test_bool_and_float_stored_bindings_never_match():
    bool_bound = _fake_conn(True, "conn-bool-user")
    float_bound = _fake_conn(9401.0, "conn-float-user")
    plain = _fake_conn(9401, "conn-plain")
    dispatcher = GatewayDispatcher(
        _FakeSessionManager([bool_bound, float_bound, plain])
    )

    assert _close(dispatcher, 1) == 0
    assert _close(dispatcher, 9401) == 1
    assert len(plain.websocket.closed) == 1
    assert not bool_bound.websocket.closed
    assert not float_bound.websocket.closed


def test_legacy_manager_without_get_all_still_closes_canonical_match():
    plain = _fake_conn(9401, "conn-plain")
    other = _fake_conn(9402, "conn-other")
    dispatcher = GatewayDispatcher(
        _LegacySessionManager({9401: [plain], 9402: [other]})
    )

    assert _close(dispatcher, 9401) == 1
    assert len(plain.websocket.closed) == 1
    assert not other.websocket.closed
    assert _close(dispatcher, True) == 0
