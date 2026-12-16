"""Single-session socket close must equate int/string owner twins.

The shared gateway snapshot decoder accepts the auth-session binding in
string form and the RESUME binding matcher equates "9401" with 9401, but
``close_session_connections`` compared the stored binding to an int target
with strict ``==`` (after ``int()``-coercing only the target side): a
socket bound in string form survived the very revoke that targeted it.
Conversely the target-side ``int()`` coercion let a bool/float target
(``True`` -> user 1, ``9401.9`` -> user 9401) close a real owner's socket.
Both sides are now compared in canonical decimal form, rejecting
bools/floats outright.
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


def _fake_conn(user_id, auth_session_id, name):
    # Deliberately NOT int()-normalised: the stored identity keeps whatever
    # form the binder recorded, including the string twin.
    conn = SimpleNamespace(
        user_id=user_id,
        auth_session_id=auth_session_id,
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
    def __init__(self, conns):
        self._conns = list(conns)

    def get_all_connections(self):
        return list(self._conns)


class _DictLookupSessionManager:
    """Legacy shape mirroring the real dict lookup, without ``get_all``.

    ``get_user_connections`` does an exact ``dict.get`` on a mapping keyed
    by the stored ``user_id`` form, so an int key misses a string-twin
    binding and vice versa -- the real ``_user_connections`` behaviour.
    """

    def __init__(self, by_key):
        self._by_key = by_key

    def get_user_connections(self, user_id):
        return list(self._by_key.get(user_id, []))


class _LegacyIntCoercingSessionManager:
    """Legacy shape without ``get_all`` whose lookup ``int()``-coerces."""

    def __init__(self, by_user):
        self._by_user = by_user

    def get_user_connections(self, user_id):
        return list(self._by_user.get(int(user_id), []))


def _dispatcher(conns):
    return GatewayDispatcher(_FakeSessionManager(conns))


def _close(dispatcher, user_id, auth_session_id):
    return asyncio.run(dispatcher.close_session_connections(user_id, auth_session_id))


def test_string_form_binding_is_closed_by_int_typed_revoke():
    target = _fake_conn("9401", "71001", "conn-string-twin")
    sibling = _fake_conn(9401, 71002, "conn-sibling-session")
    other_user = _fake_conn("9402", "71001", "conn-other-user")
    dispatcher = _dispatcher([target, sibling, other_user])

    assert _close(dispatcher, 9401, 71001) == 1

    assert len(target.websocket.closed) == 1
    assert not sibling.websocket.closed, "a sibling session must stay open"
    assert not other_user.websocket.closed, "another owner's socket must stay open"


def test_bool_and_float_targets_never_match():
    # int(True) == 1 and int(71001.9) == 71001: the old target-side coercion
    # would have closed user 1's / session 71001's sockets for malformed
    # targets that never named them.
    user_one = _fake_conn(1, 71001, "conn-user-1")
    stamped = _fake_conn(9401, 71001, "conn-stamped")
    dispatcher = _dispatcher([user_one, stamped])

    assert _close(dispatcher, True, 71001) == 0
    assert _close(dispatcher, 9401, 71001.9) == 0
    assert _close(dispatcher, 9401.9, 71001) == 0
    assert not user_one.websocket.closed
    assert not stamped.websocket.closed


def test_bool_and_float_stored_bindings_never_match():
    # A bool/float stored identity is malformed-but-coercible: it must not
    # be treated as the real owner's socket (True == 1, 71001.0 == 71001
    # under the old strict equality against the int-coerced target).
    bool_bound = _fake_conn(True, 71001, "conn-bool-user")
    float_bound = _fake_conn(9401, 71001.0, "conn-float-session")
    plain = _fake_conn(9401, 71001, "conn-plain")
    dispatcher = _dispatcher([bool_bound, float_bound, plain])

    assert _close(dispatcher, 1, 71001) == 0
    closed = _close(dispatcher, 9401, 71001)
    assert closed == 1
    assert len(plain.websocket.closed) == 1
    assert not bool_bound.websocket.closed
    assert not float_bound.websocket.closed


def test_legacy_dict_lookup_manager_string_twin_binding_is_closed():
    # ``close_session_connections`` called ``get_all_connections``
    # unconditionally, so a legacy manager without it raised (and the
    # gateway_revocation wrapper swallowed the error): the revoked
    # session's socket survived, string-twin or not. The fallback queries
    # both the int and string-twin keys (de-duplicated) and keeps the
    # canonical filter on both ids, so bool/float stored bindings still
    # never match and a sibling session stays open.
    twin = _fake_conn("9401", "71001", "conn-string-twin")
    plain = _fake_conn(9401, 71001, "conn-plain")
    bool_bound = _fake_conn(True, 71001, "conn-bool-user")
    float_bound = _fake_conn(9401, 71001.0, "conn-float-session")
    sibling = _fake_conn(9401, "71002", "conn-sibling-session")
    other = _fake_conn("9402", "71001", "conn-other-user")
    dispatcher = GatewayDispatcher(
        _DictLookupSessionManager(
            {
                9401: [plain, float_bound, sibling],
                "9401": [twin, bool_bound],
                "9402": [other],
            }
        )
    )

    assert _close(dispatcher, 9401, 71001) == 2

    assert len(twin.websocket.closed) == 1
    assert len(plain.websocket.closed) == 1
    assert not bool_bound.websocket.closed
    assert not float_bound.websocket.closed
    assert not sibling.websocket.closed
    assert not other.websocket.closed


def test_legacy_int_coercing_manager_match_is_closed_once():
    # A manager that int()-coerces its lookup key returns the same
    # connection for both the int and string-twin queries; the close
    # must still happen (and be counted) exactly once.
    plain = _fake_conn("9401", "71001", "conn-plain")
    dispatcher = GatewayDispatcher(_LegacyIntCoercingSessionManager({9401: [plain]}))

    assert _close(dispatcher, 9401, 71001) == 1
    assert len(plain.websocket.closed) == 1
