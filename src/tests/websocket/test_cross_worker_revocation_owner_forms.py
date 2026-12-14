"""Cross-worker revocation targets must not int()-coerce float owners.

``dispatch_remote_event`` closes a sibling worker's sockets via
``_cross_worker_revocation_target``. That parser used
``_coerce_envelope_scope_id`` (``int(value)``), so a float ``user_id``
(``42.9`` / ``42.0``) truncated onto user 42 and a float session id
(``101.9``) truncated onto session 101 -- closing a real owner's sockets
for an identity that never named them, bypassing the canonical
bool/float rejection ``close_user_connections`` /
``close_session_connections`` apply downstream. Both sides are now parsed
with ``_canonical_decimal_id`` (int / decimal-string twins accepted,
bools/floats rejected), and a non-empty ``session_ids`` list with no
canonical entry fails closed instead of widening to a user-wide close.
"""

import pytest

from src.api.websocket.dispatcher import _cross_worker_revocation_target

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _alert(user_id, session_ids=None):
    detail = {"revoke": True}
    if session_ids is not None:
        detail["session_ids"] = session_ids
    return {"user_id": user_id, "action": "session_revoked", "detail": detail}


def test_float_and_bool_user_id_is_not_a_revocation_target():
    # int(42.9) == 42 and int(42.0) == 42: the old coercion closed user
    # 42's sibling-worker sockets for a malformed float subject.
    assert _cross_worker_revocation_target("SECURITY_LOGOUT", {"user_id": 42.9}) is None
    assert _cross_worker_revocation_target("SECURITY_LOGOUT", {"user_id": 42.0}) is None
    assert _cross_worker_revocation_target("SECURITY_LOGOUT", {"user_id": True}) is None


def test_string_twin_and_int_targets_still_revoke():
    # Emitters publish ids as decimal strings; the twin must keep working.
    assert _cross_worker_revocation_target(
        "SECURITY_ALERT", _alert("42", ["101"])
    ) == ([42], [101])
    assert _cross_worker_revocation_target("SECURITY_LOGOUT", {"user_id": 42}) == (
        [42],
        [],
    )


def test_float_session_id_fails_closed_not_user_wide():
    # A malformed-only session list must not widen into closing every
    # socket of the user (empty list means user-wide).
    assert (
        _cross_worker_revocation_target("SECURITY_ALERT", _alert("42", [101.9]))
        is None
    )
    assert (
        _cross_worker_revocation_target("SECURITY_ALERT", _alert("42", [True]))
        is None
    )


def test_mixed_session_ids_keep_only_canonical_entries():
    assert _cross_worker_revocation_target(
        "SECURITY_ALERT", _alert("42", [101, 202.9, "303"])
    ) == ([42], [101, 303])
