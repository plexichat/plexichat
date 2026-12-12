"""Malformed client watermarks must not be coerced on the replay path either.

The plain non-negative-int fix in ``resume_session`` (see
``test_resume_client_watermark_malformed_coercion``) stopped a direct caller
from raising the session watermark with ``"9"``/``9.9``/``True``/``None``.
Two sibling consumers of the same client-supplied mark were left behind:

- ``bounded_resume_sequence`` delegated to ``bounded_int``, which accepts an
  ASCII string (``"9"`` -> 9) and an integral float (``9.0`` -> 9). On the
  wire path the RESUME handler therefore coerced the mark *before*
  ``resume_session`` could ignore it, raising the watermark to a value no
  frame carried -- exactly what the session-level fix prevents for direct
  callers. A RESUME cursor must be a JSON integer (see
  ``test_resume_rejects_non_integer_sequence``).
- ``Session.get_replay_events(after_sequence)`` compared every buffered
  ``s`` against the mark unchecked: a string/``None``/list mark raised
  ``TypeError`` mid-replay, ``True`` was silently read as ``1``, ``NaN``
  replayed the whole buffer by accident, and ``inf`` replayed nothing
  (silent loss). Only a plain non-negative int may offset the replay
  window; anything else replays from the start of the bounded buffer,
  matching the gateway's existing ``replay_seq = 0`` fallback.
"""

from __future__ import annotations

import pytest

from src.api.websocket.boundaries import MAX_RESUME_SEQUENCE, bounded_resume_sequence
from src.api.websocket.connection import Connection
from src.core.security.hardening import HardeningViolation

pytestmark = pytest.mark.unit

USER = 4242


def _session_with_buffer(session_manager, mock_websocket):
    first = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(first)
    session = session_manager.create_session(first, USER, 0)
    session.add_replay_event({"s": 5, "t": "FIVE"})
    session.add_replay_event({"s": 7, "t": "SEVEN"})
    return session


@pytest.mark.parametrize(
    "malformed",
    ["9", " 9 ", "+9", 9.0, 9.9, True, None, float("nan"), float("inf"), -5],
)
def test_bounded_resume_sequence_rejects_coerced_types(malformed):
    """Only a plain non-negative int is a RESUME cursor; no ``int()`` coercion."""
    with pytest.raises(HardeningViolation):
        bounded_resume_sequence(malformed)


@pytest.mark.parametrize("valid", [0, 1, 9, MAX_RESUME_SEQUENCE])
def test_bounded_resume_sequence_accepts_plain_ints(valid):
    assert bounded_resume_sequence(valid) == valid
    assert type(bounded_resume_sequence(valid)) is int


@pytest.mark.parametrize(
    "malformed", ["5", None, True, False, 5.9, float("nan"), float("inf"), -3, [5]]
)
def test_get_replay_events_malformed_after_replays_from_start(
    session_manager, mock_websocket, malformed
):
    """A malformed replay offset must not crash or mis-order the window."""
    session = _session_with_buffer(session_manager, mock_websocket)

    replayed = session.get_replay_events(malformed)

    assert [event["s"] for event in replayed] == [5, 7]


@pytest.mark.parametrize("malformed", ["5", None, True, float("nan"), float("inf"), -1])
def test_manager_get_replay_events_malformed_after_replays_from_start(
    session_manager, mock_websocket, malformed
):
    """The manager-level replay read inherits the same fail-safe window."""
    session = _session_with_buffer(session_manager, mock_websocket)

    replayed = session_manager.get_replay_events(session.session_id, malformed)

    assert [event["s"] for event in replayed] == [5, 7]


def test_get_replay_events_plain_int_after_still_offsets(
    session_manager, mock_websocket
):
    session = _session_with_buffer(session_manager, mock_websocket)

    assert [e["s"] for e in session.get_replay_events(5)] == [7]
    assert [e["s"] for e in session.get_replay_events(7)] == []
    assert [e["s"] for e in session.get_replay_events(0)] == [5, 7]
