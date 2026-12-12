"""A malformed client watermark must not be coerced at RESUME.

``SessionManager.resume_session`` heals a malformed *session* mark before
folding in the client-supplied ``sequence`` (see
``test_resume_replay_watermark_malformed_mark``), but the client mark itself
was folded in via bare ``int(sequence)``:

- ``9.9`` truncated to ``9`` and ``"9"`` parsed to ``9``, jumping the
  watermark to a value no frame ever carried;
- ``True`` became ``1``;
- ``None``/``NaN``/``inf`` raised ``TypeError``/``ValueError``/
  ``OverflowError`` *inside* the lock, after the old socket was already
  disconnected and ``session.connection_id`` already overwritten --
  leaving a half-resumed session behind.

Only a plain non-negative int may raise the watermark, exactly as every
other ``s`` consumer orders it; anything else is ignored and the healed
session mark (newest buffered frame) seeds the socket.
"""

from __future__ import annotations

import pytest

from src.api.websocket.connection import Connection

pytestmark = pytest.mark.unit

USER = 4242


def _resumed_with_client_seq(session_manager, mock_websocket, client_seq):
    first = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(first)
    session = session_manager.create_session(first, USER, 0)
    session.replay_events.append({"s": 7, "t": "SEVEN"})

    second = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(second)
    resumed = session_manager.resume_session(second, session.session_id, client_seq)
    return resumed, second


@pytest.mark.parametrize(
    "malformed",
    [9.9, "9", True, None, float("nan"), float("inf"), -5],
)
def test_malformed_client_watermark_is_not_coerced(
    session_manager, mock_websocket, malformed
):
    """RESUME must not crash on, or be raised by, a malformed client mark."""
    resumed, second = _resumed_with_client_seq(
        session_manager, mock_websocket, malformed
    )

    assert resumed is not None
    assert type(resumed.sequence) is int
    assert resumed.sequence == 7
    assert type(second.sequence) is int
    assert second.sequence == 7
    assert type(second.resume_replay_ceiling) is int
    assert second.resume_replay_ceiling == 7


def test_bool_client_watermark_does_not_claim_sequence_one(
    session_manager, mock_websocket
):
    """``True`` must not coerce to ``1`` on an otherwise empty session."""
    first = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(first)
    session = session_manager.create_session(first, USER, 0)

    second = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(second)
    resumed = session_manager.resume_session(second, session.session_id, True)

    assert resumed is not None
    assert type(resumed.sequence) is int
    assert resumed.sequence == 0


def test_plain_int_client_watermark_still_raises_mark(
    session_manager, mock_websocket
):
    """A genuine plain-int client mark still advances the watermark."""
    resumed, second = _resumed_with_client_seq(
        session_manager, mock_websocket, 50
    )

    assert resumed is not None
    assert resumed.sequence == 50
    assert second.sequence == 50
    assert second.resume_replay_ceiling == 50
