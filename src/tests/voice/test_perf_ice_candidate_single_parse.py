"""PERF: one ICE candidate is parsed once, not four times.

The signaling record path used to parse the same candidate string four times
per trickle frame: ``parse_ice_candidate`` parsed for validation and again to
build the ``ICECandidate`` (``to_candidate``), then
``ICECandidateManager.add_candidate`` repeated both passes. Trickle ICE is a
per-participant burst (up to ``MAX_CANDIDATES_PER_SESSION`` frames per
session), so every duplicate regex pass is paid on the voice signaling hot
path.

The manager now parses once, validates that result, and builds the
``ICECandidate`` from it; the mixin records the object the manager returns
instead of parsing the string a second time.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from src.core.voice.signaling import ice as ice_module
from src.core.voice.signaling.ice import (
    ICECandidateManager,
    ICECandidateParser,
    parse_ice_candidate,
)
from src.core.voice.signaling.manager.ice_mixin import ICEMixin
from src.core.voice.signaling.models import SignalingState

CANDIDATE = "candidate:1 1 udp 2130706431 8.8.8.8 54321 typ host ufrag abc123"


@pytest.fixture
def parsed_strings(monkeypatch):
    """Record every raw string the ICE parser is asked to parse."""
    seen = []
    real_parse = ICECandidateParser.parse

    def counting_parse(self, candidate_str):
        seen.append(candidate_str)
        return real_parse(self, candidate_str)

    monkeypatch.setattr(ICECandidateParser, "parse", counting_parse)
    return seen


def test_add_candidate_parses_once(parsed_strings):
    manager = ICECandidateManager()

    candidate = manager.add_candidate("session", CANDIDATE, "audio", 0)

    assert parsed_strings == [CANDIDATE]
    assert candidate.candidate == CANDIDATE
    assert candidate.sdp_mid == "audio"
    assert candidate.sdp_mline_index == 0
    assert candidate.username_fragment == "abc123"


def test_parse_ice_candidate_parses_once(parsed_strings):
    candidate = parse_ice_candidate(CANDIDATE, "audio", 0)

    assert parsed_strings == [CANDIDATE]
    assert candidate.candidate == CANDIDATE
    assert candidate.username_fragment == "abc123"


def test_to_candidate_parses_once(parsed_strings):
    candidate = ICECandidateParser().to_candidate(CANDIDATE, "audio", 0)

    assert parsed_strings == [CANDIDATE]
    assert candidate.candidate == CANDIDATE


class _Host(ICEMixin):
    """Minimal ICEMixin host for the signaling record path."""

    def __init__(self):
        self._connections = {7: self._connection()}
        self._ice_manager = ICECandidateManager()

    @staticmethod
    def _connection():
        return SimpleNamespace(
            channel_id=5,
            session_id="sess-1",
            state=SignalingState.CONNECTING,
            ice_candidates=[],
            last_activity=0,
        )

    def _get_timestamp(self) -> int:
        return 1000


def test_record_ice_candidate_parses_once(parsed_strings):
    host = _Host()

    connection = host._record_ice_candidate(7, 5, CANDIDATE, "audio", 0)

    assert parsed_strings == [CANDIDATE]
    assert connection is not None
    assert connection.state == SignalingState.CONNECTED
    assert len(connection.ice_candidates) == 1
    assert connection.ice_candidates[0].candidate == CANDIDATE
    # The manager's registry and the connection record the same candidate.
    assert host._ice_manager.get_candidates("sess-1") == connection.ice_candidates


def test_end_of_candidates_behavior_unchanged(parsed_strings):
    manager = ICECandidateManager()

    candidate = manager.add_candidate("session", "a=end-of-candidates")

    assert parsed_strings == ["a=end-of-candidates"]
    assert candidate.candidate == ""


def test_duplicate_parse_helper_is_shared(monkeypatch):
    """Both public builders must go through the one parsed-result helper."""
    calls = []
    real = ice_module._candidate_from_parsed

    def counting(parsed, candidate_str, sdp_mid=None, sdp_mline_index=None):
        calls.append(candidate_str)
        return real(parsed, candidate_str, sdp_mid, sdp_mline_index)

    monkeypatch.setattr(ice_module, "_candidate_from_parsed", counting)

    ICECandidateManager().add_candidate("session", CANDIDATE, "audio", 0)
    parse_ice_candidate(CANDIDATE, "audio", 0)
    ICECandidateParser().to_candidate(CANDIDATE, "audio", 0)

    assert calls == [CANDIDATE, CANDIDATE, CANDIDATE]
