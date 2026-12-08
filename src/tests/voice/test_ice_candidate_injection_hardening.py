"""Regression tests for ICE-candidate control-char injection and size caps.

The candidate string is attacker-supplied trickle-ICE input that is stored on
the signaling connection and echoed to clients (``ICECandidate.to_dict``) and
into SDP/log records. It must be bound and fully grammar-matched, never treated
as a free-form string with a valid prefix.
"""

import pytest

from src.core.voice.signaling.ice import (
    ICECandidateManager,
    ICECandidateParser,
    ICECandidateValidator,
    MAX_CANDIDATES_PER_SESSION,
    MAX_ICE_CANDIDATE_LENGTH,
    parse_ice_candidate,
    validate_ice_candidate,
)
from src.core.voice.signaling.exceptions import ICECandidateError

BASE = "candidate:1 1 udp 2130706431 8.8.8.8 54321 typ host"


class TestCandidateControlCharInjection:
    """A valid prefix plus a forged suffix must not be accepted verbatim."""

    @pytest.mark.parametrize(
        "suffix",
        [
            "\r\na=ice-pwd:evil",  # bare/newline + forged SDP attribute
            "\rSet-Cookie: forged=1",  # bare CR
            "\x00a=fingerprint:deadbeef",  # NUL
            "\x7fa=ice-ufrag:evil",  # DEL
            "\u2028a=ice-pwd:evil",  # Unicode LINE SEPARATOR
            "\u2029a=ice-pwd:evil",  # Unicode PARAGRAPH SEPARATOR
            "\u0085a=ice-pwd:evil",  # NEXT LINE
            "\u202ea=ice-pwd:evil",  # bidi override
            "\ufeffa=ice-pwd:evil",  # BOM
        ],
    )
    def test_control_chars_rejected(self, suffix):
        poisoned = BASE + suffix
        with pytest.raises(ICECandidateError):
            ICECandidateParser().parse(poisoned)
        with pytest.raises(ICECandidateError):
            parse_ice_candidate(poisoned)
        assert validate_ice_candidate(poisoned) is False

    def test_trailing_garbage_rejected(self):
        # ``regex.match`` used to accept the prefix and silently drop the tail
        # while the raw (attacker-controlled) string was stored in full.
        poisoned = BASE + " X-UNKNOWN-EXTENSION evil"
        with pytest.raises(ICECandidateError):
            ICECandidateParser().parse(poisoned)
        assert validate_ice_candidate(poisoned) is False

    def test_to_candidate_never_stores_control_chars(self):
        # Even the high-level helper must not persist a poisoned value.
        with pytest.raises(ICECandidateError):
            ICECandidateParser().to_candidate(BASE + "\r\na=ice-pwd:evil")

    def test_valid_candidate_still_accepted(self):
        parsed = ICECandidateParser().parse(BASE)
        assert parsed["type"] == "host"
        assert parsed["address"] == "8.8.8.8"
        assert validate_ice_candidate(BASE) is True


class TestCandidateSizeBounds:
    """Oversized candidates and unbounded candidate counts are refused."""

    def test_oversized_candidate_rejected(self):
        huge = (
            "candidate:"
            + "A" * (MAX_ICE_CANDIDATE_LENGTH + 1)
            + " 1 udp 2130706431 8.8.8.8 54321 typ host"
        )
        with pytest.raises(ICECandidateError):
            ICECandidateParser().parse(huge)
        assert validate_ice_candidate(huge) is False

    def test_non_string_candidate_rejected(self):
        with pytest.raises(ICECandidateError):
            ICECandidateParser().parse(None)

    def test_candidate_count_per_session_capped(self):
        manager = ICECandidateManager()
        for i in range(MAX_CANDIDATES_PER_SESSION):
            candidate = f"candidate:1 1 udp 2130706431 8.8.8.8 {1024 + i} typ host"
            manager.add_candidate("session", candidate)

        assert len(manager.get_candidates("session")) == MAX_CANDIDATES_PER_SESSION
        with pytest.raises(ICECandidateError):
            manager.add_candidate("session", BASE)

        # A different session keeps its own budget.
        manager.add_candidate("other", BASE)
        assert len(manager.get_candidates("other")) == 1

    def test_manager_rejects_poisoned_candidate(self):
        manager = ICECandidateManager()
        with pytest.raises(ICECandidateError):
            manager.add_candidate("session", BASE + "\r\na=ice-pwd:evil")
        assert manager.get_candidates("session") == []


def _candidate_of_length(total: int) -> str:
    """A syntactically valid host candidate padded to exactly ``total`` chars."""
    suffix = " 1 udp 2130706431 8.8.8.8 54321 typ host"
    fill = total - len("candidate:") - len(suffix)
    assert fill > 0
    return "candidate:" + "a" * fill + suffix


class TestCandidateLengthBoundary:
    """The size cap is inclusive and applies to the raw, unstripped value."""

    def test_exact_max_length_is_accepted(self):
        candidate = _candidate_of_length(MAX_ICE_CANDIDATE_LENGTH)

        parsed = ICECandidateParser().parse(candidate)

        assert parsed["type"] == "host"
        assert validate_ice_candidate(candidate) is True

    def test_one_over_max_length_is_rejected(self):
        candidate = _candidate_of_length(MAX_ICE_CANDIDATE_LENGTH + 1)

        with pytest.raises(ICECandidateError, match="too long"):
            ICECandidateParser().parse(candidate)
        assert validate_ice_candidate(candidate) is False

    def test_bound_is_checked_before_whitespace_is_stripped(self):
        # Stripping first would turn this back into a legal max-length value;
        # the raw wire value is what is bounded.
        padded = "  " + _candidate_of_length(MAX_ICE_CANDIDATE_LENGTH)

        with pytest.raises(ICECandidateError, match="too long"):
            ICECandidateParser().parse(padded)

    def test_to_candidate_rejects_oversized_input(self):
        oversized = _candidate_of_length(MAX_ICE_CANDIDATE_LENGTH + 1)

        with pytest.raises(ICECandidateError, match="too long"):
            ICECandidateParser().to_candidate(oversized)


class TestCandidateBudgetBoundaries:
    """The per-session cap counts only stored candidates."""

    def test_rejected_candidate_does_not_consume_the_session_budget(self):
        manager = ICECandidateManager()
        for i in range(MAX_CANDIDATES_PER_SESSION - 1):
            manager.add_candidate(
                "session",
                f"candidate:1 1 udp 2130706431 8.8.8.8 {1024 + i} typ host",
            )

        # Invalid input raises before the per-session list is touched.
        for invalid in ("not a candidate", BASE + "\r\na=ice-pwd:evil"):
            with pytest.raises(ICECandidateError):
                manager.add_candidate("session", invalid)

        manager.add_candidate("session", BASE)
        assert len(manager.get_candidates("session")) == MAX_CANDIDATES_PER_SESSION
        with pytest.raises(ICECandidateError):
            manager.add_candidate("session", BASE)

    def test_end_of_candidates_is_stored_as_an_empty_candidate(self):
        manager = ICECandidateManager()
        manager.add_candidate("session", "end-of-candidates")

        stored = manager.get_candidates("session")
        assert len(stored) == 1
        assert stored[0].candidate == ""
        # Best-candidate selection must tolerate a marker-only session.
        assert manager.get_best_candidate("session") is stored[0]


def _candidate_fields(**overrides):
    fields = {
        "transport": "udp",
        "type": "host",
        "address": "8.8.8.8",
        "port": 54321,
        "priority": 2130706431,
    }
    fields.update(overrides)
    return fields


class TestCandidateFieldBounds:
    """Port and priority ranges are validated at their exact edges."""

    @pytest.mark.parametrize("port", [1, 65535])
    def test_port_bounds_are_inclusive(self, port):
        ICECandidateValidator().validate(_candidate_fields(port=port))

    @pytest.mark.parametrize("port", [0, -1, 65536])
    def test_port_outside_bounds_is_rejected(self, port):
        with pytest.raises(ICECandidateError):
            ICECandidateValidator().validate(_candidate_fields(port=port))

    @pytest.mark.parametrize("priority", [0, 2**31 - 1])
    def test_priority_bounds_are_inclusive(self, priority):
        ICECandidateValidator().validate(_candidate_fields(priority=priority))

    @pytest.mark.parametrize("priority", [-1, 2**31])
    def test_priority_outside_bounds_is_rejected(self, priority):
        with pytest.raises(ICECandidateError):
            ICECandidateValidator().validate(_candidate_fields(priority=priority))


class TestBestCandidateOrdering:
    """Type preference wins first; priority breaks ties within a type."""

    def test_best_candidate_breaks_type_ties_by_priority(self):
        manager = ICECandidateManager()
        manager.add_candidate("session", "candidate:1 1 udp 100 8.8.8.8 5000 typ host")
        manager.add_candidate("session", "candidate:2 1 udp 200 8.8.8.8 5001 typ host")

        best = manager.get_best_candidate("session")

        assert best is not None
        assert best.candidate.startswith("candidate:2")
