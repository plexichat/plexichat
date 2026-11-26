"""The launcher capability response serializes each ``details`` config once.

``GET /capabilities/artifacts`` builds the catalog in two stages: a short-TTL
cached build and a per-request bound/filtered projection.  The old build stage
scrubbed every ``details`` mapping to its launcher-safe JSON scalars and
``bound_capabilities`` then scrubbed the very same mapping again while building
the response.  On a cold build that serialized each config twice.  The build
now leaves ``details`` untouched and the single scrub happens in
``bound_capabilities``, so one response pays exactly one serialization per
capability and the emitted bytes are unchanged.
"""

import src.api.routes.capabilities as caps
from src.core.artifacts.capabilities import CapabilityInfo, CapabilityState


def _info():
    return {
        "editor": CapabilityInfo(
            feature="editor",
            state=CapabilityState.AVAILABLE,
            message="ok",
            details={"reason": "fine", "provider": "do-not-leak"},
        )
    }


def _count_scrubs(monkeypatch):
    calls = []
    real = caps.scrub_details

    def counting(details):
        calls.append(details)
        return real(details)

    monkeypatch.setattr(caps, "scrub_details", counting)
    monkeypatch.setattr(caps, "get_artifact_capabilities", _info)
    caps.clear_capabilities_payload_cache()
    return calls


def test_details_serialized_exactly_once_per_response(monkeypatch):
    calls = _count_scrubs(monkeypatch)

    payload = caps._get_capabilities_payload()  # cold cache build
    built_calls = len(calls)
    response = caps.bound_capabilities(payload)  # single response build

    # The cached build must not re-serialize the same config: one capability,
    # one scrub total (pre-fix this was two scrubs for one capability).
    assert built_calls == 0
    assert len(calls) == 1
    assert response["editor"]["details"] == {"reason": "fine"}


def test_warm_response_also_serializes_once(monkeypatch):
    calls = _count_scrubs(monkeypatch)

    payload = caps._get_capabilities_payload()
    calls.clear()  # drop any cold-build bookkeeping
    first = caps.bound_capabilities(payload)
    assert len(calls) == 1

    calls.clear()
    second = caps.bound_capabilities(payload)  # warm cache hit
    assert len(calls) == 1
    assert first == second


def test_single_scrub_output_matches_double_scrub_output(monkeypatch):
    calls = _count_scrubs(monkeypatch)

    payload = caps._get_capabilities_payload()
    response = caps.bound_capabilities(payload)
    # scrub_details is idempotent, so removing the redundant build-time pass
    # cannot change the launcher-visible details.
    assert response["editor"]["details"] == caps.scrub_details(
        _info()["editor"].details
    )
