"""The wall-clock determinism gate keeps running what it was written for.

``test:timing_under_load`` exists because a wait or an elapsed-time budget that
is generous on an idle box can be too tight on an oversubscribed runner. The
job is only worth its minutes if it still creates that contention and still
runs the suites whose assertions measure real time; either can be lost in a
refactor while the job stays green for the wrong reason.
"""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
PIPELINE = REPO_ROOT / ".ci" / "pipeline.yml"
JOB = "test:timing_under_load"

# Paths the job hands to pytest. Directories are whole suites; files are the
# clock-sensitive cases that live outside them.
WALL_CLOCK_TARGETS = (
    "src/tests/ratelimit",
    "src/tests/webhooks",
    "src/tests/presence",
    "src/tests/websocket",
    "src/tests/events/test_queued_delivery_integration.py",
    "src/tests/media/test_scan_bugfixes.py",
    "src/tests/test_pool_monitoring.py",
    "src/tests/test_sqlite_pool_reclaim.py",
    "src/tests/test_database_pool.py",
    "src/tests/auth/test_sessions.py",
    "src/tests/auth/test_audit.py",
    "src/tests/voice/test_voice_media_handshake_e2e.py",
    "src/tests/voice/test_sfu_aiortc_media.py",
    "src/tests/voice/test_sfu_aiortc_fanout_media.py",
    "src/tests/voice/test_sfu_aiortc_degraded_media.py",
    "src/tests/notifications/test_background_dispatcher_hardening.py",
    "src/tests/unit/test_gateway_batching_optimization.py",
    "src/tests/unit/test_config_cache_perf_regression.py",
    "src/tests/api/test_capability_catalog_warmup.py",
    "src/tests/api/test_me_hotpath_hardening.py",
    "src/tests/media/test_video_metadata_dedup.py",
    "src/tests/database/test_cache_single_flight_swr.py",
    "src/tests/database/test_cache_l1_hardening.py",
)


def _job() -> dict:
    return yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))[JOB]


def _script() -> str:
    return "\n".join(_job()["script"])


def test_the_gate_runs_serially_with_the_pytest_deselect_relaxed():
    script = _script()
    # One process: a worker per file would hide the contention this job is
    # supposed to create, and pytest.ini defaults to ``-n auto``.
    assert "-n0" in script
    assert (
        '-m "not performance and not production_simulation and not multiprocess"'
        in script
    )


def test_the_gate_oversubscribes_the_box_with_burners():
    job = _job()
    assert job["variables"]["PLEXICHAT_LOAD_PER_CPU"] == "2"
    script = _script()
    assert "dd if=/dev/zero of=/dev/null" in script
    assert "trap stop_burners EXIT" in script
    assert "kill $burner_pids" in script


def test_every_wall_clock_suite_is_still_selected():
    script = _script()
    missing = [target for target in WALL_CLOCK_TARGETS if target not in script]
    assert missing == [], (
        "these suites assert a real elapsed-time budget but no longer run under "
        f"load: {missing}. Restore them to test:timing_under_load or move the "
        "test to a clock-driven design."
    )


def test_the_gate_is_blocking_and_does_not_rerun_on_tags():
    job = _job()
    assert job["allow_failure"] is False
    assert {"if": "$CI_COMMIT_TAG", "when": "never"} in job["rules"]
