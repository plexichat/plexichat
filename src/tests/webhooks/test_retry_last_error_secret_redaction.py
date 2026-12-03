"""Canary: delivery failure text is redacted before it is persisted to disk.

``WebhookRetryQueue.mark_failure`` / ``mark_failure_with_counts`` funnel into
``_apply_failure``, which writes the caller-supplied error string verbatim to
the ``webhook_retry_queue.last_error`` column. The delivery loop forwards raw
transport/HTTP failure strings there, and an httpx error can echo a URL query
token or a response-body credential. A credential canary in that text must not
survive into the database.

Non-vacuity: the canary test writes a real row through the real queue and reads
``last_error`` back from the real test database. On the unfixed code the canary
is present and the assertion fails.

A committed-tree pin keeps the shared scrubber at the write funnel so a stale
copy that restores raw ``last_error`` persistence is caught.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from src.core.telemetry.scrubbing import REDACTED
from src.core.webhooks.retry import WebhookRetryQueue

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "tok_live_CANARY9f3a2b71c4d5e6f8"

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET_PATH = "src/core/webhooks/retry.py"
_SCRUB_MARKER = "error = redact_secrets(error)"


def _enqueue(db):
    queue = WebhookRetryQueue(db)
    record = queue.enqueue(
        webhook_id=101,
        event_type="e",
        payload={},
        endpoint_url="https://example.com/hook",
    )
    return queue, record


@pytest.mark.parametrize("entry_point", ["mark_failure", "mark_failure_with_counts"])
def test_failure_error_redacts_canary_before_db_write(db, entry_point):
    queue, record = _enqueue(db)
    error = f"delivery failed: GET https://example.com/hook?api_key={CANARY}"

    if entry_point == "mark_failure":
        queue.mark_failure(record["id"], 500, error)
    else:
        queue.mark_failure_with_counts(record, 500, error)

    row = db.fetch_one(
        "SELECT last_error FROM webhook_retry_queue WHERE id = ?", (record["id"],)
    )
    assert row is not None
    assert CANARY not in row["last_error"], (
        "credential canary reached the persistent last_error column"
    )
    assert REDACTED in row["last_error"]


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


@pytest.fixture(scope="module")
def committed_blob() -> str:
    sha = _git("rev-parse", "HEAD")
    assert sha.returncode == 0, f"cannot resolve HEAD: {sha.stderr.strip()}"
    rev = sha.stdout.strip()
    assert rev, "git rev-parse HEAD returned an empty revision"
    proc = _git("show", f"{rev}:{_TARGET_PATH}")
    assert proc.returncode == 0, f"cannot read committed {_TARGET_PATH}: {proc.stderr}"
    return proc.stdout


def test_last_error_scrub_present_at_head(committed_blob: str):
    assert _SCRUB_MARKER in committed_blob, (
        f"committed webhook retry redaction marker {_SCRUB_MARKER!r} is missing "
        f"from {_TARGET_PATH}"
    )
