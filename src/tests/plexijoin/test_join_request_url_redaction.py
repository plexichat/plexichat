"""Canary: PlexiJoin join-request failure logs must redact the remote URL.

A stored PlexiJoin ``remote_url`` may carry a signed query token or userinfo
(userinfo is rejected only at creation time; older or tampered rows can still
carry either). ``send_join_request`` logged ``connection["remote_url"]``
verbatim, so a single rejected handshake dumped that secret into the log,
bypassing the shared ``redact_url`` helper. These tests fail on the unfixed
code (the secret appears in the captured message) and pass once the URL is
routed through ``redact_url``.
"""

import asyncio

import pytest

from src.core.plexijoin import manager as manager_mod

SECRET = "S3cr3t-T0k3n-9f8e7d6"
CASES = [
    (
        "https://federation.example.com/join?sig=" + SECRET,
        "https://federation.example.com/join",
    ),
    (
        "https://fed-user:" + SECRET + "@federation.example.com/join",
        "https://federation.example.com/join",
    ),
]


class _RecordingLogger:
    """Record rendered log messages without touching global logger state."""

    def __init__(self):
        self.warnings = []

    def _record(self, msg, args):
        self.warnings.append(msg % args if args else msg)

    def warning(self, msg, *args):
        self._record(msg, args)

    def info(self, msg, *args):
        self._record(msg, args)

    def error(self, msg, *args):
        self._record(msg, args)

    def debug(self, msg, *args):
        self._record(msg, args)


def _run(monkeypatch, raw_url):
    rec = _RecordingLogger()
    monkeypatch.setattr(manager_mod, "logger", rec)

    mgr = manager_mod.PlexiJoinManager(None)
    connection = {
        "id": 1,
        "remote_url": raw_url,
        "shared_key": "key",
        "created_by": 1,
        "note": None,
        "status": "active",
    }
    mgr.get_connection = lambda cid: connection

    async def _failed_post(url, key, path, payload):
        return {"success": False, "error": "remote returned 503"}

    mgr._post_signed = _failed_post
    asyncio.run(mgr.send_join_request(1))
    return rec


@pytest.mark.parametrize("raw_url,redacted", CASES)
def test_join_request_failure_log_redacts_remote_url(monkeypatch, raw_url, redacted):
    rec = _run(monkeypatch, raw_url)
    joined = "\n".join(rec.warnings)
    assert SECRET not in joined, "remote URL secret leaked into the failure log"
    assert any("delivery to" in m and redacted in m for m in rec.warnings), (
        "expected a redacted remote URL in the failure log"
    )
