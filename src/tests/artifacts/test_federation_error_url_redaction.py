"""Canary: federation delivery failures must redact the remote URL.

A stored PlexiJoin ``remote_url`` may carry a signed query token (only
userinfo is rejected at creation time). The artifact federation transport
logged that URL verbatim in every failure/error branch, so one rejected
delivery dumped the secret into the log. These tests fail on the unfixed
code (the token appears in the captured message) and pass once the URL is
routed through the shared ``redact_url`` helper.
"""

from __future__ import annotations

import threading

import httpx
import pytest

from src.core.artifacts import federation as fed

SECRET = "S3cr3t-T0k3n-9f8e7d6"
RAW_URL = "https://federation.example.com/hook?sig=" + SECRET
REDACTED = "https://federation.example.com/hook"


class _RecordingLogger:
    """Records rendered log messages without touching global logger state."""

    def __init__(self):
        self.records = []

    def _record(self, level, msg, args):
        self.records.append((level, msg % args if args else msg))

    def error(self, msg, *args):
        self._record("error", msg, args)

    def warning(self, msg, *args):
        self._record("warning", msg, args)

    def info(self, msg, *args):
        self._record("info", msg, args)

    def debug(self, msg, *args):
        self._record("debug", msg, args)


class _ScriptedClient:
    def __init__(self, status=None, raises=None):
        self.status = status
        self.raises = raises

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def post(self, *a, **k):
        if self.raises is not None:
            raise self.raises

        class _Response:
            status_code = self.status

        return _Response()


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def _resolve(url):
        return "federation.example.com", "203.0.113.7"

    def _pinned(url, hostname, address):
        return url, {"Host": hostname}, {}

    monkeypatch.setattr(fed, "resolve_remote_target", _resolve)
    monkeypatch.setattr(fed, "pinned_request_target", _pinned)
    monkeypatch.setattr(fed.time, "sleep", lambda _s: None)


def _run(monkeypatch, client, shared_key="k"):
    rec = _RecordingLogger()
    monkeypatch.setattr(fed, "logger", rec)
    monkeypatch.setattr(httpx, "Client", lambda **_kw: client)
    transport = object.__new__(fed.HttpFederationTransport)
    transport._timeout = 1.0
    transport._max_retries = 0
    # The transport now lazily builds one pooled httpx.Client under a lock and
    # retires it on transport errors. A bare __new__ stub must carry that lazy
    # state or _get_http_client/_drop_http_client raise AttributeError before
    # the failure branch ever logs (and redacts) the remote URL.
    transport._http_client = None
    transport._http_client_lock = threading.Lock()
    transport._client_constructions = 0
    transport._post_with_retry(RAW_URL, shared_key, {"artifact_id": 1}, "/hook")
    return rec


def test_rejected_delivery_log_redacts_query_token(monkeypatch):
    rec = _run(monkeypatch, _ScriptedClient(status=503))
    assert rec.records, "expected a delivery failure log"
    joined = "\n".join(m for _lvl, m in rec.records)
    assert SECRET not in joined, "query token leaked into the failure log"
    assert any("answered 503" in m and REDACTED in m for _lvl, m in rec.records)
    assert any("giving up on" in m and REDACTED in m for _lvl, m in rec.records)


def test_transport_error_log_redacts_query_token(monkeypatch):
    rec = _run(monkeypatch, _ScriptedClient(raises=RuntimeError("boom")))
    joined = "\n".join(m for _lvl, m in rec.records)
    assert SECRET not in joined, "query token leaked into the transport error log"
    assert any("transport POST to" in m and REDACTED in m for _lvl, m in rec.records)


def test_unsigned_delivery_log_redacts_query_token(monkeypatch):
    rec = _run(monkeypatch, _ScriptedClient(status=503), shared_key="")
    joined = "\n".join(m for _lvl, m in rec.records)
    assert SECRET not in joined, "query token leaked into the unsigned-delivery log"
    assert any(
        "refusing unsigned delivery to" in m and REDACTED in m
        for _lvl, m in rec.records
    )
