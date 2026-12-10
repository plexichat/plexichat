"""Connection-reuse tests for ``src.utils.mailer.SMTPEmailSender``.

Opening an SMTP session costs a TCP connect, a STARTTLS handshake and an AUTH
exchange. The sender keeps one authenticated session alive between sends and
only reconnects when that session turns out to be dead -- these tests pin that
behaviour down, including the single retry, the no-retry rule for a fresh
connection, thread safety and explicit teardown.
"""

import smtplib
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from src.utils.mailer import SMTPEmailSender


class ReusableSMTP:
    """SMTP double that records sessions, messages and overlapping sends."""

    instances = []

    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.messages = []
        self.starttls_calls = 0
        self.login_calls = 0
        self.quit_calls = 0
        self.close_calls = 0
        self.fail_send = None
        self.active = 0
        self.max_active = 0
        self._active_lock = threading.Lock()
        ReusableSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context=None):
        self.starttls_calls += 1

    def login(self, user, password):
        self.login_calls += 1

    def send_message(self, msg):
        with self._active_lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if self.fail_send is not None:
                exc, self.fail_send = self.fail_send, None
                raise exc
            self.messages.append(msg)
        finally:
            with self._active_lock:
                self.active -= 1

    def quit(self):
        self.quit_calls += 1

    def close(self):
        self.close_calls += 1


@pytest.fixture(autouse=True)
def fake_smtp(monkeypatch):
    ReusableSMTP.instances = []
    monkeypatch.setattr(smtplib, "SMTP", ReusableSMTP)
    return ReusableSMTP


def _sender(**overrides):
    kwargs = dict(
        host="smtp.example.com",
        port=587,
        user="user",
        password="pass",
        from_email="noreply@example.com",
        use_tls=True,
    )
    kwargs.update(overrides)
    return SMTPEmailSender(**kwargs)


def test_sends_reuse_one_authenticated_session(fake_smtp):
    sender = _sender()
    for i in range(5):
        assert sender.send(f"user{i}@example.com", "Subject", "Body") is True

    assert len(fake_smtp.instances) == 1
    session = fake_smtp.instances[0]
    # TLS and AUTH are paid once, not once per recipient.
    assert session.starttls_calls == 1
    assert session.login_calls == 1
    assert len(session.messages) == 5


def test_reconnects_once_when_pooled_session_was_closed(fake_smtp):
    sender = _sender()
    assert sender.send("a@example.com", "S", "b") is True

    fake_smtp.instances[0].fail_send = smtplib.SMTPServerDisconnected(
        "server closed idle connection"
    )
    assert sender.send("b@example.com", "S", "b") is True

    assert len(fake_smtp.instances) == 2
    assert fake_smtp.instances[0].close_calls == 1
    assert len(fake_smtp.instances[1].messages) == 1


def test_fresh_connection_failure_is_not_retried(fake_smtp, monkeypatch):
    class FailingSMTP(fake_smtp):
        def __init__(self, host, port):
            super().__init__(host, port)
            self.fail_send = RuntimeError("smtp 550")

    monkeypatch.setattr(smtplib, "SMTP", FailingSMTP)
    sender = _sender()

    assert sender.send("a@example.com", "S", "b") is False
    assert len(fake_smtp.instances) == 1
    assert fake_smtp.instances[0].messages == []


def test_close_releases_the_session(fake_smtp):
    sender = _sender()
    assert sender.send("a@example.com", "S", "b") is True

    sender.close()
    assert fake_smtp.instances[0].quit_calls == 1

    # Idempotent, and a later send simply opens a new session.
    sender.close()
    assert fake_smtp.instances[0].quit_calls == 1
    assert sender.send("b@example.com", "S", "b") is True
    assert len(fake_smtp.instances) == 2


def test_concurrent_sends_share_one_session_without_overlap(fake_smtp):
    sender = _sender()

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(
            pool.map(lambda i: sender.send(f"user{i}@example.com", "S", "b"), range(8))
        )

    assert all(results)
    assert len(fake_smtp.instances) == 1
    session = fake_smtp.instances[0]
    assert session.max_active == 1
    assert len(session.messages) == 8
