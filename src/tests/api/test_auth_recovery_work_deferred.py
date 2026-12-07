"""Account-existence timing oracle on the public account-recovery endpoints.

``POST /auth/password-reset/request`` and ``POST /auth/resend-verification``
answer with an identical status and body for existing and missing addresses,
so the remaining enumeration channel is response *time*: the existing-address
path mints a token, writes rows and performs a synchronous SMTP send, while a
missing address only pays a dummy KDF. The handlers must schedule that
account-dependent work as a background task instead of awaiting it in the
request, so the uniform body is also a uniform response time.

These are scalar checks on the scheduled work (call counts, arguments,
cleanup), not wall-clock timing.
"""

import asyncio

from src.api.routes.auth import email_verification as email_routes
from src.api.routes.auth import password as password_routes


class _RecordingBackground:
    def __init__(self):
        self.tasks = []

    def add_task(self, func, *args, **kwargs):
        self.tasks.append((func, args, kwargs))


class _RecordingAuth:
    def __init__(self):
        self.reset_calls = []
        self.resend_calls = []

    def request_password_reset(self, email):
        self.reset_calls.append(email)
        return True

    def resend_verification(self, email):
        self.resend_calls.append(email)
        return True


class _ClosingDB:
    def __init__(self):
        self.closed = 0

    def close(self):
        self.closed += 1


def test_password_reset_work_is_deferred_off_the_response(monkeypatch):
    """The reset lookup/mint/SMTP must not run while the response is built."""
    auth = _RecordingAuth()
    db = _ClosingDB()
    monkeypatch.setattr(password_routes.api, "get_auth", lambda: auth)
    monkeypatch.setattr(password_routes.api, "get_db", lambda: db)
    background = _RecordingBackground()

    response = asyncio.run(
        password_routes.request_password_reset(
            password_routes.PasswordResetRequest(email="target@example.com"),
            background,
        )
    )

    assert response.success is True
    # Nothing account-dependent ran inline: this is what removes the timing
    # difference between an existing and a missing address.
    assert auth.reset_calls == []
    assert len(background.tasks) == 1

    func, args, kwargs = background.tasks[0]
    assert kwargs == {}
    func(*args, **kwargs)
    assert auth.reset_calls == ["target@example.com"]
    # The deferred job still owns (and closes) its DB handle.
    assert db.closed == 1


def test_resend_verification_work_is_deferred_off_the_response(monkeypatch):
    auth = _RecordingAuth()
    monkeypatch.setattr(email_routes.api, "get_auth", lambda: auth)
    background = _RecordingBackground()

    response = asyncio.run(
        email_routes.resend_verification(
            email_routes.ResendVerificationRequest(email=" target@example.com "),
            background,
        )
    )

    assert response.success is True
    assert auth.resend_calls == []
    assert len(background.tasks) == 1

    func, args, kwargs = background.tasks[0]
    assert kwargs == {}
    func(*args, **kwargs)
    # Same normalization as the old inline call.
    assert auth.resend_calls == ["target@example.com"]


def test_deferred_resend_swallows_delivery_errors(monkeypatch):
    """A background failure is logged, never surfaced or re-raised."""

    class _BrokenAuth:
        def resend_verification(self, email):
            raise RuntimeError("smtp down")

    monkeypatch.setattr(email_routes.api, "get_auth", lambda: _BrokenAuth())
    background = _RecordingBackground()

    asyncio.run(
        email_routes.resend_verification(
            email_routes.ResendVerificationRequest(email="target@example.com"),
            background,
        )
    )

    func, args, kwargs = background.tasks[0]
    func(*args, **kwargs)  # must not raise
