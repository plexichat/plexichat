"""Regression tests for deep auth error/exception hardening.

Covers three disclosure classes:
  1. Secret-bearing auth dataclasses must not leak credentials via repr/str.
  2. Auth error messages must be bounded (no unbounded detail amplification).
  3. The mapped 429 Retry-After header must be a bounded integer (no header
     injection / unbounded backoff values).
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from src.api.routes.exception_mapping import (
    RATE_LIMIT_RETRY_AFTER_SECONDS,
    _MAX_RETRY_AFTER_SECONDS,
    _safe_retry_after_seconds,
    raise_mapped,
)
from src.core.auth.exceptions import (
    MAX_AUTH_ERROR_MESSAGE_LENGTH,
    AuthError,
    WeakPasswordError,
)
from src.core.auth.models import AuthResult, AuthStatus, TwoFactorSetup
from src.core.servers import exceptions as srv

pytestmark = pytest.mark.unit


def test_auth_result_token_and_challenge_not_in_repr_or_str():
    result = AuthResult(
        status=AuthStatus.SUCCESS,
        token="sess_SUPERSECRET_VALUE",
        challenge_token="chal_SUPERSECRET_VALUE",
    )
    for rendered in (repr(result), str(result)):
        assert "sess_SUPERSECRET_VALUE" not in rendered
        assert "chal_SUPERSECRET_VALUE" not in rendered
    # Non-secret fields stay visible for diagnostics.
    assert "AuthResult" in repr(result)
    assert "status" in repr(result)


def test_two_factor_setup_secrets_not_in_repr_or_str():
    setup = TwoFactorSetup(
        secret="JBSWY3DPEHPK3PXPSEED",
        qr_uri="otpauth://totp/PlexiChat:user?secret=JBSWY3DPEHPK3PXPSEED",
        backup_codes=["ABCD-1234", "WXYZ-5678"],
        issuer="PlexiChat",
        username="user",
    )
    for rendered in (repr(setup), str(setup)):
        assert "JBSWY3DPEHPK3PXPSEED" not in rendered
        assert "otpauth://" not in rendered
        assert "ABCD-1234" not in rendered
        assert "WXYZ-5678" not in rendered
    assert "issuer" in repr(setup)
    assert "username" in repr(setup)


def test_admin_login_result_credentials_not_in_repr_or_str():
    """AdminLoginResult is a credential object too: repr/str must be safe.

    It carries the minted admin session token, the TOTP seed (and its
    otpauth:// URI) and the second-factor challenge token. The sibling
    AuthResult/TwoFactorSetup cases above are already covered; this dataclass
    was the one credential-bearing result type still rendering those fields.
    """
    from src.core.admin.auth.dataclasses import AdminLoginResult

    result = AdminLoginResult(
        success=True,
        token="adm_SUPERSECRET_TOKEN",
        user_id=42,
        otp_secret="JBSWY3DPEHPK3PXPSEED",
        otp_qr_uri="otpauth://totp/PlexiChat:admin?secret=JBSWY3DPEHPK3PXPSEED",
        challenge_token="chal_SUPERSECRET_VALUE",
    )
    for rendered in (repr(result), str(result)):
        assert "adm_SUPERSECRET_TOKEN" not in rendered
        assert "JBSWY3DPEHPK3PXPSEED" not in rendered
        assert "otpauth://" not in rendered
        assert "chal_SUPERSECRET_VALUE" not in rendered
    # Non-secret fields stay visible for diagnostics.
    assert "AdminLoginResult" in repr(result)
    assert "success" in repr(result)


def test_auth_error_message_is_bounded():
    oversized = "A" * (MAX_AUTH_ERROR_MESSAGE_LENGTH * 3)
    assert len(str(AuthError(oversized))) == MAX_AUTH_ERROR_MESSAGE_LENGTH

    # Derived exception types go through the same bounded base.
    assert len(str(WeakPasswordError(oversized, []))) == MAX_AUTH_ERROR_MESSAGE_LENGTH

    # Ordinary-length messages are untouched.
    assert str(AuthError("Invalid credentials")) == "Invalid credentials"


def test_rate_limited_retry_after_header_is_bounded_integer():
    exc = srv.InviteRateLimitedError("slow down", retry_after_seconds=10**9)
    with pytest.raises(HTTPException) as ei:
        raise_mapped(exc)
    headers = ei.value.headers or {}
    value = headers["Retry-After"]
    assert value.isdigit(), value
    assert int(value) <= _MAX_RETRY_AFTER_SECONDS


def test_rate_limited_retry_after_rejects_invalid_and_negative_values():
    # CRLF-bearing string must never reach the header: fall back to constant.
    injected = srv.InviteRateLimitedError(
        "slow down",
        retry_after_seconds="60\r\nX-Injected: 1",  # type: ignore[arg-type]
    )
    assert _safe_retry_after_seconds(injected) == RATE_LIMIT_RETRY_AFTER_SECONDS

    negative = srv.InviteRateLimitedError("slow down", retry_after_seconds=-5)
    assert _safe_retry_after_seconds(negative) == 0

    # Webhook RateLimitError has no attribute -> documented fallback.
    from src.core.webhooks.exceptions import RateLimitError as WhRateLimitError

    assert _safe_retry_after_seconds(WhRateLimitError("slow")) == (
        RATE_LIMIT_RETRY_AFTER_SECONDS
    )


def test_oauth_hash_fields_not_in_repr_or_str():
    """Every credential-bearing field on the OAuth records must stay hidden.

    The live tokens were already ``repr=False``; the one-way hash fields were
    the inconsistent holdouts. Live tokens are included in the assertions so
    the test is non-vacuous: it fails if any secret-bearing field regresses to
    ``repr=True`` (also verified by a separate exposed-token control run).
    """
    from dataclasses import fields

    from src.core.applications.models import OAuth2AuthorizationCode, OAuth2Token

    token = OAuth2Token(
        id=1,
        application_id=2,
        user_id=3,
        access_token_hash="hash_ACCESS_012345",
        refresh_token_hash="hash_REFRESH_012345",
        scopes=["read"],
        expires_at=0,
        created_at=0,
        access_token="tok_ACCESS_LIVESECRET",
        refresh_token="tok_REFRESH_LIVESECRET",
    )
    code = OAuth2AuthorizationCode(
        id=4,
        application_id=2,
        user_id=3,
        code_hash="hash_CODE_012345",
        redirect_uri="https://example.invalid/cb",
        scopes=["read"],
        expires_at=0,
        created_at=0,
        code="code_LIVESECRET",
        code_challenge="chal_LIVESECRET",
    )

    expectations = (
        (
            token,
            (
                "hash_ACCESS_012345",
                "hash_REFRESH_012345",
                "tok_ACCESS_LIVESECRET",
                "tok_REFRESH_LIVESECRET",
            ),
        ),
        (
            code,
            (
                "hash_CODE_012345",
                "code_LIVESECRET",
                "chal_LIVESECRET",
            ),
        ),
    )
    for obj, secrets in expectations:
        for rendered in (repr(obj), str(obj)):
            for secret in secrets:
                assert secret not in rendered, (type(obj).__name__, secret)
        assert type(obj).__name__ in repr(obj)
        assert "id" in repr(obj)  # non-secret diagnostics remain visible

    # Field-level guard: flipping any repr flag back to True fails here even
    # when the field value is empty, so the test cannot pass vacuously.
    hidden = {
        "access_token_hash",
        "refresh_token_hash",
        "code_hash",
        "access_token",
        "refresh_token",
        "code",
        "code_challenge",
    }
    for obj in (token, code):
        for f in fields(obj):
            if f.name in hidden:
                assert f.repr is False, (
                    f"{type(obj).__name__}.{f.name} has repr enabled"
                )
