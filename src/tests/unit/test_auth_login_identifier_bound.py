"""Regression test: the login identifier is bounded at the schema boundary."""

import pytest
from pydantic import ValidationError

from src.api.schemas.auth import MAX_LOGIN_IDENTIFIER_LENGTH, LoginRequest


def test_login_identifier_accepts_value_at_ceiling():
    LoginRequest(username="u" * MAX_LOGIN_IDENTIFIER_LENGTH, password="ValidPass123!")


def test_login_identifier_rejects_oversized_value():
    with pytest.raises(ValidationError):
        LoginRequest(
            username="u" * (MAX_LOGIN_IDENTIFIER_LENGTH + 1),
            password="ValidPass123!",
        )


def test_login_identifier_rejects_empty_value():
    with pytest.raises(ValidationError):
        LoginRequest(username="", password="ValidPass123!")


def test_ceiling_accommodates_rfc_email_length():
    assert MAX_LOGIN_IDENTIFIER_LENGTH == 254
