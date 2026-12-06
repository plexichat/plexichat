"""Shared write-time bounds for caller-supplied credential expiries.

Kept as a leaf module (no ``src.api`` import) so the boundary logic can be
unit-tested without constructing the whole FastAPI application. Admin routes
that accept a caller-supplied expiry timestamp funnel it through here so every
one of them clamps to the same explicit range and fails closed with a 400.
"""

from fastapi import HTTPException

from .hardening import HardeningViolation, bounded_int

# Mirrors ``src.core.auth.tokens.MAX_EXPIRY_MS`` (2100-01-01T00:00:00Z), the
# system-wide maximum plausible epoch-millisecond clock value. Defined here to
# keep this module dependency-light and avoid an auth<->security import cycle.
TOKEN_EXPIRY_MIN_MS = 1
TOKEN_EXPIRY_MAX_MS = 4_102_444_800_000


def validate_token_expiry(value):
    """Return an in-range epoch-ms expiry, or reject it with a clean 400.

    ``None`` is preserved as the legitimate "never expires" sentinel. Every
    other value must fall inside [TOKEN_EXPIRY_MIN_MS, TOKEN_EXPIRY_MAX_MS];
    out-of-range, zero/negative, malformed and non-numeric values are rejected
    at the write boundary instead of being persisted as a decades-long
    credential or a value that subverts downstream expiry checks.
    """
    if value is None:
        return None
    try:
        return bounded_int(
            value,
            "expires_at",
            minimum=TOKEN_EXPIRY_MIN_MS,
            maximum=TOKEN_EXPIRY_MAX_MS,
        )
    except HardeningViolation as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": str(exc)}},
        ) from exc
