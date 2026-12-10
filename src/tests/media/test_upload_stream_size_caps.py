"""Upload size caps are enforced on the bytes actually read.

``upload_stream`` receives a client-declared ``size`` only as a hint for
buffer selection and an early per-type check; the authoritative checks run
after spooling against the bytes read -- per-type limit, then the per-user
tier limit, then declared-vs-actual consistency. These tests pin that ordering
and the boundary semantics so a future refactor cannot start trusting the
declaration again.
"""

import io

import pytest

from src.core.media._config import DEFAULT_SIZE_LIMITS
from src.core.media.exceptions import FileSizeError, StorageQuotaExceededError


def _other_limit(manager) -> int:
    limits = manager._config.get("size_limits", DEFAULT_SIZE_LIMITS)
    return limits.get("other", 10 * 1024 * 1024)


def _upload(manager, payload: bytes, declared: int, tier_limit=None):
    return manager.upload_stream(
        user_id=1,
        stream=io.BytesIO(payload),
        filename="payload.dat",
        content_type="application/octet-stream",
        size=declared,
        tier_limit=tier_limit,
    )


def test_overstated_declared_size_is_rejected(media_manager):
    """A client claiming more bytes than it sent must not be trusted."""
    payload = b"x" * 3072

    with pytest.raises(FileSizeError) as exc_info:
        _upload(media_manager, payload, declared=1024 * 1024)

    assert exc_info.value.actual_size == len(payload)


def test_zero_declared_size_accepts_within_limit_bytes(media_manager):
    """An omitted size (0) falls back to the actual byte count."""
    payload = b"x" * 3072

    result = _upload(media_manager, payload, declared=0)

    assert result.size == len(payload)


def test_tier_cap_is_enforced_on_actual_bytes_not_declaration(media_manager):
    """Understating ``size`` cannot bypass the tier cap.

    The declared size also mismatches the body, so asserting the quota error
    (not ``FileSizeError``) pins that the tier check runs first -- the route
    maps it to 413, while a size mismatch would be a different response.
    """
    payload = b"x" * 2048

    with pytest.raises(StorageQuotaExceededError) as exc_info:
        _upload(media_manager, payload, declared=1024, tier_limit=1024)

    assert exc_info.value.limit_bytes == 1024
    assert exc_info.value.requested_bytes == 2048


def test_tier_cap_boundary_is_inclusive(media_manager):
    payload = b"x" * 1024

    result = _upload(media_manager, payload, declared=1024, tier_limit=1024)

    assert result.size == 1024


def test_declared_over_type_limit_rejected_before_reading(media_manager):
    """The declared size is still a cheap pre-spool rejection."""

    class _UnreadableStream:
        def read(self, *args):  # pragma: no cover - must not be called
            raise AssertionError("stream was read despite oversized declaration")

    limit = _other_limit(media_manager)

    with pytest.raises(FileSizeError) as exc_info:
        media_manager.upload_stream(
            user_id=1,
            stream=_UnreadableStream(),
            filename="payload.dat",
            content_type="application/octet-stream",
            size=limit + 1,
        )

    assert exc_info.value.max_size == limit


def test_actual_bytes_over_type_limit_rejected_when_declared_under(media_manager):
    """The per-type limit is re-checked against the bytes actually read."""
    limit = _other_limit(media_manager)
    payload = b"x" * (limit + 1)

    with pytest.raises(FileSizeError) as exc_info:
        # Declared above the in-memory threshold so the body is spooled to a
        # temp file before the authoritative per-type check runs.
        _upload(media_manager, payload, declared=9 * 1024 * 1024)

    assert exc_info.value.max_size == limit
    assert exc_info.value.actual_size == limit + 1
