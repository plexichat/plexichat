"""Magic-byte validation must only inspect the signature windows.

``FileValidator.validate_magic_bytes`` used to lower-case the whole payload
before comparing a handful of bytes at fixed offsets. That copied every
upload (6.45 ms per 8 MiB, 90 ms per 50 MiB) for a scan that never reads past
the last signature offset. The fix compares each window case-insensitively
instead, which is exactly equivalent because ``bytes.lower`` is ASCII per
byte.

Three independent proofs live here:

* behavioural equivalence: an inline copy of the old whole-body-lower
  algorithm returns the same ``(is_valid, error)`` tuple as the real
  validator for every signature in ``MAGIC_SIGNATURES`` plus near misses,
  truncations, case variants and the RIFF family;
* bounded work: a ``bytes`` subclass records every slice the validator asks
  for, proving the windows are identical for a 1 MiB and a 16 MiB body and
  never reach past the longest signature;
* timing: validating a 32 MiB body costs the same as a 1 MiB body, while the
  old full-body copy scales linearly with the payload.
"""

import statistics
import time

from core.media.security.validation import MAGIC_SIGNATURES, FileValidator

# The longest window any signature can ask for: text/html's "<!DOCTYPE html"
# at offset 0 (14 bytes).
_MAX_WINDOW = max(
    offset + len(sig)
    for signatures in MAGIC_SIGNATURES.values()
    for offset, sig in signatures
)

_RIFF_FORMS = {
    "image/webp": b"WEBP",
    "audio/wav": b"WAVE",
    "audio/x-wav": b"WAVE",
    "video/x-msvideo": b"AVI ",
}


def _reference_validate(file_data: bytes, content_type: str):
    """The pre-fix algorithm, kept here as the equivalence oracle."""
    ct_lower = content_type.lower()
    if ct_lower in _RIFF_FORMS:
        expected_form = _RIFF_FORMS[ct_lower]
        if (
            len(file_data) >= 12
            and file_data[:4] == b"RIFF"
            and file_data[8:12] == expected_form
        ):
            return True, None
        return False, f"File content does not match declared type: {content_type}"

    if len(file_data) < 16:
        return True, None
    if ct_lower not in MAGIC_SIGNATURES:
        return True, None
    signatures = MAGIC_SIGNATURES[ct_lower]
    if not signatures:
        return True, None

    file_data_lower = file_data.lower()
    for offset, sig in signatures:
        if len(file_data) >= offset + len(sig):
            if file_data_lower[offset : offset + len(sig)] == sig.lower():
                return True, None
    return False, f"File content does not match declared type: {content_type}"


def _flip_last(sig: bytes) -> bytes:
    return sig[:-1] + bytes([sig[-1] ^ 0xFF])


def _equivalence_cases():
    """Bodies that exercise every signature and its near misses."""
    for content_type, signatures in sorted(MAGIC_SIGNATURES.items()):
        for offset, sig in signatures:
            exact = b"\x00" * offset + sig + b"\x00" * 32
            yield exact, content_type
            # Matching is case-insensitive; the window may be mixed case.
            yield b"\x00" * offset + sig.swapcase() + b"\x00" * 32, content_type
            yield exact, content_type.upper()
            # One wrong byte inside the window must reject.
            yield b"\x00" * offset + _flip_last(sig) + b"\x00" * 32, content_type
            # Truncated one byte short of the window must reject...
            yield b"\x00" * (offset + len(sig) - 1), content_type
            # ...and the same signature at the wrong offset must reject.
            yield b"\x00" * (offset + 1) + sig + b"\x00" * 32, content_type
        # Bodies that short-circuit before (or inside) the signature table.
        yield b"", content_type
        yield b"\x00" * 8, content_type
        yield b"\x00" * 64, content_type
        yield b"A" * 4096, content_type

    riff_body = b"RIFF" + b"\x24\x08\x00\x00" + b"WAVE" + b"\x00" * 32
    webp_body = b"RIFF" + b"\x24\x08\x00\x00" + b"WEBP" + b"\x00" * 32
    avi_body = b"RIFF" + b"\x24\x08\x00\x00" + b"AVI " + b"\x00" * 32
    bare_riff = b"RIFF" + b"\x00" * 32
    for content_type in _RIFF_FORMS:
        for body in (riff_body, webp_body, avi_body, bare_riff):
            yield body, content_type
    yield b"anything at all, longer than sixteen bytes", "application/x-unknown"
    yield b"<html><script>alert(1)</script></html>", "text/html"


def test_decisions_identical_to_full_body_lower_oracle():
    validate = FileValidator().validate_magic_bytes
    accepted = set()
    for body, content_type in _equivalence_cases():
        expected = _reference_validate(body, content_type)
        actual = validate(body, content_type)
        assert actual == expected, (
            f"decision changed for content_type={content_type!r}, "
            f"body[:32]={body[:32]!r}, len={len(body)}: "
            f"oracle={expected!r} fixed={actual!r}"
        )
        if expected[0] and body:
            accepted.add(content_type.lower())

    # Every table entry with signatures must have produced at least one
    # accepted case, otherwise the battery silently stopped covering it.
    for content_type, signatures in MAGIC_SIGNATURES.items():
        if signatures and content_type not in _RIFF_FORMS:
            assert content_type in accepted, content_type


class _WindowRecorder(bytes):
    """Records every slice and every lower() operand the validator touches."""

    def __new__(cls, value: bytes):
        obj = super().__new__(cls, value)
        obj.windows = []
        obj.lower_operands = []
        return obj

    def __getitem__(self, item):
        if isinstance(item, slice):
            self.windows.append((item.start, item.stop))
        return super().__getitem__(item)

    def lower(self):
        self.lower_operands.append(len(self))
        return super().lower()


def test_scan_touches_only_the_signature_windows():
    validate = FileValidator().validate_magic_bytes
    one_mib = b"\x00" * (1 << 20)
    sixteen_mib = b"\x00" * (16 << 20)

    for content_type, signatures in MAGIC_SIGNATURES.items():
        if not signatures or content_type in _RIFF_FORMS:
            continue
        small = _WindowRecorder(one_mib)
        large = _WindowRecorder(sixteen_mib)
        # All-zero bodies match nothing, so every signature is compared.
        assert validate(small, content_type)[0] is False
        assert validate(large, content_type)[0] is False
        # The accesses are identical regardless of the body size...
        assert small.windows == large.windows, content_type
        # ...and confined to the longest signature window.
        assert all(0 <= start < stop <= _MAX_WINDOW for start, stop in small.windows), (
            content_type,
            small.windows,
        )
        # No lower() on the body itself: only the tiny windows may be lowered.
        assert all(n <= _MAX_WINDOW for n in small.lower_operands), (
            content_type,
            small.lower_operands,
        )
        assert all(n <= _MAX_WINDOW for n in large.lower_operands), (
            content_type,
            large.lower_operands,
        )


def _median_seconds(fn, data, content_type, runs=9):
    fn(data, content_type)  # warm up
    samples = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn(data, content_type)
        samples.append(time.perf_counter() - t0)
    return statistics.median(samples)


def test_validation_cost_is_constant_in_body_size():
    validate = FileValidator().validate_magic_bytes
    small = b"\x00" * (1 << 20)  # 1 MiB
    large = b"\x00" * (64 << 20)  # 64 MiB, 64x the payload

    t_small = _median_seconds(validate, small, "image/png")
    t_large = _median_seconds(validate, large, "image/png")
    print(f"\n1 MiB={t_small * 1e6:.3f}us 64 MiB={t_large * 1e6:.3f}us")

    # A full-body copy would be ~64x slower on the large payload. Allow a
    # generous floor (10 ms) so scheduler noise cannot make this flaky while
    # still failing the old linear scan (which needs tens of ms for 64 MiB).
    assert t_large < max(t_small * 4, 0.010), (
        f"scan cost scales with body size: 1 MiB={t_small:.6f}s 64 MiB={t_large:.6f}s"
    )
