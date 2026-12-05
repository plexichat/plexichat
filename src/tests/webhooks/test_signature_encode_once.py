"""Inbound webhook verification encodes the signature header exactly once.

``verify_payload`` decodes the header with URL-safe base64 first and, on
failure, retries with standard base64. Both attempts need the same ASCII
bytes of the header; the verifier now derives them once and reuses the value
instead of calling ``signature_header.encode("ascii")`` a second time.

Self-contained: a too-short decoded signature is rejected right after the
decode block, so no DB/cache/crypto fixture is needed to observe the encode
calls made on the header.
"""

import base64

from src.core.webhooks.manager.signature import SignatureMixin

_TS = "1700000000000"


class _CountingStr(str):
    """A header string that records every ``encode`` call made on it."""

    def __new__(cls, value):
        obj = super().__new__(cls, value)
        obj.encode_calls = []
        return obj

    def encode(self, *args, **kwargs):
        self.encode_calls.append((args, kwargs))
        return str.encode(self, *args, **kwargs)


def test_signature_header_encoded_once_across_both_base64_attempts(monkeypatch):
    # Standard-alphabet header; force the URL-safe attempt to fail so the
    # standard-base64 fallback runs and reuses the same encoded bytes.
    header = _CountingStr(base64.b64encode(b"short").decode("ascii"))

    def _force_fallback(*_args, **_kwargs):
        raise ValueError("forced urlsafe failure")

    monkeypatch.setattr(base64, "urlsafe_b64decode", _force_fallback)

    result = SignatureMixin.verify_payload(
        object(), 1, {"event": "x"}, header, _TS, now_ms=int(_TS)
    )
    # Decoded signature is too short -> rejected after the decode block.
    assert result is False
    # Exactly one encode, shared by the URL-safe attempt and its fallback.
    assert header.encode_calls == [(("ascii",), {})]
