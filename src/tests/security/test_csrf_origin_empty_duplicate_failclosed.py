"""Fail-closed pin: ambiguous/empty Origin/Referer must not pass the CSRF gate.

``AuthenticationMiddleware._origin_allowed`` read Origin/Referer with a
single ``headers.get`` call. That collapses two anomalous shapes to the
benign ones:

- duplicated headers: ``get`` returns only the FIRST value, so a request
  carrying ``Origin: <allowlisted>`` followed by ``Origin: <evil>`` was
  judged on the first value alone -- while this same middleware already
  fails closed on duplicated ``Sec-Fetch-Site`` and ``Authorization``;
- present-but-empty headers: ``Origin:`` (empty) is falsy, so it was
  treated as "no Origin" and took the non-browser absent-header allow.

Neither shape is ever produced by a real browser on a mutating request.
Genuinely absent headers keep the documented non-browser behaviour
(marker-header-only gate), pinned by the positive controls below.
"""

from __future__ import annotations

import pytest
from starlette.datastructures import Headers

from src.api.middleware import policy_cache
from src.api.middleware.authentication import AuthenticationMiddleware

pytestmark = [pytest.mark.security, pytest.mark.unit]

_ALLOWED = "https://app.example"


@pytest.fixture(autouse=True)
def _clear_cached_cors_allowlist():
    policy_cache.clear_static_policy_cache()


class _Req:
    def __init__(self, headers):
        self.headers = headers


def _allowed(headers) -> bool:
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            "utils.config.get",
            lambda *a, **k: {"cors_origins": [_ALLOWED]},
        )
        return AuthenticationMiddleware._origin_allowed(_Req(headers))


def _raw(pairs) -> Headers:
    return Headers(raw=[(k.encode(), v.encode()) for k, v in pairs])


def test_duplicate_origin_fails_closed_even_if_first_is_allowed() -> None:
    headers = _raw([("origin", _ALLOWED), ("origin", "https://evil.example")])
    assert _allowed(headers) is False


def test_duplicate_referer_fails_closed_even_if_first_is_allowed() -> None:
    headers = _raw(
        [("referer", _ALLOWED + "/x"), ("referer", "https://evil.example/x")]
    )
    assert _allowed(headers) is False


def test_empty_origin_header_fails_closed() -> None:
    assert _allowed(_raw([("origin", "")])) is False


def test_empty_referer_header_fails_closed() -> None:
    assert _allowed(_raw([("referer", "")])) is False


def test_empty_origin_with_allowed_referer_fails_closed() -> None:
    headers = _raw([("origin", ""), ("referer", _ALLOWED + "/x")])
    assert _allowed(headers) is False


def test_empty_origin_dict_double_fails_closed() -> None:
    assert _allowed({"Origin": ""}) is False


def test_absent_both_headers_still_allowed() -> None:
    # Positive control: the documented non-browser contract is unchanged.
    assert _allowed(_raw([("x-plexichat-request", "1")])) is True


def test_single_allowed_origin_still_allowed() -> None:
    assert _allowed(_raw([("origin", _ALLOWED)])) is True
