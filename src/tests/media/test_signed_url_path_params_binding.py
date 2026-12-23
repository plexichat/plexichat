"""The signed path must cover matrix path parameters (``;...``).

``urlparse`` splits a trailing ``;params`` off the final path segment into
``ParseResult.params``. That component is still part of the request path the
server routes on, but ``_build_signature_data`` used to drop it, so a URL
signed for ``/api/v1/media/attachments/a.png`` also verified for
``/api/v1/media/attachments/a.png;anything``: the signature did not cover the
exact path.

Pinned here:

* appending or changing ``;params`` invalidates an otherwise valid signature;
* the exact signed URL still verifies;
* a URL legitimately signed *with* params only verifies for those exact bytes;
* the expiry and viewer bindings are unchanged by the tamper attempt.
"""

import pytest

from src.core.media.exceptions import (
    SignatureExpiredError,
    SignatureInvalidError,
)
from src.core.media.security.signing import UrlSigner

SIGNING_KEY = "path-params-binding-test-key-not-insecure-default"
PATH = "/api/v1/media/attachments/a.png"
FILE_ID = 42
VIEWER_ID = 7


def _replace_path(url: str, new_path: str) -> str:
    """Swap the path of a signed URL, keeping its query (signature) intact."""
    _old_path, _, query = url.partition("?")
    return f"{new_path}?{query}"


def test_appended_matrix_param_is_rejected():
    signer = UrlSigner(SIGNING_KEY)
    signed = signer.sign_url(PATH, FILE_ID, user_id=VIEWER_ID, expires_in=600)

    # Control: the URL as minted verifies for its viewer.
    assert signer.verify_url(signed.url, current_user_id=VIEWER_ID) == (
        True,
        FILE_ID,
    )

    tampered = _replace_path(signed.url, PATH + ";evil")
    assert tampered != signed.url
    with pytest.raises(SignatureInvalidError):
        signer.verify_url(tampered, current_user_id=VIEWER_ID)


def test_signed_matrix_param_is_exact():
    signer = UrlSigner(SIGNING_KEY)
    signed_path = PATH + ";v=1"
    signed = signer.sign_url(signed_path, FILE_ID, user_id=VIEWER_ID, expires_in=600)

    assert signer.verify_url(signed.url, current_user_id=VIEWER_ID) == (
        True,
        FILE_ID,
    )

    # A different param value is a different path: the HMAC must not cover
    # only the portion before the semicolon.
    with pytest.raises(SignatureInvalidError):
        signer.verify_url(
            _replace_path(signed.url, PATH + ";v=2"), current_user_id=VIEWER_ID
        )


def test_tampered_params_do_not_bypass_viewer_or_expiry_binding():
    signer = UrlSigner(SIGNING_KEY)
    signed = signer.sign_url(PATH, FILE_ID, user_id=VIEWER_ID, expires_in=600)

    with pytest.raises(SignatureInvalidError):
        signer.verify_url(
            _replace_path(signed.url, PATH + ";evil"),
            current_user_id=VIEWER_ID + 1,
        )

    expired = signer.sign_url(PATH, FILE_ID, user_id=VIEWER_ID, expires_in=-1)
    with pytest.raises(SignatureExpiredError):
        signer.verify_url(
            _replace_path(expired.url, PATH + ";evil"),
            current_user_id=VIEWER_ID,
        )
