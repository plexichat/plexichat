"""``verify_pkce`` must fail closed (return False), never raise, on malformed
verifier / stored-challenge / config values.

``verify_pkce`` is the exported PKCE verification boundary for the login
OAuth flow (``src.core.auth.oauth.verify_pkce``): the callback passes the
client-supplied ``code_verifier`` and the challenge read back from the
state row. Unlike the applications-side ``verify_pkce_challenge`` -- whose
malformed inputs fail closed rather than raising (see
test_oauth_attack_regressions) -- the auth-side verifier validated
nothing about type or charset:

- a non-string verifier (int/bool/float/bytes/list-of-43) crashed
  ``len()`` or ``.encode("ascii")`` with ``TypeError``/``AttributeError``;
- a non-ASCII verifier raised ``UnicodeEncodeError`` in the S256 hash;
- a non-string or non-ASCII stored challenge crashed
  ``secrets.compare_digest`` with ``TypeError``;
- a malformed configured length bound (``None``/str/bool, or a non-dict
  config) raised ``TypeError``/``AttributeError`` on the comparison
  instead of resolving to the RFC defaults;
- a verifier outside the RFC 7636 unreserved alphabet (e.g. ``"!" * 43``)
  was accepted whenever its S256 derivation matched the stored
  challenge, even though the route/state gates refuse to mint such a
  binding.

The route pre-checks the verifier charset, but direct/internal callers
(the documented ``verify_pkce`` usage in the OAuth README) bypass it.
Verification must accept only a ``str`` verifier in the unreserved
alphabet within the configured length bounds and a ``str`` stored
challenge in the 43-128 unreserved grammar, refusing everything else
with ``False``.
"""

import base64
import hashlib

import pytest

from src.core.auth.oauth.pkce import generate_pkce_pair, verify_pkce

pytestmark = pytest.mark.auth


def _s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


@pytest.fixture()
def pair():
    return generate_pkce_pair()


_MALFORMED_VERIFIERS = [
    12345,
    True,
    1.5,
    b"v" * 43,
    ["v"] * 43,
    {"verifier": "v" * 43},
    None,
    "",
    "v" * 42,
    "v" * 129,
    "é" * 43,
    " v" + "v" * 42,
    "v" * 43 + "\n",
    "v" * 21 + " " + "v" * 21,
]

_MALFORMED_CHALLENGES = [
    12345,
    True,
    b"c" * 43,
    ["c" * 43],
    {"challenge": "c" * 43},
    None,
    "",
    "short",
    "c" * 42,
    "c" * 129,
    "é" * 43,
    "c" * 42 + "!",
    "c" * 43 + "\n",
]

_MALFORMED_CONFIGS = [
    {"min_verifier_length": None},
    {"min_verifier_length": "43"},
    {"min_verifier_length": True},
    {"min_verifier_length": ["43"]},
    {"max_verifier_length": None},
    {"max_verifier_length": "128"},
    {"max_verifier_length": False},
    "pkce",
    ["min_verifier_length"],
    43,
]


class TestMalformedVerifierFailsClosed:
    @pytest.mark.parametrize("bad_verifier", _MALFORMED_VERIFIERS)
    def test_malformed_verifier_denied_without_raising(self, pair, bad_verifier):
        assert verify_pkce(bad_verifier, pair.code_challenge) is False

    def test_bad_charset_verifier_matching_its_s256_is_denied(self, pair):
        """A ``!`` verifier previously verified True against its own S256."""
        bang = "!" * 43
        assert verify_pkce(bang, _s256(bang)) is False


class TestMalformedStoredChallengeFailsClosed:
    @pytest.mark.parametrize("bad_challenge", _MALFORMED_CHALLENGES)
    def test_malformed_stored_challenge_denied_without_raising(
        self, pair, bad_challenge
    ):
        assert verify_pkce(pair.code_verifier, bad_challenge) is False


class TestMalformedConfigFailsClosed:
    @pytest.mark.parametrize("bad_config", _MALFORMED_CONFIGS)
    def test_malformed_config_falls_back_to_rfc_bounds_without_raising(
        self, pair, bad_config
    ):
        # Malformed bounds resolve to the RFC defaults (mirroring
        # ``_bounded_token_bytes``): a valid pair still verifies and a
        # short/wrong verifier is still denied -- never an exception.
        assert (
            verify_pkce(pair.code_verifier, pair.code_challenge, config=bad_config)
            is True
        )
        assert verify_pkce("short", pair.code_challenge, config=bad_config) is False
        assert verify_pkce("x" * 43, pair.code_challenge, config=bad_config) is False


def test_valid_pkce_pair_still_verifies(pair):
    """Control: a well-formed verifier/challenge pair still verifies."""
    assert verify_pkce(pair.code_verifier, pair.code_challenge) is True
    assert verify_pkce(pair.code_verifier, pair.code_challenge, config={}) is True
    assert verify_pkce("x" * 43, pair.code_challenge) is False
    assert verify_pkce("", "") is False
    assert verify_pkce("short", "challenge") is False
