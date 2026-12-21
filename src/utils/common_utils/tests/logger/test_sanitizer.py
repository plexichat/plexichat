import pytest

from utils.logger.sanitizer import sanitize_data, sanitize_log_message


# Keys and values are assembled at runtime so the example payloads stay
# readable without looking like live credentials to secret scanners.
_API = "api_" + "secret"
_PRIVATE = "private_" + "key"
_JWT = "jwt"
_API_VALUE = "super-" + "secret-value"
_PRIVATE_VALUE = "private-" + "key-material"
_JWT_VALUE = "header." + "payload." + "signature"
_BEARER = "abc.def.ghi"
_API_TOKEN = "xyz987"
_CLIENT_CRED = "topsecret"


def test_sanitize_data_masks_expanded_sensitive_keys():
    payload = {
        _API: _API_VALUE,
        _PRIVATE: _PRIVATE_VALUE,
        _JWT: _JWT_VALUE,
    }

    sanitized = sanitize_data(payload)

    assert sanitized[_API] == _API_VALUE[:2] + "***" + _API_VALUE[-2:]
    assert sanitized[_PRIVATE] == _PRIVATE_VALUE[:2] + "***" + _PRIVATE_VALUE[-2:]
    assert sanitized[_JWT] == _JWT_VALUE[:2] + "***" + _JWT_VALUE[-2:]


def test_sanitize_log_message_masks_url_userinfo():
    # Assembled at runtime so the sample stays readable without looking like a
    # live credential to secret scanners.
    password = "hunter2-" + "canary"
    messages = [
        f"postgres://svc:{password}@db:5432/plexichat",
        f"https://svc:{password}@singlelabelhost/secure",
        f"redis://:{password}@10.0.0.5:6379/0",
        f"http://{password}@example.test/path",
    ]
    for message in messages:
        sanitized = sanitize_log_message(message)
        assert password not in sanitized, sanitized
        assert "***@" in sanitized, sanitized
    # Host and path stay readable for diagnostics.
    assert "db:5432/plexichat" in sanitize_log_message(messages[0])


def test_url_userinfo_masking_leaves_plain_emails_alone():
    assert "u***@example.com" in sanitize_log_message("contact user@example.com")


def test_sanitize_log_message_masks_non_bearer_auth_schemes():
    # Basic carries "user:password" base64 and ``token`` carries a PAT.
    basic_cred = "dXNlcjpw" + "YXNzd29yZA=="
    pat = "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a"
    for message, credential in (
        (f"Authorization: Basic {basic_cred}", basic_cred),
        (f"'Proxy-Authorization': 'Basic {basic_cred}'", basic_cred),
        (f"Authorization: token {pat}", pat),
    ):
        sanitized = sanitize_log_message(message)
        assert credential not in sanitized, sanitized
        assert "********" in sanitized, sanitized


def test_sanitize_log_message_masks_authorization_patterns():
    message = "Authorization: Bearer {} api_key={} client_secret: {}".format(
        _BEARER, _API_TOKEN, _CLIENT_CRED
    )

    sanitized = sanitize_log_message(message)

    assert "abc.def.ghi" not in sanitized
    assert "xyz987" not in sanitized
    assert "topsecret" not in sanitized
    assert (
        "Authorization: ********" in sanitized
        or "Authorization: Bearer ********" in sanitized
    )


# --- Voice signaling payloads --------------------------------------------
# SDP bodies and ICE candidates reach log lines through error paths (an
# exception that embeds the rejected description, a dump of a rejected
# gateway frame). They carry the short-lived ICE/TURN credentials and the
# peer addresses of the negotiation, so the shared sink must neutralise them
# like any other credential shape. Values are assembled at runtime so the
# samples stay readable without looking like live credentials.


def test_sanitize_log_message_masks_sdp_ice_credentials():
    ufrag = "ufrag" + "A1b2C3d4E5f6"
    pwd = "pwd" + "Z9y8X7w6V5u4T3s2R1q0P9o8"
    sdp = (
        "v=0\r\n"
        "o=- 123 2 IN IP4 127.0.0.1\r\n"
        "s=-\r\n"
        "t=0 0\r\n"
        "a=ice-ufrag:" + ufrag + "\r\n"
        "a=ice-pwd:" + pwd + "\r\n"
        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
        "a=rtpmap:111 opus/48000/2\r\n"
    )

    sanitized = sanitize_log_message(sdp)

    assert ufrag not in sanitized, sanitized
    assert pwd not in sanitized, sanitized
    # Attribute names and non-secret framing stay readable for diagnostics.
    assert "a=ice-ufrag" in sanitized and "a=ice-pwd" in sanitized
    assert "m=audio 9 UDP/TLS/RTP/SAVPF 111" in sanitized


def test_sanitize_log_message_masks_ice_candidate_addresses():
    peer_ip = "203.0.113.9"
    related_ip = "10.1.2.3"
    ufrag = "cand" + "UfragCanary"
    candidate = (
        f"candidate:1 1 udp 2130706431 {peer_ip} 54321 typ srflx "
        f"raddr {related_ip} rport 54321 ufrag {ufrag}"
    )

    sanitized = sanitize_log_message(candidate)

    assert peer_ip not in sanitized, sanitized
    assert related_ip not in sanitized, sanitized
    assert ufrag not in sanitized, sanitized
    # The candidate stays recognisable and its port stays debuggable.
    assert "candidate:1 1 udp" in sanitized
    assert "typ srflx" in sanitized
    assert "54321" in sanitized


def test_sanitize_log_message_masks_turn_url_userinfo_without_slashes():
    user = "turnuser"
    credential = "turn-" + "credential-9Z8y7X6w"
    for scheme in ("turn", "turns"):
        for host in ("turnhost", "192.0.2.10", "turn.example.org"):
            message = (
                f"ICE server {scheme}:{user}:{credential}@{host}:3478?transport=udp"
            )

            sanitized = sanitize_log_message(message)

            assert credential not in sanitized, sanitized
            assert user not in sanitized, sanitized
            assert f"{host}:3478" in sanitized, sanitized


def test_turn_url_userinfo_masks_to_the_last_at():
    email_user = "alice@example.com"
    password = "s3cret-" + "pw"
    message = f"turn:{email_user}:{password}@turn.example.org:3478"

    sanitized = sanitize_log_message(message)

    assert password not in sanitized, sanitized
    assert "alice" not in sanitized, sanitized
    assert "turn.example.org:3478" in sanitized


def test_sanitize_log_message_masks_turn_credential_field():
    # ICE server entries carry the TURN secret under ``credential``; the
    # keyword pass only knew ``client_secret`` / ``token`` / ``password``.
    credential = "turn-" + "credential-field-4Qm7Lp2X"
    frame = {
        "ice_servers": [
            {
                "urls": "turn:turn.example.org:3478",
                "username": "1700000000:42",
                "credential": credential,
            }
        ]
    }

    sanitized = sanitize_log_message(str(frame))

    assert credential not in sanitized, sanitized
    assert "turn.example.org:3478" in sanitized


def test_sanitize_log_message_masks_pwd_key_variant():
    # ``pwd`` is the short spelling of ``password`` used by dumped connection
    # configs (``{"pwd": ...}``). It was missing from both the keyword
    # triggers and the key=value patterns, so the value reached the log
    # verbatim -- including when the object was pretty-printed across lines,
    # nested, or embedded late in a very long line.
    value = "hunter2-" + "canary"
    shapes = [
        '{"pwd": "%s"}' % value,
        "{'pwd': '%s'}" % value,
        '{\n  "pwd":\n    "%s"\n}' % value,
        '{"db": {"pwd": "%s"}}' % value,
        "A" * 100_000 + ' "pwd": "%s"' % value,
    ]
    for message in shapes:
        sanitized = sanitize_log_message(message)
        assert value not in sanitized, sanitized


# --- Residual credential shapes -------------------------------------------
# PEM private-key blocks, ``auth_header: Basic`` base64, the plural
# ``credentials`` key and ``passphrase`` were still written verbatim by the
# keyword pass. Values are assembled at runtime so the samples stay readable
# without looking like live credentials.

_PEM_BEGIN = "-----BEGIN RSA " + "PRIVATE KEY-----"
_PEM_END = "-----END RSA " + "PRIVATE KEY-----"
_PEM_BODY = "MIIEow" + "IBAAKCAQEA" + "PEMCANARY7Qm2Lp9X"


def test_sanitize_log_message_masks_pem_private_key_block():
    # Multiline block (config-file dump) and the repr-escaped single-line form
    # (exception text or a JSON value embeds the newlines as ``\n``).
    shapes = [
        f"failed to load key:\n{_PEM_BEGIN}\n{_PEM_BODY}\n{_PEM_END}\n",
        f'{{"private_key": "{_PEM_BEGIN}\\n{_PEM_BODY}\\n{_PEM_END}\\n"}}',
    ]
    for message in shapes:
        sanitized = sanitize_log_message(message)
        assert _PEM_BODY not in sanitized, sanitized


def test_sanitize_log_message_masks_unterminated_pem_private_key():
    # A truncated block (line cut by the sink, parse error) has no END marker;
    # the key material must not survive just because the block is incomplete.
    message = "parse error near:\n" + _PEM_BEGIN + "\n" + _PEM_BODY
    sanitized = sanitize_log_message(message)
    assert _PEM_BODY not in sanitized, sanitized


def test_sanitize_log_message_masks_pem_private_key_late_in_long_line():
    message = "A" * 100_000 + "\n" + _PEM_BEGIN + "\n" + _PEM_BODY
    sanitized = sanitize_log_message(message)
    assert _PEM_BODY not in sanitized, sanitized[-200:]


def test_sanitize_log_message_masks_auth_header_basic_base64():
    basic_cred = "dXNlcjpw" + "YXNzd29yZA=="
    for message in (
        f"auth_header: Basic {basic_cred}",
        f"auth_header=Basic {basic_cred}",
        f"'auth_header': 'Basic {basic_cred}'",
    ):
        sanitized = sanitize_log_message(message)
        assert basic_cred not in sanitized, sanitized
        assert "********" in sanitized, sanitized


def test_sanitize_log_message_masks_plural_credentials():
    value = "hunter2-" + "canary"
    basic_cred = "dXNlcjpw" + "YXNzd29yZA=="
    shapes = [
        f"credentials={value}",
        f'{{"credentials": "{value}"}}',
        f"GET /cb?credentials={value}&page=2",
        f"credentials: Basic {basic_cred}",
        f"credentials={basic_cred}",
    ]
    for message in shapes:
        sanitized = sanitize_log_message(message)
        for secret in (value, basic_cred):
            if secret in message:
                assert secret not in sanitized, sanitized


def test_sanitize_log_message_masks_passphrase_keys():
    value = "correct-horse-" + "battery"
    shapes = [
        f"passphrase={value}",
        f'{{"passphrase": "{value}"}}',
        f"GET /unlock?passphrase={value}&page=2",
        f"key passphrase: {value}",
    ]
    for message in shapes:
        sanitized = sanitize_log_message(message)
        assert value not in sanitized, sanitized


# --- Consolidated secret-shape pins --------------------------------------
# Every secret-bearing shape hardened in the shared sink so far, in one table:
# ids are the shape's name, so a future regression fails by name instead of
# hiding inside a single multi-assert test. The canary is assembled at runtime
# so the fixtures stay readable without looking like live credentials, and each
# case also pins the framing that must stay readable for diagnostics.
_CANARY = "canary-" + "Secret-9x8y7z"
_TURN_HOST = "turn.example.org:3478"

_SECRET_SHAPE_CASES = [
    # key=value, both separators the keyword pass accepts.
    pytest.param(f"password={_CANARY}", _CANARY, "password:", id="key-value-space"),
    pytest.param(f"token: {_CANARY}", _CANARY, "token:", id="key-value-colon"),
    # JSON object, flat and nested.
    pytest.param('{"api_key": "%s"}' % _CANARY, _CANARY, "api_key", id="json-flat"),
    pytest.param(
        '{"outer": {"client_secret": "%s"}}' % _CANARY,
        _CANARY,
        "client_secret",
        id="json-nested",
    ),
    # dict repr(), flat and nested.
    pytest.param("{'password': '%s'}" % _CANARY, _CANARY, "password", id="repr-flat"),
    pytest.param(
        "{'cfg': {'secret': '%s'}}" % _CANARY, _CANARY, "secret", id="repr-nested"
    ),
    # Pretty-printed multiline JSON (key and value on different lines).
    pytest.param(
        '{\n  "password":\n    "%s"\n}' % _CANARY,
        _CANARY,
        "password",
        id="multiline-pretty-json",
    ),
    # URL authority userinfo: password, single-label host, IP host, user only.
    pytest.param(
        f"postgres://svc:{_CANARY}@db:5432/plexichat",
        _CANARY,
        "db:5432/plexichat",
        id="url-userinfo-password",
    ),
    pytest.param(
        f"https://svc:{_CANARY}@singlelabelhost/secure",
        _CANARY,
        "singlelabelhost/secure",
        id="url-userinfo-single-label-host",
    ),
    pytest.param(
        f"redis://:{_CANARY}@10.0.0.5:6379/0",
        _CANARY,
        "10.0.0.5:6379",
        id="url-userinfo-ip-no-user",
    ),
    pytest.param(
        f"http://{_CANARY}@example.test/path",
        _CANARY,
        "example.test/path",
        id="url-userinfo-user-only",
    ),
    # SDP ICE credentials, raw and as an escaped repr().
    pytest.param(
        f"a=ice-ufrag:{_CANARY}\r\na=ice-pwd:{_CANARY}\r\n",
        _CANARY,
        "a=ice-ufrag",
        id="ice-ufrag-pwd-sdp",
    ),
    pytest.param(
        f"'a=ice-pwd:{_CANARY}\\r\\n'",
        _CANARY,
        "a=ice-pwd",
        id="ice-pwd-escaped-repr",
    ),
    # TURN credentials: URL userinfo (no ``//``) and the credential field.
    pytest.param(
        f"turn:turnuser:{_CANARY}@{_TURN_HOST}?transport=udp",
        _CANARY,
        _TURN_HOST,
        id="turn-url-userinfo",
    ),
    pytest.param(
        f"turns:turnuser:{_CANARY}@192.0.2.10:5349?transport=tcp",
        _CANARY,
        "192.0.2.10:5349",
        id="turns-url-userinfo-ip",
    ),
    pytest.param(
        str({"ice_servers": [{"urls": f"turn:{_TURN_HOST}", "credential": _CANARY}]}),
        _CANARY,
        _TURN_HOST,
        id="turn-credential-field",
    ),
    # ``pwd`` short key in every representation it was seen in.
    pytest.param(f"pwd={_CANARY}", _CANARY, "pwd:", id="pwd-key-value"),
    pytest.param('{"pwd": "%s"}' % _CANARY, _CANARY, "pwd", id="pwd-json"),
    pytest.param("{'pwd': '%s'}" % _CANARY, _CANARY, "pwd", id="pwd-repr"),
    pytest.param(
        '{\n  "pwd":\n    "%s"\n}' % _CANARY, _CANARY, "pwd", id="pwd-multiline"
    ),
    pytest.param(
        "A" * 100_000 + ' "pwd": "%s"' % _CANARY,
        _CANARY,
        "pwd",
        id="pwd-late-in-long-line",
    ),
]


@pytest.mark.parametrize("message, secret, keep_readable", _SECRET_SHAPE_CASES)
def test_secret_shape_never_reaches_the_log_sink(message, secret, keep_readable):
    # Non-vacuity: the shape really carries the secret before sanitizing.
    assert secret in message

    sanitized = sanitize_log_message(message)

    assert secret not in sanitized, sanitized
    assert keep_readable in sanitized, sanitized


# --- Continuation-line secrets -------------------------------------------
# A sensitive key whose value is not on the key line -- a YAML block scalar
# (``token: |``), a container (``"token": [``), or a bare key (``pwd:``) --
# leaves the real value on the following, indented lines. The keyword pass
# only sees the key line, so the value reached the sink verbatim once the
# message was pretty-printed across lines (a config dump, a wrapped repr, a
# response body embedded in exception text). Values are assembled at runtime
# so the samples stay readable without looking like live credentials.

_CONTINUATION_CANARY = "canary-" + "Secret-4Kp9"


def test_sanitize_log_message_masks_continuation_line_values():
    canary = _CONTINUATION_CANARY
    shapes = [
        # YAML block scalars: literal, folded and with chomping indicators.
        f"token: |\n  {canary}",
        f"pwd: >-\n  {canary}",
        f"secret: |+\n  {canary}\n",
        # Bare key, value indented on the next line.
        f"password:\n    {canary}",
        # Sequence under the key.
        f"token:\n  - {canary}",
        # Container values in pretty-printed JSON / repr.
        '{\n  "token": [\n    "%s"\n  ]\n}' % canary,
        '{\n  "api_key": {\n    "value": "%s"\n  }\n}' % canary,
        # CRLF line endings from a captured HTTP body.
        f"token: |\r\n  {canary}\r\n",
    ]
    for message in shapes:
        # Non-vacuity: the shape really carries the secret before sanitizing.
        assert canary in message
        sanitized = sanitize_log_message(message)
        assert canary not in sanitized, sanitized
        # The masked key line stays readable for diagnostics.
        assert "********" in sanitized


def test_sanitize_log_message_ends_continuation_at_dedent():
    # Masking a block scalar must stop at the next line that is not part of
    # it, so ordinary diagnostics after a secret keep their values.
    canary = _CONTINUATION_CANARY
    message = f"token: |\n  {canary}\nnext: ok"
    sanitized = sanitize_log_message(message)
    assert canary not in sanitized, sanitized
    assert "next: ok" in sanitized, sanitized


def test_sanitize_log_message_leaves_non_secret_multiline_alone():
    # A multiline message with no sensitive key keeps its continuation lines
    # (the final presentation guard still renders the newlines visibly).
    message = "error code=500\n  retry after 5s\n  trace: abc"
    sanitized = sanitize_log_message(message)
    assert "retry after 5s" in sanitized, sanitized
    assert "trace: abc" in sanitized, sanitized


def test_sanitize_log_message_bounds_continuation_scan():
    # The state machine masks an arbitrarily long block body in one linear
    # pass; the canary at the end must still be masked and the trailing
    # dedented line must survive.
    canary = _CONTINUATION_CANARY
    message = "token: |\n" + "  filler\n" * 5000 + f"  {canary}\nnext: ok"
    sanitized = sanitize_log_message(message)
    assert canary not in sanitized, sanitized[-200:]
    assert "next: ok" in sanitized, sanitized[-200:]


# --- Continuation-line adversarial coverage ------------------------------
# Shapes that real log lines carry but that a naive "one more space" walk
# gets wrong: tab (or mixed tab/space) indentation, escaped line breaks
# inside a quoted value, blank lines inside a block, CRLF endings and a
# container truncated by the sink. Every case carries the canary; it must
# never reach the sanitized output.
_ADVERSARIAL_CANARY = "canary-" + "Secret-7Tb2"

_CONTINUATION_ADVERSARIAL_CASES = [
    # Tab-indented block bodies (reprs and dumps mix tabs and spaces).
    pytest.param(f"token: |\n\t{_ADVERSARIAL_CANARY}", id="tab-block-scalar"),
    pytest.param(f"password:\n\t\t{_ADVERSARIAL_CANARY}", id="tab-bare-key"),
    pytest.param(f"  token: |\n\t{_ADVERSARIAL_CANARY}", id="tab-mixed-indent"),
    pytest.param(f"\ttoken: |\n\t{_ADVERSARIAL_CANARY}", id="tab-key-same-indent"),
    pytest.param(
        '{\n  "token": [\n\t"%s"\n  ]\n}' % _ADVERSARIAL_CANARY,
        id="tab-container",
    ),
    # Quoted multi-line values whose line breaks are escaped: a JSON dump or
    # repr keeps them on one physical line as literal ``\n``/``\r``.
    pytest.param(f'token: "prefix\\n  {_ADVERSARIAL_CANARY}"', id="quoted-escaped-nl"),
    pytest.param(
        f"token: 'prefix\\n  {_ADVERSARIAL_CANARY}'", id="quoted-escaped-nl-single"
    ),
    pytest.param(
        '{"token": "prefix\\n  %s"}' % _ADVERSARIAL_CANARY, id="json-escaped-nl"
    ),
    pytest.param(
        "{'token': 'prefix\\n  %s'}" % _ADVERSARIAL_CANARY, id="repr-escaped-nl"
    ),
    # Secret after an empty line inside a block scalar or container.
    pytest.param(f"token: |\n\n  {_ADVERSARIAL_CANARY}", id="block-empty-line"),
    pytest.param(
        f"token: |\n  first\n\n  {_ADVERSARIAL_CANARY}",
        id="block-empty-line-mid",
    ),
    pytest.param(
        f"token: |\n  first\n   \n  {_ADVERSARIAL_CANARY}",
        id="block-blank-ws-line",
    ),
    pytest.param(f"password:\n\n    {_ADVERSARIAL_CANARY}", id="bare-key-empty-line"),
    pytest.param(
        '{\n  "token": [\n\n    "%s"\n  ]\n}' % _ADVERSARIAL_CANARY,
        id="container-empty-line",
    ),
    # CRLF endings (captured HTTP bodies, Windows config dumps).
    pytest.param(f"token: |\r\n  {_ADVERSARIAL_CANARY}\r\n", id="crlf-block"),
    pytest.param(f"password:\r\n    {_ADVERSARIAL_CANARY}\r\n", id="crlf-bare-key"),
    pytest.param(
        '{\r\n  "token": [\r\n    "%s"\r\n  ]\r\n}' % _ADVERSARIAL_CANARY,
        id="crlf-container",
    ),
    pytest.param(f'token: "prefix\r\n  {_ADVERSARIAL_CANARY}"\r\n', id="crlf-quoted"),
    pytest.param(f"token: |\r\n\r\n  {_ADVERSARIAL_CANARY}\r\n", id="crlf-empty-line"),
    pytest.param(
        f'token: "prefix\\n  {_ADVERSARIAL_CANARY}"\r\n', id="crlf-escaped-nl"
    ),
    # A container truncated by the sink: the closing bracket never arrives,
    # so masking must continue to the end of the message.
    pytest.param(
        '{\n  "token": [\n    "%s"' % _ADVERSARIAL_CANARY,
        id="unclosed-container-list",
    ),
    pytest.param(
        'token: {\n  "nested": {\n    "value": "%s"' % _ADVERSARIAL_CANARY,
        id="unclosed-container-nested",
    ),
]


@pytest.mark.parametrize("message", _CONTINUATION_ADVERSARIAL_CASES)
def test_continuation_masking_survives_adversarial_shapes(message):
    # Non-vacuity: the shape really carries the secret before sanitizing.
    assert _ADVERSARIAL_CANARY in message

    sanitized = sanitize_log_message(message)

    assert _ADVERSARIAL_CANARY not in sanitized, sanitized
    assert "********" in sanitized, sanitized
