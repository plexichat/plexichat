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
