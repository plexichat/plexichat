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
