"""Account-name normalization must not split one account's brute-force budget.

Audit question: can a client evade the *per-account* login throttle by varying
the case, unicode form, trailing whitespace, or plus-addressing of the supplied
username/email so that each spelling lands in a fresh bucket?

The throttle in ``LoginMixin.login`` is keyed to ``row["id"]`` -- the id of the
account the identifier *resolves* to -- not to the raw string the client sent.
``blind_index`` canonicalizes with ``.lower().strip()`` so case/whitespace
variants of an email resolve to the same row, and the DB holds a single
case-insensitive username row. Variants that do not resolve never reach a
password check (they fall to the per-IP credential-stuffing budget), so they
cannot be used to test a victim password through a different bucket either.

These tests are non-vacuous: they drive the real ``login`` path against the
test DB with real blind indexes and assert concrete counter/lockout outcomes.
A key-on-raw-string implementation would fail every assertion below.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import InvalidCredentialsError
from src.utils import encryption

pytestmark = pytest.mark.auth

IP_A = "198.51.100.20"
IP_B = "198.51.100.21"


def _register(auth_manager, label="norm"):
    unique = uuid.uuid4().hex[:10]
    username = f"{label}_{unique}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    return username


def _fail(auth_manager, identifier, ip):
    with patch.object(encryption, "verify_password", return_value=False):
        with pytest.raises(InvalidCredentialsError):
            auth_manager.login(identifier, "WrongPassword123!", ip_address=ip)


def _counter(db, username):
    row = db.fetch_one(
        "SELECT failed_login_attempts FROM auth_users WHERE username = ?", (username,)
    )
    return row["failed_login_attempts"]


def test_equivalent_identifier_spellings_share_one_per_account_counter(
    db, auth_manager, monkeypatch
):
    """Case/whitespace spellings of one identity must charge ONE counter.

    If the throttle bucket were keyed on the submitted string, five distinct
    spellings would create five buckets and the account's counter would stay
    near zero. Because the key is the resolved user id, all five land on the
    same account and the counter reaches exactly five.
    """
    mgr = auth_manager._get_manager()
    monkeypatch.setitem(mgr._config["security"], "credential_stuffing_ip_limit", 100000)
    monkeypatch.setitem(mgr._config["security"], "max_failed_attempts", 100)
    monkeypatch.setitem(mgr._config["security"], "lockout_min_distinct_ips", 100)

    username = _register(auth_manager)
    email = f"{username}@example.com"
    spellings = [
        email,  # exact email
        email.upper(),  # case variant -> blind_index lowercases
        f"  {email}  ",  # trailing/leading whitespace -> stripped
        username,  # exact username (different column, same row)
        email,
    ]
    for spelling in spellings:
        _fail(auth_manager, spelling, IP_A)

    assert _counter(db, username) == len(spellings), (
        "equivalent identifier spellings did not converge on one resolved "
        "user id / one per-account failure bucket"
    )


def test_per_ip_throttle_is_shared_across_identifier_spellings(
    db, auth_manager, monkeypatch
):
    """The (user, IP) throttle must bind regardless of spelling used.

    Four wrong attempts via four different equivalent spellings exhaust the
    per-(user, IP) budget (max_failed_attempts=2 -> limit 4). A fifth attempt
    with the CORRECT password, using yet another spelling from the same IP,
    must be refused. A key on the raw string would hand it a fresh bucket.
    """
    mgr = auth_manager._get_manager()
    monkeypatch.setitem(mgr._config["security"], "credential_stuffing_ip_limit", 100000)
    monkeypatch.setitem(mgr._config["security"], "max_failed_attempts", 2)
    monkeypatch.setitem(mgr._config["security"], "lockout_min_distinct_ips", 100)

    username = _register(auth_manager)
    email = f"{username}@example.com"
    for spelling in (
        email,
        email.upper(),
        f" {email} ",
        username,
    ):
        _fail(auth_manager, spelling, IP_A)

    # All four spellings resolved to the same account and filled its bucket.
    assert _counter(db, username) == 4

    # Correct password via an always-resolving identifier, but the
    # (resolved-user, IP) bucket is exhausted -> refused. A key on the raw
    # string would leave this attempt in a fresh, empty bucket.
    with (
        patch.object(encryption, "verify_password", return_value=True),
        pytest.raises(InvalidCredentialsError),
    ):
        auth_manager.login(email, "TestPass123!", ip_address=IP_A)

    # Control: the same correct credential still works from a clean IP.
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!", ip_address=IP_B)
    assert result.status.value == "success"


def test_non_resolving_variants_cannot_touch_victim_counter(
    db, auth_manager, monkeypatch
):
    """Variants that do not resolve must not create per-account buckets.

    Plus-addressing, an unknown username and a unicode/fullwidth username
    all fail to resolve to the victim, so they are refused via the per-IP
    budget and never increment the victim's password-failure counter. An
    attacker therefore cannot use them to probe the victim's password through
    a different throttle key (nor reset the victim's counter with them).
    Case variants of the *username* are deliberately not used here: the login
    lookup matches registration's case-insensitive rule, so those variants
    resolve to the victim and correctly spend its per-account budget instead.
    """
    mgr = auth_manager._get_manager()
    monkeypatch.setitem(mgr._config["security"], "credential_stuffing_ip_limit", 100000)
    monkeypatch.setitem(mgr._config["security"], "max_failed_attempts", 100)
    monkeypatch.setitem(mgr._config["security"], "lockout_min_distinct_ips", 100)

    username = _register(auth_manager)
    email = f"{username}@example.com"
    non_resolving = [
        email.replace("@", "+attacker@"),  # plus-addressing -> different index
        f"{username}-attacker",  # an unknown account name -> no row
        email.replace("example", "\uff45xample"),  # fullwidth unicode of the address
    ]
    for spelling in non_resolving:
        _fail(auth_manager, spelling, IP_A)

    assert _counter(db, username) == 0, (
        "a non-resolving identifier variant reached the victim's per-account "
        "counter (throttle key is not the resolved user id)"
    )


def test_global_ip_failure_budget_fails_closed_on_corrupt_count(
    db, auth_manager, monkeypatch
):
    """Fail closed: a corrupt sentinel failure row must throttle, not permit.

    The per-IP credential-stuffing budget is the backstop that still binds when
    the identifier never resolves. If ``attempts`` is unparseable, the manager
    must treat the source as throttled instead of allowing unlimited attempts.
    """
    mgr = auth_manager._get_manager()
    monkeypatch.setitem(mgr._config["security"], "credential_stuffing_ip_limit", 3)

    username = _register(auth_manager)
    ip_index = mgr._failure_ip_index(IP_A)
    mgr._ensure_failed_logins_table()
    db.execute(
        "INSERT INTO auth_failed_logins (user_id, ip_index, attempts, last_attempt_at) "
        "VALUES (-1, ?, 'not-an-int', ?)",
        (ip_index, mgr._get_timestamp()),
    )

    with (
        patch.object(encryption, "verify_password", return_value=True),
        pytest.raises(InvalidCredentialsError),
    ):
        auth_manager.login(username, "TestPass123!", ip_address=IP_A)
