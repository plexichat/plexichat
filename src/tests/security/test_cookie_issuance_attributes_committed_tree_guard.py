"""Committed-tree guard for session/JWT cookie *issuance* attributes.

The companion guard (``test_cookie_clear_attributes_structural_guard``) checks
that every cookie *clear* mirrors its issuance attributes.  It says nothing
about issuance itself: its runtime coverage lives in the working tree, which
is contested by parallel agents and can hold a stale copy of the production
module.  A stale staged copy that drops ``HttpOnly``, ``Secure``, ``SameSite``,
``Path`` or the lifetime from ``set_session_cookie`` would therefore pass
every committed-tree test.

This ratchet reads the production blobs from fresh HEAD (``git show
HEAD:<path>``) and checks the exact invariants the browser needs:

* ``set_session_cookie`` (login/register/2FA/passkey/OAuth/refresh) issues a
  host-only, ``Path=/``, ``HttpOnly``, ``SameSite=Lax`` cookie whose ``Secure``
  flag follows the production default and whose ``Max-Age`` tracks the session.
* the OAuth state cookie carries the same protections on its OAuth-scoped
  path, and the rolling-cookie middleware rebuilds all of them by hand;
* no production cookie issuer widens scope with a ``Domain`` attribute;
* logout (and full revoke) actually clears the credential;
* shipped admin templates keep the bearer token in ``sessionStorage``, never
  in ``localStorage``.

Blobs come from committed HEAD, not the working tree: many production files
are contested by parallel agents whose stale copies could mislead a working
tree scan.  Non-vacuity is proven by requiring the known sites to be found and
by checking the detector rejects stripped-down issuance code.
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

ROOT = Path(__file__).resolve().parents[3]

COOKIES_MODULE = "src/api/routes/auth/cookies.py"
OAUTH_MODULE = "src/api/routes/auth/oauth.py"
MIDDLEWARE_MODULE = "src/api/middleware/authentication.py"
SESSIONS_MODULE = "src/api/routes/auth/sessions.py"

# Max-Age/Expires, HttpOnly, Secure, SameSite and Path must all be explicit on
# issuance; relying on Starlette defaults is unsafe for a credential cookie.
REQUIRED_ISSUE_KWARGS = frozenset({"max_age", "httponly", "secure", "samesite", "path"})
_EXCLUDED_COMPONENTS = frozenset({"tests", "selftest"})


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


@pytest.fixture(scope="module")
def commit_sha() -> str:
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, f"cannot resolve HEAD: {proc.stderr.strip()}"
    sha = proc.stdout.strip()
    assert sha, "git rev-parse HEAD returned an empty revision"
    return sha


def _make_blob_reader(commit: str):
    def read(path: str) -> str:
        proc = _git("show", f"{commit}:{path}")
        assert proc.returncode == 0, f"blob missing from {commit}: {path}"
        return proc.stdout

    return read


def _is_excluded(path: str) -> bool:
    return any(part in _EXCLUDED_COMPONENTS for part in path.split("/")[:-1])


@pytest.fixture(scope="module")
def production_files(commit_sha: str) -> tuple[str, ...]:
    proc = _git("ls-tree", "-r", "--name-only", commit_sha, "--", "src")
    assert proc.returncode == 0, f"cannot list src: {proc.stderr.strip()}"
    files = tuple(
        p for p in proc.stdout.splitlines() if p.endswith(".py") and not _is_excluded(p)
    )
    assert files, "no production python modules found in the committed tree"
    return files


# ---------------------------------------------------------------------------
# AST helpers
# ---------------------------------------------------------------------------


def _method_name(node: ast.Call) -> str:
    return node.func.attr if isinstance(node.func, ast.Attribute) else ""


def _function(tree: ast.AST, name: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return node
    raise AssertionError(f"function {name!r} not found in committed blob")


def _literal_string(node: ast.expr) -> str | None:
    """Static text of a string literal or f-string prefix (for header parts)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            value.value
            for value in node.values
            if isinstance(value, ast.Constant) and isinstance(value.value, str)
        )
    return None


def _kwargs(call: ast.Call) -> dict[str, ast.expr]:
    return {kw.arg: kw.value for kw in call.keywords if kw.arg is not None}


def _has_star_kwargs(call: ast.Call) -> bool:
    return any(kw.arg is None for kw in call.keywords)


def _is_true(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_value(node: ast.expr, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value == value


def _is_secure_flag(node: ast.expr) -> bool:
    # ``session_cookie_secure()`` is the production default (True unless an
    # operator explicitly opts out for plain-HTTP dev); a literal True is
    # equally safe.  Anything else fails closed.
    return _is_true(node) or (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "session_cookie_secure"
    )


def _assert_secure_issue_kwargs(kwargs: dict[str, ast.expr]) -> None:
    assert REQUIRED_ISSUE_KWARGS <= set(kwargs), (
        f"cookie issuance missing attributes: {sorted(REQUIRED_ISSUE_KWARGS - set(kwargs))}"
    )
    assert _is_true(kwargs["httponly"]), "cookie must be HttpOnly"
    assert _is_secure_flag(kwargs["secure"]), "cookie Secure must be production-default"
    assert _is_value(kwargs["samesite"], "lax"), "cookie must be SameSite=Lax"
    assert _literal_string(kwargs["path"]) is not None, "cookie Path must be explicit"
    assert "domain" not in kwargs, "cookie must stay host-only (no Domain)"


def _set_cookie_calls(node: ast.AST) -> list[ast.Call]:
    return [
        call
        for call in ast.walk(node)
        if isinstance(call, ast.Call) and _method_name(call) == "set_cookie"
    ]


# ---------------------------------------------------------------------------
# The ratchet
# ---------------------------------------------------------------------------


def test_session_cookie_issuance_carries_all_attributes(commit_sha: str) -> None:
    """The session credential helper must issue a fully hardened cookie."""
    source = _make_blob_reader(commit_sha)(COOKIES_MODULE)
    tree = ast.parse(source, filename=COOKIES_MODULE)
    helper = _function(tree, "set_session_cookie")
    calls = _set_cookie_calls(helper)
    assert len(calls) == 1, (
        f"expected one set_cookie in set_session_cookie, saw {len(calls)}"
    )
    call = calls[0]
    assert not _has_star_kwargs(call), (
        "set_session_cookie must not hide attributes in **kwargs"
    )
    kwargs = _kwargs(call)
    _assert_secure_issue_kwargs(kwargs)
    assert (
        _is_value(kwargs["key"], "plexichat_token")
        or (
            isinstance(kwargs["key"], ast.Name)
            and kwargs["key"].id == "SESSION_COOKIE_NAME"
        )
        or (
            isinstance(kwargs["key"], ast.Call)
            and isinstance(kwargs["key"].func, ast.Name)
            and kwargs["key"].func.id == "session_cookie_name"
            and not kwargs["key"].args
            and not kwargs["key"].keywords
        )
    ), "the credential cookie name must come from the session cookie helper"
    assert _is_value(kwargs["path"], "/"), "session cookie must be scoped to /"
    # Max-Age must be present: a session cookie without an explicit lifetime
    # is either dropped at browser close or outlives the server-side session.
    assert kwargs["max_age"] is not None


def test_session_cookie_wire_name_is_host_prefixed_when_secure(
    commit_sha: str,
) -> None:
    """The credential cookie must be host-locked with the ``__Host-`` prefix.

    Browsers reject a ``__Host-`` cookie that carries ``Domain``, is not
    ``Secure`` or is not ``Path=/`` -- so the prefix makes the jar itself
    refuse a cookie planted by a sibling/parent domain (cookie tossing /
    session fixation).  The prefix is only legal on a Secure cookie, so the
    plain-HTTP dev opt-out must fall back to the legacy name.
    """
    source = _make_blob_reader(commit_sha)(COOKIES_MODULE)
    tree = ast.parse(source, filename=COOKIES_MODULE)

    prefix_assignments = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "SESSION_COOKIE_HOST_PREFIX"
            for target in node.targets
        )
    ]
    assert len(prefix_assignments) == 1, "expected one SESSION_COOKIE_HOST_PREFIX"
    assert _is_value(prefix_assignments[0].value, "__Host-"), (
        "the host prefix must be the browser-enforced __Host- value"
    )

    helper_source = (
        ast.get_source_segment(source, _function(tree, "session_cookie_name")) or ""
    )
    assert "if session_cookie_secure():" in helper_source, (
        "__Host- is illegal without Secure; the prefix must follow the flag"
    )
    assert "SESSION_COOKIE_HOST_PREFIX" in helper_source
    assert "SESSION_COOKIE_NAME" in helper_source

    # Reads must prefer the host-locked name over a Domain-scoped legacy one,
    # and both variants must be cleared on logout.
    read_source = (
        ast.get_source_segment(
            source, _function(tree, "get_session_token_from_cookies")
        )
        or ""
    )
    assert "session_cookie_names()" in read_source
    clear_calls = [
        call
        for call in ast.walk(_function(tree, "clear_session_cookie"))
        if isinstance(call, ast.Call) and _method_name(call) == "delete_cookie"
    ]
    assert len(clear_calls) == 2, "logout must clear both cookie-name variants"


def test_oauth_state_cookie_issuance_carries_all_attributes(commit_sha: str) -> None:
    """The OAuth state cookie mirrors the session protections on its own path."""
    source = _make_blob_reader(commit_sha)(OAUTH_MODULE)
    tree = ast.parse(source, filename=OAUTH_MODULE)
    params_fn = _function(tree, "_oauth_cookie_params")
    dicts = [
        node
        for node in ast.walk(params_fn)
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict)
    ]
    assert len(dicts) == 1, "expected one dict returned by _oauth_cookie_params"
    keys = {
        key.value
        for key in dicts[0].value.keys
        if isinstance(key, ast.Constant) and isinstance(key.value, str)
    }
    values = {
        key.value: value
        for key, value in zip(dicts[0].value.keys, dicts[0].value.values)
        if isinstance(key, ast.Constant) and isinstance(key.value, str)
    }
    _assert_secure_issue_kwargs(values)
    assert "domain" not in keys, "OAuth state cookie must stay host-only"
    assert keys >= REQUIRED_ISSUE_KWARGS, (
        f"OAuth state cookie issuance missing {sorted(REQUIRED_ISSUE_KWARGS - keys)}"
    )
    assert _literal_string(values["path"]), (
        "OAuth state cookie needs an explicit scoped Path"
    )
    # The login-init call must actually use those params, not a bare cookie.
    init_fn = _function(tree, "oauth_login_init")
    if init_fn is not None:
        assert any(
            _method_name(call) == "set_cookie" and _has_star_kwargs(call)
            for call in _set_cookie_calls(init_fn)
        ), "OAuth login-init must pass _oauth_cookie_params to set_cookie"


def test_rolling_cookie_header_carries_all_attributes(commit_sha: str) -> None:
    """The middleware's hand-built Set-Cookie keeps every issuance attribute.

    The rolling cookie is emitted as a raw header, so Starlette's defaults do
    not help here: forgetting ``Secure`` or ``HttpOnly`` in this list silently
    rewrites a hardened browser cookie into an unprotected one.
    """
    source = _make_blob_reader(commit_sha)(MIDDLEWARE_MODULE)
    tree = ast.parse(source, filename=MIDDLEWARE_MODULE)
    wrapper = _function(tree, "_rolling_cookie_send_wrapper")
    parts_lists = [
        node.value
        for node in ast.walk(wrapper)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "parts"
            for target in node.targets
        )
        and isinstance(node.value, ast.List)
    ]
    assert len(parts_lists) == 1, (
        "expected one parts list in the rolling cookie wrapper"
    )
    parts = [
        text
        for element in parts_lists[0].elts
        if (text := _literal_string(element)) is not None
    ]
    assert any(p.startswith("Max-Age=") for p in parts), "rolling cookie needs Max-Age"
    assert "Path=/" in parts, "rolling cookie needs Path=/"
    assert "HttpOnly" in parts, "rolling cookie must stay HttpOnly"
    assert "SameSite=Lax" in parts, "rolling cookie must stay SameSite=Lax"
    assert not any("Domain" in p for p in parts), "rolling cookie must stay host-only"
    source_lines = ast.get_source_segment(source, wrapper) or ""
    assert "if session_cookie_secure():" in source_lines, (
        "Secure must be conditional on the production default"
    )
    assert "Secure" in source_lines, "rolling cookie must emit Secure when enabled"
    # The pre-rotation guard is what stops this re-issued cookie from
    # overwriting a rotated or cleared credential in the browser jar.
    assert "already_issued" in source_lines, (
        "rolling cookie must not shadow a route-issued cookie"
    )


def test_logout_and_full_revoke_clear_the_session_cookie(commit_sha: str) -> None:
    """Logout and revoke-all must emit the clearing Set-Cookie."""
    source = _make_blob_reader(commit_sha)(SESSIONS_MODULE)
    tree = ast.parse(source, filename=SESSIONS_MODULE)
    for name in ("logout", "revoke_all_sessions"):
        fn = _function(tree, name)
        clears = [
            call
            for call in ast.walk(fn)
            if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id == "clear_session_cookie"
        ]
        assert clears, f"{name}() must clear the session cookie"


def test_no_production_cookie_issuer_sets_domain(
    commit_sha: str, production_files
) -> None:
    """Host-only scoping is a hard invariant across all production issuers."""
    read = _make_blob_reader(commit_sha)
    offenders: list[str] = []
    seen = 0
    for path in production_files:
        tree = ast.parse(read(path), filename=path)
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call):
                continue
            if _method_name(call) not in {"set_cookie", "delete_cookie"}:
                continue
            seen += 1
            if any(kw.arg == "domain" for kw in call.keywords if kw.arg is not None):
                offenders.append(f"{path}:{call.lineno}")
    assert seen >= 4, f"expected to sweep the known cookie sites, saw {seen}"
    assert offenders == [], f"cookie explicitly widened to a Domain: {offenders}"


def test_shipped_templates_never_store_tokens_in_localstorage(commit_sha: str) -> None:
    """The admin bearer token stays in sessionStorage, not localStorage."""
    proc = _git(
        "ls-tree", "-r", "--name-only", commit_sha, "--", "src/api/templates", "static"
    )
    assert proc.returncode == 0, f"cannot list templates: {proc.stderr.strip()}"
    read = _make_blob_reader(commit_sha)
    offenders: list[str] = []
    saw_session_storage_token = False
    for path in proc.stdout.splitlines():
        if not path.endswith((".html", ".js")):
            continue
        source = read(path)
        for line_no, line in enumerate(source.splitlines(), 1):
            if "localStorage" in line and "token" in line.lower():
                offenders.append(f"{path}:{line_no}")
            if "sessionStorage" in line and "token" in line.lower():
                saw_session_storage_token = True
    assert offenders == [], f"token persisted in localStorage: {offenders}"
    assert saw_session_storage_token, (
        "non-vacuity: admin templates must use sessionStorage for the token"
    )


# ---------------------------------------------------------------------------
# Non-vacuity evidence
# ---------------------------------------------------------------------------


def test_head_reader_returns_committed_blob(commit_sha: str) -> None:
    source = _make_blob_reader(commit_sha)(COOKIES_MODULE)
    assert "def set_session_cookie" in source
    assert "httponly=True" in source
    assert "secure=session_cookie_secure()" in source


def test_detector_rejects_stripped_issuance() -> None:
    """The same AST checks must fail a bare set_cookie and a missing flag."""
    bare = ast.parse("def f(r):\n    r.set_cookie('k', 'v')\n")
    calls = _set_cookie_calls(_function(bare, "f"))
    assert len(calls) == 1
    with pytest.raises(AssertionError):
        _assert_secure_issue_kwargs(_kwargs(calls[0]))

    partial = ast.parse(
        "def f(r):\n"
        "    r.set_cookie('k', 'v', httponly=True, samesite='lax', path='/', max_age=10, "
        "domain='.example.com')\n"
    )
    kwargs = _kwargs(_set_cookie_calls(_function(partial, "f"))[0])
    with pytest.raises(AssertionError):
        _assert_secure_issue_kwargs(kwargs)  # missing Secure *and* Domain set
