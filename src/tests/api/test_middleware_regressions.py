"""
Regression tests for middleware cluster fixes.

Covers:
- IP-blocking middleware actually blocking blacklisted peers (H3)
- Logging middleware wired and not leaking exception strings (M1)
- CSRF defense against browser-set Sec-Fetch-Site: cross-site (M2)
- Auth gate and public endpoints honouring the configurable api_prefix (M3)
- Third-party exception details not echoed to clients (M6)
- HSTS security header present on responses (L1)
- Database cleanup failures surfaced instead of silently swallowed (L3)
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.api.middleware.error_handling import _safe_error_message


class TestIPBlockingMiddleware:
    """H3: blacklisted IPs must be rejected at the perimeter."""

    def _run(self, blocked, ip="203.0.113.9"):
        from src.api.middleware.ip_blocking import IPBlockingMiddleware

        messages = []

        async def send(message):
            messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def inner(scope, receive_, send_):
            await send_({"type": "http.response.start", "status": 200, "headers": []})
            await send_({"type": "http.response.body", "body": b"ok"})

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(b"host", b"testserver")],
            "client": (ip, 1234),
            "query_string": b"",
            "scheme": "http",
            "server": ("testserver", 80),
        }
        fake_auth = MagicMock()
        fake_auth.is_ip_blocked.return_value = blocked
        with patch("src.api.get_auth", return_value=fake_auth):
            import asyncio

            asyncio.run(IPBlockingMiddleware(inner)(scope, receive, send))
        return messages

    def test_blacklisted_ip_receives_403(self):
        messages = self._run(blocked=True)
        starts = [m for m in messages if m["type"] == "http.response.start"]
        assert starts[0]["status"] == 403
        assert b"blocked" in messages[-1]["body"].lower()

    def test_allowed_ip_reaches_app(self):
        messages = self._run(blocked=False)
        starts = [m for m in messages if m["type"] == "http.response.start"]
        assert starts[0]["status"] == 200


class TestLoggingMiddlewareSanitization:
    """M1: exception strings must not leak into request logs."""

    @pytest.mark.asyncio
    async def test_exception_logs_class_name_not_message(self):
        from src.api.middleware.logging import LoggingMiddleware

        captured = []

        def capture(msg):
            captured.append(msg)

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            return None

        async def inner(scope, receive_, send_):
            raise ValueError("sensitive db password in message")

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/boom",
            "headers": [(b"host", b"testserver")],
            "client": ("127.0.0.1", 1234),
            "query_string": b"",
            "scheme": "http",
            "server": ("testserver", 80),
        }

        with (
            patch("src.api.middleware.logging._log_error", side_effect=capture),
            pytest.raises(ValueError),
        ):
            await LoggingMiddleware(inner)(scope, receive, send)

        assert captured, "error path must log"
        assert "sensitive db password" not in captured[0]
        assert "ValueError" in captured[0]


class TestCsrfSecFetchSite:
    """M2: browser-set Sec-Fetch-Site: cross-site must fail CSRF."""

    def _scope(self, extra_headers):
        headers = [
            (b"host", b"testserver"),
            (b"cookie", b"plexichat_token=abc123"),
        ]
        for name, value in extra_headers:
            headers.append((name, value))
        return {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/foo",
            "headers": headers,
            "query_string": b"",
            "client": ("testclient", 50000),
            "scheme": "http",
            "server": ("testserver", 80),
        }

    def _run(self, extra_headers):
        from src.api.middleware.authentication import AuthenticationMiddleware

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        messages = []

        async def send(message):
            messages.append(message)

        async def inner(scope, receive_, send_):
            await send_({"type": "http.response.start", "status": 200, "headers": []})
            await send_({"type": "http.response.body", "body": b"ok"})

        fake_auth = MagicMock()
        fake_auth.verify_token.return_value = SimpleNamespace(user_id=7)
        fake_auth.is_api_access_token_required.return_value = False

        scope = self._scope(extra_headers)
        with (
            patch("src.api.is_self_test_request", return_value=False),
            patch("src.api.get_auth", return_value=fake_auth),
            patch("src.api.get_db", return_value=None),
        ):
            import asyncio

            asyncio.run(AuthenticationMiddleware(inner)(scope, receive, send))
        return scope, fake_auth

    def test_cross_site_fetch_with_cookie_rejected_even_with_marker(self):
        scope, _ = self._run(
            [
                (b"sec-fetch-site", b"cross-site"),
                (b"x-plexichat-request", b"1"),
            ]
        )
        assert scope["state"]["auth_error"] == "CSRF validation failed"

    def test_cross_site_fetch_without_marker_rejected(self):
        scope, _ = self._run([(b"sec-fetch-site", b"cross-site")])
        assert scope["state"]["auth_error"] == "CSRF validation failed"

    def test_same_origin_with_marker_allowed(self):
        scope, fake_auth = self._run(
            [
                (b"sec-fetch-site", b"same-origin"),
                (b"x-plexichat-request", b"1"),
            ]
        )
        assert "auth_error" not in scope["state"]
        fake_auth.verify_token.assert_called_once()
        assert scope["state"]["user"].user_id == 7

    def test_no_sec_fetch_site_falls_back_to_marker_requirement(self):
        # Non-browser clients omit Sec-Fetch-Site; the marker header must
        # still be required for cookie-authenticated mutations.
        scope, _ = self._run([])
        assert scope["state"]["auth_error"] == "CSRF validation failed"


class TestAuthPrefixScoping:
    """M3: public endpoints and gates must follow the configurable prefix."""

    def _run(
        self,
        path,
        api_prefix="/custom",
        access_required=False,
        extra_headers=None,
        access_valid=True,
    ):
        from src.api.middleware.authentication import AuthenticationMiddleware
        from src.api.middleware.policy_cache import clear_static_policy_cache

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        messages = []

        async def send(message):
            messages.append(message)

        async def inner(scope, receive_, send_):
            await send_({"type": "http.response.start", "status": 200, "headers": []})
            await send_({"type": "http.response.body", "body": b"ok"})

        headers = [(b"host", b"testserver")]
        headers.extend(extra_headers or [])
        scope = {
            "type": "http",
            "method": "GET",
            "path": path,
            "headers": headers,
            "query_string": b"",
            "client": ("testclient", 50000),
            "scheme": "http",
            "server": ("testserver", 80),
        }
        config_obj = SimpleNamespace(api_prefix=api_prefix)
        auth_mock = MagicMock()
        auth_mock.is_api_access_token_required.return_value = access_required
        auth_mock.verify_api_access_token.return_value = access_valid
        # The policy snapshot throttles its version check, so a prefix patched
        # by a previous test would otherwise be served from cache here.
        clear_static_policy_cache()
        with (
            patch("src.api.is_self_test_request", return_value=False),
            patch("src.api.config.get_api_config", return_value=config_obj),
            patch("src.api.get_auth", return_value=auth_mock),
            patch("src.api.get_db", return_value=None),
        ):
            import asyncio

            asyncio.run(AuthenticationMiddleware(inner)(scope, receive, send))
        # Leave no policy built under the patched prefix behind: the snapshot's
        # staleness ceiling would otherwise serve /custom to the next test.
        clear_static_policy_cache()
        return scope, messages, auth_mock

    def test_public_login_on_custom_prefix_is_not_auth_gated(self):
        scope, messages, auth_mock = self._run("/custom/auth/login")
        assert "auth_error" not in scope["state"]
        starts = [m for m in messages if m["type"] == "http.response.start"]
        assert starts[0]["status"] == 200
        # Public short-circuit: the auth gate (and thus get_auth) never runs.
        auth_mock.is_api_access_token_required.assert_not_called()

    def test_protected_route_on_custom_prefix_is_auth_gated(self):
        # The custom-prefix route must NOT be treated as public: the auth
        # gate must run (proving prefix-scoped enforcement), unlike the
        # public login path above where it never executes.
        scope, _, auth_mock = self._run("/custom/users/@me")
        auth_mock.is_api_access_token_required.assert_called_once()
        assert scope["state"].get("auth_error") is None

    def test_fixed_attachment_route_stays_gated_on_custom_prefix(self):
        # The attachment-serving route is registered directly on the app at
        # /api/v1/media/attachments (src/api/media_serving.py), outside the
        # configurable API prefix, and media URLs handed to clients are always
        # absolute on that path. It is still a product endpoint: a scoped
        # X-API-Access-Token must not be bypassable by downloading media on the
        # fixed path while api.api_prefix points elsewhere. No Authorization
        # header is present, so this also pins the middleware fast path.
        _, messages, auth_mock = self._run(
            "/api/v1/media/attachments/secret.bin", access_required=True
        )
        auth_mock.is_api_access_token_required.assert_called_once()
        starts = [m for m in messages if m["type"] == "http.response.start"]
        assert starts[0]["status"] == 401

    def test_fixed_attachment_route_verifies_presented_access_token(self):
        _, messages, auth_mock = self._run(
            "/api/v1/media/attachments/secret.bin",
            access_required=True,
            extra_headers=[(b"x-api-access-token", b"scoped-token")],
        )
        auth_mock.verify_api_access_token.assert_called_once()
        args, kwargs = auth_mock.verify_api_access_token.call_args
        assert args[0] == "scoped-token"
        assert kwargs["path"] == "/api/v1/media/attachments/secret.bin"
        assert kwargs["method"] == "GET"
        starts = [m for m in messages if m["type"] == "http.response.start"]
        assert starts[0]["status"] == 200

    def test_avatar_image_read_stays_exempt_from_access_token_gate(self):
        # The avatar exemption exists so <img> loads work without the header;
        # it is scoped to the routes mounted under the configured prefix and
        # must stay in place for them.
        _, _, auth_mock = self._run("/custom/avatars/users/123", access_required=True)
        auth_mock.is_api_access_token_required.assert_not_called()

    def test_fixed_attachment_route_denies_out_of_scope_access_token(self):
        # The IP/CIDR scope verdict is computed by verify_api_access_token
        # (False for a source outside every scope); the middleware must turn
        # that into the same 401 on the fixed attachment path as elsewhere
        # instead of serving the file.
        _, messages, auth_mock = self._run(
            "/api/v1/media/attachments/secret.bin",
            access_required=True,
            extra_headers=[(b"x-api-access-token", b"out-of-scope")],
            access_valid=False,
        )
        auth_mock.verify_api_access_token.assert_called_once()
        starts = [m for m in messages if m["type"] == "http.response.start"]
        bodies = [m for m in messages if m["type"] == "http.response.body"]
        assert starts[0]["status"] == 401
        assert b"Invalid API access token" in bodies[0]["body"]


class TestExceptionMessageLeakage:
    """M6: no mapped exception string (third-party OR project-owned) may
    reach clients verbatim — every mapped type gets a generic per-type
    message; detail is logged server-side only."""

    def test_third_party_mapped_exception_gets_generic_message(self):
        class SecretValidationError(Exception):
            pass

        SecretValidationError.__module__ = "some_third_party_library"
        exc = SecretValidationError("postgres://user:secret@db:5432/internal")
        assert _safe_error_message(exc, 400) == "Validation failed"

    def test_third_party_unmapped_exception_gets_generic_500(self):
        class OopsError(Exception):
            pass

        OopsError.__module__ = "some_third_party_library"
        assert _safe_error_message(OopsError("traceback fodder"), 500) == (
            "Internal server error"
        )

    def test_project_mapped_exception_redacted(self):
        class ProjectValidationError(Exception):
            pass

        ProjectValidationError.__module__ = "src.core.something"
        exc = ProjectValidationError(
            "postgres://user:secret@db:5432/internal SELECT * FROM users"
        )
        assert _safe_error_message(exc, 400) == "Validation failed"

    def test_general_handler_does_not_leak_third_party_details(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from src.api.middleware.error_handling import setup_exception_handlers

        app = FastAPI()
        setup_exception_handlers(app)

        class SecretValidationError(Exception):
            pass

        SecretValidationError.__module__ = "third_party_lib"

        @app.get("/boom")
        async def boom():
            raise SecretValidationError("postgres://user:secret@db:5432/internal")

        # Starlette's ServerErrorMiddleware always re-raises the exception
        # after the handler responds (so servers can log it); the test client
        # only surfaces the response when told not to re-raise.
        client = TestClient(app, raise_server_exceptions=False)
        resp = client.get("/boom")

        assert resp.status_code == 400
        assert "postgres" not in resp.text
        assert "secret" not in resp.text
        assert resp.json()["error"]["message"] == "Validation failed"


class TestTracebackDisclosureGate:
    """M5: debug-level detail (raw messages + traceback) requires
    api.debug AND a valid internal self-test request (localhost peer +
    constant-time-compared X-Plexichat-Internal-Secret). The flag or the
    header alone must never unlock detail."""

    def _request(self, host="127.0.0.1", headers=None):
        request = MagicMock()
        request.client = SimpleNamespace(host=host)
        request.headers = headers or {}
        return request

    def _with_config(self, monkeypatch, debug):
        monkeypatch.setattr(
            "src.api.middleware.error_handling.config.get",
            lambda *a, **k: {"debug": debug},
        )

    def test_debug_flag_alone_is_not_sufficient(self, monkeypatch):
        from src.api.middleware.error_handling import _debug_detail_allowed

        self._with_config(monkeypatch, debug=True)
        # Non-localhost caller with even a guessed secret header.
        req = self._request(
            host="203.0.113.50",
            headers={"X-Plexichat-Internal-Secret": "x" * 64},
        )
        with patch("src.api.is_self_test_request", return_value=False):
            assert _debug_detail_allowed(req) is False

    def test_header_alone_is_not_sufficient(self, monkeypatch):
        from src.api.middleware.error_handling import _debug_detail_allowed

        self._with_config(monkeypatch, debug=False)
        req = self._request(host="127.0.0.1")
        with patch("src.api.is_self_test_request", return_value=True):
            assert _debug_detail_allowed(req) is False

    def test_localhost_plus_secret_plus_flag_allows(self, monkeypatch):
        from src.api.middleware.error_handling import _debug_detail_allowed

        self._with_config(monkeypatch, debug=True)
        req = self._request(host="127.0.0.1")
        with patch("src.api.is_self_test_request", return_value=True):
            assert _debug_detail_allowed(req) is True

    def test_config_failure_fails_closed(self, monkeypatch):
        from src.api.middleware.error_handling import _debug_detail_allowed

        def boom(*a, **k):
            raise RuntimeError("config unavailable")

        monkeypatch.setattr("src.api.middleware.error_handling.config.get", boom)
        req = self._request(host="127.0.0.1")
        with patch("src.api.is_self_test_request", return_value=True):
            assert _debug_detail_allowed(req) is False

    def test_sanitize_without_debug_detail_redacts_500(self):
        from src.api.middleware.error_handling import _sanitize_error_message

        raw = "QLite error: no such column sessions.idx (db path /var/lib/...)"
        assert _sanitize_error_message(500, raw, False, False) == (
            "Internal server error"
        )
        # Legacy two-arg call keeps old behaviour for non-500 routes.
        assert _sanitize_error_message(500, raw, False) == "Internal server error"

    def test_sanitize_with_debug_detail_passes_raw(self):
        from src.api.middleware.error_handling import _sanitize_error_message

        raw = "exact internal detail"
        assert _sanitize_error_message(500, raw, True, True) == raw

    def test_self_test_header_spoof_gets_generic_500(self):
        """End-to-end: an attacker sending X-Self-Test / debug headers from a
        normal client must get the generic 500 message, never internals."""
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from src.api.middleware.error_handling import setup_exception_handlers

        app = FastAPI()
        setup_exception_handlers(app)

        @app.get("/boom")
        async def boom():
            raise RuntimeError("INTERNAL PATH /var/plexichat/db.sqlite3 leaked")

        client = TestClient(app, raise_server_exceptions=False)
        resp = client.get(
            "/boom",
            headers={
                "X-Self-Test": "1",
                "X-Plexichat-SelfTest-Debug": "true",
                "X-Plexichat-Internal-Secret": "spooged",
            },
        )
        assert resp.status_code == 500
        body = resp.json()["error"]
        assert body["message"] == "Internal server error"
        assert "traceback" not in body
        assert "/var/plexichat" not in resp.text


class TestHstsHeader:
    """L1: responses must carry Strict-Transport-Security."""

    def test_hsts_header_present_on_api_response(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from src.api.middleware.security import SecurityHeadersMiddleware

        app = FastAPI()
        app.add_middleware(SecurityHeadersMiddleware)

        @app.get("/api/v1/test")
        async def api_test():
            return {"ok": True}

        headers = TestClient(app).get("/api/v1/test").headers
        assert headers["strict-transport-security"].startswith("max-age=")
        assert "includeSubDomains" in headers["strict-transport-security"]


class TestDatabaseMiddlewareObservability:
    """L3: cleanup failures must be surfaced, not swallowed."""

    @pytest.mark.asyncio
    async def test_cleanup_failure_is_logged(self):
        from src.api.middleware.database import DatabaseMiddleware

        warnings = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            return None

        async def inner(scope, receive_, send_):
            return None

        failing_db = MagicMock()
        failing_db.type = "sqlite"
        failing_db.in_transaction = True
        failing_db.rollback.side_effect = RuntimeError("disk I/O error")

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/test",
            "headers": [(b"host", b"testserver")],
            "client": ("testclient", 50000),
            "query_string": b"",
            "scheme": "http",
            "server": ("testserver", 80),
        }
        with (
            patch("src.api.get_db", return_value=failing_db),
            patch(
                "utils.logger.warning",
                side_effect=lambda msg: warnings.append(msg),
            ),
        ):
            await DatabaseMiddleware(inner)(scope, receive, send)

        assert warnings, "cleanup failure must be logged"
        assert "disk I/O error" in warnings[0]


class TestSharedServerStateIsolation:
    """uvicorn 0.51 hands every request the lifespan state dict itself.

    ASGI says the server copies that dict per request. Because it does not,
    anything the auth middleware recorded in ``scope["state"]`` used to survive
    the response: after one login, a request that sent no credentials at all was
    served as that user.
    """

    HEADERS = [(b"host", b"testserver")]

    def _scope(self, state, headers=None):
        return {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/users/@me",
            "headers": self.HEADERS if headers is None else headers,
            "query_string": b"",
            "client": ("testclient", 50000),
            "scheme": "http",
            "server": ("testserver", 80),
            "state": state,
        }

    def _run(self, shared, headers=None, inner_app=None):
        from src.api.middleware.authentication import AuthenticationMiddleware
        from src.api.middleware.request_context import RequestStateMiddleware

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            return None

        async def default_inner(scope, receive_, send_):
            await send_({"type": "http.response.start", "status": 200, "headers": []})
            await send_({"type": "http.response.body", "body": b"ok"})

        fake_auth = MagicMock()
        fake_auth.verify_token.return_value = SimpleNamespace(
            user_id=7, expires_at=None
        )
        fake_auth.is_api_access_token_required.return_value = False

        scope = self._scope(shared, headers)
        with (
            patch("src.api.is_self_test_request", return_value=False),
            patch("src.api.get_auth", return_value=fake_auth),
            patch("src.api.get_db", return_value=None),
        ):
            import asyncio

            asyncio.run(
                RequestStateMiddleware(
                    AuthenticationMiddleware(inner_app or default_inner)
                )(scope, receive, send)
            )
        return scope

    def test_stale_shared_facts_are_not_visible_to_a_new_request(self):
        from src.api.middleware.request_context import (
            RequestContext,
            get_request_context,
            get_request_user,
        )

        leaked_user = SimpleNamespace(user_id=7)
        leaked_ctx = RequestContext(user=leaked_user, user_resolved=True)
        shared = {
            "user": leaked_user,
            "auth_error": "stale",
            "cookie_auth": True,
            "_plexichat_request_context": leaked_ctx,
            "db": "lifespan-handle",
        }
        seen = {}

        async def inner(scope, receive_, send_):
            seen["user"] = get_request_user(scope)
            seen["ctx"] = get_request_context(scope)
            seen["state"] = scope["state"]

        self._run(shared, inner_app=inner)

        assert seen["user"] is None
        assert seen["ctx"] is not leaked_ctx
        assert seen["ctx"].user_resolved is False
        assert "user" not in seen["state"]
        assert "auth_error" not in seen["state"]
        # The server's dict is never mutated: its stale facts stay put.
        assert shared["user"] is leaked_user
        assert shared["_plexichat_request_context"] is leaked_ctx
        # Non-request lifespan data survives the detach.
        assert seen["state"]["db"] == "lifespan-handle"

    def test_authenticated_request_does_not_write_identity_back(self):
        from src.api.middleware.request_context import get_request_user

        shared = {}
        seen = {}

        async def inner(scope, receive_, send_):
            seen["user"] = get_request_user(scope)
            seen["state"] = scope["state"]

        headers = self.HEADERS + [(b"cookie", b"plexichat_token=abc")]
        scope = self._run(shared, headers=headers, inner_app=inner)

        assert seen["user"] is not None and seen["user"].user_id == 7
        assert seen["state"]["cookie_auth"] is True
        assert shared == {}, "request facts leaked into the server's state dict"
        assert scope["state"] is not shared

    def test_second_request_without_credentials_stays_anonymous(self):
        from src.api.middleware.request_context import get_request_user

        shared = {}
        seen = []

        async def inner(scope, receive_, send_):
            seen.append(get_request_user(scope))

        headers = self.HEADERS + [(b"cookie", b"plexichat_token=abc")]
        self._run(shared, headers=headers, inner_app=inner)
        self._run(shared, inner_app=inner)

        assert seen[0] is not None and seen[0].user_id == 7
        assert seen[1] is None

    def test_create_app_installs_it_outermost(self):
        import inspect

        from src.api import app as app_module

        source = inspect.getsource(app_module.create_app)
        adds = [
            line.strip() for line in source.splitlines() if "add_middleware(" in line
        ]
        assert adds[-1] == "app.add_middleware(RequestStateMiddleware)"
