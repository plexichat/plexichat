"""
Session management mixin providing create_session, validate_session, and logout.
"""

import secrets
import time
from typing import Optional

from typing import Any


from .helpers import _hash_admin_token
from ..request_roles import (
    clear_session_roles,
    remember_session_credential,
    remember_session_roles,
)


def _row_value(row, key: str, index: int, default=None):
    """Read a row value consistently across dict and tuple drivers."""
    if isinstance(row, dict):
        value = row.get(key, default)
    else:
        value = row[index] if len(row) > index else default
    return default if value is None else value


#: Documented fallback for the admin session lifetime
#: (``admin_ui.session_timeout_minutes``) when it is missing or malformed.
DEFAULT_SESSION_TIMEOUT_MINUTES = 480

#: Documented fallback for the admin session idle timeout
#: (``admin_ui.security.session.timeout_idle_minutes``).
DEFAULT_IDLE_TIMEOUT_MINUTES = 30


def _configured_session_timeout_minutes() -> int:
    """Admin session lifetime in minutes (``admin_ui.session_timeout_minutes``).

    The knob is declared in the config defaults and documented as the admin
    session timeout, but this mint point used to ignore it and always issued
    an eight-hour session. A missing or malformed value falls back to the
    documented default instead of minting an immortal session (0/negative) or
    failing login.
    """
    try:
        import utils.config as config

        admin_ui = config.get("admin_ui", {}) or {}
        raw = admin_ui.get("session_timeout_minutes", DEFAULT_SESSION_TIMEOUT_MINUTES)
    except Exception:
        return DEFAULT_SESSION_TIMEOUT_MINUTES
    # bool is an int subclass and a float timeout would be silently
    # truncated; neither is a meaningful minute count.
    if isinstance(raw, (bool, float)):
        return DEFAULT_SESSION_TIMEOUT_MINUTES
    try:
        minutes = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_SESSION_TIMEOUT_MINUTES
    return minutes if minutes > 0 else DEFAULT_SESSION_TIMEOUT_MINUTES


def _configured_idle_timeout_seconds() -> int:
    """Admin session idle timeout in seconds.

    ``admin_ui.security.session.timeout_idle_minutes`` is declared in the
    config defaults and documented as the idle timeout, but nothing enforced
    it: ``validate_session`` only checked the absolute ``expires_at``, so an
    unused or stolen admin bearer stayed valid for the full absolute lifetime.
    A missing or malformed value falls back to the documented default rather
    than disabling the deadline (0/negative) or failing every request.
    """
    try:
        import utils.config as config

        admin_ui = config.get("admin_ui", {}) or {}
        security = admin_ui.get("security", {}) or {}
        session = security.get("session", {}) or {}
        raw = session.get("timeout_idle_minutes", DEFAULT_IDLE_TIMEOUT_MINUTES)
    except Exception:
        return DEFAULT_IDLE_TIMEOUT_MINUTES * 60
    # bool is an int subclass and a float would be silently truncated; neither
    # is a meaningful minute count.
    if isinstance(raw, (bool, float)):
        return DEFAULT_IDLE_TIMEOUT_MINUTES * 60
    try:
        minutes = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_IDLE_TIMEOUT_MINUTES * 60
    return (minutes if minutes > 0 else DEFAULT_IDLE_TIMEOUT_MINUTES) * 60


class SessionMixin:
    _db: Any

    """Session lifecycle management."""

    def create_session(
        self, admin_id: int, expires_hours: Optional[float] = None
    ) -> str:
        """Create admin session.

        ``expires_hours`` is an explicit override for callers that need a
        fixed budget; when omitted the documented
        ``admin_ui.session_timeout_minutes`` decides the lifetime.
        """
        from src.core.auth.exceptions import AccountLockedError
        from src.utils.encryption import generate_snowflake_id

        # SECURITY: this helper performs the actual INSERT INTO
        # admin_sessions, so it is the last line of defence for live owner
        # state. ``validate_session`` below already refuses a session whose
        # linked ``auth_users`` row is locked or being deleted, and no
        # login path that calls this helper re-checks that state before
        # minting, but the helper itself minted a fresh bearer for a
        # locked/frozen administrator -- a credential that only stayed
        # dormant while the lock held and revived the moment an unlock
        # cleared the flag or a deletion was cancelled, inside its TTL.
        # Mirror the verifier's gate exactly: resolve the owner by BOTH
        # mappings (id equality and the admin_users username link) and
        # fail closed on an explicit lock flag or non-active deletion
        # status. A legitimately absent ``auth_users`` row (bootstrap/test
        # installs) keeps the verifier's historical behaviour and still
        # mints. DB doubles without ``fetch_one`` keep their historical
        # result, as the other mint gates treat them.
        fetch_one = getattr(self._db, "fetch_one", None)
        if fetch_one is not None:
            blocked_row = fetch_one(
                "SELECT 1 AS blocked FROM auth_users u WHERE ("
                "u.id = ? "
                "OR u.username = (SELECT username FROM admin_users WHERE id = ?)"
                ") AND (COALESCE(u.account_locked, 0) = 1 "
                "OR LOWER(COALESCE(u.deletion_status, 'active')) "
                "NOT IN ('active', 'none', '')) LIMIT 1",
                (admin_id, admin_id),
            )
            if blocked_row:
                raise AccountLockedError("Account is not active")

        token = secrets.token_urlsafe(32)
        token_hash = _hash_admin_token(token)
        now = int(time.time())
        # Admin session timestamps are stored and compared in seconds.
        # Keep the expiry in the same unit; multiplying by 1000 made an
        # eight-hour session valid for roughly 333 days.
        ttl_seconds = (
            _configured_session_timeout_minutes() * 60
            if expires_hours is None
            else int(expires_hours * 3600)
        )
        expires = now + ttl_seconds
        sid = generate_snowflake_id()
        self._db.execute(
            "INSERT INTO admin_sessions (id, admin_id, token, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)",
            (sid, admin_id, token_hash, now, expires, now),
        )
        return token

    def validate_session(self, token: str) -> Optional[int]:
        """Validate an admin session token.

        The caller's role permission payloads are selected in this same
        statement and cached for the request, so the permission gate does not
        need a second ``admin_roles`` round trip. The LEFT JOIN always yields
        one row per matching session (NULL permissions for an admin with no
        roles), so the admin id and the exact expiry/hash guard are unchanged.

        A session also stops being valid the moment its account is locked or
        frozen for deletion. Locking an admin writes ``auth_users.account_locked
        = 1`` and revokes ``auth_sessions``, but it never deletes the rows in
        ``admin_sessions`` that this method authenticates against. Scheduling
        an account for deletion writes ``deletion_status = 'frozen'`` (and
        later purges the auth row), and the row-based revocation there can be
        raced by a login or skipped by an older worker. Without the guard below,
        a locked/disabled/deleted administrator could keep using a previously
        issued admin bearer token with full privileges. The ``auth_users`` row
        may legitimately be absent (bootstrap/test installs), so only an
        explicit lock flag or non-active deletion state invalidates the
        session. The admin row is resolved by BOTH mappings used elsewhere:
        id equality (``auth_users.id = admin_sessions.admin_id``) and the
        username link (``admin_users.username = auth_users.username``).

        The absolute ``expires_at`` is capped by the configured lifetime, and
        ``COALESCE(last_seen_at, created_at)`` additionally enforces the
        documented idle timeout (``admin_ui.security.session.timeout_idle_
        minutes``). A successful validation slides ``last_seen_at`` forward,
        never ``expires_at``, so activity cannot extend the absolute cap.
        """
        now = int(time.time())
        token_hash = _hash_admin_token(token)
        idle_cutoff = now - _configured_idle_timeout_seconds()
        rows = self._db.fetch_all(
            """
            SELECT s.admin_id, r.permissions
            FROM admin_sessions s
            LEFT JOIN admin_users au ON au.id = s.admin_id
            LEFT JOIN admin_role_assignments a ON a.admin_id = s.admin_id
            LEFT JOIN admin_roles r ON r.id = a.role_id
            WHERE s.token = ? AND s.expires_at > ?
              AND COALESCE(s.last_seen_at, s.created_at) > ?
              AND NOT EXISTS (
                  SELECT 1 FROM auth_users u
                  WHERE (
                      u.id = s.admin_id
                      OR (au.username IS NOT NULL AND u.username = au.username)
                  )
                  AND (
                      COALESCE(u.account_locked, 0) = 1
                      OR LOWER(COALESCE(u.deletion_status, 'active'))
                          NOT IN ('active', 'none', '')
                  )
              )
            """,
            (token_hash, now, idle_cutoff),
        )
        if not rows:
            # Raw bearer values from pre-hardened deployments are deliberately
            # no longer accepted. They cannot be safely distinguished from a
            # leaked token at validation time; administrators must sign in
            # again so a deterministic fingerprint is stored instead.
            # A locked account takes the same path. Drop any roles a prior
            # validation in this context may have cached so they cannot be
            # reused by a later permission check.
            clear_session_roles()
            return None

        admin_id = _row_value(rows[0], "admin_id", 0)
        if admin_id is None:
            return None
        remember_session_roles(
            self._db,
            admin_id,
            tuple(_row_value(row, "permissions", 1) for row in rows),
        )
        # Bind the validated session's one-way fingerprint so the short-lived
        # role-grant cache can partition grants by caller. The raw token never
        # leaves this method.
        remember_session_credential(token_hash)
        # Sliding idle deadline: authenticated use counts as activity. Only
        # last_seen_at moves; the absolute expires_at set at mint time is never
        # extended, so a busy session still dies at its absolute cap.
        self._db.execute(
            "UPDATE admin_sessions SET last_seen_at = ? "
            "WHERE token = ? AND expires_at > ?",
            (now, token_hash, now),
        )
        return admin_id

    def logout(self, token: str) -> bool:
        """Invalidate admin session."""
        token_hash = _hash_admin_token(token)
        self._db.execute(
            "DELETE FROM admin_sessions WHERE token = ? OR token = ?",
            (token_hash, token),
        )
        return True
