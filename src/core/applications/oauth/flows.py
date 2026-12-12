"""
OAuth2 flows - Authorization code grant and bot auth flow.
"""

import time
import json
from typing import Optional, List, Dict, Any
from urllib.parse import urlencode

import utils.logger as logger
from src.utils.encryption import generate_snowflake_id

from src.core.security.hardening import HardeningViolation
from src.core.auth.tokens import is_expired

from ..models import OAuth2Token, OAuth2AuthorizationCode
from ..validation import require_exact_redirect_match, require_oauth_redirect_url
from ..exceptions import (
    InvalidClientError,
    InvalidGrantError,
    InvalidScopeError,
    InvalidRedirectUriError,
    InvalidPKCEError,
    AuthorizationCodeExpiredError,
    TokenExpiredError,
    TokenRevokedError,
)
from .scopes import (
    VALID_SCOPES,
    require_allowed_scopes,
    require_valid_scopes,
    scopes_are_subset,
    validate_permission_string,
)
from .tokens import (
    PKCE_METHOD_S256,
    generate_authorization_code,
    generate_access_token,
    generate_refresh_token,
    validate_client_secret,
    validate_token_string,
    validate_pkce_challenge,
    validate_pkce_method,
    validate_pkce_verifier,
    verify_pkce_challenge,
    verify_token_hash,
    parse_oauth_token,
)


def _require_app_backing_bot_active(db, application_id) -> None:
    """Fail closed unless the application's backing bot (if any) is enabled.

    ``disable_bot`` / ``delete_bot`` retire tokens and burn codes that exist at
    the transition, but the OAuth flows read only ``app_applications`` and
    ``auth_users``: a code minted AFTER the disable would still exchange into
    a fresh grant for a dead application, and a row written by an older worker
    would stay redeemable. Re-read the live bot state on both issuance and
    consumption. The ``auth_bots`` read is classified as auth state by the DB
    layer, so a sibling worker's disable cannot be masked by this worker's
    per-instance query cache.
    """
    try:
        app = db.fetch_one(
            "SELECT bot_id FROM app_applications WHERE id = ?", (application_id,)
        )
    except Exception:
        raise InvalidClientError("Application state could not be verified")
    if not app:
        raise InvalidClientError("Application not found")
    bot_id = app.get("bot_id") if hasattr(app, "get") else app[0]
    if bot_id is None or bot_id == 0:
        return  # application has no backing bot: no disable state to enforce
    try:
        bot = db.fetch_one("SELECT disabled FROM auth_bots WHERE id = ?", (bot_id,))
    except Exception:
        raise InvalidClientError("Application state could not be verified")
    if not bot:
        raise InvalidClientError("Application is disabled")
    disabled = bot.get("disabled") if hasattr(bot, "get") else bot[0]
    if bool(disabled):
        raise InvalidClientError("Application is disabled")


def _require_code_owner_active(db, user_id) -> None:
    """Fail closed unless an authorization code's owner account is live.

    A code is a bearer credential minted for a user: exchanging it produces a
    fresh OAuth grant. Revoking grants on password change/reset or on a ban is
    not enough on its own -- a code issued before the transition can be
    redeemed afterwards and mint a grant that never sees the revoke. The admin
    status-toggle disable writes ``account_locked = 1`` straight into
    ``auth_users`` without touching code rows, so the authoritative owner state
    has to be re-read at exchange time; there is no cross-worker cache here.
    Fail closed on a missing/malformed owner row or a frozen/deleted account.
    """
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        raise InvalidGrantError("Authorization code owner is not active")
    row = db.fetch_one(
        "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
        (uid,),
    )
    if not row:
        raise InvalidGrantError("Authorization code owner is not active")
    if bool(row.get("account_locked")):
        raise InvalidGrantError("Authorization code owner is not active")
    status = str(row.get("deletion_status") or "active").lower()
    if status not in ("active", "none", ""):
        raise InvalidGrantError("Authorization code owner is not active")


def _single_winner_consumed(cursor) -> Optional[bool]:
    """Affirmative proof that a single-winner conditional UPDATE claimed a row.

    A DB-API driver may report ``None`` or ``-1`` when it cannot say how many
    rows a write affected; that is NOT proof of a win. Treating it as one lets
    a second caller mint a fresh credential from an already-consumed token.
    Only a genuine integer ``>= 1`` counts as a win; ``0`` is a definite lost
    race; anything else (including ``None``/``-1``/``bool``) fails closed.
    """
    rowcount = getattr(cursor, "rowcount", None)
    if not isinstance(rowcount, int) or isinstance(rowcount, bool):
        return None
    if rowcount >= 1:
        return True
    if rowcount == 0:
        return False
    return None


class OAuth2Flow:
    """Handles OAuth2 authorization flows."""

    def __init__(self, db, config: Dict[str, Any]):
        """
        Initialize OAuth2 flow handler.

        Args:
            db: Database instance
            config: OAuth configuration
        """
        self._db = db
        self._config = config

    def _current_time(self) -> int:
        """Get current Unix timestamp."""
        return int(time.time() * 1000)

    @staticmethod
    def _require_scopes(scopes: List[str]) -> List[str]:
        """Validate scopes, translating the core error into the OAuth error."""
        try:
            return require_valid_scopes(scopes)
        except HardeningViolation as exc:
            raise InvalidScopeError(str(exc)) from exc

    def _application_allowed_scopes(self, application_id: int) -> List[str]:
        """Read the application's scope ceiling.

        Legacy rows (and databases predating the column) store an empty or
        absent ceiling; those are treated as the full default set so existing
        applications keep working. A malformed explicit ceiling fails closed.
        """
        row = self._db.fetch_one(
            "SELECT allowed_scopes FROM app_applications WHERE id = ?",
            (application_id,),
        )
        if not row:
            raise InvalidClientError("Application not found")
        if isinstance(row, dict):
            raw = row.get("allowed_scopes")
        else:
            try:
                raw = row["allowed_scopes"]
            except (KeyError, IndexError):
                raw = None
        if isinstance(raw, str) and raw:
            try:
                entries = json.loads(raw)
            except (ValueError, TypeError):
                raise InvalidScopeError("Application scope configuration is invalid")
            if not isinstance(entries, list):
                raise InvalidScopeError("Application scope configuration is invalid")
            if not entries:
                # Legacy marker: no explicit ceiling recorded.
                return sorted(VALID_SCOPES)
            try:
                return require_allowed_scopes(entries)
            except HardeningViolation as exc:
                raise InvalidScopeError(str(exc)) from exc
        return sorted(VALID_SCOPES)

    def _require_scopes_for_app(
        self, application_id: int, scopes: List[str]
    ) -> List[str]:
        """Reject any scope the application is not configured to grant."""
        allowed = self._application_allowed_scopes(application_id)
        if not scopes_are_subset(scopes, allowed):
            denied = sorted(set(scopes) - set(allowed))
            raise InvalidScopeError(
                "Application is not permitted to grant: " + ", ".join(denied)
            )
        return scopes

    @staticmethod
    def _require_client_secret(secret: str) -> str:
        try:
            return validate_client_secret(secret)
        except HardeningViolation as exc:
            raise InvalidClientError(str(exc)) from exc

    @staticmethod
    def _require_token(token: str, field: str = "token") -> str:
        try:
            return validate_token_string(token, field=field)
        except HardeningViolation as exc:
            raise InvalidGrantError(str(exc)) from exc

    @staticmethod
    def _require_permissions(permissions: Optional[str]) -> Optional[str]:
        """Validate an optional bot permission bitfield."""
        if permissions is None:
            return None
        try:
            return validate_permission_string(permissions)
        except HardeningViolation as exc:
            raise InvalidScopeError(str(exc)) from exc

    def _pkce_required(self) -> bool:
        """Whether deployments mandate PKCE for every authorization code."""
        return bool(self._config.get("pkce_enabled", False))

    @staticmethod
    def _require_pkce_challenge(challenge: Optional[str]) -> str:
        if challenge is None:
            raise InvalidPKCEError("PKCE code_challenge is required")
        try:
            return validate_pkce_challenge(challenge)
        except HardeningViolation as exc:
            raise InvalidPKCEError(str(exc)) from exc

    @staticmethod
    def _require_pkce_method(method: Optional[str]) -> str:
        try:
            return validate_pkce_method(method)
        except HardeningViolation as exc:
            raise InvalidPKCEError(str(exc)) from exc

    @staticmethod
    def _require_pkce_verifier(verifier: Optional[str]) -> str:
        if verifier is None:
            raise InvalidGrantError("PKCE code_verifier is required")
        try:
            return validate_pkce_verifier(verifier)
        except HardeningViolation as exc:
            raise InvalidGrantError(str(exc)) from exc

    def _bind_pkce(
        self,
        code_challenge: Optional[str],
        code_challenge_method: Optional[str],
    ) -> Optional[str]:
        """Validate PKCE parameters and return the challenge to persist.

        PKCE is enforced whenever the deployment requires it or the client
        supplied a challenge. A challenge, once bound to a code, is never
        optional at exchange time (no downgrade path).
        """
        if not self._pkce_required() and code_challenge is None:
            return None
        self._require_pkce_method(code_challenge_method)
        return self._require_pkce_challenge(code_challenge)

    def generate_authorization_url(
        self,
        application_id: int,
        redirect_uri: str,
        scopes: List[str],
        state: Optional[str] = None,
        permissions: Optional[str] = None,
        code_challenge: Optional[str] = None,
        code_challenge_method: Optional[str] = None,
    ) -> str:
        """
        Generate an OAuth2 authorization URL.

        Args:
            application_id: Application ID
            redirect_uri: Redirect URI
            scopes: List of scopes
            state: Optional state parameter
            permissions: Optional bot permissions
            code_challenge: RFC 7636 S256 challenge (required when PKCE is on)
            code_challenge_method: Must be ``S256`` when a challenge is used

        Returns:
            Authorization URL
        """
        scopes = self._require_scopes_for_app(
            application_id, self._require_scopes(scopes)
        )
        permissions = self._require_permissions(permissions)
        base_url = self._config.get("authorization_endpoint", "/oauth2/authorize")

        params = {
            "client_id": str(application_id),
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(scopes),
        }

        if state:
            params["state"] = state

        if permissions and "bot" in scopes:
            params["permissions"] = permissions

        bound_challenge = self._bind_pkce(code_challenge, code_challenge_method)
        if bound_challenge:
            params["code_challenge"] = bound_challenge
            params["code_challenge_method"] = PKCE_METHOD_S256

        return f"{base_url}?{urlencode(params)}"

    def validate_authorization_request(
        self,
        application_id: int,
        redirect_uri: str,
        scopes: List[str],
        code_challenge: Optional[str] = None,
        code_challenge_method: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Validate an authorization request.

        Args:
            application_id: Application ID
            redirect_uri: Redirect URI
            scopes: List of scopes

        Returns:
            Dict with application info

        Raises:
            InvalidClientError: Invalid application
            InvalidRedirectUriError: Invalid redirect URI
            InvalidScopeError: Invalid scopes
        """
        try:
            redirect_uri = require_oauth_redirect_url(redirect_uri)
        except HardeningViolation as exc:
            raise InvalidRedirectUriError(str(exc)) from exc

        app = self._db.fetch_one(
            "SELECT id, name, redirect_uris, icon_url FROM app_applications WHERE id = ?",
            (application_id,),
        )

        if not app:
            raise InvalidClientError("Application not found")

        allowed_uris = json.loads(app["redirect_uris"])
        try:
            redirect_uri = require_exact_redirect_match(redirect_uri, allowed_uris)
        except HardeningViolation as exc:
            raise InvalidRedirectUriError(str(exc)) from exc

        scopes = self._require_scopes_for_app(
            application_id, self._require_scopes(scopes)
        )
        bound_challenge = self._bind_pkce(code_challenge, code_challenge_method)

        return {
            "application_id": app["id"],
            "application_name": app["name"],
            "application_icon": app["icon_url"],
            "redirect_uri": redirect_uri,
            "scopes": scopes,
            "code_challenge": bound_challenge,
        }

    def create_authorization_code(
        self,
        application_id: int,
        user_id: int,
        redirect_uri: str,
        scopes: List[str],
        code_challenge: Optional[str] = None,
        code_challenge_method: Optional[str] = None,
    ) -> OAuth2AuthorizationCode:
        """
        Create an authorization code after user consent.

        Args:
            application_id: Application ID
            user_id: User ID
            redirect_uri: Redirect URI
            scopes: Granted scopes
            code_challenge: RFC 7636 S256 challenge bound to this code
            code_challenge_method: Must be ``S256`` when a challenge is used

        Returns:
            OAuth2AuthorizationCode
        """
        try:
            redirect_uri = require_oauth_redirect_url(redirect_uri)
        except HardeningViolation as exc:
            raise InvalidRedirectUriError(str(exc)) from exc
        # Shape validation is not enough: a code is the credential that carries
        # a user's grant to the callback, so it must be bound to a URI the app
        # owner actually registered. ``validate_authorization_request`` enforces
        # this on the authorize path, but code creation is a separate entry
        # point — a caller reaching it with an attacker-supplied, well-formed
        # callback could otherwise mint a code that turns the client into an
        # open redirector and enables code interception. Re-check the exact
        # allow-list here so every issuance path enforces the same rule.
        # Apps with no registered callbacks (legacy/unconfigured rows) keep the
        # old behaviour; a configured allow-list is always authoritative.
        app_row = self._db.fetch_one(
            "SELECT redirect_uris FROM app_applications WHERE id = ?",
            (application_id,),
        )
        if not app_row:
            raise InvalidClientError("Application not found")
        # A suspended/disabled application must not mint a NEW bearer code at
        # all: retire-on-disable only burns rows that existed at that moment.
        _require_app_backing_bot_active(self._db, application_id)
        # SECURITY: minting is itself a credential-minting write, so the code
        # owner's LIVE account state gates it exactly as it gates redemption
        # in ``exchange_code`` (``_require_code_owner_active``). Without this
        # a code minted for a locked or being-deleted owner -- e.g. a lock
        # landing between the authorize-route auth check and the mint -- is a
        # fresh bearer secret that revives the moment the lockout lapses or
        # a deletion is cancelled inside the code TTL, and exchanging it then
        # mints a long-lived token pair the transition revokes never saw.
        # Fail closed (missing/malformed/locked/frozen owner) with the
        # exchange path's own ``InvalidGrantError`` contract. Mirrors the
        # app-bot gate above and the WS-ticket mint gate.
        _require_code_owner_active(self._db, user_id)
        try:
            allowed_uris = json.loads(app_row["redirect_uris"])
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise InvalidRedirectUriError(
                "Application redirect URI configuration is invalid"
            ) from exc
        if allowed_uris:
            try:
                redirect_uri = require_exact_redirect_match(redirect_uri, allowed_uris)
            except HardeningViolation as exc:
                raise InvalidRedirectUriError(str(exc)) from exc
        scopes = self._require_scopes_for_app(
            application_id, self._require_scopes(scopes)
        )
        bound_challenge = self._bind_pkce(code_challenge, code_challenge_method)
        bound_method = PKCE_METHOD_S256 if bound_challenge else None

        code_id = generate_snowflake_id()
        now = self._current_time()
        expires_at = now + int(self._config.get("code_expiry_seconds", 600)) * 1000

        full_code, code_hash = generate_authorization_code(code_id)

        self._db.execute(
            """INSERT INTO app_oauth_codes
               (id, application_id, user_id, code_hash, redirect_uri, scopes,
                expires_at, created_at, code_challenge, code_challenge_method)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                code_id,
                application_id,
                user_id,
                code_hash,
                redirect_uri,
                json.dumps(scopes),
                expires_at,
                now,
                bound_challenge,
                bound_method,
            ),
        )

        logger.debug(
            f"Authorization code created for app {application_id}, user {user_id}"
        )

        return OAuth2AuthorizationCode(
            id=code_id,
            application_id=application_id,
            user_id=user_id,
            code_hash=code_hash,
            redirect_uri=redirect_uri,
            scopes=scopes,
            expires_at=expires_at,
            created_at=now,
            code=full_code,
            code_challenge=bound_challenge,
            code_challenge_method=bound_method,
        )

    def exchange_code(
        self,
        application_id: int,
        client_secret: str,
        code: str,
        redirect_uri: str,
        code_verifier: Optional[str] = None,
    ) -> OAuth2Token:
        """
        Exchange an authorization code for tokens.

        Args:
            application_id: Application ID
            client_secret: Client secret
            code: Authorization code
            redirect_uri: Redirect URI (must match original)
            code_verifier: RFC 7636 verifier, mandatory for PKCE-bound codes

        Returns:
            OAuth2Token with access and refresh tokens

        Raises:
            InvalidClientError: Invalid client credentials
            InvalidGrantError: Invalid, expired or PKCE-mismatched code
        """
        client_secret = self._require_client_secret(client_secret)
        code = self._require_token(code, "authorization code")
        try:
            redirect_uri = require_oauth_redirect_url(redirect_uri)
        except HardeningViolation as exc:
            raise InvalidGrantError(str(exc)) from exc

        app = self._db.fetch_one(
            "SELECT id, client_secret_hash FROM app_applications WHERE id = ?",
            (application_id,),
        )

        if not app:
            raise InvalidClientError("Application not found")

        if not verify_token_hash(client_secret, app["client_secret_hash"]):
            raise InvalidClientError("Invalid client secret")

        parsed = parse_oauth_token(code)
        if not parsed or parsed["token_type"] != "auth":
            raise InvalidGrantError("Invalid authorization code format")

        code_record = self._db.fetch_one(
            """SELECT id, application_id, user_id, code_hash, redirect_uri, scopes,
                      expires_at, used, code_challenge, code_challenge_method
               FROM app_oauth_codes WHERE id = ?""",
            (parsed["id"],),
        )

        if not code_record:
            raise InvalidGrantError("Authorization code not found")

        if code_record["application_id"] != application_id:
            raise InvalidGrantError("Code was not issued to this application")

        # Verify the code secret in constant time BEFORE exposing any replay
        # or expiry signal. A stranger who merely guesses a code id must not
        # learn its state (an existence oracle) or be able to drive a
        # family-wide revocation (a DoS primitive).
        if not verify_token_hash(parsed["secret"], code_record["code_hash"]):
            raise InvalidGrantError("Invalid authorization code")

        # Route the stored expiry through the bounded, fail-closed gate used by
        # the email-verification, passkey-challenge and OAuth-state paths. A raw
        # ``<`` comparison treated a corrupt, non-numeric or post-2100 expiry as
        # still live (permanent code) or raised TypeError (a 500).
        if is_expired(code_record["expires_at"], self._current_time()):
            raise AuthorizationCodeExpiredError()

        if code_record["redirect_uri"] != redirect_uri:
            raise InvalidGrantError("Redirect URI mismatch")

        # Re-read the owner's live account state from the authoritative DB
        # before consuming the code. The code row itself carries no account
        # state, and a status-toggle disable/lock leaves it untouched, so this
        # is the only place that stops a pre-transition code from minting a
        # fresh grant for a disabled/being-deleted account.
        _require_code_owner_active(self._db, code_record["user_id"])

        # RFC 7636: a code bound to a challenge cannot be redeemed without the
        # matching verifier. The verifier is never stored; we re-derive the
        # S256 challenge and compare in constant time. There is deliberately
        # no downgrade path — if a challenge exists, the verifier is mandatory.
        stored_challenge = code_record["code_challenge"]
        # No legacy non-PKCE fallback: a deployment that requires PKCE must
        # never redeem a code that carries no challenge (e.g. a row issued
        # before the PKCE migration or through a path that bypassed
        # ``_bind_pkce``). Accepting such a code would let anyone holding the
        # authorization code skip PKCE entirely - a silent downgrade of the
        # strict enforcement added in the PKCE wave.
        if self._pkce_required() and not stored_challenge:
            raise InvalidPKCEError(
                "PKCE code_challenge is required for this authorization code"
            )
        if stored_challenge:
            presented = self._require_pkce_verifier(code_verifier)
            if not verify_pkce_challenge(presented, stored_challenge):
                raise InvalidGrantError("PKCE verification failed")

        # SECURITY: authenticated reuse of a single-use authorization code is
        # a credential-leak signal. The first exchange minted an access +
        # refresh token pair; raising alone left that replacement pair live so
        # an attacker who redeemed a stolen code kept a working session after
        # replay was detected. Revoke every live token for this user on this
        # application before reporting the replay. All authentication gates
        # above (client secret, code secret, redirect URI, PKCE) have passed,
        # so a non-holder cannot trigger a family-wide revocation.
        if code_record["used"]:
            self.revoke_user_tokens(application_id, code_record["user_id"])
            raise InvalidGrantError("Authorization code already used")

        # Enforce the application's live disabled state at consumption too.
        # Retire-on-disable only burns codes that existed at the transition,
        # so a code minted afterwards (or written by an older worker) would
        # otherwise still become a fresh grant. Placed AFTER the code's own
        # single-use check so an already-burned code keeps its original
        # InvalidGrantError, and before any token is minted. The authoritative
        # verdict is re-derived under the held transaction below.
        _require_app_backing_bot_active(self._db, application_id)

        # SECURITY: consuming the authorization code and minting its grant is
        # ONE credential transition. SQLite runs with isolation_level=None, so
        # each execute() commits immediately: back-to-back autocommit writes
        # left a window where the bearer code was already burned but the new
        # grant did not exist. A failure in the new-token INSERT then left the
        # client with a code that is "already used" and no way to retry. Hold
        # the consume and the new-token write in ONE transaction and roll back
        # on any failure; fall back to autocommit only for DB doubles/drivers
        # without transaction control. Mirrors refresh_token's rotation guard.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        txn_active = supports_txn
        replay_detected = False
        try:
            # SECURITY: the app/owner authority verdicts above were computed
            # BEFORE this transaction. A disable/lock committed in that gap
            # (disable_bot, delete_bot or an admin status toggle) leaves the
            # pre-lock verdict stale, yet the code consume + new-token mint
            # below would still hand out a fresh grant to a dead app or a
            # frozen owner. Re-derive both verdicts from authoritative state
            # under the held transaction and fail closed; the early checks
            # remain for clean error ordering.
            _require_app_backing_bot_active(self._db, application_id)
            _require_code_owner_active(self._db, code_record["user_id"])
            cursor = self._db.execute(
                "UPDATE app_oauth_codes SET used = 1 WHERE id = ? AND used = 0",
                (parsed["id"],),
            )
            # SECURITY: fail closed if the driver cannot prove a genuine
            # single-winner claim: None/-1/bool never count as a win.
            consumed = _single_winner_consumed(cursor)
            if consumed is None:
                raise InvalidGrantError(
                    "Authorization code could not be atomically consumed"
                )
            if consumed is False:
                # A concurrent exchange won the single-use claim after our
                # fast-path read above and may already have minted the derived
                # token pair: treat this authenticated loss as a replay and
                # revoke that family too.
                replay_detected = True
                raise InvalidGrantError("Authorization code already used")

            scopes = json.loads(code_record["scopes"])
            token = self._create_token(
                application_id,
                code_record["user_id"],
                scopes,
            )
            if txn_active:
                self._db.commit()
                txn_active = False
        except Exception:
            if txn_active:
                try:
                    self._db.rollback()
                except Exception as rb_exc:  # pragma: no cover - driver failure
                    logger.critical("OAuth code exchange rollback failed: %s", rb_exc)
            raise
        finally:
            if replay_detected:
                # Rollback already discarded the no-op consume; revoke the
                # winning exchange's token family in autocommit so the replay
                # cannot leave an attacker with a working session.
                self.revoke_user_tokens(application_id, code_record["user_id"])

        logger.info(
            f"Code exchanged for tokens: app {application_id}, user {code_record['user_id']}"
        )

        return token

    def refresh_token(
        self,
        application_id: int,
        client_secret: str,
        refresh_token: str,
    ) -> OAuth2Token:
        """
        Refresh an access token.

        Args:
            application_id: Application ID
            client_secret: Client secret
            refresh_token: Refresh token

        Returns:
            New OAuth2Token

        Raises:
            InvalidClientError: Invalid client credentials
            InvalidGrantError: Invalid refresh token
        """
        if not self._config.get("refresh_enabled", True):
            raise InvalidGrantError("Token refresh is disabled")

        client_secret = self._require_client_secret(client_secret)
        refresh_token = self._require_token(refresh_token, "refresh token")

        app = self._db.fetch_one(
            "SELECT id, client_secret_hash FROM app_applications WHERE id = ?",
            (application_id,),
        )

        if not app:
            raise InvalidClientError("Application not found")

        if not verify_token_hash(client_secret, app["client_secret_hash"]):
            raise InvalidClientError("Invalid client secret")

        parsed = parse_oauth_token(refresh_token)
        if not parsed or parsed["token_type"] != "refresh":
            raise InvalidGrantError("Invalid refresh token format")

        token_record = self._db.fetch_one(
            """SELECT id, application_id, user_id, refresh_token_hash, scopes, revoked
               FROM app_oauth_tokens WHERE id = ?""",
            (parsed["id"],),
        )

        if not token_record:
            raise InvalidGrantError("Refresh token not found")

        if token_record["application_id"] != application_id:
            raise InvalidGrantError("Token was not issued to this application")

        if not token_record["refresh_token_hash"]:
            raise InvalidGrantError("No refresh token associated")

        if not verify_token_hash(parsed["secret"], token_record["refresh_token_hash"]):
            raise InvalidGrantError("Invalid refresh token")

        # SECURITY: authenticated refresh-token reuse is a credential-leak
        # signal. The conditional consume below makes each refresh token
        # single-use, but a stolen token redeemed once mints a NEW token pair
        # that stays live when the victim later presents the same (now
        # revoked) token and trips reuse detection. Leaving that replacement
        # pair valid lets an attacker keep a working session after the theft
        # was detected. Revoke the whole family -- every live token for this
        # user on this application -- before reporting the replay. This check
        # runs AFTER secret verification so a stranger who merely guesses a
        # token id cannot force a family-wide revocation (a DoS primitive) or
        # learn that the token was revoked (an existence oracle).
        if token_record["revoked"]:
            self.revoke_user_tokens(application_id, token_record["user_id"])
            raise TokenRevokedError()

        # A refresh token is a long-lived bearer credential that mints BRAND
        # NEW grants, so it needs the same owner-state gate as authorization
        # code exchange. The admin status-toggle disable writes
        # ``account_locked = 1`` straight into ``auth_users`` without revoking
        # ``app_oauth_tokens`` rows; without this check a grant minted before
        # the disable can be refreshed into a fresh grant for the disabled /
        # being-deleted account on any worker. Re-read the authoritative owner
        # row and fail closed on a missing/malformed state (no cross-worker
        # cache is involved here). Checked BEFORE the consume so a rejected
        # refresh does not burn a credential the owner may legitimately reuse
        # after a re-enable.
        _require_code_owner_active(self._db, token_record["user_id"])

        # Same live-state gate for the application's backing bot: a bot
        # disabled without revoking this token row (e.g. written by an older
        # worker) must not keep minting fresh grants through refresh. The
        # authoritative verdict is re-derived under the held transaction
        # below, mirroring exchange_code.
        _require_app_backing_bot_active(self._db, application_id)

        # SECURITY: consume the refresh token atomically. The ``revoked``
        # check above is only a fast-fail — two concurrent refreshes can both
        # read ``revoked = 0`` before either writes. The conditional UPDATE
        # plus strict single-winner guard makes the refresh single-use:
        # exactly one caller can flip revoked from 0 to 1, and everyone else
        # fails. Fail closed when the driver does not expose a genuine int
        # rowcount so the guarantee can never be bypassed.
        # SECURITY: consuming the refresh token and minting its replacement is
        # ONE credential transition. SQLite runs with isolation_level=None, so
        # each execute() commits immediately: back-to-back autocommit writes
        # left a window where the bearer refresh token was already burned but
        # the new grant did not exist. A failure in the new-token INSERT then
        # left the client with no way to refresh, and every concurrent refresh
        # of that grant failed as "already used". Hold the consume and the
        # new-token write in ONE transaction and roll back on any failure;
        # fall back to autocommit only for DB doubles/drivers without
        # transaction control.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        txn_active = supports_txn
        replay_detected = False
        try:
            # SECURITY: the app/owner authority verdicts above were computed
            # BEFORE this transaction. A disable/lock committed in that gap
            # leaves the pre-lock verdict stale, yet the consume + new-token
            # mint below would still hand out a fresh grant to a dead app or
            # a frozen owner. Re-derive both verdicts from authoritative
            # state under the held transaction and fail closed (the rollback
            # in the except path discards the rotation, so a rejected
            # refresh does not burn the credential), mirroring exchange_code.
            _require_app_backing_bot_active(self._db, application_id)
            _require_code_owner_active(self._db, token_record["user_id"])
            cursor = self._db.execute(
                "UPDATE app_oauth_tokens SET revoked = 1 WHERE id = ? AND revoked = 0",
                (parsed["id"],),
            )
            consumed = _single_winner_consumed(cursor)
            if consumed is None:
                raise InvalidGrantError(
                    "Refresh token could not be atomically consumed"
                )
            if consumed is False:
                # A concurrent refresh won the single-use claim after our
                # fast-path read above and may already have minted the derived
                # token pair. Treat this authenticated loss as a replay and
                # revoke that family too: raising alone leaves the winner's
                # replacement session live for a stolen refresh token. Mirrors
                # exchange_code's lost-claim handling.
                replay_detected = True
                raise InvalidGrantError("Refresh token already used")

            scopes = json.loads(token_record["scopes"])
            new_token = self._create_token(
                application_id,
                token_record["user_id"],
                scopes,
            )
            if txn_active:
                self._db.commit()
                txn_active = False
        except Exception:
            if txn_active:
                try:
                    self._db.rollback()
                except Exception as rb_exc:  # pragma: no cover - driver failure
                    logger.critical("OAuth refresh rollback failed: %s", rb_exc)
            raise
        finally:
            if replay_detected:
                # Rollback already discarded the no-op consume; revoke the
                # winning refresh's token family in autocommit so the replay
                # cannot leave an attacker with a working session.
                self.revoke_user_tokens(application_id, token_record["user_id"])

        logger.info(
            f"Token refreshed: app {application_id}, user {token_record['user_id']}"
        )

        return new_token

    def verify_access_token(self, access_token: str) -> Dict[str, Any]:
        """
        Verify an access token.

        Args:
            access_token: Access token

        Returns:
            Dict with token info

        Raises:
            InvalidGrantError: Invalid token
            TokenExpiredError: Token expired
            TokenRevokedError: Token revoked
        """
        access_token = self._require_token(access_token, "access token")
        parsed = parse_oauth_token(access_token)
        if not parsed or parsed["token_type"] != "access":
            raise InvalidGrantError("Invalid access token format")

        token_record = self._db.fetch_one(
            """SELECT id, application_id, user_id, access_token_hash, scopes,
                      expires_at, revoked
               FROM app_oauth_tokens WHERE id = ?""",
            (parsed["id"],),
        )

        if not token_record:
            raise InvalidGrantError("Access token not found")

        if token_record["revoked"]:
            raise TokenRevokedError()

        # SECURITY: verify the token secret hash BEFORE checking expiry.
        # This avoids a timing side-channel where a non-holder can
        # distinguish valid-but-expired tokens from invalid tokens by
        # measuring response time.
        if not verify_token_hash(parsed["secret"], token_record["access_token_hash"]):
            raise InvalidGrantError("Invalid access token")

        # Same bounded, fail-closed expiry gate as the authorization-code path
        # above: a corrupt/out-of-range stored expiry must deny, not grant a
        # permanent credential or escape as a TypeError (500).
        if is_expired(token_record["expires_at"], self._current_time()):
            raise TokenExpiredError()

        # SECURITY: an access token is a long-lived bearer credential that
        # authenticates API requests directly, so it needs the same live-owner
        # gate as code exchange and refresh. The admin status-toggle disable
        # writes ``account_locked = 1`` straight into ``auth_users`` without
        # revoking ``app_oauth_tokens``; without this check a grant minted
        # before the disable keeps authenticating a disabled/being-deleted
        # account on every worker for the rest of its lifetime (no cross-worker
        # cache is involved here). Re-read the authoritative owner row and fail
        # closed on a missing/malformed state. Checked before the last_used_at
        # write so a denied verification does not touch the token row.
        _require_code_owner_active(self._db, token_record["user_id"])

        try:
            self._db.execute(
                "UPDATE app_oauth_tokens SET last_used_at = ? WHERE id = ?",
                (self._current_time(), token_record["id"]),
            )
        except Exception as exc:
            logger.error(
                f"Failed to update last_used_at for OAuth token "
                f"{token_record['id']}: {exc}"
            )

        return {
            "token_id": token_record["id"],
            "application_id": token_record["application_id"],
            "user_id": token_record["user_id"],
            "scopes": json.loads(token_record["scopes"]),
            "expires_at": token_record["expires_at"],
        }

    def revoke_token(self, token: str, user_id: Optional[int] = None) -> bool:
        """
        Revoke an access or refresh token.

        SECURITY: the caller must present the real token secret (verified
        in constant time against the stored hash) and, when ``user_id`` is
        supplied, must own the token record. Unknown IDs return False.

        Args:
            token: Token to revoke
            user_id: Optional owner that must match the token's user

        Returns:
            True if revoked
        """
        parsed = parse_oauth_token(token)
        if not parsed:
            return False

        if parsed["token_type"] not in ("access", "refresh"):
            return False

        token_record = self._db.fetch_one(
            """SELECT id, application_id, user_id, access_token_hash,
                      refresh_token_hash, revoked
               FROM app_oauth_tokens WHERE id = ?""",
            (parsed["id"],),
        )

        # Fail closed: a nonexistent ID is never a silent success.
        if not token_record:
            return False

        hash_column = (
            "access_token_hash"
            if parsed["token_type"] == "access"
            else "refresh_token_hash"
        )
        expected_hash = token_record[hash_column]
        if not expected_hash or not verify_token_hash(parsed["secret"], expected_hash):
            logger.warning(
                f"Token revocation denied for {parsed['id']}: secret mismatch"
            )
            return False

        # SECURITY: only a genuine int owner id from the authoritative
        # ``app_oauth_tokens`` row may attest that the caller owns the
        # token. A malformed-but-coercible value (7.0 for caller 7,
        # True for caller 1) compares equal to a non-owner and would let
        # them revoke someone else's token with the real secret. Require
        # a genuine int owner id and fail closed; ``type()`` (not
        # ``isinstance``) also rejects ``bool``, an int subclass.
        token_owner_id = token_record["user_id"]
        if user_id is not None and not (
            type(token_owner_id) is int and token_owner_id == int(user_id)
        ):
            logger.warning(
                f"Token revocation denied for {parsed['id']}: "
                f"user {user_id} does not own the token"
            )
            return False

        self._db.execute(
            "UPDATE app_oauth_tokens SET revoked = 1 WHERE id = ?",
            (parsed["id"],),
        )

        logger.debug(f"Token revoked: {parsed['id']}")
        return True

    def revoke_user_tokens(self, application_id: int, user_id: int) -> int:
        """
        Revoke all tokens for a user on an application.

        Args:
            application_id: Application ID
            user_id: User ID

        Returns:
            Number of tokens revoked
        """
        result = self._db.execute(
            """UPDATE app_oauth_tokens SET revoked = 1
               WHERE application_id = ? AND user_id = ? AND revoked = 0""",
            (application_id, user_id),
        )

        count = result.rowcount if hasattr(result, "rowcount") else 0
        logger.debug(f"Revoked {count} tokens for app {application_id}, user {user_id}")
        return count

    def _create_token(
        self,
        application_id: int,
        user_id: int,
        scopes: List[str],
    ) -> OAuth2Token:
        """Create a new OAuth2 token pair."""
        # Last line of defence: no token may ever carry a scope the owning
        # application is not permitted to grant, even if a caller reached this
        # helper with a hand-crafted scope list.
        scopes = self._require_scopes_for_app(
            application_id, self._require_scopes(scopes)
        )
        # SECURITY: this helper performs the actual token INSERT, so it is
        # the last line of defence for live owner/app state as well as for
        # scope. ``exchange_code`` and ``refresh_token`` gate before calling
        # it, but a direct call minted a long-lived access/refresh pair for a
        # locked, being-deleted, or missing owner -- or for an application
        # whose backing bot was disabled -- reviving the moment the lockout
        # lapsed or a deletion was cancelled. Re-read both live states here
        # and fail closed, mirroring the authorization-code mint gate.
        _require_app_backing_bot_active(self._db, application_id)
        _require_code_owner_active(self._db, user_id)
        token_id = generate_snowflake_id()
        now = self._current_time()
        expires_at = now + int(self._config.get("token_expiry_seconds", 604800)) * 1000

        access_token, access_hash = generate_access_token(token_id)

        refresh_token = None
        refresh_hash = None
        if self._config.get("refresh_enabled", True):
            refresh_token, refresh_hash = generate_refresh_token(token_id)

        self._db.execute(
            """INSERT INTO app_oauth_tokens
               (id, application_id, user_id, access_token_hash, refresh_token_hash,
                scopes, expires_at, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                token_id,
                application_id,
                user_id,
                access_hash,
                refresh_hash,
                json.dumps(scopes),
                expires_at,
                now,
            ),
        )

        return OAuth2Token(
            id=token_id,
            application_id=application_id,
            user_id=user_id,
            access_token_hash=access_hash,
            refresh_token_hash=refresh_hash,
            scopes=scopes,
            expires_at=expires_at,
            created_at=now,
            access_token=access_token,
            refresh_token=refresh_token,
        )
