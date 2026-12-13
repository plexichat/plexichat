"""
OAuth State Management - Server-side CSRF protection.

This module provides secure server-side storage for OAuth state tokens,
preventing CSRF attacks during the OAuth authorization flow.

Security model:
- State tokens are generated server-side with high entropy
- States are stored in database with short TTL (default 10 minutes)
- Each state can only be used once (marked as used after verification)
- States are bound to specific provider and redirect URI
- Optional nonce support for OpenID Connect providers
- Optional PKCE challenge storage for public clients

Configuration (in oauth section of config.yaml):
    state_ttl_seconds: 600       # How long states are valid (default: 10 minutes)
    state_token_bytes: 32        # Entropy for state tokens (default: 32 bytes)
    nonce_token_bytes: 32        # Entropy for OIDC nonce (default: 32 bytes)
    cleanup_on_verify: true      # Clean expired states on each verify (default: true)
    max_states_per_ip: 10        # Max pending states per IP (0 = unlimited)
"""

import re
import secrets
import hashlib
from dataclasses import dataclass, field
from typing import Optional, Dict, Any, Tuple

import utils.logger as logger
from src.core.base import timestamp_ms, generate_id

from ..tokens import is_expired


# Default configuration values
DEFAULT_STATE_TTL_SECONDS = 600  # 10 minutes
DEFAULT_STATE_TOKEN_BYTES = 32
DEFAULT_NONCE_TOKEN_BYTES = 32
DEFAULT_CLEANUP_ON_VERIFY = True
DEFAULT_MAX_STATES_PER_IP = 10

# A state token is a login-CSRF bearer credential and an OIDC nonce binds the
# ID token to the authorization request; both must carry at least 128 bits of
# CSPRNG entropy. These are floors, not defaults: a legacy/typo'd configured
# byte count is clamped UP, and an unusable value falls back to the safe default
# instead of silently weakening the token. Mirrors the invite/webhook/API-token
# generator floors so a bad config entry cannot undermine the whole flow.
_MIN_STATE_TOKEN_BYTES = 16
_MIN_NONCE_TOKEN_BYTES = 16

# Hard ceilings mirroring the floors above. The malformed-config fix made
# junk values fall back to the defaults, but a *validly typed* absurd value
# still sailed through unbounded: ``secrets.token_urlsafe(10**30)`` raises
# ``OverflowError`` (and a merely huge count such as 10**9 makes every login
# attempt allocate/hash gigabytes), ``now + ttl_seconds * 1000`` with a huge
# TTL overflows PostgreSQL's bigint ``expires_at`` (and lands past the
# year-2100 expiry gate in ``is_expired`` on SQLite), and a huge
# ``max_states_per_ip`` is bound straight into the guarded INSERT. Negative
# TTL/cap values were likewise accepted (a negative cap silently reads as
# "unlimited" via the ``<= 0`` check). Ceilings sit far above the shipped
# defaults (32 bytes / 600s / 10) while keeping every derived value inside
# the types that consume it.
_MAX_STATE_TOKEN_BYTES = 64
_MAX_NONCE_TOKEN_BYTES = 64
_MAX_STATE_TTL_SECONDS = 3600  # 1 hour: generous for an interactive login
_MAX_STATES_PER_IP_CEILING = 10_000

# Mirrors _MAX_OAUTH_IDENTITY_LENGTH in core/auth/managers/oauth.py: the
# provider bound enforced at the oauth_login identity lookup. The provider
# name is stored in a TEXT column and later compared for exact equality, so
# the state boundary enforces the same bound.
_MAX_OAUTH_PROVIDER_LENGTH = 512
_MALFORMED_PROVIDER_LITERALS = frozenset({"none", "true", "false", "null"})


def _is_well_formed_oauth_provider(value: object) -> bool:
    """True only for a bounded opaque-string provider name.

    SECURITY: ``create_state``/``verify_state`` bind a flow to its provider
    the way ``oauth_login`` binds an identity to ``(provider, external_id)``.
    Accepting a non-string provider collapses distinct malformed assertions
    onto one stored row -- SQLite TEXT affinity binds boolean ``True`` and
    integer ``1`` alike as ``"1"``, minting a state a later ``"1"`` verify
    accepts -- while list/dict/None providers crash the binding outright.
    Direct/internal callers bypass the HTTP route's provider allow-list, so
    this boundary accepts only a non-empty ``str`` of bounded length with no
    whitespace/control characters and no stringified missing-value literal.
    """
    if not isinstance(value, str):
        return False
    if not value or len(value) > _MAX_OAUTH_PROVIDER_LENGTH:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    return value.lower() not in _MALFORMED_PROVIDER_LITERALS


# Mirrors MAX_REDIRECT_URI_LENGTH in core/applications/validation.py (and the
# webhook redirect bound): a redirect URI is stored in a TEXT column and later
# compared for exact equality, so the state boundary enforces the same bound.
_MAX_OAUTH_REDIRECT_URI_LENGTH = 2048


def _is_well_formed_oauth_redirect_uri(value: object) -> bool:
    """True only for a bounded opaque-string redirect URI.

    SECURITY: ``create_state``/``verify_state`` bind a flow to its redirect
    URI exactly as they bind it to its provider. Before this check a
    non-string redirect crashed the INSERT (``None`` against NOT NULL,
    list/dict against the DB binding) or collapsed via SQLite TEXT affinity
    onto its string form (``12345`` minted a state a later ``"12345"``
    verify accepts), and an empty/whitespace/control-bearing value minted a
    state bound to no real callback. Direct/internal callers bypass the HTTP
    route's redirect allow-list, so this boundary accepts only a non-empty
    ``str`` of bounded length with no whitespace/control characters. Whether
    the URI is *allowed* for the provider stays the route's allow-list job.
    """
    if not isinstance(value, str):
        return False
    if not value or len(value) > _MAX_OAUTH_REDIRECT_URI_LENGTH:
        return False
    return not any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


# Mirrors the route's code_challenge grammar (_PKCE_CHALLENGE_RE in
# api/routes/auth/oauth.py): an S256 challenge is BASE64URL(SHA256(verifier))
# and the route accepts 43-128 unreserved characters for it.
_PKCE_CHALLENGE_PATTERN = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


def _is_well_formed_oauth_pkce_challenge(value: object) -> bool:
    """True only for ``None`` (no PKCE bound) or a well-formed challenge.

    SECURITY: ``create_state`` binds a flow to its PKCE challenge exactly as
    it binds it to its provider/redirect URI: the value is stored in a TEXT
    column and later returned on the verified state for the callback to
    check the ``code_verifier`` against. Before this check a non-string
    challenge collapsed via SQLite TEXT affinity onto its string form
    (``12345`` minted a state bound to ``"12345"``) or crashed the DB binding
    (list/dict), an empty challenge minted a state the callback treats as
    carrying no PKCE binding at all (``if state_record.pkce_challenge:``
    skips verifier checking -- a silent PKCE downgrade), and a
    whitespace/control-bearing, short or oversized challenge minted a state
    bound to a value no S256 derivation can produce. Direct/internal callers
    bypass the HTTP route's challenge grammar, so this boundary accepts only
    ``None`` or a 43-128 char unreserved string.
    """
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    return _PKCE_CHALLENGE_PATTERN.fullmatch(value) is not None


# A stored nonce is the SHA-256 hexdigest of the raw nonce (see
# ``_hash_token``): exactly 64 lowercase hex characters.
_NONCE_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _is_well_formed_oauth_nonce_hash(value: object) -> bool:
    """True only for ``None`` (no nonce bound) or a well-formed nonce hash.

    SECURITY: ``verify_state`` returns the stored ``nonce_hash`` on the
    verified record for the callback to bind the ID token against, exactly
    as it returns the PKCE challenge. Before this check an empty stored
    hash was treated by the callback (``if stored_nonce_hash or ...``) and
    by ``verify_nonce`` (``if not stored_nonce_hash: return True``) as
    "no nonce bound", silently downgrading a nonce-bound OIDC flow to one
    with no nonce check at all; a non-string collapsed via TEXT affinity
    onto its string form, and a whitespace/short/oversized/non-hex value
    could never match the re-hashed presented nonce. ``create_state``
    only ever mints ``_hash_token`` output, so this boundary accepts only
    ``None`` or a 64-char lowercase hex digest.
    """
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    return _NONCE_HASH_PATTERN.fullmatch(value) is not None


# Authoritative, race-free enforcement of ``max_states_per_ip``. The previous
# code did a plain ``SELECT COUNT(*) ... >= max`` (_check_ip_rate_limit) and a
# separate INSERT later in create_state(). Under concurrency two creators could
# both observe ``count == max - 1`` and both insert, exceeding the cap by the
# number of racing workers. Folding the count guard into the INSERT makes the
# compare and the "increment" a single statement: the database serialises the
# check with the write, so exactly ``max`` states can be pending at once.
# ``?`` placeholders are converted to ``%s`` for PostgreSQL by the Database
# layer (same as every other query in this module).
_ATOMIC_STATE_INSERT_SQL = """
INSERT INTO auth_oauth_states
    (id, state_hash, provider, redirect_uri, created_at, expires_at,
     nonce_hash, pkce_challenge, ip_address, cookie_issued)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (
    SELECT COUNT(*) FROM auth_oauth_states
    WHERE ip_address = ? AND used = 0 AND expires_at > ?
) < ?
"""


def _state_ip_bucket(ip_address: Optional[str]) -> Optional[str]:
    """Canonical pending-state bucket key for a client IP.

    The trusted-proxy resolver hands back the *wire* spelling of an
    X-Forwarded-For hop verbatim. Counting pending states with that raw string
    lets one host rotate equivalent spellings (IPv6 compressed/expanded/upper
    case, IPv4-mapped forms, zone ids) and get a fresh ``max_states_per_ip``
    budget for every spelling. Fold every source through the shared principal
    normalizer instead, and collapse anything unusable onto
    ``UNKNOWN_IP_PRINCIPAL`` so malformed input cannot select a caller-chosen
    bucket either.

    A genuinely absent IP (``None``) keeps the historic "no IP, no cap, NULL
    column" behaviour; an empty string is malformed and lands in the shared
    bucket. This helper MUST be applied symmetrically -- both when the row is
    written and when the pending-state count is read -- because a canonical
    query cannot see raw-spelled rows and vice versa.

    Pre-fix rows that were written with a raw non-canonical spelling age out
    with their TTL; all newly minted rows share one canonical bucket.
    """
    # Imported lazily: src.core.ratelimit.__init__ reads app config at import
    # time, which is not set up when this module is imported by the auth stack.
    from src.core.auth.rate_limit_ip_principal import UNKNOWN_IP_PRINCIPAL
    from src.core.ratelimit.manager.principals import (
        INVALID_IP_PRINCIPAL,
        normalise_ip_address,
    )

    if ip_address is None:
        return None
    normalised = normalise_ip_address(ip_address)
    if normalised in (None, INVALID_IP_PRINCIPAL):
        return UNKNOWN_IP_PRINCIPAL
    return normalised


def _ip_advisory_lock_pair(ip_address: str) -> Tuple[int, int]:
    """Stable int4 pair for ``pg_advisory_xact_lock(int, int)``.

    The per-IP pending-state cap must be serialised under PostgreSQL's READ
    COMMITTED isolation: two concurrent INSERTs would otherwise evaluate the
    guard subquery against the same snapshot before either commits. A hash of
    the IP keeps unrelated IPs from contending; collisions only over-serialise.
    """
    digest = hashlib.sha256(ip_address.encode("utf-8")).digest()
    value = int.from_bytes(digest[:8], "big")
    return (value & 0x7FFFFFFF, (value >> 31) & 0x7FFFFFFF)


def _state_ip_principal(ip_address: Optional[str]) -> Optional[str]:
    """Canonical principal that charges the per-IP pending-state cap.

    ``ip_address`` comes from the trusted-proxy resolver, so a caller behind a
    trusted proxy controls its spelling through ``X-Forwarded-For``. Keying the
    pending-state cap on the raw string let one host rotate case / IPv6
    zero-compression / IPv4-mapped aliases / whitespace / junk and mint a fresh
    set of pending states for every spelling. Route every provided value
    through :func:`canonical_rate_limit_ip`: parseable spellings of one host
    collapse to one principal, and unparseable text folds onto the shared
    ``UNKNOWN_IP_PRINCIPAL`` bucket instead of a per-string bucket. A genuinely
    absent IP remains unmetered, as before.

    This is composed with :func:`_state_ip_bucket` at every call site: the
    bucket normalizer (DEV) and the rate-limit principal (FIX) must agree on a
    single key so the advisory check, the advisory lock, the row write and the
    guarded COUNT all charge the same pending-state budget.
    """
    # Use the exact key the row itself is stored under. Canonicalising twice
    # (once through the bucket normalizer, again through the rate-limit
    # principal, which maps the sentinel itself to "unknown") would store and
    # count different keys, so rotated junk spellings would each get a fresh
    #     budget instead of sharing the shared unknown-IP floor.
    return _state_ip_bucket(ip_address)


@dataclass
class OAuthState:
    """OAuth state record for CSRF protection."""

    id: int
    """Unique state record ID (snowflake)."""

    state_hash: str
    """SHA-256 hash of the state token."""

    provider: str
    """OAuth provider name (google, github, microsoft, etc.)."""

    redirect_uri: str
    """The redirect URI for this authorization request."""

    created_at: int
    """Unix timestamp (milliseconds) when state was created."""

    expires_at: int
    """Unix timestamp (milliseconds) when state expires."""

    used: bool = False
    """Whether this state has been consumed."""

    nonce: Optional[str] = None
    """Optional nonce for OpenID Connect (stored as hash)."""

    pkce_challenge: Optional[str] = None
    """Optional PKCE code_challenge for public clients."""

    ip_address: Optional[str] = None
    """IP address that initiated the OAuth flow (for audit)."""

    cookie_issued: bool = False
    """Whether a state-binding HttpOnly cookie was handed to the browser.

    When true, the callback MUST see the matching cookie or the flow is
    rejected (login-CSRF defense)."""

    # Not stored in DB, only set on creation
    state_token: Optional[str] = field(default=None, repr=False)
    """The actual state token (only available on creation)."""

    nonce_value: Optional[str] = field(default=None, repr=False)
    """The actual nonce value (only available on creation)."""


class OAuthStateManager:
    """
    Manages OAuth state tokens for CSRF protection.

    States are stored in the database with automatic expiration.
    Each state can only be used once to prevent replay attacks.

    Configuration options (passed in config dict):
        state_ttl_seconds: How long states are valid (default: 600)
        state_token_bytes: Entropy for state tokens (default: 32)
        nonce_token_bytes: Entropy for OIDC nonce (default: 32)
        cleanup_on_verify: Clean expired states on verify (default: true)
        max_states_per_ip: Max pending states per IP, 0=unlimited (default: 10)
    """

    def __init__(self, db, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the OAuth state manager.

        Args:
            db: Database instance.
            config: Optional OAuth configuration dict.
        """
        self._db = db
        # A non-dict config (the raw ``oauth`` section threaded in by
        # ``auth.setup`` can be a mistyped scalar/list) must resolve to the
        # shipped defaults, not crash every ``_get_config`` lookup.
        self._config = config if isinstance(config, dict) else {}
        self._ensure_table()
        logger.debug("OAuth state manager initialized")

    def _get_config(self, key: str, default: Any) -> Any:
        """Get configuration value with default."""
        if not isinstance(self._config, dict):
            return default
        return self._config.get(key, default)

    @staticmethod
    def _config_int(value: Any, default: int) -> int:
        """Resolve a configured integer, failing closed to ``default``.

        Bool/None/non-numeric/non-finite values resolve to ``default``
        instead of reaching a comparison or multiplication that raises
        (``int(float("inf"))`` raises ``OverflowError``, which the
        ``(TypeError, ValueError)`` catches elsewhere missed).
        """
        if isinstance(value, bool) or value is None:
            return default
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return default

    @staticmethod
    def _config_int_in_range(
        value: Any, default: int, minimum: int, maximum: int
    ) -> int:
        """Resolve a configured integer only inside ``[minimum, maximum]``.

        Fail closed to ``default`` (which callers keep inside the range)
        for malformed values (via :meth:`_config_int`) and for validly
        typed but out-of-range values alike -- a negative or absurd TTL or
        per-IP cap is a typo, not an instruction to mint never-expiring
        states or to disable the cap. Mirrors
        ``ratelimit.config_validation.coerce_config_int``.
        """
        resolved = OAuthStateManager._config_int(value, default)
        return resolved if minimum <= resolved <= maximum else default

    @staticmethod
    def _bounded_token_bytes(
        value: Any, floor: int, default: int, ceiling: int
    ) -> int:
        """Clamp a configured CSPRNG byte count into ``[floor, ceiling]``.

        Fail closed: a malformed value (bool, string junk, None) resolves to
        the safe default rather than a short draw, any integer below the
        floor is raised to it, and any integer above the ceiling is lowered
        to it so ``secrets.token_urlsafe`` can never be asked to draw (or
        fail to draw) an absurd number of bytes. Both defaults lie inside
        the range.
        """
        return min(
            ceiling,
            max(
                floor,
                OAuthStateManager._config_int(value, default),
            ),
        )

    def _ensure_table(self) -> None:
        """Create the OAuth states table if it doesn't exist."""
        schema = """
        CREATE TABLE IF NOT EXISTS auth_oauth_states (
            id INTEGER PRIMARY KEY,
            state_hash TEXT NOT NULL UNIQUE,
            provider TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER DEFAULT 0,
            nonce_hash TEXT,
            pkce_challenge TEXT,
            ip_address TEXT,
            cookie_issued INTEGER DEFAULT 0
        )
        """
        # Convert for PostgreSQL if needed
        if hasattr(self._db, "convert_schema"):
            schema = self._db.convert_schema(schema)
        self._db.execute(schema)

        # Lazy column addition for databases created before cookie binding.
        try:
            self._db.fetch_one("SELECT cookie_issued FROM auth_oauth_states LIMIT 1")
        except Exception:
            try:
                col = (
                    self._db.convert_schema(
                        "ALTER TABLE auth_oauth_states ADD COLUMN cookie_issued INTEGER DEFAULT 0"
                    )
                    if hasattr(self._db, "convert_schema")
                    else "ALTER TABLE auth_oauth_states ADD COLUMN cookie_issued INTEGER DEFAULT 0"
                )
                self._db.execute(col)
            except Exception as exc:
                # Expected when a concurrent process already added the column;
                # anything else is worth seeing.
                logger.debug(f"oauth state cookie_issued column add skipped: {exc}")

        # Index for cleanup queries
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_oauth_states_expires ON auth_oauth_states(expires_at)"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_oauth_states_hash ON auth_oauth_states(state_hash)"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_oauth_states_ip ON auth_oauth_states(ip_address)"
        )
        logger.debug("OAuth states table ready")

    def _generate_id(self) -> int:
        """Generate a snowflake ID."""
        return generate_id()

    def _current_time(self) -> int:
        """Get current Unix timestamp in milliseconds."""
        return timestamp_ms()

    def _hash_token(self, token: str) -> str:
        """Hash a token for storage using SHA-256."""
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def verify_nonce(
        self,
        stored_nonce_hash: Optional[str],
        presented_nonce: Optional[str],
    ) -> bool:
        """
        Verify a presented OIDC nonce against the stored hash (M6).

        The raw nonce is never persisted — only its SHA-256 hash is stored
        with the state record. Verification re-hashes the presented value
        and compares in constant time.

        Fail-closed semantics:
          - No nonce bound to this state (stored hash is None) -> True
            (caller skips the check; non-OIDC provider).
          - Stored hash present but malformed (empty/non-string/non-hex
            digest) -> False; only ``None`` means "no nonce bound" --
            see ``_is_well_formed_oauth_nonce_hash``.
          - Nonce bound but presented value missing/empty -> False.
          - Mismatch -> False.

        Args:
            stored_nonce_hash: SHA-256 hex digest stored with the state.
            presented_nonce: Raw ``nonce`` claim from the IdP id_token.

        Returns:
            True only on match (or when no nonce was bound).
        """
        if stored_nonce_hash is None:
            return True
        if not _is_well_formed_oauth_nonce_hash(stored_nonce_hash):
            return False
        if not presented_nonce or not isinstance(presented_nonce, str):
            return False
        candidate_hash = self._hash_token(presented_nonce)
        try:
            return secrets.compare_digest(candidate_hash, stored_nonce_hash)
        except Exception:
            return False

    def _check_ip_rate_limit(self, ip_address: Optional[str]) -> bool:
        """
        Check if IP has too many pending states.

        Returns True if within limit, False if rate limited.
        """
        # Sanitise here too: this raw value used to reach ``<= 0`` below and
        # raise TypeError on a mistyped config, even when create_state had
        # already sanitised its own copy.
        # Range-bounded: a negative cap must not read as "unlimited" and a
        # huge cap must not reach the guarded INSERT's bound parameter.
        max_states = self._config_int_in_range(
            self._get_config("max_states_per_ip", DEFAULT_MAX_STATES_PER_IP),
            DEFAULT_MAX_STATES_PER_IP,
            0,
            _MAX_STATES_PER_IP_CEILING,
        )

        # Canonicalize the count key exactly as create_state canonicalizes the
        # stored ip_address (DEV bucket normalizer), then fold it through the
        # rate-limit principal (FIX). Passing a raw resolver spelling here would
        # make the guard blind to rows stored under any equivalent spelling.
        bucket_ip = _state_ip_bucket(ip_address)
        principal = _state_ip_principal(
            bucket_ip if bucket_ip is not None else ip_address
        )
        if max_states <= 0 or bucket_ip is None or principal is None:
            return True  # No limit or no usable IP

        now = self._current_time()
        row = self._db.fetch_one(
            """SELECT COUNT(*) as count FROM auth_oauth_states 
               WHERE ip_address = ? AND used = 0 AND expires_at > ?""",
            (principal, now),
        )

        count = row["count"] if row else 0
        if count >= max_states:
            logger.warning(
                f"OAuth state rate limit exceeded for IP {principal}: {count} pending states"
            )
            return False

        return True

    def create_state(
        self,
        provider: str,
        redirect_uri: str,
        include_nonce: bool = False,
        pkce_challenge: Optional[str] = None,
        ip_address: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        cookie_issued: bool = False,
    ) -> Optional[OAuthState]:
        """
        Create a new OAuth state for CSRF protection.

        Args:
            provider: OAuth provider name.
            redirect_uri: The redirect URI for this request.
            include_nonce: Whether to generate a nonce (for OIDC).
            pkce_challenge: Optional PKCE challenge for public clients.
            ip_address: Client IP address for audit.
            ttl_seconds: Custom TTL (default from config or 600s).
            cookie_issued: Whether a state-binding HttpOnly cookie accompanies
                this state; if so the callback requires it to match.

        Returns:
            OAuthState with state_token set (only available on creation),
            or None if rate limited.
        """
        # SECURITY: fail closed before any INSERT on a malformed provider --
        # see _is_well_formed_oauth_provider. No state row may be minted
        # under a collapsed/crashing provider binding.
        if not _is_well_formed_oauth_provider(provider):
            logger.warning("OAuth state creation refused: malformed provider")
            return None
        # SECURITY: fail closed before any INSERT on a malformed redirect
        # URI -- see _is_well_formed_oauth_redirect_uri. No state row may be
        # minted under a collapsed/crashing/empty callback binding.
        if not _is_well_formed_oauth_redirect_uri(redirect_uri):
            logger.warning("OAuth state creation refused: malformed redirect_uri")
            return None
        # SECURITY: fail closed before any INSERT on a malformed PKCE
        # challenge -- see _is_well_formed_oauth_pkce_challenge. No state row
        # may be minted under a collapsed/crashing/PKCE-skippable binding.
        if not _is_well_formed_oauth_pkce_challenge(pkce_challenge):
            logger.warning("OAuth state creation refused: malformed pkce_challenge")
            return None
        # The per-IP pending-state cap is enforced AUTHORITATIVELY by the
        # guarded INSERT below. _check_ip_rate_limit used to be a separate
        # SELECT here; combined with the later plain INSERT it was a
        # check-then-write TOCTOU (N racing creators could all observe
        # `count == max - 1` and all insert). Keep it as a cheap advisory
        # fast-fail only -- the guarded write is the one that counts.
        # Range-bounded: a negative cap must not read as "unlimited" and a
        # huge cap must not reach the guarded INSERT's bound parameter.
        max_states = self._config_int_in_range(
            self._get_config("max_states_per_ip", DEFAULT_MAX_STATES_PER_IP),
            DEFAULT_MAX_STATES_PER_IP,
            0,
            _MAX_STATES_PER_IP_CEILING,
        )
        # One canonical key for the advisory check, the advisory lock, the row
        # write and the guarded count. DEV normalizes through the ratelimit
        # bucket helper; FIX folds that through canonical_rate_limit_ip so
        # rotated X-Forwarded-For spellings cannot mint a fresh budget.
        # Canonicalizing only some of those sides reopens the per-IP cap.
        bucket_ip = _state_ip_bucket(ip_address)
        principal = _state_ip_principal(
            bucket_ip if bucket_ip is not None else ip_address
        )
        # The advisory check canonicalizes again internally; passing the
        # already-canonical bucket keeps both call sites consistent.
        if max_states > 0 and not self._check_ip_rate_limit(bucket_ip):
            return None

        state_id = self._generate_id()
        now = self._current_time()

        # Get TTL from config or use default (10 minutes). A malformed
        # configured or caller-supplied TTL resolves to the default instead
        # of raising on ``int(...)`` / ``ttl_seconds * 1000`` below, and a
        # validly typed but out-of-range TTL does the same: zero/negative
        # would mint an instantly-expired state, and a huge one overflows
        # the bigint ``expires_at`` column (and the year-2100 expiry gate
        # in ``is_expired``) while stretching the login-CSRF window for
        # as long as it survives.
        raw_ttl = (
            self._get_config("state_ttl_seconds", DEFAULT_STATE_TTL_SECONDS)
            if ttl_seconds is None
            else ttl_seconds
        )
        ttl_seconds = self._config_int_in_range(
            raw_ttl,
            DEFAULT_STATE_TTL_SECONDS,
            1,
            _MAX_STATE_TTL_SECONDS,
        )

        expires_at = now + (ttl_seconds * 1000)

        # Get token entropy from config, clamped to a >=128-bit floor and a
        # sane ceiling. An undersized or malformed configured byte count can
        # never shorten a login-CSRF state or an OIDC nonce below the entropy
        # the flow assumes, and an oversized one can never make
        # ``token_urlsafe`` allocate (or overflow on) an absurd draw.
        state_token_bytes = self._bounded_token_bytes(
            self._get_config("state_token_bytes", DEFAULT_STATE_TOKEN_BYTES),
            _MIN_STATE_TOKEN_BYTES,
            DEFAULT_STATE_TOKEN_BYTES,
            _MAX_STATE_TOKEN_BYTES,
        )
        nonce_token_bytes = self._bounded_token_bytes(
            self._get_config("nonce_token_bytes", DEFAULT_NONCE_TOKEN_BYTES),
            _MIN_NONCE_TOKEN_BYTES,
            DEFAULT_NONCE_TOKEN_BYTES,
            _MAX_NONCE_TOKEN_BYTES,
        )

        # Generate state token
        state_token = secrets.token_urlsafe(state_token_bytes)
        state_hash = self._hash_token(state_token)

        # Generate nonce if requested (for OIDC)
        nonce_value = None
        nonce_hash = None
        if include_nonce:
            nonce_value = secrets.token_urlsafe(nonce_token_bytes)
            nonce_hash = self._hash_token(nonce_value)

        # Store in database. The per-IP cap guard lives IN the INSERT, so the
        # compare and the "increment" cannot be split by another worker.
        # PostgreSQL READ COMMITTED needs an explicit per-IP advisory xact lock
        # so two INSERTs cannot both evaluate the guard against one snapshot;
        # SQLite's single-writer transaction already serialises the statement.
        # Both the stored column and the guard's COUNT predicate use the SAME
        # canonical principal: a canonical query cannot see raw-spelled rows
        # (and vice versa), so canonicalizing only one side would reopen the
        # per-IP cap to rotated X-Forwarded-For spellings.
        is_postgres = getattr(self._db, "type", "") == "postgres"
        guarded = principal is not None and max_states > 0
        if is_postgres and guarded:
            self._db.begin_transaction()
        try:
            if is_postgres and guarded and principal is not None:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    _ip_advisory_lock_pair(principal),
                )
            if guarded:
                cursor = self._db.execute(
                    _ATOMIC_STATE_INSERT_SQL,
                    (
                        state_id,
                        state_hash,
                        provider,
                        redirect_uri,
                        now,
                        expires_at,
                        nonce_hash,
                        pkce_challenge,
                        principal,
                        1 if cookie_issued else 0,
                        # Guard params: count still-pending states for this IP.
                        principal,
                        now,
                        max_states,
                    ),
                )
                inserted = getattr(cursor, "rowcount", 0) == 1
            else:
                self._db.execute(
                    """INSERT INTO auth_oauth_states
                       (id, state_hash, provider, redirect_uri, created_at, expires_at,
                        nonce_hash, pkce_challenge, ip_address, cookie_issued)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        state_id,
                        state_hash,
                        provider,
                        redirect_uri,
                        now,
                        expires_at,
                        nonce_hash,
                        pkce_challenge,
                        principal,
                        1 if cookie_issued else 0,
                    ),
                )
                inserted = True
            if is_postgres and guarded:
                self._db.commit()
        except Exception:
            if is_postgres and guarded:
                try:
                    self._db.rollback()
                except Exception as rollback_error:
                    logger.debug(
                        f"oauth state insert rollback failed: {rollback_error}"
                    )
            raise

        if not inserted:
            logger.warning(
                f"OAuth state rate limit exceeded for IP {principal}: "
                f"{max_states} pending states"
            )
            return None

        logger.debug(
            f"Created OAuth state for {provider}, expires in {ttl_seconds}s, IP={ip_address}"
        )

        return OAuthState(
            id=state_id,
            state_hash=state_hash,
            provider=provider,
            redirect_uri=redirect_uri,
            created_at=now,
            expires_at=expires_at,
            used=False,
            nonce=nonce_hash,
            pkce_challenge=pkce_challenge,
            ip_address=principal,
            cookie_issued=cookie_issued,
            state_token=state_token,
            nonce_value=nonce_value,
        )

    def verify_state(
        self,
        state_token: str,
        provider: str,
        redirect_uri: str,
    ) -> Tuple[bool, Optional[OAuthState], Optional[str]]:
        """
        Verify and consume an OAuth state token.

        Args:
            state_token: The state token from the callback.
            provider: Expected OAuth provider.
            redirect_uri: Expected redirect URI.

        Returns:
            Tuple of (valid, state_record, error_message).
            If valid, state_record contains the verified state (with pkce_challenge if set).
            The state is marked as used and cannot be reused.
        """
        # Optionally cleanup expired states
        if self._get_config("cleanup_on_verify", DEFAULT_CLEANUP_ON_VERIFY):
            self.cleanup_expired()

        # SECURITY: a non-string state token crashes _hash_token (.encode)
        # and a malformed provider must refuse before lookup/consumption --
        # see _is_well_formed_oauth_provider. Fail closed without consuming
        # the genuine state a malformed attempt was aimed at.
        if not isinstance(state_token, str) or not state_token:
            logger.debug("OAuth state verification failed: missing state token")
            return False, None, "Missing state token"

        if not _is_well_formed_oauth_provider(provider):
            logger.warning("OAuth state verification failed: malformed provider")
            return False, None, "State token provider mismatch"

        # SECURITY: a malformed redirect URI must refuse before
        # lookup/consumption -- see _is_well_formed_oauth_redirect_uri.
        # Fail closed without consuming the genuine state a malformed
        # attempt was aimed at.
        if not _is_well_formed_oauth_redirect_uri(redirect_uri):
            logger.warning("OAuth state verification failed: malformed redirect_uri")
            return False, None, "State token redirect URI mismatch"

        state_hash = self._hash_token(state_token)
        now = self._current_time()

        # Look up state by hash
        row = self._db.fetch_one(
            """SELECT id, state_hash, provider, redirect_uri, created_at, expires_at,
                      used, nonce_hash, pkce_challenge, ip_address,
                      COALESCE(cookie_issued, 0) AS cookie_issued
               FROM auth_oauth_states WHERE state_hash = ?""",
            (state_hash,),
        )

        if not row:
            logger.warning("OAuth state verification failed: state not found")
            return False, None, "Invalid state token"

        # Check if already used (replay attack)
        if row["used"]:
            logger.warning(f"OAuth state replay attempt detected for state {row['id']}")
            return False, None, "State token already used"

        # Check expiration through the bounded, fail-closed helper (same gate as
        # verify_email/reset_password and the passkey/API-token paths). A raw
        # ``<`` here treats a corrupt, units-mismatched, non-numeric or
        # out-of-range (post-year-2100) expiry as "not yet expired", keeping a
        # 10-minute login CSRF state live indefinitely (or raising a 500 on a
        # non-numeric value). ``is_expired`` denies all of those cases.
        if is_expired(row["expires_at"], now):
            logger.warning(f"OAuth state expired for state {row['id']}")
            return False, None, "State token expired"

        # Verify provider matches
        if row["provider"] != provider:
            logger.warning(
                f"OAuth state provider mismatch: expected {row['provider']}, got {provider}"
            )
            return False, None, "State token provider mismatch"

        # Verify redirect URI matches
        if row["redirect_uri"] != redirect_uri:
            logger.warning(f"OAuth state redirect_uri mismatch for state {row['id']}")
            return False, None, "State token redirect URI mismatch"

        # SECURITY: a stored non-None PKCE challenge that is not well-formed
        # (a row minted before the create-side gate, or written by a corrupt
        # writer) must never reach the callback -- an empty stored challenge
        # would be returned on the record and make the callback skip PKCE
        # verifier checking entirely. Fail closed before consumption, exactly
        # as for a malformed provider/redirect -- see
        # _is_well_formed_oauth_pkce_challenge.
        if not _is_well_formed_oauth_pkce_challenge(row["pkce_challenge"]):
            logger.warning(f"OAuth state PKCE challenge mismatch for state {row['id']}")
            return False, None, "State token PKCE challenge mismatch"

        # SECURITY: a stored non-None nonce hash that is not well-formed (a
        # row minted before this gate, or written by a corrupt writer) must
        # never reach the callback -- an empty stored hash would be returned
        # on the record and make the callback skip the nonce check entirely
        # (``if stored_nonce_hash or legacy_nonce_raw:``), and
        # ``verify_nonce`` treated every falsy stored value as "no nonce
        # bound". Fail closed before consumption, exactly as for a malformed
        # PKCE challenge -- see _is_well_formed_oauth_nonce_hash.
        if not _is_well_formed_oauth_nonce_hash(row["nonce_hash"]):
            logger.warning(f"OAuth state nonce hash mismatch for state {row['id']}")
            return False, None, "State token nonce mismatch"

        # Mark as used (atomic update)
        result = self._db.execute(
            "UPDATE auth_oauth_states SET used = 1 WHERE id = ? AND used = 0",
            (row["id"],),
        )

        # SECURITY: fail closed. The ``used`` read above is only a fast-fail —
        # two concurrent callbacks can both read ``used = 0`` before either
        # writes. The conditional UPDATE plus its rowcount is what makes state
        # consumption single-use. If the driver does not report rowcount we
        # cannot prove the guard fired, so verification MUST fail rather than
        # risk replaying the state (login CSRF / code-interception). This
        # mirrors the atomic-consume guards in the applications OAuth code
        # exchange and refresh paths.
        rowcount = getattr(result, "rowcount", None)
        # Strict fail-closed guard: a DB-API driver may report ``None`` or
        # ``-1`` when it cannot say how many rows the conditional UPDATE
        # affected. Neither proves a single-winner claim -- treating either as
        # a win lets a second callback replay the state (login CSRF / code
        # interception). ``bool`` is an ``int`` subclass but is never a rowcount.
        if not isinstance(rowcount, int) or isinstance(rowcount, bool) or rowcount < 0:
            logger.warning(
                f"OAuth state could not be atomically consumed for state {row['id']}"
            )
            return False, None, "OAuth state could not be atomically consumed"
        if rowcount == 0:
            logger.warning(f"OAuth state race condition for state {row['id']}")
            return False, None, "State token already used"

        logger.debug(f"OAuth state verified and consumed for {provider}")

        state = OAuthState(
            id=row["id"],
            state_hash=row["state_hash"],
            provider=row["provider"],
            redirect_uri=row["redirect_uri"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            used=True,
            nonce=row["nonce_hash"],
            pkce_challenge=row["pkce_challenge"],
            ip_address=row["ip_address"],
            cookie_issued=bool(row.get("cookie_issued", 0)),
        )

        return True, state, None

    def cleanup_expired(self) -> int:
        """
        Remove expired OAuth states from the database.

        Returns:
            Number of states removed.
        """
        now = self._current_time()
        result = self._db.execute(
            "DELETE FROM auth_oauth_states WHERE expires_at < ?", (now,)
        )

        count = result.rowcount if hasattr(result, "rowcount") else 0
        if count > 0:
            logger.debug(f"Cleaned up {count} expired OAuth states")

        return count


# Module-level singleton for convenience
_state_manager: Optional[OAuthStateManager] = None


def setup(db, config: Optional[Dict[str, Any]] = None) -> OAuthStateManager:
    """
    Initialize the OAuth state manager.

    Args:
        db: Database instance.
        config: Optional OAuth configuration.

    Returns:
        Configured OAuthStateManager instance.
    """
    global _state_manager
    _state_manager = OAuthStateManager(db, config)
    logger.info("OAuth state manager setup complete")
    return _state_manager


def get_manager() -> Optional[OAuthStateManager]:
    """Get the OAuth state manager instance."""
    return _state_manager


def create_oauth_state(
    provider: str,
    redirect_uri: str,
    include_nonce: bool = False,
    pkce_challenge: Optional[str] = None,
    ip_address: Optional[str] = None,
    cookie_issued: bool = False,
) -> Optional[OAuthState]:
    """
    Create a new OAuth state (convenience function).

    Args:
        provider: OAuth provider name.
        redirect_uri: The redirect URI.
        include_nonce: Whether to include a nonce.
        pkce_challenge: Optional PKCE challenge.
        ip_address: Client IP address.
        cookie_issued: Whether the caller set a state-binding cookie.

    Returns:
        OAuthState or None if manager not initialized or rate limited.
    """
    if _state_manager is None:
        logger.error("OAuth state manager not initialized")
        return None
    return _state_manager.create_state(
        provider=provider,
        redirect_uri=redirect_uri,
        include_nonce=include_nonce,
        pkce_challenge=pkce_challenge,
        ip_address=ip_address,
        cookie_issued=cookie_issued,
    )


def verify_oauth_state(
    state_token: str,
    provider: str,
    redirect_uri: str,
) -> Tuple[bool, Optional[OAuthState], Optional[str]]:
    """
    Verify an OAuth state (convenience function).

    Args:
        state_token: The state token from callback.
        provider: Expected provider.
        redirect_uri: Expected redirect URI.

    Returns:
        Tuple of (valid, state, error_message).
    """
    if _state_manager is None:
        logger.error("OAuth state manager not initialized")
        return False, None, "OAuth state manager not initialized"
    return _state_manager.verify_state(state_token, provider, redirect_uri)


def cleanup_expired_states() -> int:
    """
    Clean up expired OAuth states (convenience function).

    Returns:
        Number of states removed.
    """
    if _state_manager is None:
        return 0
    return _state_manager.cleanup_expired()


def verify_oauth_nonce(
    stored_nonce_hash: Optional[str],
    presented_nonce: Optional[str],
) -> bool:
    """
    Verify a presented OIDC nonce against a stored hash (M6).

    Constant-time comparison via :meth:`OAuthStateManager.verify_nonce`;
    fails closed when a nonce is bound but the presented value is
    missing or mismatched. Returns True when no nonce was bound
    (non-OIDC provider) so callers can skip the check.

    Falls back to a direct constant-time string comparison when no
    manager is initialised (same fail-closed contract).
    """
    if stored_nonce_hash is None:
        return True
    if not _is_well_formed_oauth_nonce_hash(stored_nonce_hash):
        return False
    if not presented_nonce or not isinstance(presented_nonce, str):
        return False
    if _state_manager is not None:
        return _state_manager.verify_nonce(stored_nonce_hash, presented_nonce)
    try:
        candidate = hashlib.sha256(presented_nonce.encode("utf-8")).hexdigest()
        return secrets.compare_digest(candidate, stored_nonce_hash)
    except Exception:
        return False
