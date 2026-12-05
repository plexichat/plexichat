"""Stable peer/room identity for the mediasoup WebSocket adapter.

Identifiers are derived from a deployment-scoped secret so the same logical
peer reconnects to the same mediasoup-demo room instead of creating a new one
on every call.
"""

import hashlib
import hmac
import logging
import os
import secrets

import utils.logger as logger
import utils.config as _voice_config

# ``_load_stable_peer_secret`` runs at import time, before ``logger.setup()``
# in every process that has not initialised logging yet. The project logger
# raises in that state, so the pre-setup fallbacks report through stdlib
# logging instead of taking the whole signaling package down with them.
_log = logging.getLogger(__name__)

# Deployment-scoped secret used to derive stable peer / room
# identifiers. Loaded once per process so the same `peer_id`
# reproduces across calls — preventing Janus mediasoup-demo
# reconnections from spinning a brand new room every time.
_STABLE_PEER_SECRET: bytes = b""

# Dev-only, explicitly gated escape hatch. NEVER a shared/public constant:
# the value generated here is random per process, so local development keeps
# stable-within-process IDs without giving every misconfigured deployment the
# same predictable HMAC key.
_DEV_EPHEMERAL_SECRET_OPT_IN = "PLEXICHAT_ALLOW_EPHEMERAL_STABLE_PEER_SECRET"
_TRUTHY_OPT_IN = frozenset({"1", "true", "yes", "on"})
_EPHEMERAL_DEV_SECRET: bytes = b""


def _load_stable_peer_secret() -> bytes:
    """Return the deployment-scoped secret used for stable peer IDs.

    Order of precedence:
    1. ``voice.mediated.stable_peer_secret`` config value (operators
       who want long-lived PIDs across restarts set this),
    2. ``PLEXICHAT_VOICE_STABLE_PEER_SECRET`` env var,
    3. ``PLEXICHAT_SYSTEM_KEY`` env var (the same keyring secret
       used by everything else; reuse keeps cross-module correlation
       deterministic),
    4. ``rate_limiting.bypass_secret`` (also random + stored in keyring),
    5. Final fallback: an empty bytes blob (deterministic but NOT
       secret — emits a single CRITICAL log so operators know).
    """
    global _STABLE_PEER_SECRET
    if _STABLE_PEER_SECRET:
        return _STABLE_PEER_SECRET
    try:
        voice_cfg = _voice_config.get("voice", {}) or {}
        mediated = voice_cfg.get("mediated", {}) or {}
        secret = mediated.get("stable_peer_secret")
        if secret:
            _STABLE_PEER_SECRET = secret.encode("utf-8")
            return _STABLE_PEER_SECRET
    except Exception as secret_error:
        # Fall through to the per-process random secret below.
        _log.debug(f"stable peer secret unavailable: {secret_error}")

    for env_name in (
        "PLEXICHAT_VOICE_STABLE_PEER_SECRET",
        "PLEXICHAT_SYSTEM_KEY",
    ):
        env_v = os.environ.get(env_name)
        if env_v:
            _STABLE_PEER_SECRET = env_v.encode("utf-8")
            return _STABLE_PEER_SECRET

    try:
        rl_cfg = _voice_config.get("rate_limiting", {}) or {}
        secret = rl_cfg.get("bypass_secret")
        if secret:
            _STABLE_PEER_SECRET = secret.encode("utf-8")
            return _STABLE_PEER_SECRET
    except Exception as secret_error:
        # Fall through to the per-process random secret below.
        _log.debug(f"stable peer secret unavailable: {secret_error}")

    # Best-effort: this runs at import time (see the module-level call below),
    # which can precede ``logger.setup()``. An unconfigured logger raises,
    # and a crash here would take the whole signaling package with it. The
    # notice is not lost: no secret means the next ``_stable_peer_id`` call
    # resolves it again, with a configured logger by then.
    try:
        logger.critical(
            "mediasoup_ws: NO deployment-scoped stable-peer secret was "
            "configured. peer_id values will be CONSTANT per instance "
            "(any restart / redeploy rotates them). Set "
            "voice.mediated.stable_peer_secret or "
            "PLEXICHAT_VOICE_STABLE_PEER_SECRET in production."
        )
    except RuntimeError:
        pass  # Logger not configured yet
    return b""


def _resolve_signing_secret() -> bytes:
    """Return the HMAC signing key, failing closed when no key is configured.

    Peer/room identifiers are HMAC-SHA256 derived, so the key must be
    deployment-scoped. A hard-coded literal would let every misconfigured
    production instance share a public key; instead we raise a clear error.

    Local development can explicitly opt into an ephemeral, per-process
    random key via ``PLEXICHAT_ALLOW_EPHEMERAL_STABLE_PEER_SECRET``. That key
    is never a published constant and rotates on every process start.
    """
    global _EPHEMERAL_DEV_SECRET
    secret = _load_stable_peer_secret()
    if secret:
        return secret
    opt_in = os.environ.get(_DEV_EPHEMERAL_SECRET_OPT_IN, "").strip().lower()
    if opt_in in _TRUTHY_OPT_IN:
        if not _EPHEMERAL_DEV_SECRET:
            _EPHEMERAL_DEV_SECRET = secrets.token_bytes(32)
            _log.warning(
                "mediasoup_ws: PLEXICHAT_ALLOW_EPHEMERAL_STABLE_PEER_SECRET "
                "is set; using an ephemeral per-process signing key. "
                "peer_id values rotate on restart. Do not use in production."
            )
        return _EPHEMERAL_DEV_SECRET
    raise RuntimeError(
        "mediasoup_ws: no deployment-scoped stable-peer secret is configured; "
        "refusing to derive peer/room identifiers with a public fallback key. "
        "Set voice.mediated.stable_peer_secret or "
        "PLEXICHAT_VOICE_STABLE_PEER_SECRET. For local development only, set "
        f"{_DEV_EPHEMERAL_SECRET_OPT_IN}=1 to use an ephemeral per-process key."
    )


def _stable_peer_id(purpose: bytes) -> str:
    """Compute a stable peer/room identifier from the deployment secret.

    The deployment-scoped key is HMAC-SHA256 mixed with ``purpose``, so the
    same deployment and purpose yield the same hex string across calls and
    restarts; Janus/mediasoup reconnections then latch onto the same room.

    This FAILS CLOSED when no key is configured: there is deliberately no
    public fallback literal, because a misconfigured production deployment
    must never HMAC-sign identifiers with a guessable shared key. The only
    opt-out is the explicit dev gate in ``_resolve_signing_secret``.
    """
    secret = _resolve_signing_secret()
    digest = hmac.new(secret, purpose, hashlib.sha256).hexdigest()
    return digest[:32]


# Resolve the secret at import time so a missing deployment secret is reported
# once, as early as possible; ``_stable_peer_id`` resolves it again lazily.
_load_stable_peer_secret()
