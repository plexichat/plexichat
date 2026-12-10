"""Principal normalization for per-principal rate limiting.

Bucket keys are only as trustworthy as the identity components used to build
them. Callers of the manager (middleware, decorators, route handlers) can hand
us values that originated in request headers or route parameters; if those
values are interpolated into a key verbatim, a client can:

* forge *extra key segments* (a ``user_id`` of ``"1:u:2"`` produces a key that
  looks like it belongs to two users),
* create a fresh bucket per request by rotating a free-form identifier, or
* make one logical principal appear as many different ones.

This module reduces every identity component to a bounded, canonical form
before it reaches :mod:`.keys`. The rules are deliberately lossy in the safe
direction: a malformed identifier is *not* an unlimited request, it is simply
treated as unauthenticated and keyed by the remaining trusted principal (the
IP), or by a shared sentinel bucket.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Optional, Tuple

from .constants import MAX_COMPONENT_KEY_LENGTH

# Identifiers are stored as signed 64-bit integers in the database. Anything
# wider is an attacker-supplied literal, not a real principal, and must not be
# allowed to fan out into a distinct bucket per digit string.
MAX_PRINCIPAL_ID = (1 << 63) - 1

# A single shared bucket for malformed/oversized IP strings. Rotating garbage
# input cannot grow the keyspace because every such request lands here.
INVALID_IP_PRINCIPAL = "invalid-ip"

# Mask keeping only the top 64 bits (the /64 prefix) of an IPv6 address.
_IPV6_SLASH64_MASK = ((1 << 64) - 1) << 64


def normalise_principal_id(value: object) -> Optional[int]:
    """Return a canonical non-negative principal id, or ``None`` if invalid.

    ``bool`` is rejected explicitly (``True`` would otherwise be user 1), as
    are floats, negative values, oversized ints and non-digit strings. A
    decimal string of digits is accepted because some auth backends store ids
    as text; normalizing it to an int makes ``"007"`` and ``7`` the same
    principal instead of two independent buckets.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        candidate = value
    elif isinstance(value, str):
        text = value.strip()
        if not text or not text.isascii() or not text.isdigit():
            return None
        try:
            candidate = int(text)
        except (ValueError, OverflowError):
            return None
    else:
        return None
    if candidate < 0 or candidate > MAX_PRINCIPAL_ID:
        return None
    return candidate


def normalise_resource_id(value: object) -> Optional[int]:
    """Canonical numeric resource/webhook id; ``None`` disables that scope.

    Falling back to the route scope is safe: the request is still limited,
    just at a coarser granularity. Never let a malformed id select a distinct
    per-resource bucket.
    """
    return normalise_principal_id(value)


def normalise_ip_address(value: object) -> Optional[str]:
    """Return a bounded, canonical IP principal.

    Non-string or empty inputs yield ``None`` (no IP bucket). Oversized,
    control-character-bearing, and unparseable values all collapse onto
    :data:`INVALID_IP_PRINCIPAL` rather than producing a caller-chosen bucket,
    so rotating a malformed source cannot mint a fresh brute-force budget.
    Parseable addresses are canonicalized so every textual spelling of one
    host shares a single rate-limit bucket, and non-mapped IPv6 addresses
    fold to their /64 prefix so rotating interface identifiers within one
    delegated /64 cannot mint a fresh budget per identifier. Unparseable
    values collapse onto the same shared sentinel: a raw string is NOT an
    authoritative IP principal, and returning it verbatim would let a caller
    mint a fresh bucket for every malformed spelling it sends.
    """
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate:
        return None
    if len(candidate) > MAX_COMPONENT_KEY_LENGTH:
        return INVALID_IP_PRINCIPAL
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in candidate):
        return INVALID_IP_PRINCIPAL
    # A zone index (``fe80::1%eth0``) scopes a link-local address; it is not
    # part of the address, and ``ipaddress`` rejects any value carrying one.
    # Strip it so a zoned peer keeps its own bucket instead of collapsing onto
    # the shared invalid sentinel, which would hand every zoned source one
    # coarser budget.
    candidate = candidate.split("%", 1)[0]
    if not candidate:
        return INVALID_IP_PRINCIPAL
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        # A bounded but unparseable source must not select its own bucket:
        # every per-IP brute-force cap (login/2FA/password-reset) is keyed
        # through this helper, so a caller-chosen malformed string would mint
        # a fresh budget on every guess. Re-validation failed above -- fold the
        # non-IP into the single shared "invalid-ip" floor.
        # SEC-131: an unparseable string is not an authoritative IP
        # principal. Returning it verbatim let a caller behind a trusted
        # proxy rotate junk XFF spellings and mint a fresh bucket per
        # request. Fold every malformed source onto the one shared
        # sentinel; the request stays limited at a coarser granularity.
        return INVALID_IP_PRINCIPAL
    # An IPv4 peer may surface as ::ffff:a.b.c.d from a dual-stack socket but
    # as a.b.c.d in X-Forwarded-For; fold the mapped form so both spellings
    # share one budget.
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
        return str(parsed.ipv4_mapped)
    if isinstance(parsed, ipaddress.IPv6Address):
        # Fold an IPv6 principal to its /64 prefix. The low 64 bits are the
        # interface identifier: privacy-extension hosts rotate it freely and
        # any holder of a delegated /64 may source traffic from arbitrary
        # identifiers inside it, so keying a per-IP budget (login, register,
        # password-reset, 2FA, token guessing) on the full address handed
        # every rotation a fresh budget and defeated those caps outright.
        # The /64 is also what an ISP delegates to one subscriber/site, so
        # sharing one budget across it mirrors the sharing IPv4 NAT already
        # imposes. Folding by integer mask also drops any zone/scope id
        # (``fe80::1%eth0``): a scope names a local interface, not a host.
        return str(ipaddress.IPv6Address(int(parsed) & _IPV6_SLASH64_MASK))
    return str(parsed)


def normalise_principal(
    user_id: object, ip_address: object
) -> Tuple[Optional[int], Optional[str]]:
    """Resolve a request to exactly one trusted principal.

    An authenticated user is keyed *only* by their id: the route bucket must
    not change when the client rotates ``X-Forwarded-For``. Unauthenticated
    requests fall back to the (proxy-trusted) IP. When neither is usable the
    route bucket is shared, which is still a bounded, limited bucket.
    """
    principal_id = normalise_principal_id(user_id)
    if principal_id is not None:
        return principal_id, None
    return None, normalise_ip_address(ip_address)


def resolve_credential_principal(credential: object) -> Optional[Any]:
    """Resolve the bucket principal for a verified auth credential.

    A bot token's ``user_id`` is its human OWNER; the bot's own account id is
    carried in ``account_id`` (see ``AuthManager._verify_bot_token`` and
    ``TokenInfo``). Keying a bot's bucket on ``user_id`` charges its traffic to
    the owner and lets a leaked bot credential spend the owner's quota while
    evading its own -- the same cross-principal confusion the gateway and REST
    layers already reject. For a bot credential the authoritative principal is
    therefore the bot account.

    Fail closed: a bot verdict whose ``account_id`` is missing, non-numeric,
    non-positive, or equal to the owner's ``user_id`` is not a distinct bot
    account. Return ``None`` so :func:`normalise_principal` keys the request on
    the trusted IP instead of silently falling back to the owner's id. User
    credentials keep their ``user_id`` (or ``id``); the canonicalizer below
    validates it before it reaches any key.
    """
    if getattr(credential, "token_type", "") == "bot":
        raw_bot_id = getattr(credential, "account_id", None)
        if raw_bot_id is None:
            return None
        try:
            bot_id = int(raw_bot_id)
        except (TypeError, ValueError):
            return None
        if bot_id <= 0:
            return None
        owner_id = getattr(credential, "user_id", None)
        if owner_id is not None:
            try:
                if int(owner_id) == bot_id:
                    return None
            except (TypeError, ValueError):
                pass
        return bot_id
    return getattr(credential, "user_id", None) or getattr(credential, "id", None)


__all__ = [
    "INVALID_IP_PRINCIPAL",
    "MAX_PRINCIPAL_ID",
    "normalise_ip_address",
    "normalise_principal",
    "normalise_principal_id",
    "normalise_resource_id",
    "resolve_credential_principal",
]
