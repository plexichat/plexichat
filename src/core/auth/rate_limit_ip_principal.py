"""Canonical IP principal for string-keyed security rate limiters.

Some security budgets build their bucket key by interpolating the client IP
directly (for example ``token_verify:{ip}``). The trusted-proxy resolver hands
back the textual spelling carried by X-Forwarded-For, which a caller behind a
proxy can spell several ways: IPv6 case / zero compression, the IPv4-mapped
alias, or surrounding whitespace. Interpolating that verbatim gives one host a
fresh bucket for every spelling. Route such keys through
:func:`canonical_rate_limit_ip` so all spellings of one host share one budget.
"""

import ipaddress
from typing import Optional

from .ip_canonical import canonicalize_ip_address

#: One shared bucket for callers with no usable address: rotating garbage must
#: not grow the keyspace.
UNKNOWN_IP_PRINCIPAL = "unknown"


def canonical_rate_limit_ip(ip_address: Optional[str]) -> str:
    """Return the canonical IP principal for a string rate-limit bucket key.

    Parseable addresses collapse to the shared canonicalizer's stable form,
    with non-mapped IPv6 addresses folded to their /64 prefix (see
    ``normalise_ip_address`` in the rate-limit manager: identifier rotation
    inside one delegated /64 must not mint a fresh budget per identifier);
    blank/missing input maps to a single sentinel. Unparseable text is folded
    onto that same sentinel: a raw string is not an authoritative IP principal,
    and returning it stripped lets a caller behind a trusted proxy rotate junk
    X-Forwarded-For spellings to mint a fresh bucket per request.
    """
    canonical = canonicalize_ip_address(ip_address)
    if not canonical:
        return UNKNOWN_IP_PRINCIPAL
    try:
        parsed = ipaddress.ip_address(canonical)
    except ValueError:
        # Caller-controlled junk is never authoritative. Fold it onto the
        # shared sentinel so every such source shares one bounded bucket.
        return UNKNOWN_IP_PRINCIPAL
    if isinstance(parsed, ipaddress.IPv6Address) and not parsed.ipv4_mapped:
        return str(
            ipaddress.IPv6Address(int(parsed) & (((1 << 64) - 1) << 64))
        )
    return canonical


__all__ = ["UNKNOWN_IP_PRINCIPAL", "canonical_rate_limit_ip"]
