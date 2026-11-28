"""Canonical IP principal for string-keyed security rate limiters.

Some security budgets build their bucket key by interpolating the client IP
directly (for example ``token_verify:{ip}``). The trusted-proxy resolver hands
back the textual spelling carried by X-Forwarded-For, which a caller behind a
proxy can spell several ways: IPv6 case / zero compression, the IPv4-mapped
alias, or surrounding whitespace. Interpolating that verbatim gives one host a
fresh bucket for every spelling. Route such keys through
:func:`canonical_rate_limit_ip` so all spellings of one host share one budget.
"""

from typing import Optional

from .ip_canonical import canonicalize_ip_address

#: One shared bucket for callers with no usable address: rotating garbage must
#: not grow the keyspace.
UNKNOWN_IP_PRINCIPAL = "unknown"


def canonical_rate_limit_ip(ip_address: Optional[str]) -> str:
    """Return the canonical IP principal for a string rate-limit bucket key.

    Parseable addresses collapse to the shared canonicalizer's stable form;
    blank/missing input maps to a single sentinel. Unparseable but bounded text
    is returned stripped so it stays attributable (and limited) instead of
    becoming an unlimited path.
    """
    return canonicalize_ip_address(ip_address) or UNKNOWN_IP_PRINCIPAL


__all__ = ["UNKNOWN_IP_PRINCIPAL", "canonical_rate_limit_ip"]
