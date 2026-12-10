"""Secret reference parsing and the provider interface."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

SECRETREF_PREFIX = "secretref:"  # pragma: allowlist secret

# backend is a lowercase identifier; the remainder (the reference) may contain
# slashes, colons, dots and a trailing ``#key`` fragment and is parsed by the
# individual backend.
# \Z and a control-free reference: ``$`` let a trailing newline through and
# ``.*`` with DOTALL accepted NUL/C0 controls inside the reference, which then
# reached a provider lookup verbatim.
_REF_RE = re.compile(r"^secretref:([a-z0-9_]+):([^\x00-\x1f\x7f]+)\Z")


class SecretResolutionError(RuntimeError):
    """Raised when a ``secretref:`` value cannot be resolved."""


@dataclass(frozen=True)
class SecretRef:
    """A parsed ``secretref:<backend>:<reference>`` value."""

    backend: str
    reference: str

    @property
    def key(self) -> Optional[str]:
        """The ``#fragment`` selector, when the reference carries one."""
        if "#" in self.reference:
            return self.reference.split("#", 1)[1]
        return None

    @property
    def path(self) -> str:
        """The reference without the ``#fragment`` selector."""
        return self.reference.split("#", 1)[0]


def is_secretref(value: object) -> bool:
    """True when *value* is a string carrying the ``secretref:`` scheme."""
    return isinstance(value, str) and value.startswith(SECRETREF_PREFIX)


def parse_secretref(value: str) -> Optional[SecretRef]:
    """Parse a ``secretref:`` string into a :class:`SecretRef`.

    Returns ``None`` for non-secretref strings so callers can fall through to
    plain ``${VAR}`` interpolation. Raises :class:`SecretResolutionError` for a
    malformed secretref (wrong shape) so a typo fails closed instead of being
    treated as a literal password.
    """
    if not isinstance(value, str) or not value.startswith(SECRETREF_PREFIX):
        return None
    match = _REF_RE.match(value)
    if not match:
        raise SecretResolutionError(
            "Malformed secretref (expected 'secretref:<backend>:<reference>'): "
            f"{value!r}"
        )
    backend = match.group(1)
    reference = match.group(2)
    if not reference:
        raise SecretResolutionError(
            f"Malformed secretref for backend {backend!r}: empty reference"
        )
    return SecretRef(backend=backend, reference=reference)


class SecretProvider(ABC):
    """Fetches a secret value for a backend-specific reference.

    Implementations do the actual I/O (env lookup, file read, remote API call).
    Caching and TTL handling live in :mod:`utils.secretrefs.registry`, so a provider
    only needs to implement :meth:`fetch`.
    """

    #: Registry name, e.g. ``"vault"``.
    name: str = ""
    #: Default cache lifetime for resolved values. ``0`` disables caching.
    ttl_seconds: float = 0.0

    def __init__(self, **options: object) -> None:
        self.options = options

    @abstractmethod
    def fetch(self, reference: str) -> str:
        """Return the secret for *reference* (without the backend prefix)."""
        raise NotImplementedError
