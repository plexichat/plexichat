"""Escape LIKE metacharacters in media names used as SQL patterns.

Media filenames are attacker-influenced: upload sanitisation only rewrites
characters outside ``[A-Za-z0-9._-]`` to ``_``, so a client-chosen name can
contain any number of ``_`` (a single-character SQL wildcard) and a legacy or
opaque name can contain ``%`` as well. Interpolating such a name into a
``LIKE`` pattern without escaping turns it into a wildcard expression:
``a_b.png`` matches ``axb.png``.

The reference lookups in ``_files.py`` / ``_scanning.py`` /
``deduplication/reporting.py`` compare stored URLs, avatar/icon URLs and
artifact payloads against those patterns. An over-broad pattern has two
consequences:

* reference *counts* become false positives, so a file can never be
  permanently deleted (storage is retained forever); and
* the quarantine path (``_handle_infected_file``) soft-deletes every
  attachment the pattern matches, i.e. unrelated users' attachments are
  removed along with the infected one.

Escape the metacharacters (backslash first) and pair every use with an
explicit ``ESCAPE '\\'`` clause. The helpers below build the two shapes used
in the module: a suffix match (``url LIKE '%' || name``) and a contains match
(``payload LIKE '%' || name || '%'``).
"""

from __future__ import annotations

from typing import Any

#: The escape character declared by every ``LIKE ... ESCAPE`` clause.
LIKE_ESCAPE = "\\"


def escape_like(value: Any) -> str:
    """Return ``value`` with ``\\``, ``%`` and ``_`` escaped for ``LIKE``."""
    text = str(value or "")
    return (
        text.replace(LIKE_ESCAPE, LIKE_ESCAPE * 2)
        .replace("%", LIKE_ESCAPE + "%")
        .replace("_", LIKE_ESCAPE + "_")
    )


def like_suffix(value: Any) -> str:
    """Pattern matching strings that *end* with ``value`` (``'%' || value``)."""
    return "%" + escape_like(value)


def like_contains(value: Any) -> str:
    """Pattern matching strings that *contain* ``value`` (``'%' || value || '%'``)."""
    return "%" + escape_like(value) + "%"
