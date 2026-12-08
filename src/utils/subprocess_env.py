"""The environment an externally spawned child process is allowed to see.

The server's own environment holds the deployment's secrets: database
credentials, signing keys, encryption material, license data. A child process
has no business inheriting them. That matters most for native media tools
(ffmpeg/ffprobe) pointed at untrusted bytes: a crash dump, a diagnostic log or
a compromised parser would otherwise hand out everything the API process
knows.

This module keeps only the variables a well-behaved child needs to run --
lookups (``PATH``), scratch space (``TMPDIR``/``TEMP``/``TMP``), locale, and
the Windows system directories ``CreateProcess`` expects -- and drops
everything else by name, including loader overrides such as ``LD_PRELOAD``.
"""

from __future__ import annotations

import os
from typing import Mapping, Optional

# Names a child process may inherit. Everything not listed is dropped.
INHERITED_ENV_NAMES = frozenset(
    {
        "PATH",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LANGUAGE",
        "LC_ALL",
        "LC_CTYPE",
        "LC_MESSAGES",
        "SYSTEMROOT",
        "WINDIR",
    }
)


def subprocess_env(environ: Optional[Mapping[str, str]] = None) -> dict:
    """Return the allowlisted environment for a spawned child process.

    ``environ`` defaults to :data:`os.environ` and is never modified. Names
    are matched case-insensitively because Windows environment names are
    (``SystemRoot`` is usually spelled in mixed case); each entry is returned
    under the name it was found with.
    """
    source = os.environ if environ is None else environ
    return {
        name: value
        for name, value in source.items()
        if name.upper() in INHERITED_ENV_NAMES
    }
