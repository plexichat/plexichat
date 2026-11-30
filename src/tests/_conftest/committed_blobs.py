"""Process-wide reader for committed blobs, shared by the full-tree guards.

The structural guards under ``src/tests/security`` each sweep the whole
production tree: about 1,200 files, read at a pinned commit and parsed with
``ast``. Several of them sweep once per test, and each module re-reads the same
files its neighbours already read.

Reading one blob with ``git show <commit>:<path>`` costs a subprocess (about
9ms measured), so a sweep pays ~11s in process spawns alone before it parses
anything, and a worker that runs a handful of these tests pays it repeatedly
for content that cannot have changed: a commit is immutable for the life of
the process. :func:`reader` therefore reads a commit's whole tree with a single
``git cat-file --batch`` and hands the same text back afterwards. Parsed trees
are deliberately *not* cached: keeping every production module's AST alive
costs about 300MB per worker, which the build box cannot afford.

The cache is keyed by ``(cwd, commit, path)`` because the non-vacuity tests aim
the same helpers at throwaway repositories, and a path can exist in both.
Nothing here writes to the tree or to git; a missing blob still fails the same
way a per-file ``git show`` did.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Tuple

__all__ = ["read_blob", "reader", "clear_cache"]

_BLOBS: Dict[Tuple[str, str, str], str] = {}
_WARMED: set[Tuple[str, str]] = set()


def _repo_key(commit: str, cwd: Path) -> Tuple[str, str]:
    return (str(Path(cwd).resolve()), commit)


def _key(commit: str, path: str, cwd: Path) -> Tuple[str, str, str]:
    return (str(Path(cwd).resolve()), commit, path)


def _git(args: List[str], cwd: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        check=False,
    )


def _listed_paths(commit: str, cwd: Path) -> List[str]:
    """Every blob path in *commit*, from one ``git ls-tree -r``."""
    proc = _git(["ls-tree", "-r", "--name-only", "-z", commit], cwd)
    if proc.returncode != 0:
        return []
    return [p for p in proc.stdout.decode("utf-8", "replace").split("\0") if p]


def _warm(commit: str, cwd: Path) -> None:
    """Read every blob of *commit* through a single ``git cat-file --batch``.

    ``--batch`` frames each answer as ``<oid> <type> <size>`` followed by the
    content and a newline; parsing the header and then exactly ``size`` bytes
    keeps the reader independent of what the file contains. A commit whose tree
    cannot be listed (a synthetic repository without objects) simply leaves the
    cache cold and falls back to ``git show`` per path.
    """
    repo = _repo_key(commit, cwd)
    if repo in _WARMED:
        return
    _WARMED.add(repo)

    # The structural guards sweep production code; warming every test blob
    # doubles the decoded bytes for content no sweep reads. Non-``src`` reads
    # still work: they miss this cache and fall back to ``git show``.
    paths = [p for p in _listed_paths(commit, cwd) if p.startswith("src/")]
    if not paths:
        return
    request = "".join(f"{commit}:{path}\n" for path in paths).encode("utf-8")
    proc = subprocess.run(
        ["git", "cat-file", "--batch"],
        cwd=cwd,
        input=request,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return

    data = proc.stdout
    offset = 0
    total = len(data)
    for path in paths:
        newline = data.find(b"\n", offset)
        if newline < 0:
            break
        header = data[offset:newline].split()
        offset = newline + 1
        if len(header) != 3:
            # ``missing``/``ambiguous`` answers carry no size field.
            continue
        try:
            size = int(header[2])
        except ValueError:
            continue
        content = data[offset : offset + size]
        offset += size + 1  # the framing newline after the content
        if offset > total:
            break
        _BLOBS[_key(commit, path, cwd)] = content.decode("utf-8", "replace")


def read_blob(commit: str, path: str, cwd: Path) -> str:
    """Return ``<commit>:<path>`` as text, reading the commit's tree once."""
    key = _key(commit, path, cwd)
    cached = _BLOBS.get(key)
    if cached is not None:
        return cached

    _warm(commit, cwd)
    cached = _BLOBS.get(key)
    if cached is not None:
        return cached

    proc = _git(["show", f"{commit}:{path}"], cwd)
    assert proc.returncode == 0, f"blob missing from {commit}: {path}"
    text = proc.stdout.decode("utf-8", "replace")
    _BLOBS[key] = text
    return text


def reader(commit: str, cwd: Path) -> Callable[[str], str]:
    """Return a ``path -> text`` reader for *cwd*'s blobs at *commit*."""

    def read(path: str) -> str:
        return read_blob(commit, path, cwd)

    return read


def clear_cache() -> None:
    """Drop everything cached (for tests that need a cold reader)."""
    _BLOBS.clear()
    _WARMED.clear()
