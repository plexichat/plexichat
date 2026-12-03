"""The committed-blob reader that the full-tree structural guards share.

The guards sweep about 1,200 committed modules each, and several sweep once per
test. These tests pin the reader's contract: it serves the content of the
commit it was given (not a stale or diverged working tree), it caches, and it
still fails loudly for a blob the commit does not contain.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from src.tests._conftest import committed_blobs


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        encoding="utf-8",
        check=True,
    ).stdout


def _committed_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "guard@example.invalid")
    _git(repo, "config", "user.name", "guard")
    (repo / "mod.py").write_text("VALUE = 'committed'\n", encoding="utf-8")
    _git(repo, "add", "mod.py")
    _git(repo, "commit", "-q", "-m", "seed")
    commit = _git(repo, "rev-parse", "HEAD").strip()
    # The working tree diverges after the commit, as it does mid-review.
    (repo / "mod.py").write_text("VALUE = 'working-tree'\n", encoding="utf-8")
    return repo, commit


@pytest.fixture(autouse=True)
def _cold_cache():
    committed_blobs.clear_cache()
    yield
    committed_blobs.clear_cache()


def test_reader_returns_committed_content_not_the_working_tree(tmp_path: Path):
    repo, commit = _committed_repo(tmp_path)

    read = committed_blobs.reader(commit, repo)

    assert read("mod.py") == "VALUE = 'committed'\n"


def test_reader_serves_repeated_reads_from_the_cache(tmp_path: Path):
    repo, commit = _committed_repo(tmp_path)
    read = committed_blobs.reader(commit, repo)
    assert read("mod.py") == "VALUE = 'committed'\n"

    # Overwrite the committed content behind the reader's back: a cached read
    # cannot notice, which is the point -- the commit is immutable.
    (repo / "mod.py").write_text("VALUE = 'diverged'\n", encoding="utf-8")

    assert read("mod.py") == "VALUE = 'committed'\n"


def test_cache_is_keyed_by_commit(tmp_path: Path):
    repo, first = _committed_repo(tmp_path)
    (repo / "mod.py").write_text("VALUE = 'second'\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "second")
    second = _git(repo, "rev-parse", "HEAD").strip()

    assert committed_blobs.read_blob(first, "mod.py", repo) == "VALUE = 'committed'\n"
    assert committed_blobs.read_blob(second, "mod.py", repo) == "VALUE = 'second'\n"


def test_missing_blob_fails_the_way_git_show_did(tmp_path: Path):
    repo, commit = _committed_repo(tmp_path)

    with pytest.raises(AssertionError, match="blob missing from"):
        committed_blobs.read_blob(commit, "absent.py", repo)
