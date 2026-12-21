"""Unit tests for the pytest shard map and the gitignore package guard.

Two CI checks earn their existence here.

``.ci/tooling/balance_pytest_shards.py`` packs the suite's test files into the
parallel shards by measured duration. Pipeline #2518 showed why file count is
the wrong currency: the hashed split matched counts (382 against 390) and still
ran 341.7s against 286.6s. The map it writes is committed, so the invariant
worth pinning is that it still covers the tree exactly once and that its shard
numbers are real -- a stale map silently deals files by the fallback hash.
Because that fallback keeps the shard job green, the same invariant is pinned
as a pre-commit hook, and one test here guards the hook from being removed.

``.ci/tooling/check_gitignore_packages.py`` exists because
``src/core/selftest/services/data/`` was hidden by the root ``data/`` ignore
rule and never landed: `git add` skipped it silently, the import-only tests
passed locally, and CI never noticed because it never received the package.
These tests pin that the guard sees such packages at all, and that it flags a
path the ignore rules do match.
"""

import importlib.util
import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml

_PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _load(name, filename):
    path = _PROJECT_ROOT / ".ci/tooling" / filename
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


shards = _load("balance_pytest_shards", "balance_pytest_shards.py")
guard = _load("check_gitignore_packages", "check_gitignore_packages.py")


@pytest.fixture(autouse=True)
def _in_project_root(monkeypatch):
    """Both tools resolve paths and git rules relative to the repository root."""
    monkeypatch.chdir(_PROJECT_ROOT)


def _map():
    """The committed map, read from HEAD.

    A shared checkout's file on disk can be another session's edit in
    progress; the invariant these tests pin is about the artifact CI reads,
    which is the committed one.
    """
    committed = subprocess.run(
        ["git", "show", f"HEAD:{shards.DEFAULT_MAP}"],
        cwd=_PROJECT_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(committed.stdout)


def _git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _snapshot_repo(tmp_path):
    """A repo whose worktree, index and HEAD disagree, as a shared checkout's do.

    HEAD has two test files. On disk one of them is deleted (another session's
    in-progress change), an untracked file exists (another session's new test),
    and a third file is staged for the commit being prepared.
    """
    repo = tmp_path / "repo"
    (repo / "src/tests").mkdir(parents=True)
    for name in ("test_committed.py", "test_deleted_in_worktree.py"):
        (repo / "src/tests" / name).write_text("", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "tests@example.com")
    _git(repo, "config", "user.name", "Tests")
    _git(repo, "add", "src/tests")
    _git(repo, "commit", "-qm", "tree")
    (repo / "src/tests" / "test_deleted_in_worktree.py").unlink()
    (repo / "src/tests" / "test_untracked.py").write_text("", encoding="utf-8")
    (repo / "src/tests" / "test_staged.py").write_text("", encoding="utf-8")
    _git(repo, "add", "src/tests/test_staged.py")
    return repo


def test_collect_files_reads_git_snapshots_not_the_worktree(tmp_path, monkeypatch):
    """A dirty shared checkout must not shrink the set of files to cover.

    The map lost entries twice because it was regenerated from a worktree
    snapshot older than the commits around it (the guard commit staging a map
    from before another lane's test landed). HEAD and the index are the
    snapshots the map is actually for; the worktree is only one lane's view.
    """
    repo = _snapshot_repo(tmp_path)
    monkeypatch.chdir(repo)
    roots = ("src/tests",)
    assert shards.collect_files(roots, source=shards.SOURCE_HEAD) == [
        "src/tests/test_committed.py",
        "src/tests/test_deleted_in_worktree.py",
    ]
    assert shards.collect_files(roots, source=shards.SOURCE_INDEX) == [
        "src/tests/test_committed.py",
        "src/tests/test_deleted_in_worktree.py",
        "src/tests/test_staged.py",
    ]
    assert shards.collect_files(roots, source=shards.SOURCE_WORKTREE) == [
        "src/tests/test_committed.py",
        "src/tests/test_staged.py",
        "src/tests/test_untracked.py",
    ]


def _conflicted_repo(tmp_path):
    """A repo stopped mid-merge, so the index holds an unmerged path.

    ``git ls-files --cached`` shows an unmerged path once per stage (base,
    ours, theirs) -- the state a generator can meet during a rebase.
    """
    repo = tmp_path / "conflicted"
    (repo / "src/tests").mkdir(parents=True)
    (repo / "src/tests/test_clean.py").write_text("", encoding="utf-8")
    (repo / "src/tests/test_conflict.py").write_text("base\n", encoding="utf-8")
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "tests@example.com")
    _git(repo, "config", "user.name", "Tests")
    _git(repo, "add", "src/tests")
    _git(repo, "commit", "-qm", "base")
    _git(repo, "checkout", "-qb", "topic")
    (repo / "src/tests/test_conflict.py").write_text("topic\n", encoding="utf-8")
    (repo / "src/tests/test_added.py").write_text("", encoding="utf-8")
    _git(repo, "add", "src/tests")
    _git(repo, "commit", "-qm", "topic")
    _git(repo, "checkout", "-q", "main")
    (repo / "src/tests/test_conflict.py").write_text("main\n", encoding="utf-8")
    _git(repo, "commit", "-qam", "main")
    merged = subprocess.run(
        ["git", "merge", "topic"], cwd=repo, capture_output=True, text=True
    )
    assert merged.returncode != 0, merged.stdout
    return repo


def test_collect_files_counts_an_unmerged_path_once(tmp_path, monkeypatch):
    """A generator during a rebase must not weight a conflicted file twice.

    ``git ls-files --cached`` lists an unmerged path once per stage, and
    ``pack()`` adds a weight for every occurrence: duplicates pack the same
    file twice and leave phantom load on the shard it was first dealt to, so
    the map stops being balanced by measured cost.
    """
    repo = _conflicted_repo(tmp_path)
    monkeypatch.chdir(repo)
    paths = shards.collect_files(("src/tests",), source=shards.SOURCE_INDEX)
    assert paths == sorted(set(paths))
    assert paths.count("src/tests/test_conflict.py") == 1


def _init_repo(repo):
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "tests@example.com")
    _git(repo, "config", "user.name", "Tests")


def _git_lines(repo, *args):
    completed = subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    )
    return completed.stdout.splitlines()


def _gitlink_repo(tmp_path):
    """A superproject with a submodule entry under the test root.

    A checked-out submodule is a gitlink (mode 160000) in the superproject:
    its path is in the tree, but the commit it names lives in the submodule's
    object store, not ours. ``update-index --cacheinfo`` writes that entry
    without needing a real second repository.
    """
    repo = tmp_path / "super"
    (repo / "src/tests").mkdir(parents=True)
    (repo / "src/tests/test_real.py").write_text("", encoding="utf-8")
    _init_repo(repo)
    _git(repo, "add", "src/tests")
    _git(repo, "commit", "-qm", "superproject")
    _git(
        repo,
        "update-index",
        "--add",
        "--cacheinfo",
        f"160000,{'1' * 40},src/tests/vendor",
    )
    _git(repo, "commit", "-qm", "submodule")
    return repo


def test_collect_files_does_not_deal_a_submodule_gitlink(tmp_path, monkeypatch):
    """A gitlink is a tree entry, not a test file to shard.

    ``git ls-tree``/``ls-files`` list the submodule path like any other entry;
    the shard map must cover only the superproject's real files, or it carries
    an entry no shard job can collect and drifts from git's file count.
    """
    repo = _gitlink_repo(tmp_path)
    monkeypatch.chdir(repo)
    roots = ("src/tests",)
    assert shards.collect_files(roots, source=shards.SOURCE_HEAD) == [
        "src/tests/test_real.py"
    ]
    assert shards.collect_files(roots, source=shards.SOURCE_INDEX) == [
        "src/tests/test_real.py"
    ]
    # git does see the gitlink in both snapshots: it is the filter, not git,
    # that keeps it out of the map.
    assert "src/tests/vendor" in _git_lines(
        repo, "ls-tree", "-r", "--name-only", "HEAD", "--", "src/tests"
    )
    assert "src/tests/vendor" in _git_lines(
        repo, "ls-files", "--cached", "--", "src/tests"
    )


def _symlink_repo(tmp_path):
    """A tree holding every symlink shape git can record.

    The symlinks themselves are tree entries (mode 120000): one points at a
    file, one at a directory, one at nothing. The directory link's target also
    exists under its real name.
    """
    repo = tmp_path / "links"
    (repo / "src/tests/real").mkdir(parents=True)
    (repo / "src/tests/real/test_inner.py").write_text("", encoding="utf-8")
    (repo / "src/tests/test_target.py").write_text("", encoding="utf-8")
    (repo / "src/tests/test_link.py").symlink_to("test_target.py")
    (repo / "src/tests/test_linkdir").symlink_to("real")
    (repo / "src/tests/test_dangling.py").symlink_to("missing.py")
    _init_repo(repo)
    _git(repo, "add", "src/tests")
    _git(repo, "commit", "-qm", "links")
    return repo


def test_collect_files_counts_symlinks_once(tmp_path, monkeypatch):
    """Symlinks resolve to no duplicates and a directory link is not a module.

    git records each link by its own path, so the file, dangling and inner
    entries are each shardable exactly once. The link to a directory is listed
    by git too, but its name is not a test module; walking it would count the
    target's files a second time under the link path.
    """
    repo = _symlink_repo(tmp_path)
    monkeypatch.chdir(repo)
    expected = [
        "src/tests/real/test_inner.py",
        "src/tests/test_dangling.py",
        "src/tests/test_link.py",
        "src/tests/test_target.py",
    ]
    for source in (shards.SOURCE_HEAD, shards.SOURCE_INDEX, shards.SOURCE_WORKTREE):
        paths = shards.collect_files(("src/tests",), source=source)
        assert paths == expected
        assert len(paths) == len(set(paths))
    assert "src/tests/test_linkdir" in _git_lines(
        repo, "ls-tree", "-r", "--name-only", "HEAD", "--", "src/tests"
    )


def _case_collision_repo(tmp_path):
    """Two committed test modules whose names differ only by case."""
    repo = tmp_path / "case"
    (repo / "src/tests").mkdir(parents=True)
    upper = repo / "src/tests/test_Alpha.py"
    lower = repo / "src/tests/test_alpha.py"
    upper.write_text("upper", encoding="utf-8")
    lower.write_text("lower", encoding="utf-8")
    if upper.read_text(encoding="utf-8") != "upper":
        pytest.skip("case-insensitive filesystem cannot hold both spellings")
    _init_repo(repo)
    _git(repo, "add", "src/tests")
    _git(repo, "commit", "-qm", "colliding spellings")
    return repo


def test_collect_files_keeps_case_colliding_spellings(tmp_path, monkeypatch):
    """Paths are keys, not filenames: both spellings stay in the map.

    On a case-sensitive checkout git commits both files, and each runs its own
    tests. Deduplicating by ``casefold()`` would silently drop one module's
    tests from both shards; on a case-insensitive checkout both names resolve
    to the one materialised file, so the extra entry is harmless there.
    """
    repo = _case_collision_repo(tmp_path)
    monkeypatch.chdir(repo)
    expected = ["src/tests/test_Alpha.py", "src/tests/test_alpha.py"]
    for source in (shards.SOURCE_HEAD, shards.SOURCE_INDEX, shards.SOURCE_WORKTREE):
        paths = shards.collect_files(("src/tests",), source=source)
        assert paths == expected
        # They really do collide when a filesystem folds case...
        assert len({path.casefold() for path in paths}) == 1
    # ...but packing still treats them as two files with two weights.
    assert len(shards.pack(expected, {}, 2)) == 2


def _ignored_but_committed_repo(tmp_path):
    """A test module that .gitignore matches but git tracks anyway."""
    repo = tmp_path / "ignored"
    (repo / "src/tests/ignored").mkdir(parents=True)
    (repo / ".gitignore").write_text("src/tests/ignored/\n", encoding="utf-8")
    (repo / "src/tests/ignored/test_hidden.py").write_text("", encoding="utf-8")
    (repo / "src/tests/ignored/test_untracked.py").write_text("", encoding="utf-8")
    _init_repo(repo)
    _git(repo, "add", ".gitignore")
    _git(repo, "add", "-f", "src/tests/ignored/test_hidden.py")
    _git(repo, "commit", "-qm", "tracked despite the ignore rule")
    return repo


def test_collect_files_keeps_ignored_but_committed_tests(tmp_path, monkeypatch):
    """The ignore rules decide what git adds, not what the map covers.

    ``git add -f`` (and files committed before a rule appeared) put a module in
    the tree even though ``.gitignore`` matches its path; a generator that
    filtered by ignore rules would drop a file the shard job still collects.
    The untracked neighbour stays out because git does not have it, not
    because of the pattern.
    """
    repo = _ignored_but_committed_repo(tmp_path)
    monkeypatch.chdir(repo)
    hidden = "src/tests/ignored/test_hidden.py"
    # --no-index: the path is ignored by the rules even though it is tracked.
    _git(repo, "check-ignore", "--no-index", hidden)
    _git(repo, "check-ignore", "src/tests/ignored/test_untracked.py")
    for source in (shards.SOURCE_HEAD, shards.SOURCE_INDEX):
        assert shards.collect_files(("src/tests",), source=source) == [hidden]


def _rename_repo(tmp_path):
    repo = tmp_path / "renames"
    (repo / "src/tests").mkdir(parents=True)
    for name in ("test_old.py", "test_a.py", "test_b.py", "test_c.py"):
        (repo / "src/tests" / name).write_text("", encoding="utf-8")
    _init_repo(repo)
    _git(repo, "add", "src/tests")
    _git(repo, "commit", "-qm", "before rename")
    return repo


def _balanced_map(path, paths):
    """A map that covers ``paths`` and splits them evenly between shards."""
    assignment = {test: i % 2 for i, test in enumerate(sorted(paths))}
    path.write_text(json.dumps({"shards": 2, "files": assignment}), encoding="utf-8")


def test_check_reports_a_rename_the_map_has_not_seen(tmp_path, monkeypatch):
    """A stale map names the old path and misses the new one; --check says so.

    ``git mv`` is a delete plus an add in the index. Until the map is
    regenerated it covers a path that no longer exists and not the one that
    does, so the drift is reported for both directions.
    """
    repo = _rename_repo(tmp_path)
    monkeypatch.chdir(repo)
    map_path = tmp_path / "map.json"
    _balanced_map(
        map_path, shards.collect_files(("src/tests",), source=shards.SOURCE_INDEX)
    )
    assert shards.check(str(map_path), source=shards.SOURCE_INDEX) == 0
    _git(repo, "mv", "src/tests/test_old.py", "src/tests/test_new.py")
    assert shards.check(str(map_path), source=shards.SOURCE_INDEX) == 1
    _balanced_map(
        map_path, shards.collect_files(("src/tests",), source=shards.SOURCE_INDEX)
    )
    assert shards.check(str(map_path), source=shards.SOURCE_INDEX) == 0
    _git(repo, "commit", "-qm", "rename")
    assert shards.check(str(map_path), source=shards.SOURCE_HEAD) == 0


def _equal_weight_report(tmp_path, paths):
    cases = "".join(
        f'<testcase classname="{test[:-3].replace("/", ".")}" name="case" time="1" />'
        for test in paths
    )
    report = tmp_path / "report.xml"
    report.write_text(f"<testsuite>{cases}</testsuite>", encoding="utf-8")
    return report


def test_check_reports_a_rename_that_lands_between_collect_and_pack(
    tmp_path, monkeypatch
):
    """Generation is not atomic; the next --check must catch the race.

    If a rename is staged after ``collect_files`` read the tree and before
    ``pack`` wrote the map, the map is already stale the moment it exists.
    That is acceptable only because --check re-reads the tree and fails.
    """
    repo = _rename_repo(tmp_path)
    monkeypatch.chdir(repo)
    paths = shards.collect_files(("src/tests",), source=shards.SOURCE_INDEX)
    report = _equal_weight_report(tmp_path, paths)
    real_collect = shards.collect_files

    def racing_collect(*args, **kwargs):
        collected = real_collect(*args, **kwargs)
        _git(repo, "mv", "src/tests/test_old.py", "src/tests/test_new.py")
        return collected

    monkeypatch.setattr(shards, "collect_files", racing_collect)
    data = shards.build([str(report)], 2, source=shards.SOURCE_INDEX)
    monkeypatch.setattr(shards, "collect_files", real_collect)
    assert "src/tests/test_old.py" in data["files"]
    assert "src/tests/test_new.py" not in data["files"]
    map_path = tmp_path / "map.json"
    map_path.write_text(json.dumps(data), encoding="utf-8")
    assert shards.check(str(map_path), source=shards.SOURCE_INDEX) == 1


def test_check_reads_the_requested_source(tmp_path, monkeypatch):
    """--source index answers for the commit being prepared, not just HEAD."""
    repo = _snapshot_repo(tmp_path)
    monkeypatch.chdir(repo)
    head = shards.collect_files(("src/tests",), source=shards.SOURCE_HEAD)
    map_path = repo / "map.json"
    map_path.write_text(
        json.dumps(
            {"shards": 2, "files": {path: i % 2 for i, path in enumerate(head)}}
        ),
        encoding="utf-8",
    )
    assert shards.check(str(map_path), source=shards.SOURCE_HEAD) == 0
    # test_staged.py is in the index but not in the map: the pre-commit gate
    # must say so before the commit, not after it.
    assert shards.check(str(map_path), source=shards.SOURCE_INDEX) == 1


def test_write_map_leaves_the_old_map_when_the_write_fails(tmp_path, monkeypatch):
    """Readers never see a half-written map, even if the write dies halfway."""
    target = tmp_path / "map.json"
    target.write_text('{"old": true}\n', encoding="utf-8")

    def explode(data, handle, **kwargs):
        handle.write("{")
        raise OSError("disk full")

    monkeypatch.setattr(shards.json, "dump", explode)
    with pytest.raises(OSError):
        shards.write_map(str(target), {"new": True})
    assert json.loads(target.read_text(encoding="utf-8")) == {"old": True}
    assert list(tmp_path.iterdir()) == [target]


def test_map_covers_every_shardable_test_file_exactly_once():
    assignment = _map()["files"]
    expected = shards.collect_files()
    assert sorted(expected) == sorted(assignment)
    assert len(set(expected)) == len(expected)


def test_map_never_contains_the_benchmark_module():
    assignment = _map()["files"]
    for excluded in shards.EXCLUDED:
        assert excluded not in assignment


def test_shard_numbers_are_within_range():
    data = _map()
    shards_count = int(data["shards"])
    assert shards_count >= 2
    bad = {
        path: shard
        for path, shard in data["files"].items()
        if not 0 <= int(shard) < shards_count
    }
    assert bad == {}


def test_committed_map_passes_its_own_check(capsys, tmp_path):
    committed = tmp_path / "map.json"
    committed.write_text(json.dumps(_map()), encoding="utf-8")
    assert shards.check(str(committed), source=shards.SOURCE_HEAD) == 0
    assert "OK:" in capsys.readouterr().out


def test_check_reports_a_file_missing_from_the_map(tmp_path, monkeypatch):
    data = _map()
    dropped = sorted(data["files"])[0]
    data["files"].pop(dropped)
    stale = tmp_path / "map.json"
    stale.write_text(__import__("json").dumps(data), encoding="utf-8")
    assert shards.check(str(stale)) == 1


def test_precommit_runs_the_shard_map_check():
    """The shard job stays green on a stale map, so the hook is the early gate."""
    config = yaml.safe_load(
        (_PROJECT_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    )
    hooks = {
        hook["id"]: hook for repo in config["repos"] for hook in repo.get("hooks", [])
    }
    assert "pytest-shard-map" in hooks, (
        "no pytest-shard-map hook in .pre-commit-config.yaml: the shard job "
        "deals unmapped files by crc32 and only prints a note, so a map that "
        "fell behind the test tree would not fail until the sharded suite's "
        "own unit tests ran"
    )
    hook = hooks["pytest-shard-map"]
    assert "balance_pytest_shards.py" in hook["entry"]
    assert "--check" in hook["entry"]
    assert "--source index" in hook["entry"], (
        "the hook must judge the staged tree the commit is built from, not "
        "the working tree a shared checkout may be holding mid-change"
    )
    assert hook.get("pass_filenames") is False, (
        "the hook must check the whole tree, not just the staged filenames"
    )
    files = hook.get("files")
    assert files and re.search(files, "src/tests/unit/test_new_module.py")
    assert re.search(files, ".ci/tooling/pytest-shard-map.json")


def test_a_ci_job_runs_the_precommit_stage():
    """The hook only gates a push if a CI job executes .pre-commit-config.yaml.

    ``pytest-shard-map`` is just a config entry; nothing runs it by itself.
    If the lint job stopped invoking pre-commit (or the job were dropped),
    the map could drift on a pushed commit unnoticed until the sharded suite
    reached this module -- the late detection the hook exists to prevent.
    Pin the job's command, not only the hook's presence.
    """
    pipeline = yaml.safe_load(
        (_PROJECT_ROOT / ".ci/pipeline.yml").read_text(encoding="utf-8")
    )
    lint = pipeline.get("lint:pre-commit")
    assert lint, (
        "no lint:pre-commit job in .ci/pipeline.yml: the shard-map hook would "
        "never run in CI, and only the sharded suite's own unit tests would "
        "notice a drifted map"
    )
    script = lint.get("script") or []
    steps = [script] if isinstance(script, str) else list(script)
    commands = "\n".join(str(step) for step in steps)
    assert re.search(r"(?m)^\s*pre-commit run\b", commands), (
        "lint:pre-commit does not actually run pre-commit; the shard-map hook "
        "is local-only"
    )


def test_packing_puts_the_heavy_files_on_opposite_sides():
    # Longest first: ``a`` (10s) opens shard 0, the three 1s files then fill
    # shard 1 together. The point is that a single expensive file is not left
    # beside another expensive one just because their names hash the same way.
    weights = {"a": 10.0, "b": 1.0, "c": 1.0, "d": 1.0}
    assignment = shards.pack(sorted(weights), weights, 2)
    assert assignment["a"] != assignment["b"]
    assert assignment["b"] == assignment["c"] == assignment["d"]


def test_unmeasured_files_are_dealt_by_hash():
    assignment = shards.pack(sorted({"x", "y", "z", "w"}), {}, 2)
    assert set(assignment.values()) == {0, 1}


def test_weights_are_summed_per_module_from_classnames(tmp_path):
    report = tmp_path / "report.xml"
    report.write_text(
        "<testsuite>"
        '<testcase classname="src.tests.unit.test_a" name="one" time="1.5" />'
        '<testcase classname="src.tests.unit.test_a.TestThing" name="two" time="2.5" />'
        '<testcase classname="src.tests.unit.test_b" name="three" time="0.5" />'
        "</testsuite>",
        encoding="utf-8",
    )
    weights = shards.weights_from_reports([str(report)])
    assert weights["src/tests/unit/test_a.py"] == pytest.approx(4.0)
    assert weights["src/tests/unit/test_b.py"] == pytest.approx(0.5)


def _two_reports(tmp_path):
    """Reports that share a module, with times that add differently by order.

    ``(0.1 + 0.6) + 0.2`` is ``0.899...9`` but ``(0.2 + 0.1) + 0.6`` is ``0.9``:
    float addition is not associative, so a plain running sum depends on the
    order the reports are parsed in.
    """
    first = tmp_path / "test-results-0.xml"
    second = tmp_path / "test-results-1.xml"
    first.write_text(
        "<testsuite>"
        '<testcase classname="src.tests.unit.test_a" name="one" time="0.1" />'
        '<testcase classname="src.tests.unit.test_a" name="two" time="0.6" />'
        "</testsuite>",
        encoding="utf-8",
    )
    second.write_text(
        "<testsuite>"
        '<testcase classname="src.tests.unit.test_a" name="three" time="0.2" />'
        "</testsuite>",
        encoding="utf-8",
    )
    return first, second


def test_weights_do_not_depend_on_the_report_order(tmp_path):
    first, second = _two_reports(tmp_path)
    forwards = shards.weights_from_reports([str(first), str(second)])
    backwards = shards.weights_from_reports([str(second), str(first)])
    assert forwards == backwards


def test_build_does_not_depend_on_the_report_order(tmp_path):
    first, second = _two_reports(tmp_path)
    assert shards.build([str(first), str(second)], 2) == shards.build(
        [str(second), str(first)], 2
    )


def test_guard_finds_packages_in_the_source_tree():
    packages = guard.find_packages(("src",))
    assert "src/core/selftest/services/data" in packages
    assert "src/core/selftest/services/endpoints/admin" in packages


def test_guard_flags_a_path_the_ignore_rules_match():
    # ``/config/`` is ignored on purpose; the guard must be able to say so,
    # otherwise "no findings" would just mean "never looked".
    assert guard.ignore_rule("config/config.yaml").endswith("config/config.yaml")


def test_guard_reports_no_hidden_packages_in_the_tree():
    assert guard.audit(("src", ".ci/tooling", "docker")) == []
