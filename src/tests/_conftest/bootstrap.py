"""Import-time bootstrap for the test suite.

This module must be imported *before* :mod:`src.tests._conftest.config_env`:
the config shim builds the test configuration from the environment this module
installs, so importing it in the other order would freeze the real config into
the process.

It lives here rather than inline in ``src/tests/conftest.py`` so that conftest
can keep every ``import`` at the top of the file (an inline bootstrap block
followed by ``import pytest`` is an E402 violation) while still guaranteeing
the ordering above.
"""

import os
import sys
from pathlib import Path

__all__ = ["available_cpu_count", "project_root"]

# Keep Hypothesis's storage/cache out of the repo root. The variable is read
# lazily on first storage access, so setting it here is early enough.
os.environ.setdefault("HYPOTHESIS_STORAGE_DIRECTORY", "test_artifacts/hypothesis")

# Setup paths at import time (before any test collection). This module lives at
# src/tests/_conftest/bootstrap.py, so the project root is three levels up.
project_root = str(Path(__file__).resolve().parents[3])
src_path = os.path.join(project_root, "src")
utils_path = os.path.join(project_root, "src", "utils")

for path in [project_root, src_path, utils_path]:
    if path not in sys.path:
        sys.path.insert(0, path)


def available_cpu_count() -> int:
    """CPUs this process may actually run on (affinity/cgroup aware)."""
    try:
        count = os.process_cpu_count()
    except AttributeError:  # Python < 3.13
        count = None
    if not count:
        try:
            count = len(os.sched_getaffinity(0))
        except AttributeError:  # Windows
            count = os.cpu_count()
    return max(1, count or 1)


# pytest-xdist resolves ``-n auto`` through its own hook, which prefers
# psutil's *host physical* core count. In a container/VM with CPU affinity or a
# cgroup quota that is larger than the CPUs the process may use -- this 4-vCPU
# VM reports 10 host physical cores -- so ``-n auto`` started ten workers on
# four CPUs and oversubscribed the box (the loaded runner is where
# timing-sensitive tests flake). Setting the env var that xdist's hook reads
# first is the part this module can guarantee is applied: it is imported before
# the xdist plugin resolves ``auto``. The conftest hook below expresses the same
# policy natively for callers that consult it directly.
os.environ.setdefault("PYTEST_XDIST_AUTO_NUM_WORKERS", str(available_cpu_count()))
