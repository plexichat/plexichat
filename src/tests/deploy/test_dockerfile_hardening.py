"""Static hardening invariants for the backend/backup/janus container build.

These tests read the Dockerfiles, ``.dockerignore`` and compose files as text
and fail closed on the pre-hardening content. They are deliberately cheap (no
daemon, no build) so they can run in every CI job and catch a regression the
moment someone drops a needed flag or reintroduces a secret into the context.

Covered:

1. Backend image runs as UID 10001 (non-root) with correct WORKDIR/volume
   ownership.
2. Every ``pip install`` in the backend image is ``--require-hashes`` (and
   ``--no-cache-dir``).
3. No ``ADD`` and no ``COPY``/``ENV`` of secret material into any image.
4. ``HEALTHCHECK`` in the backend Dockerfile and the backup healthcheck in
   compose are present.
5. ``.dockerignore`` excludes VCS metadata, virtualenvs, .env/secrets and tests.
6. Base images are version-pinned and the libbrotli1 CVE fix plus base-image
   security upgrades are applied.
7. Backup/Janus third-party images and the supercronic build are pinned.
8. Every ``.dockerignore`` in the tree sits at a build context root the CI
   config actually builds from, which is the only place Docker reads it.

Note on the backup image: it intentionally has no ``USER`` directive. Its
entrypoint writes ``/etc/crontab`` and the named volumes it populates
(``/repo``, ``/plexichat-home``, ``/rustfs-data``) are host-owned, so dropping
to an unprivileged UID at build time would break it. Non-root is therefore
enforced only for the internet-facing backend image.
"""

from __future__ import annotations

import os
import re
import shlex
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
DOCKERFILE = REPO_ROOT / "docker" / "Dockerfile"
# Docker reads the ignore file from the *build context* root, and the image is
# built with the repository root as its context (``-f docker/Dockerfile .``).
# Moving it under ``docker/`` with the Dockerfile left it unread: every build
# then shipped .venv, the tests and any stray .env into ``COPY . /app``.
DOCKERIGNORE = REPO_ROOT / ".dockerignore"
COMPOSE = REPO_ROOT / "docker" / "docker-compose.yml"
BACKUP_DOCKERFILE = REPO_ROOT / "docker/backup/Dockerfile"
HEALTHCHECK_SCRIPT = REPO_ROOT / "docker/backup/scripts/healthcheck.sh"
JANUS_COMPOSE = REPO_ROOT / "docker/janus/docker-compose.janus.yml"


def _read(path: Path) -> str:
    assert path.is_file(), f"expected file to exist: {path}"
    return path.read_text(encoding="utf-8")


def test_backend_runs_as_non_root_with_owned_paths() -> None:
    """The FastAPI process must run as the dedicated UID 10001 account."""
    text = _read(DOCKERFILE)
    assert re.search(r"(?m)^USER\s+plexichat\s*$", text) or re.search(
        r"(?m)^USER\s+10001(?::10001)?\s*$", text
    ), "backend Dockerfile must end with a non-root USER directive"
    assert "useradd" in text and "10001" in text, (
        "backend Dockerfile must create the UID 10001 service account"
    )
    assert re.search(r"COPY\s+--chown=10001:10001\s", text), (
        "WORKDIR /app content must be chowned to the non-root user via COPY "
        "--chown (a trailing chown -R duplicates the whole tree in a layer)"
    )
    assert re.search(r"mkdir -p\s+/home/plexichat/\.plexichat", text), (
        "the .plexichat volume mountpoint must be pre-created and owned by the "
        "unprivileged user so first-time named-volume population inherits it"
    )
    assert not re.search(r"(?m)^USER\s+root\s*$", text), (
        "backend Dockerfile must not leave a USER root directive in the image"
    )


def test_pip_install_is_hash_pinned() -> None:
    """No pip install may run without a hash-checked, cache-free requirements set."""
    text = _read(DOCKERFILE)
    installs = list(re.finditer(r"(?m)^RUN\s+.*pip\s+install\b.*$", text))
    assert installs, "expected a pip install step in the backend Dockerfile"
    for match in installs:
        line = match.group(0)
        assert "--require-hashes" in line, (
            "pip install must use --require-hashes: " + line
        )
        assert "--no-cache-dir" in line, (
            "pip install must use --no-cache-dir to keep wheels out of layers: " + line
        )


def test_no_secrets_or_add_baked_into_images() -> None:
    """No image may use ADD, COPY a secret file, or bake a secret into ENV."""
    for path in (DOCKERFILE, BACKUP_DOCKERFILE):
        text = _read(path)
        assert not re.search(r"(?mi)^\s*ADD\s+", text), (
            f"{path.name} must use COPY, not ADD (ADD fetches remote URLs)"
        )
        for match in re.finditer(r"(?mi)^\s*COPY\b.*$", text):
            line = match.group(0)
            assert not re.search(
                r"\.env\b|\.pem\b|\.key\b|\.crt\b|id_rsa|credentials", line, re.I
            ), f"{path.name} copies secret material: {line}"
        for match in re.finditer(
            r"(?mi)^\s*ENV\s+([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|APIKEY|PRIVATE_KEY)[A-Z0-9_]*)=(\S+)",
            text,
        ):
            assert False, f"{path.name} bakes a secret into ENV: {match.group(1)}"


def test_healthchecks_present() -> None:
    """Backend and backup services must both define a liveness check."""
    assert re.search(r"(?m)^HEALTHCHECK\b", _read(DOCKERFILE)), (
        "backend Dockerfile must define a HEALTHCHECK"
    )
    compose = _read(COMPOSE)
    assert "healthcheck:" in compose, "docker-compose.yml needs healthchecks"
    assert "/scripts/healthcheck.sh" in compose, (
        "backup service healthcheck must call the marker-aware healthcheck.sh"
    )
    healthcheck = _read(HEALTHCHECK_SCRIPT)
    assert "pgrep" in healthcheck, (
        "backup healthcheck must confirm the cron loop is actually alive"
    )


def _duration_seconds(value: str) -> int:
    """Parse a Docker/Compose duration such as ``20s``/``5m`` into seconds."""
    # Keep the parse local and scalar so a malformed value fails this test,
    # not startup.
    parts = re.findall(r"(\d+(?:\.\d+)?)([smh])", str(value), re.IGNORECASE)
    assert parts, f"unparseable duration: {value!r}"
    factors = {"s": 1, "m": 60, "h": 3600}
    return int(sum(float(n) * factors[u.lower()] for n, u in parts))


def test_image_healthcheck_matches_scaled_compose_budget() -> None:
    """The image-level probe must not flap scaled replicas under load.

    ``docker compose`` overrides the image HEALTHCHECK with the generous
    backend budget (20s/10s/20s/5) so N warming workers are not marked
    unhealthy on one slow response. Deployments that do not use that override
    (a bare ``docker run``, or a separate orchestrator compose) fall back to the
    image's own probe. If it still carries the old aggressive 15s/5s/10s/3
    budget, those replicas flap and get restarted/dropped from the fleet, so
    the tuned budget must be baked into the image as well as the compose file.
    """
    dockerfile = _read(DOCKERFILE)
    match = re.search(r"(?ms)^HEALTHCHECK\s+(.*?)\\\s*\n\s*CMD\s+([^\n]+)$", dockerfile)
    assert match, "backend Dockerfile needs a multi-line HEALTHCHECK ... CMD"
    opts, command = match.group(1), match.group(2)
    assert "/api/v1/ready" in command, (
        "image healthcheck must probe the same readiness endpoint as compose"
    )

    compose = yaml.safe_load(_read(COMPOSE))
    probe = compose["services"]["backend"]["healthcheck"]
    durations = {
        "interval": probe["interval"],
        "timeout": probe["timeout"],
        "start-period": probe["start_period"],
    }
    for flag, expected in durations.items():
        found = re.search(rf"--{re.escape(flag)}=(\S+)", opts)
        assert found, f"image HEALTHCHECK is missing --{flag}"
        actual = _duration_seconds(found.group(1))
        minimum = _duration_seconds(expected)
        assert actual >= minimum, (
            f"image HEALTHCHECK --{flag}={found.group(1)} is more aggressive "
            f"than the scaled compose budget ({minimum}s); a bare `docker run` "
            "would flap healthy replicas under load"
        )
    retries = re.search(r"--retries=(\d+)", opts)
    assert retries, "image HEALTHCHECK is missing --retries"
    assert int(retries.group(1)) >= int(probe["retries"]), (
        "image HEALTHCHECK retries are below the scaled compose budget"
    )


def test_dockerignore_excludes_secrets_vcs_and_tests() -> None:
    """The build context must not carry .git, .venv, .env, secrets or tests."""
    entries = {
        line.strip()
        for line in _read(DOCKERIGNORE).splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    for required in (".git", ".venv", ".env", ".ci/.secrets.baseline", "src/tests"):
        assert required in entries, f".dockerignore must exclude {required}"
    assert ".env.*" in entries and "**/.env" in entries, (
        ".dockerignore must exclude .env variants at any depth"
    )
    assert any(p in entries for p in ("*.pem", "**/*.pem")), (
        ".dockerignore must exclude private key/cert material"
    )
    assert any(t in entries for t in ("test_*.py", "**/test_*.py")), (
        ".dockerignore must exclude test modules from the runtime image"
    )


def test_base_images_version_pinned_and_security_updates_applied() -> None:
    """Pinned distro/series plus the brotli CVE fix and base security upgrades."""
    text = _read(DOCKERFILE)
    from_lines = re.findall(r"(?mi)^FROM\s+(\S+)", text)
    assert from_lines, "backend Dockerfile must declare a FROM image"
    for image in from_lines:
        assert not image.endswith(":latest"), f"floating base image: {image}"
    assert re.search(r"(?m)^FROM\s+python:3\.14\.\d+-slim-trixie\s*$", text), (
        "backend base must be a pinned python 3.14 patch release on trixie"
    )
    # The libbrotli1 fix and the base-image security refresh must stay.
    assert "libbrotli1" in text, (
        "libbrotli1 must be installed by name so apt selects the patched "
        "trixie-security candidate"
    )
    assert "CVE-2026-111497" in text and "deb13u1" in text, (
        "the libbrotli1 CVE rationale/pin must remain documented"
    )
    assert re.search(r"apt-get\s+upgrade\s+-y", text), (
        "apt-get upgrade -y must refresh already-installed base packages that "
        "receive trixie-security fixes (apt, ca-certificates, liblzma5, zlib1g)"
    )


def test_backend_strips_build_toolchain_but_keeps_runtime_libs() -> None:
    """The compiler/C-header layer must not survive into the shipped image.

    ``pip install`` needs gcc, git and the ``*-dev`` headers to build the
    wheels, but those tools are pure build-time weight (and extra attack
    surface) in a server image. They are purged with ``--auto-remove`` in the
    same layer as the install. Because apt does not know that the compiled
    extensions still link against the runtime .so packages, those must be
    marked manual first or autoremove would delete libpq5/libopus0/... and
    break psycopg/av/aiortc at startup.
    """
    text = _read(DOCKERFILE)
    # Join Dockerfile line continuations so each RUN is one logical line.
    logical = re.sub(r"\\\n\s*", " ", text)
    runtime_libs = ("libpq5", "libopus0", "libsrtp2-1", "libvpx9")
    build_deps = (
        "build-essential",
        "git",
        "libpq-dev",
        "libopus-dev",
        "libsrtp2-dev",
        "libvpx-dev",
    )

    manual = re.search(r"&&\s*apt-mark\s+manual\s+([^\n]+)", logical)
    assert manual, "runtime shared libs must be marked manual before the purge"
    for lib in runtime_libs:
        assert re.search(rf"\b{lib}\b", manual.group(1)), (
            f"apt-mark manual is missing {lib}"
        )

    purge = re.search(r"&&\s*apt-get\s+purge\b[^\n]*", logical)
    assert purge, "build toolchain must be purged after pip install"
    purge_line = purge.group(0)
    assert "--auto-remove" in purge_line, (
        "the purge must use --auto-remove to drop orphaned build-only deps"
    )
    for dep in build_deps:
        assert re.search(rf"\b{re.escape(dep)}\b", purge_line), (
            f"purge is missing {dep}"
        )
    # Runtime binaries pulled in by name must survive the purge.
    for kept in ("ffmpeg", "curl", "libbrotli1"):
        assert not re.search(rf"\b{kept}\b", purge_line), (
            f"{kept} is a runtime dependency and must not be purged"
        )

    # Ordering: mark manual (install layer) -> pip install -> purge.
    install_at = logical.index("pip install")
    assert manual.start() < install_at < purge.start(), (
        "runtime libs must be protected before the install, then build deps purged"
    )


def test_backup_and_janus_third_party_pins() -> None:
    """Backup and Janus third-party images must stay on explicit released pins."""
    backup = _read(BACKUP_DOCKERFILE)
    assert re.search(r"(?m)^FROM\s+golang:1\.\d+-alpine\b", backup), (
        "supercronic builder base must be a version-pinned Go alpine image"
    )
    assert re.search(r"(?m)^FROM\s+alpine:3\.\d+\s*$", backup), (
        "backup runtime base must be a version-pinned Alpine release"
    )
    assert re.search(r"(?m)^ARG\s+SUPERCRONIC_VERSION=0\.2\.33\s*$", backup), (
        "supercronic must be built from a pinned module version"
    )
    janus = _read(JANUS_COMPOSE)
    assert re.search(r"image:\s*canyan/janus-gateway:0\.10\.7", janus), (
        "Janus dev gateway must use a pinned released tag"
    )
    assert ":latest" not in janus, "Janus compose must not float on :latest"


# Where the ignore files have to live is derived from the CI config rather than
# restated here: each ``docker build`` names a context (its last positional
# argument) and optionally a Dockerfile (``-f``), and Docker reads exactly
# ``<context>/.dockerignore``. An ignore file committed *next to* a Dockerfile
# in a subdirectory is therefore never read when the context is the repository
# root -- ``docker/.dockerignore`` with ``-f docker/Dockerfile .`` shipped
# .venv, .git and any stray .env through ``COPY . /app`` into every a24x image
# before 1.0.0a240 moved it back to the root.
CI_PIPELINE = REPO_ROOT / ".gitlab" / "ci" / "pipeline.yml"

# ``docker build`` flags whose value is the following argument (or follows
# ``=``). Positional arguments are what remain, and the last one is the
# context; ``$CACHE_FROM`` and friends are skipped because they start with
# ``$``.
_DOCKER_BUILD_VALUE_FLAGS = frozenset(
    {
        "-f",
        "--file",
        "-t",
        "--tag",
        "--build-arg",
        "--label",
        "--cache-from",
        "--target",
        "--platform",
        "--progress",
        "--network",
        "--add-host",
        "--secret",
        "--ssh",
        "--output",
        "-o",
        "--iidfile",
        "--metadata-file",
        "--shm-size",
        "--ulimit",
        "--cgroup-parent",
        "--isolation",
        "--memory",
        "-m",
        "--cpu-shares",
        "--cpu-quota",
        "--cpuset-cpus",
        "--build-context",
    }
)


def _ci_docker_builds() -> list[tuple[Path, Path]]:
    """Return ``(context, Dockerfile)`` for every build the CI config runs."""
    # Join shell line continuations so each build is one logical line.
    text = re.sub(r"\\\n\s*", " ", _read(CI_PIPELINE))
    builds: list[tuple[Path, Path]] = []
    for line in text.splitlines():
        # A comment that happens to mention ``docker build`` names no build:
        # the pipeline explains its budget entries in prose right next to the
        # jobs, and reading one as a command invents a context called "while".
        if line.lstrip().startswith("#") or "docker build" not in line:
            continue
        for fragment in line.split("docker build")[1:]:
            tokens = shlex.split(fragment)
            dockerfile: str | None = None
            positional: list[str] = []
            index = 0
            while index < len(tokens):
                token = tokens[index]
                if token in ("&&", "||", ";", "|"):
                    break
                if token in _DOCKER_BUILD_VALUE_FLAGS:
                    assert index + 1 < len(tokens), (
                        f"{token} is missing its value: {line.strip()}"
                    )
                    if token in ("-f", "--file"):
                        dockerfile = tokens[index + 1]
                    index += 2
                    continue
                flag, separator, value = token.partition("=")
                if separator and flag in _DOCKER_BUILD_VALUE_FLAGS:
                    if flag in ("-f", "--file"):
                        dockerfile = value
                    index += 1
                    continue
                if not token.startswith(("-", "$")):
                    positional.append(token)
                index += 1
            assert positional, f"docker build without a context: {line.strip()}"
            context = (REPO_ROOT / positional[-1]).resolve()
            resolved = (
                (REPO_ROOT / dockerfile).resolve()
                if dockerfile
                else context / "Dockerfile"
            )
            builds.append((context, resolved))
    return builds


def _ignore_files_in_tree() -> list[Path]:
    """Every committed ``.dockerignore``, skipping vendored/metadata trees."""
    ignored = {".git", ".venv", "node_modules", "__pycache__", ".mypy_cache"}
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [name for name in dirnames if name not in ignored]
        if ".dockerignore" in filenames:
            found.append(Path(dirpath, ".dockerignore").resolve())
    return sorted(found)


def test_every_ignore_file_sits_at_a_ci_build_context_root() -> None:
    """A ``.dockerignore`` outside every build context is silently inert.

    Docker reads one ignore file per build, ``<context>/.dockerignore``; it
    does not look for one next to a ``-f`` Dockerfile elsewhere in the tree.
    So an ignore file that no build context owns is not a hardening measure --
    it is a comment, and the build ships whatever it was supposed to exclude.
    This guard resolves each CI build's context and Dockerfile and requires
    every committed ignore file to sit at one of those roots.
    """
    builds = _ci_docker_builds()
    assert len(builds) >= 2, (
        "expected the backend and backup builds in the CI config; parsing found "
        f"{len(builds)}: the guard would otherwise pass vacuously"
    )
    contexts: set[Path] = set()
    for context, dockerfile in builds:
        assert context.is_dir(), f"docker build context does not exist: {context}"
        assert dockerfile.is_file(), (
            f"docker build cannot find its Dockerfile: {dockerfile}"
        )
        assert dockerfile.is_relative_to(REPO_ROOT), (
            f"Dockerfile outside the repository: {dockerfile}"
        )
        contexts.add(context)

    ignores = _ignore_files_in_tree()
    assert ignores, "the backend build context must carry a .dockerignore"
    known = sorted(str(context.relative_to(REPO_ROOT)) or "." for context in contexts)
    for ignore in ignores:
        assert ignore.parent in contexts, (
            f"{ignore.relative_to(REPO_ROOT)} is never read: Docker only reads "
            f"<context>/.dockerignore, and the CI build contexts are {known}. "
            "Move it to the context root or add the build that reads it."
        )
    # The root context is the one that copies the whole tree into the image, so
    # it must not be the one without exclusions.
    assert (REPO_ROOT / ".dockerignore").resolve() in ignores, (
        "the repository-root build context needs a .dockerignore"
    )
