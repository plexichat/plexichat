#!/usr/bin/env python3
"""Install the dependency scanners CI runs, at pinned versions and digests.

Both CI systems used to install these tools with a bare ``curl`` into a
``|| true`` step, and that is how the check rotted into a no-op without anyone
noticing:

* the osv-scanner download pointed at
  ``releases/latest/download/osv-scanner_linux_amd64.tar.gz``, which has not
  existed since v2 -- the release assets are raw binaries now -- so the fetch
  was a 404;
* the GitLab job runs in ``python:3.14.8-slim-trixie``, which ships neither
  ``curl`` nor ``wget``, so that fetch failed as "command not found" as well;
* the scans themselves were written ``./bin/osv-scanner . || true``, so even a
  successful install could not have failed the job;
* ``trivy fs`` exits 0 by default regardless of what it finds.

The result was a green "Dependency scanning" job that produced no
``osv-report.json`` and reported a trivy scan that was never compared against a
verdict. Installing from a pinned release with the digest checked makes the
step's own failure modes loud, and the scans are run without ``|| true`` -- see
the two CI configs that call this and the tests in
``src/tests/security/test_install_scanners.py``.

Usage:
    python .ci/tooling/install_scanners.py --bin-dir ./bin osv-scanner
    python .ci/tooling/install_scanners.py --bin-dir ./bin osv-scanner trivy

Only the standard library is used, so the GitLab job needs no extra image
packages: it downloads with ``urllib`` and verifies with ``hashlib``.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

# Pinned on purpose. A moving ``latest`` URL is what let the old step break
# without the pipeline noticing; a version tag cannot drift under the build, and
# the digest is checked before anything is executed. Bump the version and the
# digest together, taking the digest from that release's own checksum file
# (osv-scanner_SHA256SUMS / trivy_<version>_checksums.txt), which is also what
# the tests in src/tests/security/test_install_scanners.py pin.
TOOLS = {
    "osv-scanner": {
        "version": "v2.7.0",
        "asset": "osv-scanner_linux_amd64",
        "url": (
            "https://github.com/google/osv-scanner/releases/download/{version}/{asset}"
        ),
        # GitHub's release-download endpoint intermittently returns 504 while
        # the API and asset CDN are healthy (seen on 2026-11-08, which blocked
        # every release build). The asset API serves the same bytes and is
        # digest-checked below, so it is a safe fallback rather than a bypass.
        "fallback_urls": (
            "https://api.github.com/repos/google/osv-scanner/releases/assets/632251666",
        ),
        "sha256": "160c6253e2922e9e0a6a9771c5c4c40a4b3c6090b34a3cdd5e80c96cc2e4218b",  # pragma: allowlist secret
        "binary": "osv-scanner",
    },
    "trivy": {
        "version": "v0.75.0",
        "asset": "trivy_0.75.0_Linux-64bit.tar.gz",
        "url": (
            "https://github.com/aquasecurity/trivy/releases/download/{version}/{asset}"
        ),
        "sha256": "c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f",  # pragma: allowlist secret
        "binary": "trivy",
        # The release ships an archive; only this member is taken out of it.
        "member": "trivy",
    },
}


# A release download is the one step here that depends on something outside
# this repository, and it is fetched from a public CDN on every run. Pipeline
# 2304 (a.1.0-177) redded on `Temporary failure in name resolution` inside
# urlopen -- a resolver blip, not a finding -- and because the job sits in the
# `security` stage, every later stage (all of the tests, then docker) was
# skipped and no image was ever built. Retrying the fetch keeps a transient DNS
# or TLS failure from being reported as a dependency problem; the digest is
# still verified on whatever actually arrives.
DOWNLOAD_ATTEMPTS = 3
RETRY_DELAY_SECONDS = 5.0


class InstallError(RuntimeError):
    """A scanner could not be installed and verified."""


def sha256_of(path: str) -> str:
    """The hex sha256 of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_scheme(url: str) -> None:
    """Refuse any transport but https, or a ``file://`` URL naming a real file.

    ``install_tool`` takes a URL override for the tests, which serve their
    fixture from disk; a ``file://`` URL that names nothing is a typo, and any
    other scheme (``http://``, ``ftp://``, a bare path) would let a caller point
    an install at a transport with no integrity on the wire. The digest is
    still checked after the download either way.

    Raises:
        InstallError: the URL is not https and is not an existing local file.
    """
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme == "https":
        return
    if parsed.scheme == "file":
        if os.path.isfile(urllib.request.url2pathname(parsed.path)):
            return
        raise InstallError(f"{url} names no file")
    raise InstallError(
        f"refusing to download from {parsed.scheme or 'a bare path'!r}: "
        "only https (or an existing file:// fixture) is accepted"
    )


def _download(url: str, dest: str) -> None:
    """Fetch ``url`` to ``dest``, retrying transient network failures.

    Only transport-level errors are retried (DNS, refused connections, TLS
    handshakes, timeouts). An HTTP error response is not retried: a 404 for the
    pinned asset will not fix itself, and retrying it three times only delays
    the report.

    Raises:
        urllib.error.URLError: the last transport failure, once retries are
            exhausted.
    """
    _check_scheme(url)
    last: urllib.error.URLError | None = None
    for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
        try:
            # The scheme was checked above; nosec B310 is the generic warning
            # about urlopen being handed an unvalidated URL.
            # The GitHub asset API redirects to its CDN only when it is asked
            # for the binary explicitly; the header is harmless elsewhere.
            request = urllib.request.Request(
                url, headers={"Accept": "application/octet-stream"}
            )
            with (
                urllib.request.urlopen(request, timeout=120) as response,  # nosec: B310
                open(dest, "wb") as out,
            ):  # nosec: B310
                shutil.copyfileobj(response, out)
            return
        except urllib.error.HTTPError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last = (
                exc
                if isinstance(exc, urllib.error.URLError)
                else urllib.error.URLError(exc)
            )
            if attempt == DOWNLOAD_ATTEMPTS:
                break
            print(
                f"download attempt {attempt}/{DOWNLOAD_ATTEMPTS} failed ({exc}); "
                f"retrying in {RETRY_DELAY_SECONDS:.0f}s",
                file=sys.stderr,
            )
            time.sleep(RETRY_DELAY_SECONDS)
    if last is None:  # pragma: no cover - the loop records every failure
        raise InstallError(f"could not download {url}")
    raise last


def tool_url(tool: str) -> str:
    """The pinned release URL for a scanner."""
    spec = TOOLS[tool]
    return spec["url"].format(version=spec["version"], asset=spec["asset"])


def tool_urls(tool: str) -> list[str]:
    """Pinned download sources for a scanner, in preference order."""
    spec = TOOLS[tool]
    return [tool_url(tool), *spec.get("fallback_urls", ())]


def install_tool(tool: str, bin_dir: str, url: str | None = None) -> str:
    """Download, verify and install one scanner; return the installed path.

    The download lands in a temporary file next to the destination and is only
    moved into place once its digest matches, so a truncated download, a
    redirected URL or a tampered release leaves no runnable binary behind for
    the next step to execute.

    Args:
        tool: A key of ``TOOLS``.
        bin_dir: Directory to install into; created when missing.
        url: Override the pinned URL, for tests.

    Returns:
        The absolute path of the installed binary.

    Raises:
        InstallError: the tool is unknown, the download failed, or the bytes
            did not match the pinned digest.
    """
    spec = TOOLS.get(tool)
    if spec is None:
        raise InstallError(
            f"unknown scanner {tool!r}; known: {', '.join(sorted(TOOLS))}"
        )
    sources = [url] if url else tool_urls(tool)
    os.makedirs(bin_dir, exist_ok=True)
    target = os.path.join(bin_dir, spec["binary"])

    with tempfile.TemporaryDirectory(dir=bin_dir) as scratch:
        download = os.path.join(scratch, spec["asset"])
        last_error: Exception | None = None
        for source in sources:
            try:
                _download(source, download)
                break
            except Exception as exc:  # urllib raises a family of these
                last_error = exc
                print(
                    f"download failed for {source} ({exc})",
                    file=sys.stderr,
                )
        else:
            raise InstallError(
                f"could not download {tool} from any pinned source: {last_error}"
            ) from last_error

        actual = sha256_of(download)
        if actual != spec["sha256"]:
            raise InstallError(
                f"{tool} {spec['version']} digest mismatch for {source}\n"
                f"  expected: {spec['sha256']}\n"
                f"  actual:   {actual}\n"
                "Refusing to install it. If the release was re-rolled, update "
                "TOOLS in .ci/tooling/install_scanners.py from that release's "
                "checksum file."
            )

        member = spec.get("member")
        if member:
            with tarfile.open(download, "r:*") as archive:
                try:
                    extracted = archive.extractfile(member)
                except KeyError:
                    raise InstallError(
                        f"{spec['asset']} does not contain {member!r}"
                    ) from None
                if extracted is None:
                    raise InstallError(
                        f"{spec['asset']} member {member!r} is not a file"
                    )
                payload = os.path.join(scratch, spec["binary"])
                with extracted, open(payload, "wb") as out:
                    shutil.copyfileobj(extracted, out)
        else:
            payload = download

        # 0o700: only the account running the job needs to execute it, and the
        # file has just been checked against its published digest.
        os.chmod(payload, 0o700)
        os.replace(payload, target)

    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Install the CI dependency scanners at pinned digests.",
    )
    parser.add_argument(
        "tools",
        nargs="+",
        choices=sorted(TOOLS),
        metavar="TOOL",
        help=f"one or more of: {', '.join(sorted(TOOLS))}",
    )
    parser.add_argument(
        "--bin-dir",
        default="./bin",
        help="where to install the binaries (default: ./bin)",
    )
    args = parser.parse_args(argv)

    for tool in args.tools:
        try:
            path = install_tool(tool, args.bin_dir)
        except InstallError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(
            f"Installed {tool} {TOOLS[tool]['version']} ({TOOLS[tool]['sha256'][:12]}) "
            f"to {path}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
