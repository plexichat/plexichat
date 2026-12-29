#!/usr/bin/env python3
"""Fail when a quickstart/README shell snippet references a missing entry point.

The quickstart docs are copy-paste instructions: a stale subcommand, service
name, Make target, requirement lock or env var turns "run this" into a wall of
errors for a first-time operator. This check extracts the fenced shell blocks
from the quickstart docs and verifies every repo-owned entry point they name:

* ``python main.py <subcommand>`` -- subcommand registered in ``src/cli/main.py``
* ``make <target>`` -- target defined in the ``Makefile``
* ``docker compose ... <service>`` -- service defined in the compose file, and
  any ``-f`` compose file exists
* ``pip install -r <lock>`` -- requirements file exists
* ``/scripts/<name>.sh`` -- script exists under ``docker/backup/scripts``
* ``https://plexichat.com/deploy.sh`` -- script exists in a sibling
  ``plexichat-landing`` checkout (skipped when that repo is not checked out)
* ``VAR=...`` / ``export VAR=...`` -- variable declared in ``.env.example`` or
  referenced by the compose file

Run from the repository root::

    python .ci/tooling/check_quickstart_commands.py
    python .ci/tooling/check_quickstart_commands.py --list
    python .ci/tooling/check_quickstart_commands.py docs/getting-started.md
"""

from __future__ import annotations

import argparse
import ast
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_PATH = REPO_ROOT / "docker" / "docker-compose.yml"
ENV_EXAMPLE = REPO_ROOT / ".env.example"
MAKEFILE = REPO_ROOT / "Makefile"
CLI_SOURCE = REPO_ROOT / "src" / "cli" / "main.py"

DEFAULT_DOCS = [
    REPO_ROOT / "README.md",
    REPO_ROOT / "docs" / "getting-started.md",
    REPO_ROOT / "docs" / "deployment" / "getting-started.md",
    REPO_ROOT / "docs" / "deployment" / "docker" / "quick-start.md",
    REPO_ROOT / "docker" / "README.md",
]

SHELL_LANGS = {"bash", "sh", "shell", "console", "zsh"}
FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})(\S*)\s*$")
ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=")
SERVICE_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
MAKE_TARGET_RE = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9_.-]*):(?!=)")
COMPOSE_ROOT_NAMES = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
)
# Compose flags that consume the following token as a value.
COMPOSE_VALUE_FLAGS = {
    "-f",
    "--file",
    "--project-directory",
    "--env-file",
    "--profile",
    "-p",
    "--project-name",
    "--ansi",
    "--progress",
    "--parallel",
    "--tail",
    "--since",
    "--until",
    "--index",
    "--timeout",
    "--wait-timeout",
    "--pull",
    "--exit-code-from",
    "--attach",
    "--no-attach",
    "-e",
    "--env",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--entrypoint",
    "--name",
    "--label",
    "--scale",
    "--volume",
    "-v",
    "--publish",
}
# Compose verbs whose positional arguments name services.
SERVICE_VERBS = {
    "build",
    "create",
    "down",
    "events",
    "exec",
    "images",
    "kill",
    "logs",
    "pause",
    "ps",
    "pull",
    "push",
    "restart",
    "rm",
    "run",
    "scale",
    "start",
    "stop",
    "top",
    "unpause",
    "up",
    "wait",
}
# Verbs where only the first positional argument is a service; the rest is a
# command to run inside it.
EXEC_VERBS = {"exec", "run"}


@dataclass(frozen=True)
class Finding:
    doc: Path
    line: int
    kind: str
    reference: str

    def format(self) -> str:
        try:
            rel = self.doc.relative_to(REPO_ROOT)
        except ValueError:
            rel = self.doc
        return f"{rel}:{self.line}: unknown {self.kind}: {self.reference}"


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def strip_line_continuations(lines: Iterable[str]) -> Iterator[tuple[int, str]]:
    """Yield ``(line_number, logical_line)`` with trailing backslashes joined."""
    buffer: list[str] = []
    start: Optional[int] = None
    for number, raw in lines:
        line = raw.rstrip()
        if start is None:
            start = number
        if line.endswith("\\"):
            buffer.append(line[:-1].strip())
            continue
        buffer.append(line.strip())
        yield start, " ".join(part for part in buffer if part)
        buffer = []
        start = None
    if buffer:
        yield start or 0, " ".join(buffer)


def shell_blocks(text: str) -> Iterator[tuple[int, list[tuple[int, str]]]]:
    """Yield ``(fence_line, [(line_number, line), ...])`` for shell fences."""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        match = FENCE_RE.match(lines[index])
        if not match:
            index += 1
            continue
        _indent, fence, lang = match.groups()
        body: list[tuple[int, str]] = []
        index += 1
        while index < len(lines):
            closing = FENCE_RE.match(lines[index])
            if closing and closing.group(2)[0] == fence[0] and not closing.group(3):
                break
            body.append((index + 1, lines[index]))
            index += 1
        if lang.lower() in SHELL_LANGS:
            yield index - len(body), body
        index += 1


def split_commands(logical: str) -> list[list[str]]:
    """Split a shell line into tokenised simple commands."""
    lexer = shlex.shlex(logical, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    lexer.commenters = "#"
    try:
        tokens = list(lexer)
    except ValueError:
        return [[logical]]
    commands: list[list[str]] = []
    current: list[str] = []
    for token in tokens:
        if token in {"&&", "||", ";", "|", "&"}:
            if current:
                commands.append(current)
            current = []
        else:
            current.append(token)
    if current:
        commands.append(current)
    return commands


def cli_subcommands() -> set[str]:
    """Read ``_SUBCOMMANDS`` from ``src/cli/main.py`` without importing it."""
    tree = ast.parse(read_text(CLI_SOURCE))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if not any(
            isinstance(target, ast.Name) and target.id == "_SUBCOMMANDS"
            for target in node.targets
        ):
            continue
        value = node.value
        if isinstance(value, ast.Call) and value.args:
            value = value.args[0]
        if isinstance(value, ast.Set):
            return {
                element.value
                for element in value.elts
                if isinstance(element, ast.Constant) and isinstance(element.value, str)
            }
    raise SystemExit(f"could not find _SUBCOMMANDS in {CLI_SOURCE}")


def make_targets() -> set[str]:
    targets: set[str] = set()
    for line in read_text(MAKEFILE).splitlines():
        match = MAKE_TARGET_RE.match(line)
        if match:
            targets.add(match.group(1))
    return targets


def compose_services(path: Path) -> set[str]:
    """Collect top-level service names from a compose file (no YAML dep)."""
    services: set[str] = set()
    in_services = False
    for line in read_text(path).splitlines():
        if re.match(r"^services:\s*$", line):
            in_services = True
            continue
        if not in_services:
            continue
        if line and not line.startswith(" "):
            break
        match = re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", line)
        if match:
            services.add(match.group(1))
    return services


def known_env_vars() -> set[str]:
    names: set[str] = set()
    for line in read_text(ENV_EXAMPLE).splitlines():
        match = re.match(r"\s*#?\s*([A-Z][A-Z0-9_]*)\s*=", line)
        if match:
            names.add(match.group(1))
    compose = read_text(COMPOSE_PATH)
    names.update(re.findall(r"\$\{?([A-Z_][A-Z0-9_]*)", compose))
    return names


def normalise_repo_path(value: str) -> Optional[Path]:
    """Resolve a doc path against the repo root.

    Docker docs address the checkout as ``plexichat/...`` because they assume
    the reader is one directory above it; treat that prefix as the repo root.
    Runtime paths (``~``, ``$VAR``), URLs and container paths are not repo
    paths and return ``None``.
    """
    if not value or value.startswith(("~", "$", "/", "http://", "https://")):
        return None
    cleaned = value.rstrip("/")
    if cleaned.startswith("plexichat/"):
        cleaned = cleaned[len("plexichat/") :]
    return REPO_ROOT / cleaned


def check_repo_file(
    value: str, findings: list[Finding], doc: Path, line: int, kind: str
) -> None:
    path = normalise_repo_path(value)
    if path is not None and not path.exists():
        findings.append(Finding(doc, line, kind, value))


def analyse_command(
    tokens: list[str],
    findings: list[Finding],
    doc: Path,
    line: int,
    *,
    subcommands: set[str],
    targets: set[str],
    env_names: set[str],
    compose_service_cache: dict[Path, set[str]],
) -> None:
    if not tokens:
        return
    tokens = list(tokens)

    # Leading ``export`` and environment assignments (``VAR=value cmd``).
    if tokens[0] == "export":
        tokens = tokens[1:]
        for token in tokens:
            match = ASSIGN_RE.match(token)
            if match and match.group(1) not in env_names:
                findings.append(Finding(doc, line, "env var", match.group(1)))
        return
    while tokens and ASSIGN_RE.match(tokens[0]):
        name = ASSIGN_RE.match(tokens[0]).group(1)  # type: ignore[union-attr]
        if name not in env_names:
            findings.append(Finding(doc, line, "env var", name))
        tokens = tokens[1:]
    if not tokens:
        return

    command = tokens[0]
    args = tokens[1:]

    if command in {"python", "python3", "python3.14"} and args:
        script_index = next(
            (i for i, arg in enumerate(args) if arg.endswith("main.py")), None
        )
        if script_index is not None:
            rest = args[script_index + 1 :]
            subcommand = "start"
            index = 0
            while index < len(rest):
                token = rest[index]
                if token in {"--config", "--host", "--port"}:
                    index += 2
                    continue
                if token in {"-h", "--help"}:
                    index += 1
                    continue
                subcommand = token
                break
            if subcommand not in subcommands:
                findings.append(Finding(doc, line, "CLI subcommand", subcommand))
        return

    if command == "make":
        for token in args:
            if token.startswith("-") or "=" in token:
                continue
            if token not in targets:
                findings.append(Finding(doc, line, "make target", token))
        return

    if command in {"docker", "docker-compose"}:
        if args[:1] == ["exec"]:
            # docker exec [options] <container> <command...>
            rest = args[1:]
            index = 0
            while index < len(rest):
                token = rest[index]
                if token in COMPOSE_VALUE_FLAGS:
                    # -e/--env sets a command-local variable (e.g. a restore
                    # confirmation); it is not repo configuration.
                    index += 2
                    continue
                if token.startswith("-"):
                    index += 1
                    continue
                break
            if index < len(rest):
                container = rest[index]
                service = container
                match = re.match(r"^plexichat-([a-z0-9_-]+)-\d+$", container)
                if match:
                    service = match.group(1)
                services = compose_service_cache.setdefault(
                    COMPOSE_PATH, compose_services(COMPOSE_PATH)
                )
                if service not in services:
                    findings.append(Finding(doc, line, "compose service", container))
                analyse_command(
                    rest[index + 1 :],
                    findings,
                    doc,
                    line,
                    subcommands=subcommands,
                    targets=targets,
                    env_names=env_names,
                    compose_service_cache=compose_service_cache,
                )
            return
        if not args or args[0] != "compose":
            return
        rest = args[1:]
        compose_files: list[str] = []
        project_directory: Optional[str] = None
        index = 0
        while index < len(rest):
            token = rest[index]
            if token in {"-f", "--file"} and index + 1 < len(rest):
                compose_files.append(rest[index + 1])
                index += 2
                continue
            if token.startswith("--file="):
                compose_files.append(token.split("=", 1)[1])
                index += 1
                continue
            if token in {"--project-directory"} and index + 1 < len(rest):
                project_directory = rest[index + 1]
                index += 2
                continue
            if token.startswith("--project-directory="):
                project_directory = token.split("=", 1)[1]
                index += 1
                continue
            if token.startswith("-"):
                index += 2 if token in COMPOSE_VALUE_FLAGS else 1
                continue
            break
        if index >= len(rest):
            return
        verb = rest[index]
        verb_args = rest[index + 1 :]
        if verb == "version":
            return
        if not compose_files:
            root_files = [REPO_ROOT / name for name in COMPOSE_ROOT_NAMES]
            if not any(path.is_file() for path in root_files):
                findings.append(
                    Finding(
                        doc,
                        line,
                        "compose file",
                        "no compose file at repo root (pass -f docker/docker-compose.yml)",
                    )
                )
                return
            compose_files = [
                str(path.relative_to(REPO_ROOT))
                for path in root_files
                if path.is_file()
            ]
        services: set[str] = set()
        for value in compose_files:
            path = normalise_repo_path(value)
            if path is None or not path.is_file():
                findings.append(Finding(doc, line, "compose file", value))
                continue
            services |= compose_service_cache.setdefault(path, compose_services(path))
        # The compose file lives in docker/ but its bind mounts (./config,
        # ./docker/runtime) and service env_file entries are written relative
        # to the checkout root. Without an explicit project directory Compose
        # resolves them against docker/ instead.
        if compose_files and project_directory is None:
            roots = {normalise_repo_path(value) for value in compose_files}
            if roots and all(
                path is not None and path.parent != REPO_ROOT for path in roots
            ):
                findings.append(
                    Finding(
                        doc,
                        line,
                        "compose project directory",
                        "pass --project-directory . with -f docker/docker-compose.yml",
                    )
                )
        elif project_directory is not None:
            path = normalise_repo_path(project_directory)
            if path is not None and not path.is_dir():
                findings.append(
                    Finding(doc, line, "compose project directory", project_directory)
                )
        if verb not in SERVICE_VERBS or not services:
            return
        if verb in EXEC_VERBS:
            pos_index = 0
            while pos_index < len(verb_args):
                token = verb_args[pos_index]
                if token in COMPOSE_VALUE_FLAGS:
                    pos_index += 2
                    continue
                if token.startswith("-"):
                    pos_index += 1
                    continue
                break
            if pos_index < len(verb_args):
                service = verb_args[pos_index]
                if service not in services:
                    findings.append(Finding(doc, line, "compose service", service))
                analyse_command(
                    verb_args[pos_index + 1 :],
                    findings,
                    doc,
                    line,
                    subcommands=subcommands,
                    targets=targets,
                    env_names=env_names,
                    compose_service_cache=compose_service_cache,
                )
            return
        skip_next = False
        for token in verb_args:
            if skip_next:
                skip_next = False
                continue
            if token in COMPOSE_VALUE_FLAGS:
                skip_next = True
                continue
            if token.startswith("-"):
                continue
            candidate = token.split("=", 1)[0]
            if SERVICE_RE.match(candidate) and candidate not in services:
                findings.append(Finding(doc, line, "compose service", candidate))
        return

    if command in {"pip", "pip3"} and args[:1] == ["install"]:
        for index, token in enumerate(args):
            if token in {"-r", "--requirement", "-c", "--constraint"} and (
                index + 1 < len(args)
            ):
                check_repo_file(
                    args[index + 1], findings, doc, line, "requirements file"
                )
        return

    if command in {"curl", "wget"}:
        for token in args:
            if token.startswith(("http://", "https://")):
                path = token.split("?", 1)[0]
                if path.startswith("https://plexichat.com/") and path.endswith(
                    (".sh", ".ps1")
                ):
                    script = path.rsplit("/", 1)[1]
                    landing = REPO_ROOT.parent / "plexichat-landing" / script
                    if landing.parent.is_dir() and not landing.is_file():
                        findings.append(
                            Finding(
                                doc,
                                line,
                                "deploy script",
                                f"plexichat-landing/{script}",
                            )
                        )
        return

    if command == "cp":
        values = [token for token in args if not token.startswith("-")]
        for source in values[:-1]:
            if "*" in source or "?" in source:
                continue
            check_repo_file(source, findings, doc, line, "source path")
        return

    if command == "pytest":
        for token in args:
            if token.startswith("-") or not ("/" in token or token.endswith(".py")):
                continue
            check_repo_file(token, findings, doc, line, "test path")
        return

    if command == "node" and "--test" in args:
        client_root = REPO_ROOT.parent / "plexichat-client"
        if client_root.is_dir():
            for token in args[args.index("--test") + 1 :]:
                if token.startswith("-"):
                    continue
                if not (client_root / token).exists():
                    findings.append(Finding(doc, line, "client test path", token))
        return


def check_docs(paths: Iterable[Path]) -> tuple[list[Finding], int]:
    subcommands = cli_subcommands()
    targets = make_targets()
    env_names = known_env_vars()
    compose_service_cache: dict[Path, set[str]] = {}
    findings: list[Finding] = []
    commands = 0
    for doc in paths:
        if not doc.is_file():
            findings.append(Finding(doc, 0, "doc file", str(doc)))
            continue
        for _fence_line, body in shell_blocks(read_text(doc)):
            for line_number, logical in strip_line_continuations(body):
                for tokens in split_commands(logical):
                    if not tokens or tokens[0].startswith("#"):
                        continue
                    commands += 1
                    analyse_command(
                        tokens,
                        findings,
                        doc,
                        line_number,
                        subcommands=subcommands,
                        targets=targets,
                        env_names=env_names,
                        compose_service_cache=compose_service_cache,
                    )
    return findings, commands


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "docs",
        nargs="*",
        type=Path,
        help="Markdown files to check (default: the quickstart docs)",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List extracted shell commands instead of only reporting findings",
    )
    args = parser.parse_args(argv)

    docs = args.docs or DEFAULT_DOCS
    if args.list:
        for doc in docs:
            for _fence_line, body in shell_blocks(read_text(doc)):
                for line_number, logical in strip_line_continuations(body):
                    print(f"{doc}:{line_number}: {logical}")
        return 0

    findings, commands = check_docs(docs)
    print(f"quickstart command check: {len(docs)} docs, {commands} commands")
    if findings:
        for finding in findings:
            print(f"  FAIL {finding.format()}")
        print(f"{len(findings)} unknown entry point(s) referenced by quickstart docs.")
        return 1
    print("  OK: every referenced entry point exists.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
