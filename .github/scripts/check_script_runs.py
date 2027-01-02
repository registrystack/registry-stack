#!/usr/bin/env python3
"""Fail when a test script is run by no CI workflow.

A test script is a file named like `test_x.py`, `test-x.sh` or `x.test.mjs`. It
has a run when a workflow names it, or when a script or npm command that a
workflow runs names it. A glob or a `unittest discover` that matches it counts.
Flow integration journeys also count without a test name. The schedule selects
them from reuse.py and manual_tests.toml records the rest.

A script that no workflow runs says why in a comment in its first lines, with
the words that `manual_tests.toml` uses:

- `manual-test: By design: ...`: the script is a tool or a proof for a person.
- `manual-test: Gap: ...`: the script should run, and the reason names what is missing.

Limits: this reads names, not control flow. A script that is named inside a
branch that never runs, or in a job whose condition never holds, passes. A
`unittest discover -s tests` counts for the `tests` folder of every product.
`check_test_runs.py` covers Rust tests.
"""

from __future__ import annotations

import fnmatch
import json
import posixpath
import re
import subprocess
import sys
from collections import defaultdict
from collections.abc import Mapping
from itertools import takewhile
from pathlib import Path, PurePosixPath
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ".github/workflows/"
TEST = re.compile(r"(?:test[_-].*\.(?:py|sh|mjs|js|ts)|.*\.test\.(?:mjs|js|ts|tsx))")
SCRIPT_SUFFIXES = {".sh", ".py", ".mjs", ".cjs", ".js", ".ts"}
# These name product tests to route or to check them, and never run them.
NOT_RUNNERS = re.compile(r"\.github/scripts/.*\.py|release/scripts/(?:test_)?check[-_]gates[-_]inventory\.py")
CONTINUATION = re.compile(r"\\\n|\n(?=\s*-{1,2}[a-z])")
COMMENT = re.compile(r"^\s*(?:#|//|\*).*$", re.MULTILINE)
WORD = re.compile(r"[\w.@*?-]+(?:/[\w.@*?-]+)*")
NPM = re.compile(r"\bnpm\b(?:\s+--?[\w-]+(?:[= ](?!run\b|test\b)[^\s-]\S*)?)*\s+(?:run(?:-script)?\s+)?([\w:.-]+)")
DISCOVER = re.compile(r"unittest\s+discover\b([^\n&|;]*)")
MANUAL = re.compile(r"^\s*(?:#|//)\s*manual-test: (?:By design|Gap): \S.*$", re.MULTILINE)


class Text(NamedTuple):
    body: str
    # The directory of the file that holds the text, unless it is a workflow.
    beside: str | None
    # The directory the text runs in, when that is known.
    directory: str | None


def read_text(path: str, text: str) -> Text:
    """A script or workflow without its comments, each command on one line."""
    beside = None if path.startswith(WORKFLOWS) else posixpath.dirname(path)
    return Text(CONTINUATION.sub(" ", COMMENT.sub("", text)), beside, None)


def is_test(path: str) -> bool:
    if path.startswith("products/flow/integration/") and PurePosixPath(path).suffix in SCRIPT_SUFFIXES:
        return True
    return TEST.fullmatch(PurePosixPath(path).name) is not None and "/fixtures/" not in path


def glob_regex(pattern: str) -> re.Pattern[str]:
    """A glob as the shell and Node read it: `*` stays in one directory, `**/` spans any number."""
    parts = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
    return re.compile("".join(parts.get(part, re.escape(part)) for part in re.split(r"(\*\*/|\*\*|\*|\?)", pattern)))


def matches(path: str, pattern: str, directory: str | None) -> bool:
    """Whether a glob covers the path. Without a directory the glob can start in any."""
    if directory is not None:
        return glob_regex(posixpath.normpath(posixpath.join(directory, pattern))).fullmatch(path) is not None
    return re.fullmatch(f"(?:.*/)?{glob_regex(pattern.removeprefix('./')).pattern}", path) is not None


def discovered(path: str, arguments: str) -> bool:
    """Whether `unittest discover` with these arguments loads the path."""
    start = re.search(r"(?:-s|--start-directory)[ =]+[\"']?([^\s\"']+)", arguments)
    pattern = re.search(r"(?:-p|--pattern)[ =]+[\"']?([^\s\"']+)", arguments)
    name = PurePosixPath(path)
    if not fnmatch.fnmatchcase(name.name, pattern[1] if pattern else "test*.py"):
        return False
    directory = tuple(part for part in PurePosixPath(start[1]).parts if part != "." and "$" not in part) if start else ()
    parents = name.parent.parts
    # `discover` without a named directory covers nothing here, because it would cover every test.
    return bool(directory) and any(parents[at:at + len(directory)] == directory for at in range(len(parents)))


def named(word: str, paths: list[str], beside: str | None) -> list[str]:
    """The paths a written path means: the ones that share the most of its end."""
    def shared(path: str) -> int:
        pairs = zip(reversed(PurePosixPath(word).parts), reversed(PurePosixPath(path).parts), strict=False)
        return sum(1 for _ in takewhile(lambda pair: pair[0] == pair[1], pairs))

    most = max(map(shared, paths), default=0)
    closest = [path for path in paths if shared(path) == most]
    siblings = [path for path in closest if posixpath.dirname(path) == beside]
    return siblings if most == 1 and siblings else closest


def unrun(files: Mapping[str, str]) -> list[str]:
    """Each test script that no workflow reaches, given the text of every script."""
    tests = [path for path in files if is_test(path)]
    by_name: dict[str, list[str]] = defaultdict(list)
    commands: dict[str, list[Text]] = defaultdict(list)
    for path, text in files.items():
        if PurePosixPath(path).name == "package.json":
            package = posixpath.dirname(path)
            for name, command in json.loads(text).get("scripts", {}).items():
                commands[name].append(Text(command, package, package))
        elif not path.startswith(WORKFLOWS):
            by_name[PurePosixPath(path).name].append(path)

    reached = {path for path in files if path.startswith(WORKFLOWS)}
    texts = [read_text(path, files[path]) for path in reached]
    ran: set[str] = set()
    while texts:
        text, beside, directory = texts.pop()
        found: set[str] = set()
        for match in DISCOVER.finditer(text):
            found.update(path for path in tests if discovered(path, match[1]))
        # Its pattern has no directory, so it is not a glob of its own.
        text = DISCOVER.sub("", text)
        for word in set(WORD.findall(text)):
            if "*" in word and "test" in word and ("/" in word or directory is not None):
                found.update(path for path in tests if matches(path, word, directory))
            else:
                found.update(named(word, by_name.get(PurePosixPath(word).name, []), beside))
        for name in {match[1] for match in NPM.finditer(text)} - ran:
            ran.add(name)
            texts.extend(commands.get(name, ()))
        for path in found - reached:
            reached.add(path)
            if NOT_RUNNERS.fullmatch(path) is None:
                texts.append(read_text(path, files[path]))
    if ".github/scripts/flow_journeys.py" in reached:
        from flow_journeys import inventory

        _, accounted = inventory()
        reached.update("products/flow/integration/" + path for path in accounted)
    return sorted(path for path in tests if path not in reached and MANUAL.search(files[path][:2000]) is None)


def read_scripts(root: Path) -> dict[str, str]:
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root, capture_output=True, text=True, check=True,
    ).stdout
    files = {}
    for name in filter(None, listed.split("\0")):
        path = root / name
        wanted = name.startswith(WORKFLOWS) or path.suffix in SCRIPT_SUFFIXES or path.name == "package.json"
        if (wanted or not path.suffix) and path.is_file() and not path.is_symlink():
            try:
                files[name] = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
    return files


def main() -> int:
    files = read_scripts(ROOT)
    missing = unrun(files)
    for path in missing:
        print(f"{path}: no CI workflow runs this test script", file=sys.stderr)
    if missing:
        print(
            "\nRun it from a job in .github/workflows, or from a script that a job runs. If it cannot run there, write"
            " `manual-test: By design: <reason>` or `manual-test: Gap: <what is missing>` in a comment in its first lines.",
            file=sys.stderr,
        )
        return 1
    print(f"CI runs each of the {sum(map(is_test, files))} test scripts, or the script says why not.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
