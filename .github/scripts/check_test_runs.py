#!/usr/bin/env python3
"""Fail when an ignored test has no owner, or a cited test is a manual one.

`cargo test` skips a test marked `#[ignore]`, and exits green. So every
ignored test needs one of two owners:

- a CI command that runs it: a `cargo test` with `--ignored` or
  `--include-ignored`, in one of RUNNERS, that selects its target and does not
  filter it out;
- an entry in `manual_tests.toml` that says why no job runs it.

A product contract or a documentation page may not cite a manual test as
evidence. The gate refuses a citation of a test in `manual_tests.toml`, and a
contract citation of a function that is not a test in the cited file.

Limits, stated so nobody trusts this for more than it reads:

- RUNNERS are read as text. A command behind a script option counts unless its
  target is listed there as one that CI does not select.
- The conditions of a job or step are not evaluated. Only a literal `if: false`
  is refused.
- A target, filter or package in a shell variable matches a test when the same
  file also spells the name of the test or of its target.
- A cited test that is not ignored is accepted, whatever features it needs, so
  the gate does not prove that a job runs it. `check_breg_gated_tests.py`
  proves that for registry-breg.
- A cited Python test is not matched with the job that runs it.
- A documentation page also cites code. A cited name that is no test in the
  cited file is left to the site's own evidence check.
"""

from __future__ import annotations

import fnmatch
import re
import shlex
import sys
import tomllib
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

import yaml

from rust_tests import RustTest, SourceError, read_crate


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ".github/workflows/ci.yml"
MANUAL = ".github/scripts/manual_tests.toml"

# Every file whose commands run ignored tests in CI, with the test targets that
# only an option CI does not pass selects. The workflow, or a script that the
# workflow names, must name each script.
RUNNERS: dict[str, frozenset[str]] = {
    WORKFLOW: frozenset(),
    "products/adapter/scripts/test-connector-native.py": frozenset({"breg_native"}),
    "products/adapter/scripts/test-payments-openbao.sh": frozenset(),
    "products/breg/scripts/test-attachment-s3.sh": frozenset(),
    "products/breg/scripts/test-postgres.sh": frozenset(),
    "products/casework/scripts/check-checkpoint.sh": frozenset(),
    "products/coordinator/scripts/test-breg-action.py": frozenset({"native_citizen"}),
    "products/coordinator/scripts/test-office-answer.sh": frozenset(),
    "products/coordinator/scripts/test-postgres.sh": frozenset(),
    "products/coordinator/scripts/test-restore.sh": frozenset(),
    "products/coordinator/scripts/test-standby.sh": frozenset(),
    "products/flow/scripts/test-host-carry.sh": frozenset(),
    "products/messaging/scripts/check-role-assignment.sh": frozenset(),
}

COMMAND = re.compile(r'\bcargo(?:\}")?(?: \+\S+)? (?:test|llvm-cov(?= --locked| -p))\b')
DISABLED = re.compile(r"^\s*(?:- )?if:\s*(?:\$\{\{\s*)?false\b", re.MULTILINE)
PYTHON_COMMAND = re.compile(r'\[\s*"cargo", "test",.*?\]', re.DOTALL)
SCRIPT = re.compile(r"products/[\w./-]+\.(?:sh|py)")
FOLDED_SCALAR = re.compile(r"^(\s*)(?:- )?run: >[-+]?\s*$")
TARGET_FLAGS = {"--test": "test", "--bin": "bin", "--example": "example"}
KIND_FLAGS = {"--lib": ("lib",), "--bins": ("bin",), "--tests": ("lib", "bin", "test"), "--examples": ("example",)}
VALUE_FLAGS = {
    "--target-dir", "--jobs", "-j", "--test-threads", "--color", "--profile", "--target", "--config",
    "--format", "--message-format", "--fail-under-lines", "--output-path",
}
OTHER_FLAGS = {
    "--", "--locked", "--offline", "--frozen", "--quiet", "-q", "--verbose", "-v", "--release", "--workspace",
    "--all-targets", "--no-fail-fast", "--no-default-features", "--all-features", "--ignored",
    "--include-ignored", "--exact", "--nocapture", "--show-output",
}
# With one of these, cargo runs no test function.
NO_RUN_FLAGS = {"--no-run", "--doc", "--list"}
MANIFEST_PATH = re.compile(r"crates/([\w-]+)/Cargo\.toml$")
DOCUMENT_CITATION = re.compile(r"(crates/[\w./-]+\.rs)((?:(?:::|#|,|\s)+(?:and\s+)?\w+(?:\(\))?)+)")


@dataclass(frozen=True)
class Command:
    """One `cargo test`, or one `cargo llvm-cov` that runs tests."""

    source: str
    packages: tuple[str, ...]
    excluded: tuple[str, ...]
    # Each target's kind and name. No name selects every target of the kind.
    targets: tuple[tuple[str, str | None], ...]
    features: tuple[str, ...]
    default_features: bool
    all_features: bool
    filters: tuple[str, ...]
    skipped: tuple[str, ...]
    exact: bool
    # Every word of the source file, to resolve a shell variable.
    words: frozenset[str]
    # `--ignored` leaves out every test that is not ignored.
    only_ignored: bool = False

    def names(self, pattern: str, name: str) -> bool:
        if "$" not in pattern:
            return fnmatch.fnmatchcase(name, pattern)
        fixed = re.split(r"\$\{?\w+\}?", pattern)
        return name.startswith(fixed[0]) and name.endswith(fixed[-1]) and name in self.words

    def runs(self, test: RustTest) -> bool:
        requested = test.features if self.all_features else [
            feature.removeprefix(f"{test.package}/") for feature in self.features
        ]
        return self.picks(test) and test.builds_with(requested, default_features=self.default_features)

    def picks(self, test: RustTest) -> bool:
        """Whether the command names the test, whatever features the test needs."""
        if self.packages and not any(self.names(p, test.package) for p in self.packages):
            return False
        if test.package in self.excluded:
            return False
        if self.targets and not any(
            kind == test.kind and (name is None or self.names(name, test.target))
            for kind, name in self.targets
        ):
            return False
        if self.filters and not any(self.selects(f, test) for f in self.filters):
            return False
        return not any(skip in test.path for skip in self.skipped)

    def selects(self, pattern: str, test: RustTest) -> bool:
        if "$" in pattern:
            return self.names(pattern, test.path) or (not self.exact and self.names(pattern, test.name))
        return pattern == test.path if self.exact else pattern in test.path


def shell_lines(text: str) -> Iterator[str]:
    """Join continued lines and folded workflow scalars into whole commands."""
    lines = text.replace("\\\n", " ").splitlines()
    index = 0
    while index < len(lines):
        folded = FOLDED_SCALAR.match(lines[index])
        if folded is None:
            if not lines[index].lstrip().startswith("#"):
                yield lines[index]
            index += 1
            continue
        index += 1
        parts = []
        while index < len(lines) and (
            not lines[index].strip() or len(lines[index]) - len(lines[index].lstrip()) > len(folded[1])
        ):
            parts.append(lines[index].strip())
            index += 1
        yield " ".join(parts)


def command_words(source: str, text: str) -> Iterator[list[str]]:
    if source.endswith(".py"):
        for match in PYTHON_COMMAND.finditer(text):
            yield re.findall(r'"([^"]*)"', match[0])[2:]
        return
    for line in shell_lines(text):
        for start in COMMAND.finditer(line):
            lexer = shlex.shlex(line[start.end() :], posix=True, punctuation_chars="|&;<>()")
            lexer.whitespace_split = True
            words: list[str] = []
            try:
                for word in lexer:
                    if set(word) <= set("|&;<>()"):
                        break
                    words.append(word)
            except ValueError:
                # The text is inside a quoted string, such as a message.
                continue
            # A redirection leaves its file descriptor behind.
            yield words[:-1] if words and words[-1].isdigit() else words


def read_commands(source: str, text: str, *, ignored: bool = True) -> Iterator[Command]:
    """Read the commands of one file that run ignored tests, or those that run the others."""
    wanted = {"--ignored", "--include-ignored"}
    if source == WORKFLOW and DISABLED.search(text):
        raise SourceError(f"{source}: a disabled job or step cannot count as a run; remove it")
    code = re.sub(r"(?m)(?:^|\s)#.*$", "", text)
    spelled = frozenset(re.findall(r"[\w-]+(?:::\w+)*", code))
    for words in command_words(source, text):
        # Write each `--flag=value` as two words.
        words = [part for word in words for part in (word.split("=", 1) if word.startswith("--") else [word])]
        packages: list[str] = []
        excluded: list[str] = []
        features: list[str] = []
        targets: list[tuple[str, str | None]] = []
        filters: list[str] = []
        skipped: list[str] = []
        flags: set[str] = set()
        index = 0
        while index < len(words):
            word = words[index]
            index += 1
            if word in (
                "-p", "--package", "--manifest-path", "--exclude", "--features", "-F", "--skip",
                *TARGET_FLAGS, *VALUE_FLAGS,
            ):
                value = words[index] if index < len(words) else ""
                index += 1
                if word in ("-p", "--package"):
                    packages.append(value)
                elif word == "--manifest-path":
                    if manifest := MANIFEST_PATH.search(value):
                        packages.append(manifest[1])
                elif word == "--exclude":
                    excluded.append(value)
                elif word in ("--features", "-F"):
                    # A variable may add features that the command does not show.
                    features += re.split(r"[,\s]+", re.sub(r"\$\{?\w+\}?", "", value))
                elif word == "--skip":
                    skipped.append(value)
                elif word in TARGET_FLAGS:
                    targets.append((TARGET_FLAGS[word], value))
            elif word in KIND_FLAGS:
                targets += [(kind, None) for kind in KIND_FLAGS[word]]
            elif re.fullmatch(r"-j\d+", word):
                continue
            elif word.startswith("-"):
                if word not in OTHER_FLAGS | NO_RUN_FLAGS:
                    raise SourceError(f"{source}: unknown cargo test flag {word}")
                flags.add(word)
            else:
                filters.append(word)
        runs = flags & wanted if ignored else "--ignored" not in flags
        if runs and not flags & NO_RUN_FLAGS:
            yield Command(
                source, tuple(packages), tuple(excluded), tuple(targets), tuple(features),
                "--no-default-features" not in flags, "--all-features" in flags,
                tuple(filters), tuple(skipped), "--exact" in flags, spelled, "--ignored" in flags,
            )


def contract_citations(value: object) -> Iterator[tuple[str, str]]:
    """Find each path and test name pair in a parsed product contract."""
    if isinstance(value, dict):
        path = value.get("path", value.get("file"))
        if isinstance(path, str) and isinstance(value.get("name"), str):
            yield path, value["name"]
        for child in value.values():
            yield from contract_citations(child)
    elif isinstance(value, list):
        for child in value:
            yield from contract_citations(child)


def document_citations(text: str) -> Iterator[tuple[str, str]]:
    """Find each name that a documentation page gives after a Rust file."""
    for match in DOCUMENT_CITATION.finditer(text):
        for name in re.findall(r"\w+", match[2]):
            yield match[1], name


def read_manual(entries: Iterable[Mapping]) -> dict[tuple[str, str], str]:
    """Map each manual test to its reason."""
    manual: dict[tuple[str, str], str] = {}
    for entry in entries:
        for name in entry["tests"]:
            if (entry["file"], name) in manual:
                raise SourceError(f"{MANUAL}: {entry['file']} {name} is listed twice")
            if not entry["reason"].strip():
                raise SourceError(f"{MANUAL}: {entry['file']} {name} has no reason")
            manual[entry["file"], name] = entry["reason"]
    return manual


def violations(
    tests: Iterable[RustTest],
    commands: Iterable[Command],
    manual: Mapping[tuple[str, str], str],
    contracts: Mapping[str, Iterable[tuple[str, str]]],
    documents: Mapping[str, Iterable[tuple[str, str]]],
) -> list[str]:
    commands = list(commands)
    ignored: dict[tuple[str, str], bool] = {}
    known: set[tuple[str, str]] = set()
    for test in tests:
        key = (test.file, test.name)
        known.add(key)
        if test.ignored is not None:
            ignored[key] = ignored.get(key, False) or any(c.runs(test) for c in commands)
    problems = []
    for (file, name), runs in sorted(ignored.items()):
        if not runs and (file, name) not in manual:
            problems.append(f"{file} {name}: ignored, and no CI command runs it; run it or list it in {MANUAL}")
        elif runs and (file, name) in manual:
            problems.append(f"{file} {name}: listed in {MANUAL}, but a CI command runs it; remove the entry")
    for file, name in sorted(set(manual) - set(ignored)):
        problems.append(f"{file} {name}: listed in {MANUAL}, but is no ignored test; remove the entry")
    for source, citations in sorted(contracts.items()):
        for file, name in sorted(set(citations)):
            if file.endswith(".rs") and (file, name) not in known:
                problems.append(f"{source}: cites {file} {name}, which is no test in that file")
    for source, citations in sorted([*contracts.items(), *documents.items()]):
        for file, name in sorted(set(citations)):
            if (file, name) in manual:
                problems.append(f"{source}: cites {file} {name} as evidence, but no CI job runs it")
    return problems


def repository_tests(root: Path) -> list[RustTest]:
    return [
        test
        for manifest in sorted((root / "crates").glob("*/Cargo.toml"))
        for test in read_crate(root, manifest.parent)
    ]


def runner_commands(root: Path) -> list[Command]:
    def named_scripts(source: str) -> set[str]:
        lines = (root / source).read_text(encoding="utf-8").splitlines()
        return {
            name for line in lines if not line.lstrip().startswith("#")
            for name in SCRIPT.findall(line) if (root / name).is_file()
        }

    called = named_scripts(WORKFLOW)
    called |= {name for script in called for name in named_scripts(script)}
    commands: list[Command] = []
    for source, unselected in RUNNERS.items():
        if source != WORKFLOW and source not in called:
            raise SourceError(f"{source} is listed as a runner, but no CI job calls it")
        commands.extend(
            command
            for command in read_commands(source, (root / source).read_text(encoding="utf-8"))
            if not command.targets or {name for _, name in command.targets} - unselected
        )
    return commands


def main() -> int:
    try:
        tests = repository_tests(ROOT)
        commands = runner_commands(ROOT)
        manual = read_manual(tomllib.loads((ROOT / MANUAL).read_text(encoding="utf-8"))["manual"])
        contracts: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for path in sorted((ROOT / "products").glob("*/contracts/*.yaml")):
            source = path.relative_to(ROOT).as_posix()
            contracts[source].extend(contract_citations(yaml.safe_load(path.read_text(encoding="utf-8"))))
        documents = {
            path.relative_to(ROOT).as_posix(): list(document_citations(path.read_text(encoding="utf-8")))
            for path in sorted((ROOT / "docs/site/src/content/docs").rglob("*.md*"))
        }
        problems = violations(tests, commands, manual, contracts, documents)
    except SourceError as error:
        print(f"test run check cannot read its input: {error}", file=sys.stderr)
        return 2
    if problems:
        print("tests without a run:", file=sys.stderr)
        for problem in problems:
            print(f"- {problem}", file=sys.stderr)
        return 1
    ignored = sum(test.ignored is not None for test in tests)
    print(
        f"{len(tests)} Rust tests read; {ignored} are ignored: {len(manual)} are manual with a "
        f"reason and CI commands run the rest; no cited test is a manual one"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
