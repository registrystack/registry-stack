#!/usr/bin/env python3
"""Fail when CI selects no build that runs a feature-gated registry-breg test.

A test behind a Cargo feature is silently left out of every `cargo test` that
does not enable the feature: the command builds, runs nothing for that test,
and exits green. This gate reads the crate and the CI commands and refuses a
gated test that no command selects.

What counts as a gated test:

- an integration target with `required-features`, or whose file opens with an
  inner `#![cfg(...)]` naming a feature;
- a binary target with `required-features`;
- a `#[test]` or `#[tokio::test]` function carrying a `#[cfg(...)]` that names
  a feature, in `tests/*.rs` or anywhere under `src/`;
- a `mod` item carrying such a `#[cfg(...)]`, in the same files.

The library, each binary target, and each integration target are separate
targets. `--lib` builds only the library's tests, `--test <name>` one
integration target, and `--bin <name>` or `--bins` the binary targets, whose
root files are `src/main.rs`, `src/bin/<name>.rs`, `src/bin/<name>/main.rs`,
and the `path` of a `[[bin]]`. A command with no target flag builds them all.

What counts as selecting it: the Rust test shard that owns the crate, and
every literal `cargo test ... -p registry-breg` command in INVOCATION_SOURCES,
when the command builds the test's target with features that satisfy every
condition on it. A command is one line, after shell continuations and the
lines of a folded workflow scalar (`run: >`) are joined.

Every `cfg` on a gated test is kept, the ones that name no feature included,
and they are evaluated together. CI builds the crate's tests on Linux runners,
so the predicates that are not features answer for that target: `test` and
`unix` hold, `windows` does not, and `target_os` and `target_family` hold for
`linux` and `unix` alone. A test whose conditions no feature set satisfies on
that target, such as one that is also `#[cfg(windows)]`, is out of scope: no
CI command could select it, so the gate asks for none, lists it with its
conditions, and refuses a KNOWN_UNSELECTED entry for it. A feature set is one
Cargo can build: a feature brings the features it implies, so a test that
needs `postgres-test` without `runtime` is out of scope too.

Limits, stated so nobody trusts this for more than it reads:

- Each item is checked against its own conditions and its file's, not against
  the conditions of a module that encloses it.
- Files under `tests/<directory>/` and tests produced by macros are not read.
  A `[[test]]` whose file is neither `tests/<name>.rs` nor a program root
  stops the gate with an error.
- A program root is a `tests/<name>/main.rs` that holds only lint allowances and
  `#[path]` modules naming files in `tests/`. Each such file is read as part of that program.
  With `autotests = false`, a file in `tests/` that no target owns, or that
  two own, stops the gate with an error: its tests would never run, or would
  run twice.
- `#[ignore]` is not read: an ignored test is credited to a command that
  builds it, although that command does not run it.
- A `#[cfg_attr(...)]` that names a feature and adds `test`, `tokio::test`, or
  a `cfg`, and a `cfg` or `cfg_attr` not spelled `#[cfg(` or `#[cfg_attr(` as
  rustfmt writes them, stop the gate with an error: each makes or removes a
  test in a way the scanner does not see.
- The manifest shapes that change which targets a command builds stop the gate
  with an error instead of being modelled: `test = false` on a target,
  a `[[bin]]` whose `path` is outside `src/`, and a shard
  member that takes the crate as an optional dependency.
- A file under `src/` belongs to a binary target when it is that target's root
  file or lies in its `src/bin/<name>/` directory, and to the library
  otherwise; the `mod` declarations that decide it for the compiler are not
  followed.
- The PostgreSQL runner's target lists and schema suffix are expanded for
  the four CI shards. Other shell variables, test-name filters, `--ignored`,
  `--skip`, and unknown flags select nothing here because the gate cannot
  enumerate what those commands run.
- The shard is modelled as one `cargo test` over the shard's packages: the
  crate's default features plus the features the other shard members request
  on it in their own manifests. Whether CI still runs that shard, or a listed
  script, is held by the workflow and its own gates, not by this one.
- A `#[cfg(...)]` or the end of a block comment that shares its line with
  other code, or a predicate other than `feature`, `test`, `unix`, `windows`,
  `target_os`, `target_family`, `all`, `any`, and `not`, stops the gate with
  an error instead of being guessed.
"""

from __future__ import annotations

import re
import shlex
import sys
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path
from typing import Any

from ci_changes import SHARDS


ROOT = Path(__file__).resolve().parents[2]
CRATE = "registry-breg"

# Files whose literal `cargo test` commands CI runs.
INVOCATION_SOURCES = (
    ".github/workflows/ci.yml",
    "products/breg/scripts/check-client-contract.sh",
    "products/breg/scripts/check-contracts.sh",
    "products/breg/scripts/test-attachment-s3.sh",
    "products/breg/scripts/test-postgres-tls.sh",
    "products/breg/scripts/test-postgres.sh",
)

# Gated tests no CI invocation selects, recorded so the gate can refuse the
# next one. Selecting any of them is a PostgreSQL lane change of its own. The
# gate fails on an entry that is selected or gone, so remove the entry in the
# change that starts running the test; do not add one to get a test past the
# gate.
KNOWN_UNSELECTED: dict[str, str] = {
    "tests/postgres_statistics_load.rs": (
        "one ignored one-million-unit measurement, run by hand and named by no script"
    ),
}

# What the Linux target of every CI test build of the crate answers for the
# predicates that are not features.
CI_TARGET_FLAGS = {"test": True, "unix": True, "windows": False}
CI_TARGET_VALUES = {"target_os": "linux", "target_family": "unix"}
BARE_CARGO_FLAGS = frozenset({"--locked", "--frozen", "--offline", "--quiet", "-q", "--no-fail-fast"})
BARE_HARNESS_FLAGS = frozenset({"--include-ignored", "--nocapture", "--no-capture", "--show-output"})

CARGO_TEST = re.compile(r"\bcargo test\b")
PINNED_TARGETS = re.compile(r"^\s*(4:\w+(?: \| 4:\w+)*)\)\n\s*target_shard=(\d)$", re.MULTILINE)
NAMES_CRATE = re.compile(rf"(?:-p|--package)[ =]{re.escape(CRATE)}(?![\w-])")
CFG_TOKEN = re.compile(r'\s*(?:(\w+)|"([^"]*)"|([(),=]))')
CFG_LINE = re.compile(r"^#(!?)\[cfg\((.*)\)\]$")
FEATURE = re.compile(r'\bfeature\s*=\s*"([^"]*)"')
TEST_ATTRIBUTE = re.compile(r"^#\[(?:tokio::)?test\b")
CFG_ATTR_LINE = re.compile(r"^#!?\[cfg_attr\((.*)\)\]$")
ADDS_TEST_OR_CFG = re.compile(r"^(?:(?:tokio::)?test|cfg)\b")
CFG_START = re.compile(r"^#\s*!?\s*\[\s*cfg(?:_attr)?\b")
CANONICAL_CFG_START = re.compile(r"^#!?\[cfg(?:_attr)?\(")
FOLDED_SCALAR = re.compile(r"^(\s*)(?:- )?run: >[-+]?\s*$")
PROGRAM_ROOT = re.compile(r"tests/[^/]+/main\.rs")
PROGRAM_MODULE = re.compile(r'#\[path = "\.\./(\w+)\.rs"\] mod \w+;')
ITEM = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?(?:(?:async\s+)?fn\s+(\w+)|mod\s+(\w+))")


class GateError(Exception):
    """The gate met input it refuses to interpret."""


@dataclass(frozen=True)
class Invocation:
    """One `cargo test` over the crate: where it is, what it enables and builds."""

    source: str
    features: frozenset[str]
    lib: bool
    # Integration targets named with `--test`; None selects every one.
    tests: frozenset[str] | None
    # Binary targets named with `--bin`; None selects every one.
    bins: frozenset[str] | None


@dataclass(frozen=True)
class GatedTest:
    """A test, test module, or test target that only some feature sets build."""

    key: str
    # Integration target name; None for the library and for a binary target.
    target: str | None
    conditions: tuple[str, ...]
    # Binary target name; None for the library and for an integration target.
    binary: str | None = None


def feature_closure(
    table: Mapping[str, Iterable[str]], requested: Iterable[str], *, default_features: bool
) -> frozenset[str]:
    enabled = set(requested)
    if default_features and "default" in table:
        enabled.add("default")
    pending = list(enabled)
    while pending:
        for implied in table.get(pending.pop(), ()):
            if implied in table and implied not in enabled:
                enabled.add(implied)
                pending.append(implied)
    return frozenset(enabled)


def cfg_holds(expression: str, features: frozenset[str]) -> bool:
    """Evaluate a `cfg` predicate for a CI test build with these features."""
    tokens: list[str] = []
    position = 0
    while position < len(expression):
        match = CFG_TOKEN.match(expression, position)
        if match is None or match.end() == position:
            if expression[position:].strip():
                raise GateError(f"unreadable cfg predicate: {expression}")
            break
        position = match.end()
        tokens.append(f'"{match[2]}"' if match[2] is not None else match[1] or match[3])

    def take(expected: str | None = None) -> str:
        if not tokens or (expected is not None and tokens[0] != expected):
            raise GateError(f"unreadable cfg predicate: {expression}")
        return tokens.pop(0)

    def predicate() -> bool:
        name = take()
        if name in ("all", "any", "not"):
            take("(")
            values = []
            while tokens and tokens[0] != ")":
                values.append(predicate())
                if tokens and tokens[0] == ",":
                    take(",")
            take(")")
            if name == "not":
                if len(values) != 1:
                    raise GateError(f"unreadable cfg predicate: {expression}")
                return not values[0]
            return all(values) if name == "all" else any(values)
        if tokens[:1] == ["="]:
            take("=")
            value = take()
            if not value.startswith('"'):
                raise GateError(f"unreadable cfg predicate: {expression}")
            if name == "feature":
                return value.strip('"') in features
            if name in CI_TARGET_VALUES:
                return value.strip('"') == CI_TARGET_VALUES[name]
        elif name in CI_TARGET_FLAGS:
            return CI_TARGET_FLAGS[name]
        raise GateError(f"unsupported cfg predicate `{name}` in: {expression}")

    result = predicate()
    if tokens:
        raise GateError(f"unreadable cfg predicate: {expression}")
    return result


def read_invocation(
    command: str, source: str, table: Mapping[str, Iterable[str]]
) -> Invocation | None:
    """Read one command line; None when it selects nothing the gate can state."""
    start = CARGO_TEST.search(command)
    if start is None:
        return None
    try:
        words = shlex.split(command[start.start() :], comments=True)[2:]
    except ValueError:
        return None
    if any("$" in word for word in words):
        return None
    harness: list[str] = []
    if "--" in words:
        split = words.index("--")
        words, harness = words[:split], words[split + 1 :]

    packages: list[str] = []
    requested: set[str] = set()
    tests: set[str] = set()
    bins: set[str] = set()
    default_features = True
    targeted = False
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word in ("-p", "--package", "--features", "-F", "--test", "--bin"):
            if index == len(words):
                return None
            value = words[index]
            index += 1
            if word in ("-p", "--package"):
                packages.append(value)
            elif word in ("--test", "--bin"):
                (tests if word == "--test" else bins).add(value)
                targeted = True
            else:
                requested.update(
                    feature.removeprefix(f"{CRATE}/")
                    for feature in re.split(r"[ ,]+", value)
                    if feature
                )
        elif word in ("--lib", "--bins"):
            targeted = True
        elif word == "--no-default-features":
            default_features = False
        elif word not in BARE_CARGO_FLAGS:
            # A test-name filter, `--no-run`, or a flag the gate does not know.
            return None
    index = 0
    while index < len(harness):
        word = harness[index]
        index += 1
        if word == "--test-threads" and index < len(harness):
            index += 1
        elif word not in BARE_HARNESS_FLAGS and not word.startswith("--test-threads="):
            return None
    if packages != [CRATE]:
        return None
    return Invocation(
        source=source,
        features=feature_closure(table, requested, default_features=default_features),
        lib="--lib" in words or not targeted,
        tests=frozenset(tests) if targeted else None,
        bins=frozenset(bins) if targeted and "--bins" not in words else None,
    )


def unfold(text: str) -> str:
    """Join each folded workflow scalar into the lines the shell receives.

    YAML folds the lines of a `run: >` scalar into one, and keeps a blank line
    as the break between two commands.
    """
    lines = text.splitlines()
    unfolded: list[str] = []
    index = 0
    while index < len(lines):
        match = FOLDED_SCALAR.match(lines[index])
        unfolded.append(lines[index])
        index += 1
        if match is None:
            continue
        command: list[str] = []
        while index < len(lines):
            line = lines[index]
            if line.strip() and len(line) - len(line.lstrip()) <= len(match[1]):
                break
            if line.strip():
                command.append(line.strip())
            elif command:
                unfolded.append(" ".join(command))
                command = []
            index += 1
        if command:
            unfolded.append(" ".join(command))
    return "\n".join(unfolded)


RUNNER_LIST = re.compile(r"^(\w+)=\($", re.MULTILINE)
RUNNER_CALL = re.compile(
    r'^[ \t]*run_sharded_targets ([\w,.-]+|"[\w,.-]+\$schema_feature") "\$\{(\w+_targets)\[@\]\}"[ \t]*$',
    re.MULTILINE,
)


def expand_runner_lists(text: str) -> str:
    """Expand the PostgreSQL runner's owned target lists into literal commands.

    `test-postgres.sh` selects targets at runtime from bash lists (one list per
    feature set, split across shard lanes), so the gate reads the lists and
    joins them with their feature set the same way the runner does.
    """
    if not RUNNER_CALL.search(text):
        return text
    lists: dict[str, list[str]] = {}
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        match = RUNNER_LIST.match(lines[index].strip())
        if match is not None:
            name = match.group(1)
            targets: list[str] = []
            index += 1
            while index < len(lines) and lines[index].strip() != ")":
                entry = lines[index].strip()
                if entry:
                    targets.append(entry)
                index += 1
            lists[name] = targets
        index += 1

    # Mirror the four CI shards. The runner tests compare every modeled
    # target and feature set with the arguments the shell passes to Cargo.
    pinned = {
        target: int(shard)
        for arm, shard in PINNED_TARGETS.findall(text)
        for target in re.findall(r"4:(\w+)", arm)
    }

    def expand(match: re.Match[str]) -> str:
        features, name = match.group(1), match.group(2)
        targets = lists.get(name)
        if targets is None:
            raise ValueError(f"test-postgres.sh calls undefined target list {name!r}")
        commands = []
        for index, target in enumerate(targets):
            # Shards three and four build with the schema derives.
            alternates = (1, 3) if "postgres-test" in features else (2, 2, 3)
            shard = pinned.get(target, alternates[index % len(alternates)])
            schema = ",schema" if shard >= 3 else ""
            selected = features.strip('"').replace("$schema_feature", schema)
            commands.append(f"cargo test --locked -p {CRATE} --features {selected} --test {target}")
        return "\n".join(commands)

    # Explicit PostgreSQL proofs run only on shard one.
    return RUNNER_CALL.sub(expand, text).replace(
        '--features "postgres-test,tooling$schema_feature"', '--features postgres-test,tooling'
    )


def source_invocations(
    text: str, source: str, table: Mapping[str, Iterable[str]]
) -> tuple[list[Invocation], int]:
    """Return the readable commands in one file and how many were set aside."""
    invocations: list[Invocation] = []
    ignored = 0
    for line in expand_runner_lists(unfold(text)).replace("\\\n", " ").splitlines():
        if line.lstrip().startswith("#") or not CARGO_TEST.search(line):
            continue
        if not NAMES_CRATE.search(line):
            continue
        invocation = read_invocation(line, source, table)
        if invocation is None:
            ignored += 1
        else:
            invocations.append(invocation)
    return invocations, ignored


def shard_packages(shards: Mapping[str, tuple[str, ...]]) -> tuple[str, ...]:
    owners = [packages for packages in shards.values() if CRATE in packages]
    if len(owners) != 1:
        raise GateError(f"{CRATE} must belong to exactly one Rust test shard")
    return owners[0]


def shard_invocation(
    root: Path, packages: Iterable[str], table: Mapping[str, Iterable[str]]
) -> Invocation:
    """Model the shard: every target, with the features its members unify."""
    requested: set[str] = set()
    for package in packages:
        if package == CRATE:
            continue
        manifest = tomllib.loads(
            (root / "crates" / package / "Cargo.toml").read_text(encoding="utf-8")
        )
        for dependencies in ("dependencies", "dev-dependencies"):
            entry = manifest.get(dependencies, {}).get(CRATE)
            if isinstance(entry, dict):
                if entry.get("optional"):
                    raise GateError(
                        f"{package} takes {CRATE} as an optional dependency, which the "
                        "gate does not model"
                    )
                requested.update(entry.get("features", ()))
        own = manifest.get("features", {})
        for feature in feature_closure(own, (), default_features=True):
            for item in own.get(feature, ()):
                if item.startswith((f"{CRATE}/", f"{CRATE}?/")):
                    requested.add(item.split("/", 1)[1])
    return Invocation(
        source="Rust test shard",
        features=feature_closure(table, requested, default_features=True),
        lib=True,
        tests=None,
        bins=None,
    )


def names_feature(conditions: Iterable[str]) -> bool:
    return any(FEATURE.search(condition) for condition in conditions)


def changes_tests_behind_a_feature(attribute: str) -> bool:
    """Whether a `cfg_attr` names a feature and adds a test attribute or a `cfg`."""
    match = CFG_ATTR_LINE.match(attribute)
    if match is None:
        return False
    arguments: list[str] = []
    depth = 0
    start = 0
    for position, character in enumerate(match[1]):
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        elif character == "," and depth == 0:
            arguments.append(match[1][start:position].strip())
            start = position + 1
    arguments.append(match[1][start:].strip())
    return FEATURE.search(arguments[0]) is not None and any(
        ADDS_TEST_OR_CFG.match(argument) for argument in arguments[1:]
    )


def scan(path: Path, label: str) -> tuple[tuple[str, ...], list[tuple[str, tuple[str, ...]]]]:
    """Return a file's inner conditions and its feature-gated tests and modules."""
    lines = path.read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        if CFG_START.match(line.strip()) and not CANONICAL_CFG_START.match(line.strip()):
            raise GateError(
                f"{label}:{number}: cfg attribute is not spelled as rustfmt writes it; "
                "the gate cannot read it"
            )
    file_conditions: list[str] = []
    items: list[tuple[str, tuple[str, ...]]] = []
    index = 0
    while index < len(lines):
        if not lines[index].lstrip().startswith(("#[", "#![")):
            index += 1
            continue
        conditions: list[str] = []
        is_test = False
        while index < len(lines):
            line = lines[index].strip()
            # Blank lines and comments sit between attributes and their item
            # without ending the group.
            if not line or line.startswith("//"):
                index += 1
                continue
            if line.startswith("/*"):
                nesting = 0
                while index < len(lines):
                    nesting += lines[index].count("/*") - lines[index].count("*/")
                    index += 1
                    if nesting <= 0:
                        break
                if not lines[index - 1].rstrip().endswith("*/"):
                    raise GateError(
                        f"{label}:{index}: block comment shares its line with other "
                        "code; the gate cannot read it"
                    )
                continue
            if not line.startswith(("#[", "#![")):
                break
            start = index
            depth = line.count("[") - line.count("]")
            index += 1
            while depth > 0 and index < len(lines):
                part = lines[index].strip()
                line += part if line.endswith("(") or part.startswith(")") else f" {part}"
                depth += part.count("[") - part.count("]")
                index += 1
            if line.startswith(("#[cfg(", "#![cfg(")):
                match = CFG_LINE.match(line)
                if match is None:
                    raise GateError(
                        f"{label}:{start + 1}: cfg attribute shares its line with other "
                        "code; the gate cannot read it"
                    )
                (file_conditions if match[1] else conditions).append(match[2])
            if changes_tests_behind_a_feature(line):
                raise GateError(
                    f"{label}:{start + 1}: cfg_attr adds a test or a cfg only under a "
                    "feature; the gate cannot read it"
                )
            is_test = is_test or TEST_ATTRIBUTE.match(line) is not None
        item = ITEM.match(lines[index].strip()) if index < len(lines) else None
        if names_feature(conditions) and item is not None:
            if item[2] is not None:
                items.append((f"mod {item[2]}", tuple(conditions)))
            elif is_test:
                items.append((item[1], tuple(conditions)))
        index += 1
    return tuple(file_conditions), items


def required_features(target: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(f'feature = "{feature}"' for feature in target.get("required-features", ()))


def binary_roots(
    crate: Path, manifest: Mapping[str, Any]
) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Map each binary target's root file to its name and required features.

    Cargo discovers `src/main.rs` under the package name, and `src/bin/<name>.rs`
    and `src/bin/<name>/main.rs` under `<name>`, unless `autobins` is off. A
    `[[bin]]` claims the file at its `path`, or the discovered file of its name.
    """
    package = manifest["package"]
    discovered = {package["name"]: "src/main.rs"}
    for root in sorted((crate / "src" / "bin").glob("*.rs")):
        discovered[root.stem] = root.relative_to(crate).as_posix()
    for root in sorted((crate / "src" / "bin").glob("*/main.rs")):
        discovered[root.parent.name] = root.relative_to(crate).as_posix()
    roots: dict[str, tuple[str, tuple[str, ...]]] = {}
    if package.get("autobins", True):
        roots = {root: (name, ()) for name, root in discovered.items()}
    for target in manifest.get("bin", ()):
        root = target.get("path", discovered.get(target["name"]))
        if root is None or not (crate / root).is_file():
            raise GateError(f"binary target {target['name']} has no root file the gate can find")
        if not root.startswith("src/"):
            raise GateError(
                f"binary target {target['name']} is declared at {root}, which the gate "
                "does not read"
            )
        roots[root] = (target["name"], required_features(target))
    return roots


def feature_table(crate: Path) -> Mapping[str, Iterable[str]]:
    manifest = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))
    return manifest.get("features", {})


def refuse_targets_left_out_of_the_default_set(manifest: Mapping[str, Any]) -> None:
    targets = [("the library", manifest.get("lib", {}))]
    targets.extend((f"binary target {target['name']}", target) for target in manifest.get("bin", ()))
    targets.extend((f"test target {target['name']}", target) for target in manifest.get("test", ()))
    for name, target in targets:
        if target.get("test") is False:
            raise GateError(f"{name} sets test = false, which the gate does not model")


def program_members(crate: Path, relative: str, target: str) -> list[str]:
    """List the test files that a program root loads as its modules."""
    path = crate / relative
    refused = GateError(f"test target {target} is declared at {relative}, which the gate does not read")
    if not PROGRAM_ROOT.fullmatch(relative) or not path.is_file():
        raise refused
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
    lines = [line for line in lines if line and not line.startswith(("//", "#![allow("))]
    members = []
    for attribute, module in zip(lines[::2], lines[1::2], strict=False):
        loaded = PROGRAM_MODULE.fullmatch(f"{attribute} {module}")
        if loaded is None or not (crate / "tests" / f"{loaded[1]}.rs").is_file():
            raise refused
        members.append(f"tests/{loaded[1]}.rs")
    if len(lines) % 2 or not members:
        raise refused
    return members


def test_file_owners(
    crate: Path, manifest: Mapping[str, Any]
) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Map each file in `tests/` to its target's name and required features."""
    owners: dict[str, tuple[str, tuple[str, ...]]] = {}
    for target in manifest.get("test", ()):
        relative = target.get("path", f"tests/{target['name']}.rs")
        files = [relative]
        if not re.fullmatch(r"tests/[^/]+\.rs", relative):
            files = program_members(crate, relative, target["name"])
        for file in files:
            if file in owners:
                raise GateError(f"{file} belongs to both {owners[file][0]} and {target['name']}")
            owners[file] = (target["name"], required_features(target))
    discovers = manifest["package"].get("autotests", True)
    for path in sorted((crate / "tests").glob("*.rs")):
        file = path.relative_to(crate).as_posix()
        if file not in owners:
            if not discovers:
                raise GateError(f"{file} belongs to no test target, and autotests = false: its tests never run")
            owners[file] = (path.stem, ())
        elif discovers and owners[file][0] != path.stem:
            raise GateError(f"{file} is part of {owners[file][0]} and its own target; set autotests = false")
    return owners


def gated_tests(crate: Path) -> list[GatedTest]:
    manifest = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))
    refuse_targets_left_out_of_the_default_set(manifest)
    owners = test_file_owners(crate, manifest)
    binaries = binary_roots(crate, manifest)
    found: list[GatedTest] = []
    for path in sorted((crate / "tests").glob("*.rs")):
        relative = path.relative_to(crate).as_posix()
        target, required = owners[relative]
        file_conditions, items = scan(path, relative)
        base = required + file_conditions
        if names_feature(base):
            found.append(GatedTest(relative, target, base))
        found.extend(
            GatedTest(f"{relative}::{name}", target, base + conditions)
            for name, conditions in items
        )
    for path in sorted((crate / "src").rglob("*.rs")):
        relative = path.relative_to(crate).as_posix()
        parts = relative.split("/")
        nested = len(parts) > 3 and parts[1] == "bin"
        root = "/".join((*parts[:3], "main.rs")) if nested else relative
        binary, required = binaries.get(root, (None, ()))
        file_conditions, items = scan(path, relative)
        if root == relative and names_feature(required):
            found.append(GatedTest(relative, None, required, binary))
        found.extend(
            GatedTest(f"{relative}::{name}", None, required + file_conditions + conditions, binary)
            for name, conditions in items
        )
    return found


def target_name(test: GatedTest) -> str:
    if test.binary is not None:
        return f"binary target {test.binary}"
    return "the library" if test.target is None else f"target {test.target}"


def selects(invocation: Invocation, test: GatedTest) -> bool:
    if test.binary is not None:
        if invocation.bins is not None and test.binary not in invocation.bins:
            return False
    elif test.target is None:
        if not invocation.lib:
            return False
    elif invocation.tests is not None and test.target not in invocation.tests:
        return False
    return all(cfg_holds(condition, invocation.features) for condition in test.conditions)


def unreachable(test: GatedTest, table: Mapping[str, Iterable[str]]) -> bool:
    """Whether no feature set Cargo can build satisfies the test's conditions."""
    named = sorted({name for condition in test.conditions for name in FEATURE.findall(condition)})
    return not any(
        all(cfg_holds(condition, features) for condition in test.conditions)
        for size in range(len(named) + 1)
        for enabled in combinations(named, size)
        for features in (feature_closure(table, enabled, default_features=False),)
    )


def out_of_scope(tests: Iterable[GatedTest], table: Mapping[str, Iterable[str]]) -> list[str]:
    """Describe the gated tests the gate asks no CI invocation for."""
    return [
        f"{test.key}: no feature set satisfies {' and '.join(test.conditions)} "
        "on the Linux CI target"
        for test in tests
        if unreachable(test, table)
    ]


def violations(
    tests: Iterable[GatedTest],
    invocations: Iterable[Invocation],
    known_unselected: Mapping[str, str],
    table: Mapping[str, Iterable[str]],
) -> list[str]:
    invocations = list(invocations)
    unselected = [
        test
        for test in tests
        if not unreachable(test, table)
        and not any(selects(invocation, test) for invocation in invocations)
    ]
    # A target nothing builds is one finding, not one per test inside it.
    whole = {test.key for test in unselected if "::" not in test.key}
    unselected = [
        test
        for test in unselected
        if "::" not in test.key or test.key.split("::", 1)[0] not in whole
    ]
    keys = {test.key for test in unselected}
    problems = [
        f"{test.key}: no CI invocation selects it; it needs {target_name(test)} "
        f"built with {' and '.join(test.conditions)}"
        for test in unselected
        if test.key not in known_unselected
    ]
    problems.extend(
        f"{key}: listed in KNOWN_UNSELECTED but selected now, out of scope, or no longer "
        "a gated test; remove the entry"
        for key in sorted(known_unselected)
        if key not in keys
    )
    return problems


def ci_invocations(
    root: Path,
    sources: Iterable[str] = INVOCATION_SOURCES,
    shard: Iterable[str] | None = None,
) -> tuple[list[Invocation], int]:
    table = feature_table(root / "crates" / CRATE)
    invocations = [shard_invocation(root, shard or shard_packages(SHARDS), table)]
    ignored = 0
    for source in sources:
        found, skipped = source_invocations(
            (root / source).read_text(encoding="utf-8"), source, table
        )
        invocations.extend(found)
        ignored += skipped
    return invocations, ignored


def repository_violations(
    root: Path,
    *,
    sources: Iterable[str] = INVOCATION_SOURCES,
    shard: Iterable[str] | None = None,
    known_unselected: Mapping[str, str] | None = None,
) -> list[str]:
    invocations, _ = ci_invocations(root, sources, shard)
    return violations(
        gated_tests(root / "crates" / CRATE),
        invocations,
        KNOWN_UNSELECTED if known_unselected is None else known_unselected,
        feature_table(root / "crates" / CRATE),
    )


def main() -> int:
    try:
        tests = gated_tests(ROOT / "crates" / CRATE)
        invocations, ignored = ci_invocations(ROOT)
        table = feature_table(ROOT / "crates" / CRATE)
        problems = violations(tests, invocations, KNOWN_UNSELECTED, table)
        skipped = out_of_scope(tests, table)
    except GateError as error:
        print(f"gated test selection gate cannot read its input: {error}", file=sys.stderr)
        return 2
    if problems:
        print(f"feature-gated {CRATE} tests without a CI invocation:", file=sys.stderr)
        for problem in problems:
            print(f"- {problem}", file=sys.stderr)
        return 1
    if skipped:
        print(f"feature-gated {CRATE} tests out of scope, asked for no CI invocation:")
        for entry in skipped:
            print(f"- {entry}")
    print(
        f"{len(tests) - len(skipped)} feature-gated {CRATE} tests, modules, and targets "
        f"checked against {len(invocations)} CI invocations ({ignored} partial invocations "
        f"set aside); {len(KNOWN_UNSELECTED)} recorded as selected by none; "
        f"{len(skipped)} out of scope on the Linux CI target"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
