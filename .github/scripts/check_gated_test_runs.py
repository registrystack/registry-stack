#!/usr/bin/env python3
"""Fail when no CI command builds and runs a test that needs a Cargo feature.

`cargo test` leaves a test behind a disabled feature out of the build, runs
nothing for it, and exits green. This gate evaluates each test's
`required-features` and `cfg` conditions against the features Cargo enables for
every command CI runs, and refuses a gated test that none of them builds. It
also refuses a CI command whose test filter matches no test, because that
command exits green too.

It covers every crate under `crates/` except `registry-breg`, whose PostgreSQL
runner needs the closer reading of `check_breg_gated_tests.py`.

Every test whose build depends on a feature needs an owner. That includes a
test behind `not(feature = ...)`, because another crate in the same command can
turn the feature on. The owners are the Rust test shards of `ci_changes.py`, and each
`cargo test` or `cargo llvm-cov` in `ci.yml` or in a product script it reaches.

Limits, beyond those of `check_test_runs.py` and `cargo_features.py`:

- A shard is read as a run of all its packages. A pull request that affects
  only some of them can enable fewer features; the merge queue runs them all.
- A test that its conditions leave out of every Linux build is out of scope.
- A shell variable is read when the file gives it one literal value. Any other
  variable stays as written, so what it names counts as not run.
"""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path

from cargo_features import Crate, enabled_features, read_workspace
from check_test_runs import ROOT, SCRIPT, WORKFLOW, Command, read_commands, repository_tests
from ci_changes import SHARDS
from rust_tests import RustTest, SourceError, cfg_holds


OTHER_GATE = {"registry-breg": "check_breg_gated_tests.py"}
# A script beside the one that calls it, such as "$script_dir/check.sh".
SIBLING = re.compile(r"\$\{?\w+\}?/([\w-]+\.(?:sh|py))\b")

ASSIGNMENT = re.compile(
    r"""(?m)^[ \t]*(?:(?:local|readonly|export)[ \t]+)?(?P<name>\w+)="""
    r"""(?:\((?P<array>[^()$`#]*)\)|"(?P<quoted>[^"$`\n]*)"|'(?P<single>[^'\n]*)'|(?P<bare>[^\s"'$`();&|#]+))[ \t]*$"""
)


def expand(text: str) -> str:
    """Write out each shell variable that the text gives one literal value."""
    for found in list(ASSIGNMENT.finditer(text)):
        name = found["name"]
        values = rf"(?<![\w-]){name}\+?=|\bfor[ \t]+{name}\b|\bread\b[^\n;|&]*\b{name}\b"
        if len(re.findall(values, text)) != 1:
            continue
        if found["array"] is not None:
            text = text.replace(f'"${{{name}[@]}}"', " ".join(found["array"].split()))
        else:
            value = found["quoted"] or found["single"] or found["bare"] or ""
            text = re.sub(rf"\$(?:{name}\b|\{{{name}\}})", lambda _, value=value: value, text)
    return text


class Builds:
    """Answer whether a command builds a test, with the features Cargo unifies."""

    def __init__(self, workspace: Mapping[str, Crate]) -> None:
        self.workspace = workspace
        self.cache: dict[tuple[int, str], frozenset[str]] = {}
        # Keeps each command alive, so that its id stays its own.
        self.commands: dict[int, Command] = {}

    def features(self, command: Command, package: str) -> frozenset[str]:
        key = (id(command), package)
        if key not in self.cache:
            self.commands[id(command)] = command
            named = command.packages or tuple(self.workspace)
            packages = {p for p in self.workspace if any(p == n or ("$" not in n and command.names(n, p)) for n in named)}
            packages -= set(command.excluded)
            self.cache[key] = enabled_features(
                self.workspace, packages | {package}, command.features,
                default_features=command.default_features, all_features=command.all_features,
            )[package]
        return self.cache[key]

    def builds(self, test: RustTest, features: frozenset[str]) -> bool:
        return features.issuperset(test.required_features) and all(cfg_holds(c, features) for c in test.conditions)

    def runs(self, command: Command, test: RustTest) -> bool:
        return not command.only_ignored and command.picks(test) and self.builds(test, self.features(command, test.package))

    def gated(self, test: RustTest) -> bool:
        """Whether a feature decides if the test is built, and some feature set builds it."""
        named = test.required_features or any("feature" in condition for condition in test.conditions)
        return bool(named) and self.buildable(test, self.workspace[test.package])

    def buildable(self, test: RustTest, crate: Crate) -> bool:
        """Whether some feature set builds it: all of them, or each one alone."""
        every = enabled_features(self.workspace, (test.package,), all_features=True)[test.package]
        if self.builds(test, every):
            return True
        return any(
            self.builds(
                test,
                enabled_features(
                    self.workspace, (test.package,), (*test.required_features, *extra), default_features=defaults
                )[test.package],
            )
            for extra in [(), *((feature,) for feature in crate.features)]
            for defaults in (True, False)
        )


def shard_commands(shards: Mapping[str, Iterable[str]]) -> Iterator[Command]:
    for name, packages in shards.items():
        yield Command(
            f"shard {name}", tuple(sorted(packages)), (), (), (), True, False, (), (), False, frozenset()
        )


def ci_commands(root: Path) -> list[Command]:
    """Read every command of the workflow and the product scripts it reaches."""
    commands: list[Command] = []
    pending, seen = [WORKFLOW], {WORKFLOW}
    while pending:
        source = pending.pop()
        text = (root / source).read_text(encoding="utf-8")
        if source.endswith((".sh", ".py", ".yml")):
            written = text if source.endswith(".py") else expand(text)
            commands += read_commands(source, written, ignored=False)
            commands += read_commands(source, written)
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        siblings = {str(Path(source).parent / name) for name in SIBLING.findall(code)}
        for name in sorted({*SCRIPT.findall(code), *siblings}):
            if name not in seen and "/test_" not in name and (root / name).is_file():
                seen.add(name)
                pending.append(name)
    return commands


def violations(tests: Iterable[RustTest], commands: Iterable[Command], builds: Builds) -> list[str]:
    tests, commands = list(tests), list(commands)
    problems = []
    unrun: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for test in tests:
        # `check_test_runs.py` holds the ignored ones.
        if test.package in OTHER_GATE or test.ignored is not None or not builds.gated(test):
            continue
        if not any(builds.runs(command, test) for command in commands):
            needs = sorted({*test.required_features, *(c for c in test.conditions if "feature" in c)})
            unrun[test.file, test.package, ", ".join(needs)].append(test.path)
    for (file, package, needs), names in sorted(unrun.items()):
        shown = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        problems.append(f"{file}: no CI command builds {package} with {needs}, so these never run: {shown}")

    by_package: dict[str, list[RustTest]] = defaultdict(list)
    for test in tests:
        by_package[test.package].append(test)
    for command in dict.fromkeys(commands):
        packages = [p for p in command.packages if p in by_package]
        if not packages or any("$" in word for word in (*command.packages, *command.filters)):
            continue
        owned = [test for package in packages for test in by_package[package]]
        for pattern in command.filters:
            if not any(command.selects(pattern, test) for test in owned):
                problems.append(f"{command.source}: `cargo test -p {packages[0]} ... {pattern}` matches no test, so it runs nothing")
    return problems


def main() -> int:
    try:
        tests = repository_tests(ROOT)
        commands = [*shard_commands(SHARDS), *ci_commands(ROOT)]
        problems = violations(tests, commands, Builds(read_workspace(ROOT)))
    except SourceError as error:
        print(f"gated test check cannot read its input: {error}", file=sys.stderr)
        return 2
    if problems:
        print("tests that CI leaves out:", file=sys.stderr)
        for problem in problems:
            print(f"- {problem}", file=sys.stderr)
        return 1
    print(f"{len(tests)} Rust tests and {len(commands)} CI commands read; every feature-gated test has a run")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
