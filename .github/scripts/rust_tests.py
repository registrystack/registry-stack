#!/usr/bin/env python3
"""Read the Rust tests of a crate from its source, without compiling it.

The reader starts at each Cargo target's root file and follows its `mod`
declarations, so a test in a file that no target loads is not reported. It
relies on the layout rustfmt writes: one attribute or item to a line, and the
closing brace of a module at the indentation of the module.

Limits:

- A test that a macro generates is not seen.
- Two targets that load one file each report its tests.

An attribute that could mark a test in a way the reader does not know is
refused, so that no test goes unseen.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path


class SourceError(Exception):
    """The reader met source it refuses to interpret."""


# What the Linux target of every CI test build answers for the predicates that
# are not features.
CI_TARGET_FLAGS = {"test": True, "unix": True, "windows": False, "debug_assertions": True}
CI_TARGET_VALUES = {"target_os": "linux", "target_family": "unix", "target_vendor": "unknown"}
CFG_TOKEN = re.compile(r'\s*(?:(\w+)|"([^"]*)"|([(),=]))')
SPANNING_TEXT = re.compile(
    r"""r(?P<hashes>\#*)".*?"(?P=hashes)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\\n])'|//[^\n]*|/\*.*?\*/""",
    re.DOTALL,
)
TEST_ATTRIBUTE = re.compile(r"#\[(?:tokio::)?test\b")
IGNORE_ATTRIBUTE = re.compile(r'#\[ignore\b(?:\s*=\s*"(.*)")?.*\]$', re.DOTALL)
# A conditional `test` or `ignore`, or the test attribute of another framework.
UNKNOWN_TEST_ATTRIBUTE = re.compile(
    r"#\[(?:cfg_attr\(.*,\s*(?:ignore\b|(?:\w+::)*test\s*(?:\(.*\))?\)\]$)|(?:\w+::)*\w*test\b)", re.DOTALL
)
MACRO = re.compile(r"macro_rules!\s*\w+\s*\{$")
CFG_ATTRIBUTE = re.compile(r"#!?\[cfg\((.*)\)\]$", re.DOTALL)
PATH_ATTRIBUTE = re.compile(r'#\[path = "([^"]+)"\]$')
INCLUDED = re.compile(r'include!\("([^"]+\.rs)"\);$')
FUNCTION = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)")
MODULE = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*([;{])(\s*\})?")


@dataclass(frozen=True)
class RustTest:
    """One test function, in the target that builds it."""

    package: str
    # `lib`, `bin`, `test` or `example`, as in Cargo's own target flags.
    kind: str
    target: str
    file: str
    module: tuple[str, ...]
    name: str
    # The features Cargo requires for the target, and every `cfg` on the test,
    # its modules and its file.
    required_features: tuple[str, ...]
    conditions: tuple[str, ...]
    # The reason of its `#[ignore]`, empty when it gives none.
    ignored: str | None
    # The crate's own feature table.
    features: Mapping[str, Iterable[str]] = field(default_factory=dict, compare=False, repr=False)

    @property
    def path(self) -> str:
        """The name the test runner prints and filters on."""
        return "::".join((*self.module, self.name))

    def builds_with(self, requested: Iterable[str], *, default_features: bool = True) -> bool:
        """Whether a build of its target with these features contains the test."""
        enabled = feature_closure(self.features, requested, default_features=default_features)
        return enabled.issuperset(self.required_features) and all(
            cfg_holds(condition, enabled) for condition in self.conditions
        )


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
                raise SourceError(f"unreadable cfg predicate: {expression}")
            break
        position = match.end()
        tokens.append(f'"{match[2]}"' if match[2] is not None else match[1] or match[3])

    def take(expected: str | None = None) -> str:
        if not tokens or (expected is not None and tokens[0] != expected):
            raise SourceError(f"unreadable cfg predicate: {expression}")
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
                    raise SourceError(f"unreadable cfg predicate: {expression}")
                return not values[0]
            return all(values) if name == "all" else any(values)
        if tokens[:1] == ["="]:
            take("=")
            value = take()
            if not value.startswith('"'):
                raise SourceError(f"unreadable cfg predicate: {expression}")
            if name == "feature":
                return value.strip('"') in features
            if name in CI_TARGET_VALUES:
                return value.strip('"') == CI_TARGET_VALUES[name]
        elif name in CI_TARGET_FLAGS:
            return CI_TARGET_FLAGS[name]
        raise SourceError(f"unsupported cfg predicate `{name}` in: {expression}")

    result = predicate()
    if tokens:
        raise SourceError(f"unreadable cfg predicate: {expression}")
    return result


def code_lines(text: str) -> list[str]:
    """Return the lines with comments and multi-line strings blanked out."""

    def blank(match: re.Match[str]) -> str:
        found = match[0]
        if found.startswith("/") or "\n" in found:
            return "\n" * found.count("\n")
        return found

    return SPANNING_TEXT.sub(blank, text).splitlines()


def target_roots(crate: Path, manifest: Mapping) -> list[tuple[str, str, Path, tuple[str, ...]]]:
    """List the kind, name, root file and required features of each target
    whose tests `cargo test` runs."""
    package = manifest["package"]
    roots: list[tuple[str, str, Path, tuple[str, ...]]] = []

    def tested(kind: str, target: Mapping) -> bool:
        return target.get("harness", True) and target.get("test", kind != "example")

    library = crate / manifest.get("lib", {}).get("path", "src/lib.rs")
    if library.is_file() and tested("lib", manifest.get("lib", {})):
        name = manifest.get("lib", {}).get("name", package["name"].replace("-", "_"))
        roots.append(("lib", name, library, ()))
    for kind, directory in (("bin", "src/bin"), ("test", "tests"), ("example", "examples")):
        found: dict[str, Path] = {}
        if kind == "bin" and (crate / "src/main.rs").is_file():
            found[package["name"]] = crate / "src/main.rs"
        for path in sorted((crate / directory).glob("*.rs")):
            found[path.stem] = path
        for path in sorted((crate / directory).glob("*/main.rs")):
            found[path.parent.name] = path
        declared: dict[str, tuple[Path, tuple[str, ...], bool]] = {}
        for target in manifest.get(kind, ()):
            root = crate / target["path"] if "path" in target else found.get(target["name"])
            if root is None or not root.is_file():
                raise SourceError(f"{package['name']}: {kind} target {target['name']} has no root file")
            declared[target["name"]] = (
                root, tuple(target.get("required-features", ())), tested(kind, target)
            )
        claimed = {root for root, _, _ in declared.values()}
        if package.get(f"auto{kind}s", True):
            for name, path in found.items():
                if name not in declared and path not in claimed:
                    declared[name] = (path, (), tested(kind, {}))
        roots.extend(
            (kind, name, root, required) for name, (root, required, runs) in declared.items() if runs
        )
    return roots


def read_crate(root: Path, crate: Path) -> list[RustTest]:
    """Return the tests of every target of the crate at `crate`."""
    manifest = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))
    package = manifest["package"]["name"]
    tests: list[RustTest] = []

    def visit(
        kind: str, target: str, required: tuple[str, ...], source: Path, module: tuple[str, ...],
        children: Path, inherited: tuple[str, ...],
    ) -> None:
        lines = code_lines(source.read_text(encoding="utf-8"))
        file = source.resolve().relative_to(root.resolve()).as_posix()
        # Each open inline module: its indentation, path, directory, conditions.
        scopes = [(-1, module, children, inherited)]
        attributes: list[str] = []
        index = 0
        while index < len(lines):
            line = lines[index]
            text = line.strip()
            index += 1
            if not text:
                continue
            indentation = len(line) - len(line.lstrip())
            if text.startswith("}") and len(scopes) > 1 and indentation <= scopes[-1][0]:
                scopes.pop()
                attributes = []
                continue
            if text.startswith(("#[", "#![")):
                while text.count("[") > text.count("]") and index < len(lines):
                    text += " " + lines[index].strip()
                    index += 1
                if text.startswith("#!["):
                    if condition := CFG_ATTRIBUTE.match(text):
                        depth, path, directory, held = scopes[-1]
                        scopes[-1] = (depth, path, directory, (*held, condition[1].strip()))
                else:
                    if TEST_ATTRIBUTE.match(text) is None and UNKNOWN_TEST_ATTRIBUTE.match(text):
                        raise SourceError(f"{file}: cannot read the test attribute {text}")
                    if not text.endswith("]") and TEST_ATTRIBUTE.search(text):
                        raise SourceError(f"{file}: cannot read a test on the line of its attribute: {text}")
                    attributes.append(text)
                continue
            if MACRO.match(text):
                # The tests of a template belong to the calls, which are not read.
                while index < len(lines) and lines[index].rstrip() != " " * indentation + "}":
                    index += 1
                continue
            _, path, directory, held = scopes[-1]
            conditions = (*held, *(m[1].strip() for a in attributes if (m := CFG_ATTRIBUTE.match(a))))
            if declared := MODULE.match(text):
                name = declared[1]
                if declared[2] == "{":
                    if not declared[3]:
                        scopes.append((indentation, (*path, name), directory / name, conditions))
                else:
                    explicit = next((m[1] for a in attributes if (m := PATH_ATTRIBUTE.match(a))), None)
                    if explicit is not None:
                        # Inside an inline module the path starts at that
                        # module's directory, not at the file's.
                        base = source.parent if len(scopes) == 1 else directory
                        loaded = base / explicit
                        below = loaded.parent
                    else:
                        loaded = directory / f"{name}.rs"
                        if not loaded.is_file():
                            loaded = directory / name / "mod.rs"
                        below = directory / name
                    if loaded.is_file():
                        visit(kind, target, required, loaded, (*path, name), below, conditions)
                    elif not conditions:
                        raise SourceError(f"{file}: module {name} has no source file")
            elif included := INCLUDED.match(text):
                visit(kind, target, required, source.parent / included[1], path, directory, conditions)
            elif any(TEST_ATTRIBUTE.match(a) for a in attributes) and (function := FUNCTION.match(text)):
                ignored = next((m[1] or "" for a in attributes if (m := IGNORE_ATTRIBUTE.match(a))), None)
                tests.append(
                    RustTest(
                        package, kind, target, file, path, function[1], required, conditions, ignored,
                        manifest.get("features", {}),
                    )
                )
            attributes = []

    for kind, target, source, required in target_roots(crate, manifest):
        visit(kind, target, required, source, (), source.parent, ())
    return tests
