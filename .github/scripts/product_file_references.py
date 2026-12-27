#!/usr/bin/env python3
"""Find the product files that crates and workflow jobs name in their sources.

test_ci_changes.py holds the changed-path routing of ci_changes.py to what this
module finds. It reads text; it runs and compiles nothing. It sees:

- every string literal in a crate's Rust sources, outside comments, resolved
  against the repository root, the crate root and the file's own directory, so
  `include_str!("../../../products/...")`, `concat!(env!("CARGO_MANIFEST_DIR"),
  "/../../products/...")` and a plain `"products/..."` are the same reference;
- `.join("a").join("b")`, `.push("b")` and `["a", "b"]` chains of literals;
- a literal that names a directory, or holds a `{placeholder}`, as a reference
  to every file it can reach;
- in a crate that names a product directory of its own (`products` or
  `products/<name>`), every other literal of that crate joined to that
  directory, because helpers and constants carry such a base between files;
- in the crate's other text files, quoted and bare `products/...` paths, and
  `"products", "a", "b"` or `"products" / "a"` chains in scripts.

It cannot see a path that is computed rather than written, a base taken from the
environment with a placeholder for the product (`{root}/products/{name}`), a
file that another product file names (a script that a crate runs or a project
that it parses), or a walk that starts above `products/`. It attributes a file
to the crate that names it. A crate that reads the file through that crate's
helper depends on it, so the dependency graph selects both.
"""

from __future__ import annotations

import fnmatch
import json
import posixpath
import re
import subprocess
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

RUST_TOKEN = re.compile(
    r"""//[^\n]*
    |(?P<block>/\*)
    |b?r(?P<hashes>\#*)"(?P<raw>.*?)"(?P=hashes)
    |b?"(?P<text>[^"\\]*(?:\\.[^"\\]*)*)"
    |'(?:[^'\\\n]|\\[^\n]{1,10}?)'(?!\w)""",
    re.DOTALL | re.VERBOSE,
)
BLOCK_COMMENT_EDGE = re.compile(r"/\*|\*/")
# The code between two literals that belong to one path.
CHAIN = re.compile(
    r"\)*(?:\?|\.unwrap\(\))*"
    r"(?:\.join\((?:&|Path::new\(|PathBuf::from\(|format!\()*|\.push\(|,&?)"
)
JOIN_CALL = re.compile(r"\.(?:join|push)\((?:&|Path::new\(|format!\()*$")
PLACEHOLDER = re.compile(r"\{[^}]*\}")
# The leading slash is kept: `/products/{index}` is a JSON pointer.
PRODUCT_TOKEN = re.compile(r"/?(?:\.\./)*products/[\w./{}*-]+")
QUOTED = re.compile(r"\"([^\"\n]*)\"|'([^'\n]*)'")
RELATIVE_PRODUCTS = re.compile(r"/?(?:\.\.?/)*products(?:/|$)")
COMMENTED = {".toml": "#", ".py": "#", ".sh": "#", ".yaml": "#", ".js": "//", ".mjs": "//", ".ts": "//"}
LITERAL_LIMIT = 400
SCRIPT_SUFFIXES = (".py", ".sh", ".mjs", ".js", ".ts")
SCRIPT_CHAIN = re.compile(r"(?:[\"'][\w./-]+[\"']\s*[,/]\s*)+[\"'][\w./-]+[\"']")


@dataclass(frozen=True)
class Reference:
    """One place in a crate that names one or more product files."""

    package: str
    source: str
    line: int
    # The path or glob, relative to the repository root.
    target: str
    files: frozenset[str]


def tracked_files(root: Path) -> list[str]:
    listed = subprocess.run(
        ("git", "ls-files", "-z"), cwd=root, check=True, capture_output=True, text=True
    ).stdout
    return [path for path in listed.split("\0") if path]


def rust_literals(text: str) -> Iterator[tuple[int, str, str]]:
    """Yield each string literal: its offset, its text and the code before it."""

    position, gap = 0, ""
    while (match := RUST_TOKEN.search(text, position)) is not None:
        gap += text[position : match.start()]
        position = match.end()
        if match["block"]:
            depth = 1
            while depth:
                edge = BLOCK_COMMENT_EDGE.search(text, position)
                if edge is None:
                    return
                depth += 1 if edge.group() == "/*" else -1
                position = edge.end()
            continue
        literal = match["raw"] if match["raw"] is not None else match["text"]
        if literal is not None:
            if "\\\n" in literal:
                literal = re.sub(r"\\\n\s*", "", literal)
            yield match.start(), literal, "".join(gap.split())
            gap = ""


def rust_paths(text: str) -> Iterator[tuple[int, str]]:
    """Yield every literal, and every chain of literals, that mentions products."""

    literals = list(rust_literals(text))
    for index, (offset, literal, gap) in enumerate(literals):
        if "products" in literal:
            if "\n" in literal or len(literal) > LITERAL_LIMIT:
                for token in PRODUCT_TOKEN.findall(literal):
                    yield offset, token
                continue
            # The bare word is a JSON member far more often than a directory.
            if literal != "products" or JOIN_CALL.search(gap):
                yield offset, literal
            yield from ((offset, token) for token in PRODUCT_TOKEN.findall(literal))
        joined = literal
        for _, following, between in literals[index + 1 : index + 9]:
            if not CHAIN.fullmatch(between) or len(joined) > LITERAL_LIMIT:
                break
            joined = f"{joined.rstrip('/')}/{following.lstrip('/')}"
            if "products/" in joined:
                yield offset, joined


def text_paths(path: str, text: str) -> Iterator[tuple[int, str]]:
    if path.endswith(SCRIPT_SUFFIXES):
        for match in SCRIPT_CHAIN.finditer(text):
            joined = "/".join(re.findall(r"[\"']([\w./-]+)[\"']", match.group()))
            if "products/" in joined:
                yield match.start(), joined
    marker = COMMENTED.get(Path(path).suffix)
    offset = 0
    for line in text.splitlines(keepends=True):
        if marker is None or not line.lstrip().startswith(marker):
            for match in (*QUOTED.finditer(line), *PRODUCT_TOKEN.finditer(line)):
                token = next((group for group in match.groups() if group), match.group())
                if "products/" in token or token.endswith("/products"):
                    yield offset, token
        offset += len(line)


class ProductFiles:
    """The tracked files under products/, resolved from the ways sources name them."""

    def __init__(self, tracked: Iterable[str]) -> None:
        self.files = frozenset(path for path in tracked if path.startswith("products/"))
        self.directories: dict[str, set[str]] = defaultdict(set)
        for path in self.files:
            parent = posixpath.dirname(path)
            while parent:
                self.directories[parent].add(path)
                parent = posixpath.dirname(parent)
        self.products = frozenset(
            path.split("/")[1] for path in self.directories if path.count("/") == 1
        )
        self.under = lru_cache(maxsize=None)(self._under)

    def _under(self, target: str) -> frozenset[str]:
        if target in self.files:
            return frozenset({target})
        if "*" in target:
            fixed = posixpath.dirname(target[: target.index("*")])
            pattern = re.compile(
                f"(?:{fnmatch.translate(target)[:-2]})(?:/.*)?\\Z", re.DOTALL
            )
            return frozenset(
                path for path in self.directories.get(fixed, ()) if pattern.match(path)
            )
        return frozenset(self.directories.get(target, ()))

    def targets(self, token: str, bases: Iterable[str]) -> set[str]:
        """Resolve a token against each base and against the repository root."""

        token = PLACEHOLDER.sub("*", token).strip()
        found = set()
        if RELATIVE_PRODUCTS.match(token) or "../" in token:
            relative = token.lstrip("/")
            for base in bases:
                found.add(posixpath.normpath(posixpath.join(base, relative)))
        if token == "products":
            found.add(token)
        start = token.find("products/")
        # `{root}/products/platform/x` names a directory; a JSON pointer such
        # as `/asService/products/0` does not.
        if start == 0 or (
            start > 0
            and token[start - 1] == "/"
            and token[start:].split("/")[1] in self.products
        ):
            found.add(posixpath.normpath(token[start:]))
        return {
            target
            for target in found
            if (target == "products" or target.startswith("products/"))
            and self.under(target)
        }


def is_broad(target: str) -> bool:
    """Whether a target is `products` or one product's whole directory."""

    return target.count("/") <= 1


def crate_references(
    root: Path, package_roots: dict[str, str], tracked: Iterable[str] | None = None
) -> list[Reference]:
    tracked = list(tracked_files(root) if tracked is None else tracked)
    products = ProductFiles(tracked)
    owners = sorted(package_roots.items(), key=lambda item: -len(item[1]))
    sources: dict[str, dict[str, str]] = defaultdict(dict)
    for path in tracked:
        if not path.startswith("crates/") or path.endswith(".md"):
            continue
        package = next(
            (name for name, home in owners if path.startswith(f"{home}/")), None
        )
        source = root / path
        if package is None or not source.is_file():
            continue
        try:
            sources[package][path] = source.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

    references = []
    for package, files in sources.items():
        home = package_roots[package]
        bases: dict[str, set[str]] = defaultdict(set)
        for path, text in files.items():
            if "products" not in text:
                continue
            paths = rust_paths(text) if path.endswith(".rs") else text_paths(path, text)
            named: dict[str, int] = {}
            for offset, token in paths:
                for target in products.targets(token, (posixpath.dirname(path), home)):
                    named.setdefault(target, offset)
            for target, offset in named.items():
                line = text.count("\n", 0, offset) + 1
                references.append(
                    Reference(package, path, line, target, products.under(target))
                )
                if is_broad(target) and "*" not in target:
                    bases[target].add(path)
        for base, origins in bases.items():
            for path, text in files.items():
                if not path.endswith(".rs"):
                    continue
                joined: dict[str, int] = {}
                for match in QUOTED.finditer(text):
                    literal = (match[1] or "").strip("/")
                    if "{" in literal:
                        literal = PLACEHOLDER.sub("*", literal)
                    # One component names a directory only where the base is.
                    if not literal or literal[0] in ".*" or (
                        "/" not in literal
                        and not (
                            path in origins
                            and JOIN_CALL.search(
                                re.sub(r"\s", "", text[max(0, match.start() - 40) : match.start()])
                            )
                        )
                    ):
                        continue
                    target = posixpath.normpath(f"{base}/{literal}")
                    if target.startswith(f"{base}/") and products.under(target):
                        joined.setdefault(target, match.start())
                references.extend(
                    Reference(
                        package,
                        path,
                        text.count("\n", 0, offset) + 1,
                        target,
                        products.under(target),
                    )
                    for target, offset in joined.items()
                )
    return references


# --- Workflow jobs -----------------------------------------------------------

SCRIPT_PATH = re.compile(r"[\w.*@{}$-]*(?:/[\w.*@{}$-]+)+/?")
SCRIPT_WORD = re.compile(r"[\"'`]([\w./@-]+)[\"'`]")
UNITTEST_DISCOVERY = re.compile(r"-s (\S+) -p '?([\w*.]+)'?")
NPM_SCRIPT = re.compile(
    r"npm\s+(?:--prefix\s+(\S+)\s+)?(?:run\s+(?:--silent\s+|-s\s+)?([\w:.-]+)|(test)\b)"
)
VARIABLE_PREFIX = re.compile(r"^(?:\$\{?\w+\}?|\{\w+\})/")
# Routing and gate inventories name every path without reading it.
INVENTORIES = re.compile(r"\.github/scripts/|release/scripts/(?:test_)?check-?_?gates")


class JobReads:
    """The product files each workflow job reaches through the scripts it runs.

    It follows the scripts a step names, the package scripts it runs, and the
    scripts those name or import. It does not follow a script name that is
    computed, or a directory of scripts named only to import from it.
    """

    def __init__(self, root: Path, tracked: Iterable[str] | None = None) -> None:
        self.root = root
        self.tracked = frozenset(tracked_files(root) if tracked is None else tracked)
        self.directories: dict[str, set[str]] = defaultdict(set)
        for path in self.tracked:
            parent = posixpath.dirname(path)
            while parent:
                self.directories[parent].add(path)
                parent = posixpath.dirname(parent)
        self.script_references = lru_cache(maxsize=None)(self._script_references)

    def _find(self, text: str, base: str, globs: bool = False) -> set[str]:
        text = "\n".join(
            line for line in text.splitlines() if not re.match(r"\s*(?:#|//|\*)", line)
        )
        tokens = {*SCRIPT_PATH.findall(text), *SCRIPT_WORD.findall(text)}
        for chain in SCRIPT_CHAIN.findall(text):
            tokens.add("/".join(re.findall(r"[\"']([\w./-]+)[\"']", chain)))
        found = set()
        for token in tokens:
            token = VARIABLE_PREFIX.sub("", token).strip("/")
            candidates = {token, f"{base}/{token}", f"products/{token}"}
            start = token.find("products/")
            if start > 0:
                candidates.add(token[start:])
            for candidate in map(posixpath.normpath, candidates):
                if candidate in self.tracked:
                    found.add(candidate)
                elif globs and candidate.endswith(SCRIPT_SUFFIXES) and "*" in candidate:
                    fixed = posixpath.dirname(candidate[: candidate.index("*")])
                    found |= {
                        path for path in self.directories.get(fixed, ())
                        if fnmatch.fnmatchcase(path, candidate)
                    }
                elif (
                    candidate.count("/") >= 2
                    and candidate in self.directories
                    # A script directory is named to import or start one file.
                    and not candidate.endswith("/scripts")
                ):
                    found.add(f"{candidate}/")
        return found

    def _script_references(self, path: str) -> frozenset[str]:
        try:
            text = (self.root / path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return frozenset()
        return frozenset(self._find(text, posixpath.dirname(path)))

    def _npm_scripts(self, command: str, directory: str) -> list[tuple[str, str]]:
        """The text of every package script a command runs, nested ones too."""

        texts, seen = [], set()
        pending = [(command, directory)]
        while pending:
            text, home = pending.pop()
            for prefix, script, test in NPM_SCRIPT.findall(text):
                target = prefix.strip("\"'") or home
                name = script or test
                manifest = posixpath.join(target, "package.json")
                if (target, name) in seen or manifest not in self.tracked:
                    continue
                seen.add((target, name))
                scripts = json.loads((self.root / manifest).read_text("utf-8")).get("scripts", {})
                for key in (f"pre{name}", name, f"post{name}"):
                    if key in scripts:
                        texts.append((scripts[key], target))
                        pending.append((scripts[key], target))
        return texts

    def job_files(self, job: dict[str, Any]) -> set[str]:
        pending = []
        for step in job.get("steps", ()):
            directory = step.get("working-directory", "")
            command = UNITTEST_DISCOVERY.sub(r"\1/\2", step.get("run", ""))
            pending += self._find(command, directory)
            for text, home in self._npm_scripts(command, directory):
                pending += self._find(text, home, globs=True)
            pending += self._find(json.dumps(step.get("env", {})), "")
            if directory.startswith("products/"):
                pending.append(f"{directory}/")
        files, seen = set(), set()
        while pending:
            path = pending.pop()
            if path in seen or INVENTORIES.match(path):
                continue
            seen.add(path)
            if path.endswith("/"):
                files |= self.directories[path[:-1]]
                continue
            files.add(path)
            if path.endswith(SCRIPT_SUFFIXES):
                pending += self.script_references(path)
        return {path for path in files if path.startswith("products/")}
