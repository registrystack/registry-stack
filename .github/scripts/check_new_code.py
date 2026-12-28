#!/usr/bin/env python3
"""Refuse code shapes that caused past bugs, on the lines a change adds.

Each rule names a shape that several fixes in this repository had to remove.
Thousands of older lines still have some of these shapes, so the gate reads
only the lines a change adds. It needs no baseline file, and it reports the
exact line to change. A line that only moved or changed its indentation is not
an added line.

To keep a line that a rule refuses, write the reason beside it, on the same
line or the line above:

    // new-code: allow(<rule>): <reason>

Run it before you push, against the branch point from `origin/main`:

    python3 .github/scripts/check_new_code.py

`--all` lists every match in the tree instead, and always passes. It is a view
of the older lines, not a gate.

The rules read text in the layout rustfmt writes. They do not know types, so
each one matches a shape that is wrong nearly every time it is new.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ALLOW = re.compile(r"new-code: allow\(([\w-]+)\): *\S")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
TEST_MODULE = re.compile(r"^( *)#\[cfg\((?:test|all\(test\b.*)\)\]$")
# These quote the shapes on purpose.
SELF = {".github/scripts/check_new_code.py", ".github/scripts/test_check_new_code.py"}


def is_test_file(path: str) -> bool:
    parts = path.split("/")
    return any(p in {"tests", "__test__", "benches", "examples", "fuzz", "testing"} for p in parts[:-1]) or "test" in parts[-1]


def rust(path: str) -> bool:
    return path.endswith(".rs")


def shipped_rust(path: str) -> bool:
    return rust(path) and path.startswith("crates/") and not is_test_file(path) and "-testing/" not in path


def script(path: str) -> bool:
    # The release builds run in containers that fix the directory.
    return path.endswith((".sh", ".py", ".mjs", ".js", ".ts", ".rs")) and not path.startswith("release/")


def client_rust(path: str) -> bool:
    # A connection profile is a file a person writes, so it stays closed.
    return shipped_rust(path) and "-client/src/" in path and "/profile" not in path


@dataclass(frozen=True)
class Rule:
    name: str
    applies: Callable[[str], bool]
    # Matched against the whole file. The line of the group `at`, or else of the match start, is reported.
    pattern: re.Pattern[str]
    advice: str
    # Whether the unit test modules of a source file are exempt.
    skips_test_modules: bool = False
    # A match is fine when the line of the match, or the line above it, has this.
    unless: re.Pattern[str] | None = None


RULES = (
    Rule(
        "discarded-cause",
        shipped_rust,
        re.compile(r"map_err\(\s*\|_\|"),
        "the error's cause is thrown away, so the operator sees only a generic refusal. Carry it "
        "(`map_err(Variant)` or `#[source]`), or log it. If it could hold a protected value, name "
        "the parameter for the reason, such as `|_may_quote_input|`",
        skips_test_modules=True,
        # The error of a checked integer conversion says nothing.
        unless=re.compile(r"\b(?:[iu](?:8|16|32|64|128|size)|NonZero\w*)::try_from\("),
    ),
    Rule(
        "discarded-cause-arm",
        shipped_rust,
        re.compile(r"^ *Err\(_\) =>", re.MULTILINE),
        "this arm answers every error alike and hides which one it was. Match the variants, carry the "
        "cause, or log it. If every error really is the same here, bind it as `Err(_reason)`",
        skips_test_modules=True,
    ),
    Rule(
        "echoed-usage-error",
        shipped_rust,
        re.compile(
            r"\btry_parse(?:_from)?\((?:(?!\n\}|\bfn ).){0,700}?"
            r"(?P<at>\b(?:e|err|error)\.to_string\(\)|(?<!stdout, \")\{(?:e|err|error)\})",
            re.DOTALL,
        ),
        "Clap quotes the refused argument, which can be a secret. Describe the error by its kind and the "
        "name of the argument. Only help and version text may be printed whole, to stdout",
        skips_test_modules=True,
    ),
    Rule(
        "printable-secret",
        shipped_rust,
        re.compile(
            # A struct that derives Debug, up to a field that is named for a secret and holds plain text or bytes.
            r"#\[derive\([^)]*\bDebug\b[^)]*\)\]\n(?: *(?:#\[|//)[^\n]*\n)*"
            r" *(?:pub(?:\([^)]*\))? )?struct \w+[^{;()]*\{\n(?:(?! *\}\n)[^\n]*\n)*? *"
            r"(?P<at>(?:pub(?:\([^)]*\))? )?\w*(?:token|secret|password|passphrase|credential|private_key|bearer"
            r"|api_key|client_assertion|proof_jwt): (?:Option<|Vec<|&(?:'\w+ )?)*(?:String|str|u8|\[u8)\b)"
        ),
        "the derived `Debug` prints this field into logs and panics. Give it a type that redacts itself, or "
        "write `Debug` by hand. If the value is public, say so",
        skips_test_modules=True,
    ),
    Rule(
        "empty-parent-directory",
        shipped_rust,
        re.compile(r"\.parent\(\)\s*\.unwrap_or(?:_else)?\((?:\|\| )?(?:std::path::)?Path::new\(\"\.\"\)\)"),
        "the parent of a bare file name is the empty path, not None, so `.` is never used. Add "
        "`.filter(|parent| !parent.as_os_str().is_empty())` before the fallback",
        skips_test_modules=True,
    ),
    Rule(
        "discarded-await",
        shipped_rust,
        re.compile(r"^ *let _ =(?:[^;\"]|\"[^\"]*\")*?\.await;", re.MULTILINE),
        "the result of this call is dropped, so its failure is silent. Handle it or log it",
        skips_test_modules=True,
    ),
    Rule(
        "error-text-match",
        shipped_rust,
        re.compile(r"\b(?:e|err|error|cause|source)\.to_string\(\)\s*\.(?:contains|starts_with|ends_with)\("),
        "this decides on the wording of an error, which a dependency can change. Match its type, kind or code",
        skips_test_modules=True,
    ),
    Rule(
        "open-json-body",
        shipped_rust,
        re.compile(r"\bJson\(\w+\): (?:axum::)?Json<"),
        "axum's `Json` accepts a body with duplicate members. Read a request body with the strict JSON "
        "extractor of the product, or `registry_platform_canonical_json::parse_json_strict`",
        skips_test_modules=True,
    ),
    Rule(
        "closed-client-response",
        client_rust,
        re.compile(r"^ *#\[serde\([^\]]*\bdeny_unknown_fields\b", re.MULTILINE),
        "a client must ignore members a newer server adds to a response (crates/CLIENTS.md). Drop "
        "`deny_unknown_fields`, or say why the type is a request or a stored file",
        skips_test_modules=True,
    ),
    Rule(
        "released-port",
        rust,
        re.compile(
            # A function that returns the port, or one statement that binds and keeps only the address.
            r"fn \w*ports?\w*(?:<[^>]*>)?\([^)]*\) -> (?:Result<)?(?:u16|SocketAddr|Vec<u16>|\[u16|\(SocketAddr, SocketAddr\))"
            r"[^{]*\{(?:(?!\n\}|\n    \}).)*?bind\("
            r"|\bTcpListener::bind\([^;{}]*?\.local_addr\(\)",
            re.DOTALL,
        ),
        "the listener closes at once, and another process can take the port before the caller binds it. "
        "Keep the listener, or let the process bind port 0 and report it",
        # A test that needs a refused connection does want the port closed.
        unless=re.compile(r"closed|refus"),
    ),
    Rule(
        "shared-temp-path",
        rust,
        re.compile(r"\btemp_dir\(\)|\"/(?:private/)?tmp(?:/|\")"),
        "parallel tests and other users share this directory. Use `tempfile::tempdir()`",
        unless=re.compile(r"\btempdir_in\("),
    ),
    Rule(
        "short-test-deadline",
        lambda path: rust(path) and (is_test_file(path) or path.startswith("crates/")),
        re.compile(
            r"\btimeout\(\s*(?:std::time::|tokio::time::)?Duration::from_(?:secs\((?:[1-9]|[12]\d)\)|millis\([\d_]+\)),"
            r"[^;]*?\)\s*\.await\s*\.(?:expect|unwrap)\("
        ),
        "a loaded runner misses a deadline this short. A passing test never waits for it, so allow "
        "at least 30 seconds",
    ),
    Rule(
        "short-poll-deadline",
        lambda path: rust(path) and is_test_file(path),
        re.compile(
            r"\bInstant::now\(\)\s*\+\s*(?:std::time::|tokio::time::)?"
            r"Duration::from_(?:secs\((?:[1-9]|[12]\d)\)|millis\([\d_]+\));\n\s*(?:let (?:mut )?\w+ = )?(?:loop|while)\b"
        ),
        "this loop gives up before a loaded runner gets there. A passing test never waits for the "
        "deadline, so allow at least 30 seconds",
    ),
    Rule(
        "fixed-target-directory",
        script,
        re.compile(r"(?<![\w}])(?<!CI_)target/(?:debug|release)/"),
        "`CARGO_TARGET_DIR` can move this directory. Read `target_directory` from `cargo metadata`, or in "
        "a Rust test use `env!(\"CARGO_BIN_EXE_<name>\")`",
    ),
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: Rule


def test_module_lines(lines: list[str]) -> set[int]:
    """Number the lines inside the `#[cfg(test)]` modules, as rustfmt lays them out."""
    inside: set[int] = set()
    index = 0
    while index < len(lines):
        attribute = TEST_MODULE.match(lines[index])
        index += 1
        if attribute is None:
            continue
        while index < len(lines) and lines[index].startswith(f"{attribute[1]}#["):
            index += 1
        if index < len(lines) and re.search(r"\bmod \w+ \{$", lines[index]):
            while index < len(lines) and lines[index] != f"{attribute[1]}}}":
                inside.add(index + 1)
                index += 1
    return inside


def findings(path: str, text: str) -> Iterator[Finding]:
    """Find every match of every rule in one file."""
    rules = [rule for rule in RULES if path not in SELF and rule.applies(path)]
    if not rules:
        return
    lines = text.splitlines()
    exempt = test_module_lines(lines) if rust(path) else set()
    for rule in rules:
        for match in rule.pattern.finditer(text):
            start = match.start() + len(match[0]) - len(match[0].lstrip())
            if "at" in rule.pattern.groupindex:
                start = match.start("at")
            line = text.count("\n", 0, start) + 1
            comment = lines[line - 1].lstrip().startswith(("//", "#!", "# ", "* "))
            if comment or (rule.skips_test_modules and line in exempt):
                continue
            around = lines[max(0, line - 2) : line]
            if rule.unless and rule.unless.search("\n".join(around)):
                continue
            if any(rule.name in ALLOW.findall(near) for near in around):
                continue
            yield Finding(path, line, rule)


def added_lines(diff: str) -> dict[str, set[int]]:
    """Read the added lines of a `git diff -U0`, without those that only moved."""
    added: dict[str, list[tuple[int, str]]] = {}
    removed: Counter[str] = Counter()
    path, number, in_hunk = "", 0, False
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            path, in_hunk = "", False
        elif not in_hunk and line.startswith("+++ b/"):
            path = line[6:].rstrip("\t")
        elif hunk := HUNK.match(line):
            number, in_hunk = int(hunk[1]), True
        elif in_hunk and line.startswith("-"):
            removed[line[1:].strip()] += 1
        elif in_hunk and line.startswith("+"):
            added.setdefault(path, []).append((number, line[1:].strip()))
            number += 1
    result: dict[str, set[int]] = {}
    for name, lines in added.items():
        for number, text in lines:
            if removed[text] > 0:
                removed[text] -= 1
            else:
                result.setdefault(name, set()).add(number)
    return result


def git(*arguments: str) -> str:
    return subprocess.run(
        ("git", "-c", "core.quotePath=false", *arguments), cwd=ROOT, check=True, capture_output=True,
        text=True, errors="replace",
    ).stdout


def changed(base: str) -> dict[str, set[int]]:
    """Read the lines added since `base`, with uncommitted work included."""
    commit = git("merge-base", base, "HEAD").strip()
    options = ("--unified=0", "--no-color", "--no-ext-diff", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/")
    added = added_lines(git("diff", *options, commit))
    for path in git("ls-files", "--others", "--exclude-standard").splitlines():
        added[path] = set(range(1, 1 + len((ROOT / path).read_bytes().splitlines())))
    return added


def check(paths: Iterable[str], added: dict[str, set[int]] | None) -> list[Finding]:
    found = []
    for path in paths:
        file = ROOT / path
        if not any(rule.applies(path) for rule in RULES) or not file.is_file() or file.is_symlink():
            continue
        for finding in findings(path, file.read_text(encoding="utf-8", errors="replace")):
            if added is None or finding.line in added[path]:
                found.append(finding)
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--base", default="", help="commit to compare with; origin/main when empty")
    parser.add_argument("--all", action="store_true", help="count every match in the tree, and pass")
    arguments = parser.parse_args()
    if arguments.all:
        counts = Counter(f.rule.name for f in check(git("ls-files").splitlines(), None))
        for rule in RULES:
            print(f"{counts[rule.name]:6} {rule.name}")
        return 0
    try:
        added = changed(arguments.base or "origin/main")
    except subprocess.CalledProcessError as error:
        print(f"cannot compare with {arguments.base or 'origin/main'}: {error.stderr.strip()}", file=sys.stderr)
        return 2
    found = check(sorted(added), added)
    if not found:
        print(f"{sum(map(len, added.values()))} added lines in {len(added)} files repeat no known bug shape")
        return 0
    print("These added lines repeat a shape that caused past bugs:", file=sys.stderr)
    for finding in found:
        print(f"- {finding.path}:{finding.line} [{finding.rule.name}] {finding.rule.advice}", file=sys.stderr)
    print("\nTo keep a line, write beside it: new-code: allow(<rule>): <reason>", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
