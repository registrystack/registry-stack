#!/usr/bin/env python3
"""Refuse integer types in what a Node.js binding takes from JavaScript.

A JavaScript number is a 64-bit float. N-API converts it to a Rust integer
without an error: `u32` reads 2 ** 32 + 1 as 1 and -1 as 4294967295, and `i64`
reads 1.5 as 1 and NaN as 0. An `f64` arrives unchanged, so a binding takes
`f64` and converts it with a check that refuses the rest.

This reads the parameters and the fields of every item with a `#[napi]`
attribute, in every crate that depends on napi-derive. A return type is not
read, because a number that leaves for JavaScript does not pass this conversion.

Limit: a value that code reads from a JavaScript object by name, for example
with `object.get::<u32>("limit")`, is not in a signature and is not seen. Take a
`#[napi(object)]` struct or a `serde_json::Value`, which refuse it.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterator
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
INTEGERS = r"(?:NonZero)?[iuIU](?:8|16|32|64|128|size)|f32"
# Comments, strings and characters, so that a bracket or a word in one is not code.
NOT_CODE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\bb?r(#*)\".*?\"\1|\"(?:\\.|[^\"\\])*\"|'(?:\\.[^']*|[^'\\])'",
    re.DOTALL,
)
ALIAS = re.compile(r"\btype\s+(\w+)\s*=([^;]*);")
# What may stand between the attribute and the name of the item.
ITEM = re.compile(r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:async|const|unsafe)\s+)*(fn|struct|enum)\s+(?:r#)?(\w+)")
CLOSING = {"(": ")", "[": "]", "{": "}"}
# A class exports its public fields only, and these are not writable.
NOT_WRITABLE = re.compile(r"\bnapi\s*\([^)]*\b(?:skip|readonly|writable\s*=\s*false)\b")


def blank(match: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", match[0])


def close(code: str, start: int) -> int:
    """Return the position after the bracket that closes the one at `start`."""
    waiting = []
    for position in range(start, len(code)):
        character = code[position]
        if character in CLOSING:
            waiting.append(CLOSING[character])
        elif waiting and character == waiting[-1]:
            waiting.pop()
            if not waiting:
                return position + 1
    return len(code)


def parts(code: str, start: int, end: int) -> Iterator[tuple[int, int]]:
    """Yield the span of each comma-separated part of the brackets at `start`."""
    depth = 0
    first = start + 1
    for position in range(first, end - 1):
        character = code[position]
        if character in "([{<":
            depth += 1
        elif character in ")]}" or (character == ">" and code[position - 1] not in "-="):
            depth -= 1
        elif character == "," and depth == 0:
            yield first, position
            first = position + 1
    yield first, end - 1


def inputs(code: str) -> Iterator[tuple[str, str, int, int]]:
    """Yield the kind and the name of each exported item, with the span of each of its inputs."""
    for start in re.finditer(r"#\s*\[", code):
        end = close(code, start.end() - 1)
        attribute = code[start.start() : end]
        if not re.search(r"\bnapi\b(?!\s*::)", attribute) or re.search(r"\bobject_from_js\s*=\s*false\b", attribute):
            continue
        while other := re.compile(r"\s*#\s*(?=\[)").match(code, end):
            end = close(code, other.end())
        item = ITEM.match(code, end)
        if item is None:
            continue
        kind, name = item.groups()
        opening = item.end()
        # The bounds of a generic function hold brackets too, so skip them.
        depth = 0
        while opening < len(code) and (depth or code[opening] not in "({;"):
            depth += {"<": 1, ">": -1 if code[opening - 1] not in "-=" else 0}.get(code[opening], 0)
            opening += 1
        if opening == len(code) or code[opening] == ";":
            continue
        for first, last in parts(code, opening, close(code, opening)):
            part = code[first:last]
            if kind == "struct" and NOT_WRITABLE.search(part):
                continue
            if kind == "struct" and not re.search(r"\bobject\b", attribute) and not re.search(r"\bpub\b", part):
                continue
            yield kind, name, first, last


def problems_in(name: str, text: str, integers: str) -> list[str]:
    code = NOT_CODE.sub(blank, text)
    found = []
    for kind, item, start, end in inputs(code):
        # `&[u8]` is a view of the bytes of a `Uint8Array`, not of JavaScript numbers.
        taken = re.sub(r"&\s*(?:mut\s+)?\[\s*u8\s*\]", blank, code[start:end])
        for used in re.finditer(rf"\b(?:{integers})\b", taken):
            line = code.count("\n", 0, start + used.start()) + 1
            found.append(
                f"{name}:{line}: {kind} `{item}` takes `{used[0]}` from JavaScript, and N-API wraps or truncates a "
                "number that does not fit. Take `f64`, and refuse a value that is not a whole number in range before "
                "you convert it. For an object that only leaves for JavaScript, use "
                "`#[napi(object, object_from_js = false)]`"
            )
    return found


def integer_names(texts: list[str]) -> str:
    """Return a pattern for the integer types and for the aliases of them."""
    aliases = dict(match.groups() for text in texts for match in ALIAS.finditer(NOT_CODE.sub(blank, text)))
    pattern = INTEGERS
    while more := [name for name, target in aliases.items() if re.search(rf"\b(?:{pattern})\b", target)]:
        pattern = "|".join([pattern, *more])
        for name in more:
            del aliases[name]
    return pattern


def problems(root: Path) -> tuple[int, list[str]]:
    """Read each crate that depends on napi-derive. Return their number and the problems."""
    crates = [
        manifest.parent
        for manifest in sorted(root.glob("crates/*/Cargo.toml"))
        if re.search(r"^napi-derive\b", manifest.read_text(encoding="utf-8"), re.MULTILINE)
    ]
    found = []
    for crate in crates:
        sources = {path: path.read_text(encoding="utf-8") for path in sorted(crate.glob("src/**/*.rs"))}
        integers = integer_names(list(sources.values()))
        for path, text in sources.items():
            found.extend(problems_in(path.relative_to(root).as_posix(), text, integers))
    return len(crates), found


def main() -> int:
    crates, found = problems(ROOT)
    for problem in found:
        print(f"- {problem}", file=sys.stderr)
    if found:
        return 1
    print(f"{crates} Node.js bindings take every JavaScript number as f64")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
