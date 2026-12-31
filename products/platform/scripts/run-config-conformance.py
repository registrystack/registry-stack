#!/usr/bin/env python3
"""Run the configuration conformance corpus against the products' check commands.

The corpus under products/platform/conformance/yaml holds one case per reader
rule of products/platform/CONFIG-CONVENTIONS.md. A case is a small mutation of
a format's registered minimal valid example (the `example` of its entry in
products/platform/config-formats.yaml), so one case applies to every format
without a per-format copy. For every registered format with a `check` command
and an example, the runner first checks the unmutated example (the `baseline`
case: exit 0, no diagnostics other than allowed posture listings), then applies each case that applies to the
format, runs the check command with `--format json` against a temporary copy
of the example's project, and asserts the exit status, every diagnostic's
code, path, line, and column, the diagnostic shape, and that the planted
marker value appears nowhere in the output. A check row with `--posture development`
allows warning diagnostics whose codes start with `<product>.posture.` or
`platform.posture.`. Those listings still undergo the diagnostic shape check.

A case file (`cases/<id>.yaml`) has these members:

  id          the file name without `.yaml`
  rules       the convention rule IDs the case proves
  summary     one sentence
  appliesTo   optional: `audiences` (list), `envelope: true` (formats whose
              target has a kind), `formats` (list of format ids)
  mutation    optional, one operation:
                append: text              added after the example
                prepend: text             added before it
                replace: text             the whole file
                member: {role, value}     the scalar at the format's
                                          registered `conformance` pointer for
                                          `role` (requiredText, optionalText,
                                          integer, boolean) becomes `value`;
                                          a `role` of any operation may be a
                                          list in preference order, and the
                                          first role the format registers is
                                          the one used. `append: text` may
                                          stand beside it, for a second
                                          mistake in the same document; its
                                          anchor is `appended`
                envelope: {apiVersion, kind}
                                          each member's value replaced, or
                                          `remove`; an absent member is added
                removedKeys: {value}      every removed key the harness
                                          declares for the format, inserted
                                          into its parent mapping
                retiredApiVersion: {}     one run per retired apiVersion the
                                          harness declares
                spelling: {role}          the member's key in the other
                                          spelling (camelCase or snake_case),
                                          beside it, with the same value
                duplicateItem: {role}     the first item of the list at the
                                          `idList` or `set` pointer, copied
                                          after its last item
                duplicateSetItems: {}    one run per non-empty list of the
                                          example its schema declares a set
                                          (uniqueItems), the list's first
                                          item copied after its last
                separatorCollision: {role, documentIdRole: optional role for separate files}
                                          a local-ID definition with a `-`
                                          or `_`, copied after the list with
                                          the other separator spelling
                pathOutside: {role, via}  the file or directory the `relativePath` pointer
                                          names, moved outside the work
                                          directory's project and reached
                                          through `../` segments
                                          (`via: parent`) or through a
                                          symbolic link left in its place
                                          (`via: link`)
                boundaries: {}            one run per integer member of the
                                          example whose schema (the registry's
                                          `schema.path`) bounds it on both
                                          sides: its maximum plus one, then
                                          its minimum minus one
                unknownKey: {key, value}  `key: value` added as the last
                                          member of a mapping below the
                                          example's root that its schema (the
                                          registry's `schema.path`) closes.
                                          A mapping whose schema picks a union
                                          branch by member set alone is no
                                          cell: any extra key leaves no branch
                                          to match, and the reader refuses
                                          the value, never the key. The case
                                          is one cell per
                                          such
                                          mapping, named `<case>#<pointer of
                                          the mapping>`; the root is left to
                                          a case that appends to the file
                limits: {kind}            the values one kind of schema limit
                                          rules on (textLength, textPattern,
                                          enumeration, itemCount or
                                          entryCount), derived from the example
                                          and its schema. The check must refuse
                                          each value the schema refuses, and
                                          the shared reader must accept each
                                          value the schema accepts. One cell
                                          per format; such a case takes
                                          `expect: {exit: 1, report: false}`
                                          and nothing else. A product rule that
                                          refuses a value the schema accepts is
                                          no failure, and neither is a value
                                          that makes the check stop at a missing
                                          file: `--unstated` prints both
  run         optional, `init`: run the harness's `init` command for the
              format instead of its check, and assert that the file it writes
              starts with a `# yaml-language-server: $schema=` modeline naming
              the format's schema `$id` (or a local copy of that schema); such
              a case takes `expect: {exit: 0, report: false}` and nothing else
  encoding    optional: byteOrderMark, lineEndings (crlf), appendBytes (hex),
              size (pad with comment lines to this many bytes)
  args        optional extra arguments for the check command
  expect      exit; report (default true: stdout is one JSON report); and
              diagnostics, each with code (`any` matches every code; for a
              rule that fixes the place but not the code), path, optional
              severity (default error), at ({line, column} relative to an
              anchor of the mutation, or `file`), optional from (the anchor:
              start, value, key, root, apiVersion, kind, item, itemId, first,
              firstId, appended), optional suggestedAction, message, related, and
              formats (only the named format ids expect this diagnostic)
              ({path, at, from} each). `at: file` means the target file with
              no line; `at: project` means the staged project directory.
  human       optional: also run without `--format json` and find each
              diagnostic in the human output

Text in a case expands `{marker}` (the planted value that must never be
printed), `{repeat:N:text}`, and the values of the mutated site: `{pointer}`,
`{key}`, `{numberOfUnit}`, for list copies the copy's `{index}` and the
original's `{firstIndex}`, and for
`unknownKey` the `{mapping}` the key went into.

A role pointer that does not resolve in the example is a harness error that
names the registry entry to update, so a moved example member fails loudly
instead of making a case silently inapplicable.

`formats.yaml` beside the cases says how to stage a format whose check needs
more than a copy of the example's directory: `project` (the directory to
copy, default the example's directory), `copies` ({name: {from, set}}, each
available as `{name}` to the check command), `set` ({pointer: template} on
the example), `write` ({path: text} in the project copy), `values`
({name: template}), `prepare` (commands run in order in the work directory
before the check, each program taken from the binary directory, such as one
that generates disposable key material), `afterWrite` (commands run in
order in the work directory after each mutation write and before the check,
each program taken from the binary directory, such as a lock that re-pins
the project from the artifact a mutation just rewrote), `digests` (a
SHA256SUMS file in the project copy to refresh), `digestChain` (ordered
`file` and `pointer` pairs in the project copy, each pinning the preceding
file's exact bytes, starting with the mutated example), `removedKeys`,
`retiredApiVersions`, `postureWarningArtifacts` (a map from development
warning code to the kind of an auxiliary document the check reads), and `init`
({command, file}: the command that starts a project in `{directory}`, and the
file of this format it writes there, relative to that directory). A format
with an `init` command gets its `run: init` cells even when its check is not
reached.

`expected-failures.yaml` lists the cells that fail because a product has not
yet converged on the conventions, each with a digest of its sorted problem
list, the formats with a check command that are not reached, and the cases
that apply to no format. A cell of an `unknownKey` case is listed under its own
name, so one mapping a reader leaves open does not cover the others. A failing
cell outside it fails the run, and so does
a listed cell whose problems no longer match the digest, or whose problems
include a marker leak, a signal, an exit status above 3, a timeout, or a
failure of the harness itself (a program that is not in the binary directory,
a `prepare` command that failed, a report that is not the JSON the runner
reads): those are never expected failures. When a format's baseline fails, its other check
cells are `blocked` (not run), so the baseline entry is the format's one
entry. With `--strict`, an entry that no longer holds (a cell that now
passes or no longer applies, a format now reached, a case that now applies)
fails the run too, as does an unlisted unreached format or inapplicable case.
`--write-expected-failures` rewrites the file from the current results; it
is the only writer, and it records no cell that leaks, crashes, times out, or
that the harness could not run; it exits 1 when it leaves one out.

`--only-format` checks format-specific harness and expected-failure references
for the selected formats. It still validates the shared case corpus and
inapplicable-case references. An unfiltered run validates every format
reference in the registry and corpus metadata.

Run through products/platform/scripts/run-config-conformance.sh, which
provides PyYAML and jsonschema.
"""

from __future__ import annotations

import argparse
import dataclasses
import functools
import hashlib
import importlib.util
import json
import math
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

import yaml

ROOT = Path(__file__).resolve().parents[3]
REGISTRY = "products/platform/config-formats.yaml"
CORPUS = "products/platform/conformance/yaml"

MARKER = "CONFORMANCE-MARKER-Q7ZK2W"
OPERATOR_WARNING_CANARY = "BREG-OPERATOR-MARKER-3H9V1Q"
# The check command runs with VARIABLE set to the marker and UNSET_VARIABLE
# removed, so a substitution case can name either.
VARIABLE = "REGISTRY_CONFORMANCE_VALUE"
UNSET_VARIABLE = "REGISTRY_CONFORMANCE_UNSET"
BASELINE = "baseline"
INTEGER_BOUNDARY_SWEEP = "integer-boundary-sweep"
JSON_CASES = frozenset((BASELINE, INTEGER_BOUNDARY_SWEEP))
BREG_WARNING_CONTROL = "BReg warning control: "
TIMEOUT_SECONDS = 120

CODE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*(\.[a-z0-9]+(-[a-z0-9]+)*)+$")
RULE = re.compile(r"^CFG-[A-Z]+-[0-9]+$")
PLACEHOLDER = re.compile(r"\{(marker|repeat:(\d+):([^}]*)|[A-Za-z][A-Za-z0-9]*)\}")
LEFTOVER = re.compile(r"\{[A-Za-z][A-Za-z0-9]*\}")

OPERATIONS = (
    "append",
    "prepend",
    "replace",
    "member",
    "envelope",
    "removedKeys",
    "retiredApiVersion",
    "spelling",
    "duplicateItem",
    "duplicateSetItems",
    "separatorCollision",
    "pathOutside",
    "boundaries",
    "unknownKey",
    "limits",
)
# The operation whose case is one cell per mapping it plants a key in.
SWEEP = "unknownKey"
DEFAULT_FROM = {
    None: "start",
    "append": "start",
    "prepend": "start",
    "replace": "start",
    "member": "value",
    "removedKeys": "key",
    "spelling": "key",
    "retiredApiVersion": "apiVersion",
    "duplicateItem": "item",
    "duplicateSetItems": "item",
    "separatorCollision": "itemId",
    "pathOutside": "value",
    "boundaries": "value",
    "unknownKey": "key",
    "limits": "start",
}
ENVELOPE = ("apiVersion", "kind")
STATUSES = ("pass", "expected failure", "fail", "stale", "blocked", "not applicable")
# An expected diagnostic whose code is ANY_CODE matches a diagnostic of any
# code at its path and position.
ANY_CODE = "any"
OUTSIDE = "conformance-outside"
MODELINE = "# yaml-language-server: $schema="
LEAK = "the output repeats the planted marker value (CFG-SEC-3)"
UNMASKABLE = re.compile(
    r"(?:^|: )(?:killed by signal \d+|the command did not finish within \d+ seconds|exit status (\d+), expected \d+)"
)
# The problems of a run the harness could not carry out, as opposed to what a
# reader did with a file: a program that was not built, a `prepare` command
# that failed, a report that is not the JSON the runner reads.
NOT_BUILT = "is not in the binary directory"
PREPARING = "preparing with `"
AFTERWRITE = "after write, `"
NO_REPORT = "the command printed no JSON report"
NOT_ONE_DOCUMENT = "the output is not one JSON document"
NOT_AN_OBJECT = "the report is not a JSON object"
NO_DIAGNOSTICS = "the report has no `diagnostics` list"
HARNESS = re.compile(
    rf"\S+ {re.escape(NOT_BUILT)}|{re.escape(PREPARING)}.*|{re.escape(AFTERWRITE)}.*"
    rf"|{'|'.join(re.escape(text) for text in (NO_REPORT, NOT_ONE_DOCUMENT, NOT_AN_OBJECT, NO_DIAGNOSTICS))}",
    re.DOTALL,
)
NEVER_EXPECTED = "a leak, a crash, a timeout, or a failure of the harness is never an expected failure"


class NotApplicable(Exception):
    """The case does not apply to the format; the message says why."""


class HarnessError(Exception):
    """The corpus, harness, or registry is wrong, not the product."""


# --------------------------------------------------------------------------
# Text helpers


def expand(text: str, values: dict[str, str]) -> str:
    """Expand `{marker}`, `{repeat:N:text}`, and named values; leave the rest."""

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name == "marker":
            return MARKER
        if match.group(2) is not None:
            return match.group(3) * int(match.group(2))
        if name in values:
            return str(values[name])
        return match.group(0)

    return PLACEHOLDER.sub(replace, text)


# The unit words of registry-platform-yaml's messages, in its order.
UNITS = (
    ("WorkingDays", "working days"),
    ("CalendarDays", "calendar days"),
    ("Milliseconds", "milliseconds"),
    ("Seconds", "seconds"),
    ("Minutes", "minutes"),
    ("Hours", "hours"),
    ("Days", "days"),
    ("Months", "months"),
    ("Years", "years"),
    ("Bytes", "bytes"),
    ("Degrees", "degrees"),
)


def unit_word(key: str | None) -> str | None:
    """The unit a member's key implies, as the reader's messages name it."""
    if not key:
        return None
    for suffix, word in UNITS:
        alone = suffix[0].lower() + suffix[1:]
        if key.endswith(suffix) or key == alone:
            return word
    return None


def number_of_unit(key: str | None) -> str:
    unit = unit_word(key)
    return f"number of {unit}" if unit else "number"


def spelling_variant(key: str) -> str | None:
    """The other spelling of a key of two or more words, or None."""
    if "_" in key:
        head, *rest = key.split("_")
        return head + "".join(part[:1].upper() + part[1:] for part in rest)
    snake = re.sub(r"(?<!^)(?=[A-Z])", "_", key).lower()
    return snake if "_" in snake else None


def position(text: str, index: int) -> tuple[int, int]:
    """1-based line and column (in characters) of a character index."""
    line = text.count("\n", 0, index) + 1
    column = index - (text.rfind("\n", 0, index) + 1) + 1
    return line, column


def mark(node_mark: yaml.Mark) -> tuple[int, int]:
    return node_mark.line + 1, node_mark.column + 1


# --------------------------------------------------------------------------
# Data


@dataclass
class Site:
    """Where a mutation happened: named positions and expansion values."""

    anchors: dict[str, tuple[int, int]]
    values: dict[str, str] = field(default_factory=dict)
    sibling_files: dict[str, str] = field(default_factory=dict)


@dataclass
class Variant:
    text: str
    sites: list[Site]
    # Called once the project is staged, with the text and the staging; it
    # returns the text to write and may change the staged files.
    finish: Callable[[str, "Staged"], str] | None = None


@dataclass(frozen=True)
class Format:
    id: str
    syntax: str
    audience: str
    check: str | None
    example: str | None
    kind: str | None
    roles: dict[str, str | None]
    harness: dict[str, Any]
    schema: str | None = None
    schema_id: str | None = None
    passive_report: bool = False

    @property
    def bounded_json(self) -> bool:
        # These readers check standalone JSON with schema-bounded integers.
        # Run only mutations that preserve JSON syntax. Flow checks a target
        # against a project and returns its usual active command report.
        return self.passive_report or (self.syntax == "json" and self.id == "flow/target")

    def with_harness(self, harness: dict[str, Any]) -> "Format":
        return dataclasses.replace(self, harness=dict(harness))


CASE_KEYS = {"id", "rules", "summary", "appliesTo", "mutation", "encoding", "args", "expect", "human", "run"}
RUN_MODES = ("init",)
APPLIES_KEYS = {"audiences", "envelope", "formats"}
ENCODING_KEYS = {"byteOrderMark", "lineEndings", "appendBytes", "size"}
MEMBER_AND_APPEND = {"member", "append"}
EXPECT_KEYS = {"exit", "report", "diagnostics"}
DIAGNOSTIC_KEYS = {
    "severity", "code", "path", "at", "from", "suggestedAction", "message", "related", "formats"
}
RELATED_KEYS = {"path", "at", "from"}


@dataclass
class Case:
    id: str
    rules: list[str]
    summary: str
    applies_to: dict[str, Any]
    mutation: dict[str, Any] | None
    encoding: dict[str, Any]
    args: list[str]
    expect: dict[str, Any]
    human: bool
    run: str | None = None
    # The corpus case a sweep cell belongs to; None for a corpus case itself.
    of: str | None = None

    @property
    def operation(self) -> str | None:
        if self.mutation and set(self.mutation) == MEMBER_AND_APPEND:
            return "member"
        return next(iter(self.mutation)) if self.mutation else None

    @property
    def corpus_id(self) -> str:
        return self.of or self.id

    @classmethod
    def from_document(cls, doc: Any, stem: str) -> "Case":
        def fail(problem: str) -> HarnessError:
            return HarnessError(f"case {stem}: {problem}")

        if not isinstance(doc, dict):
            raise fail("the file is not a mapping")
        unknown = sorted(set(doc) - CASE_KEYS)
        if unknown:
            raise fail(f"unknown member `{unknown[0]}`")
        if doc.get("id") != stem:
            raise fail("`id` is not the file name")
        rules = doc.get("rules")
        if not isinstance(rules, list) or not rules or not all(isinstance(r, str) and RULE.match(r) for r in rules):
            raise fail("`rules` is not a non-empty list of rule IDs")
        summary = doc.get("summary")
        if not isinstance(summary, str) or not summary.strip():
            raise fail("`summary` is missing")
        applies = doc.get("appliesTo") or {}
        if not isinstance(applies, dict) or set(applies) - APPLIES_KEYS:
            raise fail("`appliesTo` has an unknown member")
        mutation = doc.get("mutation")
        if mutation is not None:
            if (
                not isinstance(mutation, dict)
                or (len(mutation) != 1 and set(mutation) != MEMBER_AND_APPEND)
                or next(iter(mutation)) not in OPERATIONS
            ):
                raise fail(f"`mutation` is not one of {', '.join(OPERATIONS)}, or `member` with `append`")
        encoding = doc.get("encoding") or {}
        if not isinstance(encoding, dict) or set(encoding) - ENCODING_KEYS:
            raise fail("`encoding` has an unknown member")
        args = doc.get("args") or []
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise fail("`args` is not a list of text")
        expect = doc.get("expect")
        if not isinstance(expect, dict) or set(expect) - EXPECT_KEYS:
            raise fail("`expect` is missing or has an unknown member")
        if not isinstance(expect.get("exit"), int) or expect["exit"] not in (0, 1, 2, 3):
            raise fail("`expect.exit` is not 0, 1, 2, or 3")
        if expect.get("report", True):
            diagnostics = expect.get("diagnostics")
            if not isinstance(diagnostics, list):
                raise fail("`expect.diagnostics` is not a list")
            for item in diagnostics:
                check_expected_diagnostic(item, fail)
        human = doc.get("human", False)
        if not isinstance(human, bool):
            raise fail("`human` is not true or false")
        if mutation is not None and LIMITS in mutation:
            if expect != {"exit": 1, "report": False}:
                raise fail("a `limits` case expects `{exit: 1, report: false}`")
            extra = sorted({"encoding", "args", "human"} & set(doc))
            if extra:
                raise fail(f"a `limits` case takes no `{extra[0]}`")
        run = doc.get("run")
        if run is not None:
            if run not in RUN_MODES:
                raise fail(f"`run` is not one of {', '.join(RUN_MODES)}")
            if expect != {"exit": 0, "report": False}:
                raise fail("a `run: init` case expects `{exit: 0, report: false}`")
            extra = sorted({"mutation", "encoding", "args", "human"} & set(doc))
            if extra:
                raise fail(f"a `run: init` case takes no `{extra[0]}`")
        return cls(
            id=stem,
            rules=list(rules),
            summary=summary,
            applies_to=dict(applies),
            mutation=mutation,
            encoding=dict(encoding),
            args=list(args),
            expect=dict(expect),
            human=human,
            run=run,
        )


def check_expected_diagnostic(item: Any, fail) -> None:
    if not isinstance(item, dict) or set(item) - DIAGNOSTIC_KEYS:
        raise fail("an expected diagnostic has an unknown member")
    if not isinstance(item.get("code"), str) or not isinstance(item.get("path"), str):
        raise fail("an expected diagnostic needs `code` and `path`")
    formats = item.get("formats")
    if formats is not None and (
        not isinstance(formats, list)
        or not formats
        or not all(isinstance(format_id, str) and format_id for format_id in formats)
        or len(formats) != len(set(formats))
    ):
        raise fail("an expected diagnostic's `formats` is not a non-empty list of unique format ids")
    check_at(item.get("at"), fail, allow_project=True)
    for related in item.get("related") or []:
        if not isinstance(related, dict) or set(related) - RELATED_KEYS or not isinstance(related.get("path"), str):
            raise fail("a related location needs `path` and `at` only")
        check_at(related.get("at"), fail)


def check_at(at: Any, fail, allow_project: bool = False) -> None:
    if at == "file" or (allow_project and at == "project"):
        return
    if not isinstance(at, dict) or set(at) != {"line", "column"}:
        choices = "`file`, `project`, or {line, column}" if allow_project else "`file` or {line, column}"
        raise fail(f"`at` is not {choices}")


# --------------------------------------------------------------------------
# Mutation


def compose(text: str) -> yaml.Node | None:
    try:
        return yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as error:
        raise HarnessError(f"the example text does not parse as YAML: {error}") from error


def segments(pointer: str) -> list[str]:
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise HarnessError(f"`{pointer}` is not a JSON pointer")
    return [part.replace("~1", "/").replace("~0", "~") for part in pointer[1:].split("/")]


def child(node: yaml.Node | None, segment: str) -> tuple[yaml.Node | None, yaml.Node | None]:
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if isinstance(key, yaml.ScalarNode) and key.value == segment:
                return key, value
    if isinstance(node, yaml.SequenceNode) and segment.isdigit() and int(segment) < len(node.value):
        return None, node.value[int(segment)]
    return None, None


def find(root: yaml.Node | None, pointer: str) -> tuple[yaml.Node | None, yaml.Node | None]:
    """The key node (None for a list item) and value node at a pointer."""
    key, node = None, root
    for segment in segments(pointer):
        key, node = child(node, segment)
        if node is None:
            return None, None
    return key, node


def find_inserted(root: yaml.Node | None, pointer: str) -> tuple[yaml.Node, yaml.Node]:
    """The key and value at a pointer the mutation itself just wrote."""
    key, node = find(root, pointer)
    if key is None or node is None:
        raise HarnessError(f"the mutated example has no `{pointer}`")
    return key, node


def last_line(node: yaml.Node) -> int:
    """The 0-based line of the last character a node's source covers."""
    if isinstance(node, yaml.MappingNode) and not node.flow_style and node.value:
        return last_line(node.value[-1][1])
    if isinstance(node, yaml.SequenceNode) and not node.flow_style and node.value:
        return last_line(node.value[-1])
    end = node.end_mark
    if end.column == 0 and end.line > node.start_mark.line:
        return end.line - 1
    return end.line


def line_start(text: str, line: int) -> tuple[str, int]:
    """The index where 0-based `line` starts, completing a missing final newline."""
    lines = text.splitlines(keepends=True)
    if line >= len(lines):
        if text and not text.endswith("\n"):
            text += "\n"
        return text, len(text)
    return text, sum(len(item) for item in lines[:line])


def insert_member(text: str, parent: yaml.Node, key: str, value: str) -> str:
    """Add `key: value` as the last member of a mapping node."""
    if not isinstance(parent, yaml.MappingNode):
        raise HarnessError(f"cannot add `{key}` to a node that is not a mapping")
    if parent.flow_style:
        if parent.value:
            index = parent.value[-1][1].end_mark.index
            return text[:index] + f", {key}: {value}" + text[index:]
        index = parent.start_mark.index + 1
        return text[:index] + f"{key}: {value}" + text[index:]
    indent = parent.value[0][0].start_mark.column if parent.value else 0
    text, index = line_start(text, last_line(parent) + 1)
    return text[:index] + " " * indent + f"{key}: {value}\n" + text[index:]


def replace_span(text: str, node: yaml.Node, source: str) -> tuple[str, int]:
    start, end = node.start_mark.index, node.end_mark.index
    return text[:start] + source + text[end:], start


def role_pointer(fmt: Format, named: Any) -> tuple[str, str]:
    """The first role of a case's `role` (one role, or a list in preference
    order) the format registers a member for, and that member's pointer."""
    roles = [str(role) for role in named] if isinstance(named, list) else [str(named)]
    for role in roles:
        pointer = fmt.roles.get(role)
        if pointer is not None:
            return role, pointer
    raise NotApplicable(f"the format registers no {' or '.join(roles)} member")


def missing_pointer(fmt: Format, role: str, pointer: str) -> HarnessError:
    return HarnessError(
        f"{fmt.id}: the conformance {role} pointer {pointer} does not resolve in the example;"
        f" update the format's conformance block in {REGISTRY}"
    )


def scalar_at(
    root: yaml.Node | None, pointer: str, fmt: Format, role: str | None = None
) -> tuple[yaml.Node | None, yaml.Node]:
    key, node = find(root, pointer)
    if node is None:
        if role is not None:
            raise missing_pointer(fmt, role, pointer)
        raise HarnessError(f"{fmt.id}: the example has no member at {pointer}")
    if not isinstance(node, yaml.ScalarNode):
        raise HarnessError(f"{fmt.id}: the member at {pointer} is not a scalar")
    return key, node


def site_values(pointer: str) -> dict[str, str]:
    last = segments(pointer)[-1] if pointer else ""
    key = None if last.isdigit() else last
    return {"pointer": pointer, "key": key or "", "numberOfUnit": number_of_unit(key)}


def mutate_member(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    role, pointer = role_pointer(fmt, spec.get("role"))
    key, node = scalar_at(compose(text), pointer, fmt, role)
    text, start = replace_span(text, node, expand(str(spec.get("value", "")), {}))
    anchors = {"start": (1, 1), "value": position(text, start)}
    if key is not None:
        anchors["key"] = mark(key.start_mark)
    return [Variant(text, [Site(anchors, site_values(pointer))])]


def edit_envelope(text: str, spec: dict[str, Any]) -> str:
    for member in ENVELOPE:
        if member not in spec:
            continue
        root = compose(text)
        if root is not None and not isinstance(root, yaml.MappingNode):
            raise HarnessError("the example is not a mapping")
        key, node = child(root, member)
        wanted = spec[member]
        if wanted == "remove":
            if key is not None and node is not None:
                lines = text.splitlines(keepends=True)
                del lines[key.start_mark.line : last_line(node) + 1]
                text = "".join(lines)
            continue
        value = expand(str(wanted), {})
        if node is not None:
            text, _ = replace_span(text, node, value)
            continue
        others = [k for k, _ in (root.value if root is not None else []) if k.value not in ENVELOPE]
        if others:
            index = others[0].start_mark.index - others[0].start_mark.column
            indent = " " * others[0].start_mark.column
        else:
            text, index = line_start(text, last_line(root) + 1 if root is not None else len(text.splitlines()))
            indent = ""
        text = text[:index] + f"{indent}{member}: {value}\n" + text[index:]
    return text


def envelope_anchors(text: str) -> dict[str, tuple[int, int]]:
    anchors = {"start": (1, 1), "root": (1, 1)}
    root = compose(text)
    if isinstance(root, yaml.MappingNode):
        if root.value:
            anchors["root"] = mark(root.value[0][0].start_mark)
        for member in ENVELOPE:
            _, node = child(root, member)
            if node is not None:
                anchors[member] = mark(node.start_mark)
    return anchors


def mutate_envelope(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    if not isinstance(spec, dict) or not spec or set(spec) - set(ENVELOPE):
        raise HarnessError("`envelope` takes apiVersion and kind")
    text = edit_envelope(text, spec)
    return [Variant(text, [Site(envelope_anchors(text))])]


def mutate_removed_keys(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    pointers = fmt.harness.get("removedKeys") or []
    if not pointers:
        raise NotApplicable("the format declares no removed key")
    value = expand(str(spec.get("value", "")), {})
    inserted = []
    for pointer in pointers:
        parts = segments(pointer)
        parent_pointer = "".join("/" + part.replace("~", "~0").replace("/", "~1") for part in parts[:-1])
        root = compose(text)
        _, parent = find(root, parent_pointer)
        if not isinstance(parent, yaml.MappingNode) or child(parent, parts[-1])[1] is not None:
            continue
        text = insert_member(text, parent, parts[-1], value)
        inserted.append(pointer)
    if not inserted:
        raise NotApplicable("the example has no mapping that would hold a removed key")
    root = compose(text)
    sites = []
    for pointer in inserted:
        key, node = find_inserted(root, pointer)
        anchors = {"start": (1, 1), "key": mark(key.start_mark), "value": mark(node.start_mark)}
        sites.append(Site(anchors, site_values(pointer)))
    return [Variant(text, sites)]


def mutate_retired(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    versions = fmt.harness.get("retiredApiVersions") or []
    if not versions:
        raise NotApplicable("the format declares no retired apiVersion")
    variants = []
    for version in versions:
        changed = edit_envelope(text, {"apiVersion": version})
        variants.append(Variant(changed, [Site(envelope_anchors(changed))]))
    return variants


def mutate_spelling(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    role, pointer = role_pointer(fmt, spec.get("role"))
    parts = segments(pointer)
    other = spelling_variant(parts[-1]) if parts else None
    if other is None:
        raise NotApplicable(f"the {role} member's key is one word")
    parent_pointer = pointer[: pointer.rfind("/")]
    root = compose(text)
    _, node = scalar_at(root, pointer, fmt, role)
    _, parent = find(root, parent_pointer)
    if not isinstance(parent, yaml.MappingNode):
        raise NotApplicable(f"the {role} member is not in a mapping")
    if child(parent, other)[1] is not None:
        raise NotApplicable(f"the example already writes `{other}`")
    source = text[node.start_mark.index : node.end_mark.index]
    text = insert_member(text, parent, other, source)
    other_pointer = f"{parent_pointer}/{other}"
    key, value = find_inserted(compose(text), other_pointer)
    anchors = {"start": (1, 1), "key": mark(key.start_mark), "value": mark(value.start_mark)}
    return [Variant(text, [Site(anchors, site_values(other_pointer))])]


def mutate_duplicate_item(
    text: str, spec: dict[str, Any], fmt: Format, item_index: int = 0
) -> list[Variant]:
    role, pointer = role_pointer(fmt, spec.get("role"))
    _, node = find(compose(text), pointer)
    if node is None:
        raise missing_pointer(fmt, role, pointer)
    if not isinstance(node, yaml.SequenceNode) or not node.value:
        raise HarnessError(f"{fmt.id}: the {role} member at {pointer} is not a list with an item")
    return [duplicate_item_at(text, pointer, fmt, item_index)]


def duplicate_item_at(text: str, pointer: str, fmt: Format, item_index: int = 0) -> Variant:
    """The text with one item of the list at a pointer copied after the
    list's last item, anchored at the copy and the item it repeats."""
    _, node = find(compose(text), pointer)
    first, count = node.value[item_index], len(node.value)
    if node.flow_style:
        source = text[first.start_mark.index : first.end_mark.index]
        index = node.value[-1].end_mark.index
        text = text[:index] + ", " + source + text[index:]
    else:
        dash = text.rfind("-", 0, first.start_mark.index)
        begin = text.rfind("\n", 0, dash) + 1
        if dash < 0 or text[begin:dash].strip() or text[dash + 1 : first.start_mark.index].strip():
            raise HarnessError(f"{fmt.id}: the first item of {pointer} does not start its own `-` line")
        text, end = line_start(text, last_line(first) + 1)
        copy = text[begin:end]
        text, index = line_start(text, last_line(node) + 1)
        text = text[:index] + copy + text[index:]
    _, node = find(compose(text), pointer)
    assert isinstance(node, yaml.SequenceNode)
    anchors = {"start": (1, 1), "item": mark(node.value[count].start_mark), "first": mark(node.value[item_index].start_mark)}
    for name, item in (("itemId", node.value[count]), ("firstId", node.value[item_index])):
        _, identifier = child(item, "id")
        if identifier is not None:
            anchors[name] = mark(identifier.start_mark)
    return Variant(text, [Site(anchors, dict(site_values(pointer), index=str(count), firstIndex=str(item_index)))])


def mutate_duplicate_set_items(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    """One variant per non-empty list of the example the format's schema
    declares a set (CFG-ID-6), each with its first item copied after the
    list's last item."""
    if not fmt.schema:
        raise NotApplicable("the format registers no schema to read set types from")
    schema = load_schema(fmt.schema)
    variants = []
    for pointer, _node in sequence_nodes(compose(text)):
        if not schema_declares_unique_set(schema, pointer):
            continue
        variants.append(duplicate_item_at(text, pointer, fmt))
    if not variants:
        raise NotApplicable("the example has no non-empty list its schema declares a set")
    return variants


def mutate_separator_collision(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    if spec.get("documentIdRole") and not fmt.roles.get(spec.get("role")):
        role, pointer = role_pointer(fmt, spec["documentIdRole"])
        _, identifier = scalar_at(compose(text), pointer, fmt, role)
        replacement = separator_lookalike(identifier.value)
        if replacement is None:
            raise NotApplicable(f"the {role} member has no local identifier containing a separator")
        changed, _ = replace_span(text, identifier, json.dumps(replacement))
        _, changed_id = scalar_at(compose(changed), pointer, fmt, role)
        example = Path(fmt.example)
        sibling = f"{example.stem}_separator_collision{example.suffix}"
        site = Site(
            anchors={"itemId": mark(changed_id.start_mark), "firstId": mark(identifier.start_mark)},
            values=site_values(pointer),
            sibling_files={"itemId": sibling},
        )

        def copy_fixture(current: str, staged: Staged) -> str:
            with staged.target.with_name(sibling).open("x", encoding="utf-8") as stream:
                stream.write(changed)
            return current

        return [Variant(text, [site], copy_fixture)]
    role, pointer = role_pointer(fmt, spec.get("role"))
    _, node = find(compose(text), pointer)
    if node is None:
        raise missing_pointer(fmt, role, pointer)
    if not isinstance(node, yaml.SequenceNode) or not node.value:
        raise HarnessError(f"{fmt.id}: the {role} member at {pointer} is not a list with an item")
    for index, item in enumerate(node.value):
        _, identifier = child(item, "id")
        if not isinstance(identifier, yaml.ScalarNode):
            continue
        replacement = separator_lookalike(identifier.value)
        if replacement is None:
            continue
        variant = mutate_duplicate_item(text, spec, fmt, index)[0]
        _, copied = find(compose(variant.text), f"{pointer}/{variant.sites[0].values['index']}/id")
        assert isinstance(copied, yaml.ScalarNode)
        changed, _ = replace_span(variant.text, copied, json.dumps(replacement))
        return [Variant(changed, variant.sites)]
    raise NotApplicable(f"the {role} definition list has no local identifier containing a separator")


def separator_lookalike(value: str) -> str | None:
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", value):
        return None
    if "-" in value:
        return value.replace("-", "_")
    if "_" in value:
        return value.replace("_", "-")
    return None


def mutate_path_outside(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    via = spec.get("via")
    if via not in ("parent", "link"):
        raise HarnessError("`pathOutside` takes `via: parent` or `via: link`")
    role, pointer = role_pointer(fmt, spec.get("role"))
    key, node = scalar_at(compose(text), pointer, fmt, role)
    named = node.value
    name = Path(named).name

    def move_outside(staged: Staged) -> None:
        original = staged.target.parent / named
        if not (original.is_file() or original.is_dir()):
            raise HarnessError(f"{fmt.id}: the {role} member names {named}, which the staged project lacks")
        outside = staged.work / OUTSIDE / name
        outside.parent.mkdir(exist_ok=True)
        if original.is_dir():
            original.rename(outside)
        else:
            shutil.copyfile(original, outside)
            original.unlink()
        if via == "link":
            original.symlink_to(os.path.relpath(outside, original.parent), target_is_directory=outside.is_dir())
            return
        # The project is left as if it never held the file: no directory the
        # move emptied, and no digests line naming it.
        if fmt.harness.get("digests"):
            forget_digest(staged, fmt.harness["digests"], original)
        directory = original.parent
        while directory != staged.project and under(directory, staged.project) is not None:
            if any(directory.iterdir()):
                break
            directory.rmdir()
            directory = directory.parent

    start = node.start_mark.index
    if via == "parent":
        text, start = replace_span(text, node, json.dumps(f"../{OUTSIDE}/{name}"))
        length = len(json.dumps(f"../{OUTSIDE}/{name}"))

        def finish(current: str, staged: Staged) -> str:
            move_outside(staged)
            depth = len(staged.target.parent.relative_to(staged.work).parts)
            value = json.dumps("../" * depth + f"{OUTSIDE}/{name}")
            return current[:start] + value + current[start + length :]
    else:

        def finish(current: str, staged: Staged) -> str:
            move_outside(staged)
            return current

    anchors = {"start": (1, 1), "value": position(text, start)}
    if key is not None:
        anchors["key"] = mark(key.start_mark)
    return [Variant(text, [Site(anchors, site_values(pointer))], finish)]


@functools.cache
def lint_module() -> Any:
    """check-config-conventions.py, whose schema helpers read a format's bounds."""
    path = Path(__file__).with_name("check-config-conventions.py")
    spec = importlib.util.spec_from_file_location("check_config_conventions", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(spec.name, module)
    spec.loader.exec_module(module)
    return module


@functools.cache
def load_schema(path: str) -> Any:
    try:
        return lint_module().load_document(Path(path))
    except (OSError, ValueError, yaml.YAMLError) as error:
        raise HarnessError(f"cannot read the schema {path}: {error}") from error


def integer_bound(part: dict, keyword: str) -> int | None:
    value = part.get(keyword)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return {
        "minimum": math.ceil(value),
        "exclusiveMinimum": math.floor(value) + 1,
        "maximum": math.floor(value),
        "exclusiveMaximum": math.ceil(value) - 1,
    }[keyword]


def integer_bounds(schema: Any, pointer: str) -> tuple[int, int] | None:
    """The one (minimum, maximum) pair the schema gives an integer member, or None."""
    lint = lint_module()
    candidates = lint.resolve_member(schema, pointer)
    if not candidates:
        return None
    found = set()
    for node, _ in candidates:
        parts = list(lint.expand(schema, node))
        for group in lint.alternatives(schema, node):
            integers = [branch for branch in group if "integer" in set().union(*(lint.types_of(p) for p in branch))]
            if len(integers) > 1:
                return None
            parts += integers[0] if integers else []
        if "integer" not in set().union(*(lint.types_of(part) for part in parts)):
            return None
        lows = [b for p in parts for k in ("minimum", "exclusiveMinimum") if (b := integer_bound(p, k)) is not None]
        highs = [b for p in parts for k in ("maximum", "exclusiveMaximum") if (b := integer_bound(p, k)) is not None]
        if not lows or not highs:
            return None
        found.add((max(lows), min(highs)))
    return found.pop() if len(found) == 1 else None


def integer_scalars(node: yaml.Node | None, pointer: str = "") -> list[tuple[str, yaml.Node | None, yaml.Node]]:
    """Each plain integer scalar of a composed document, in document order, with its pointer and key."""
    found = []
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if isinstance(key, yaml.ScalarNode):
                inner = f"{pointer}/{key.value.replace('~', '~0').replace('/', '~1')}"
                if isinstance(value, yaml.ScalarNode):
                    if value.tag == "tag:yaml.org,2002:int" and value.style is None:
                        found.append((inner, key, value))
                else:
                    found += integer_scalars(value, inner)
    elif isinstance(node, yaml.SequenceNode):
        for index, value in enumerate(node.value):
            if isinstance(value, yaml.ScalarNode):
                if value.tag == "tag:yaml.org,2002:int" and value.style is None:
                    found.append((f"{pointer}/{index}", None, value))
            else:
                found += integer_scalars(value, f"{pointer}/{index}")
    return found


def sequence_nodes(node: yaml.Node | None, pointer: str = "") -> list[tuple[str, yaml.SequenceNode]]:
    """Each non-empty list of a composed document, in document order, with
    its pointer: the list itself first, then its items' own lists."""
    found = []
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            if isinstance(key, yaml.ScalarNode):
                found += sequence_nodes(value, f"{pointer}/{key.value.replace('~', '~0').replace('/', '~1')}")
    elif isinstance(node, yaml.SequenceNode):
        if node.value:
            found.append((pointer, node))
        for index, value in enumerate(node.value):
            found += sequence_nodes(value, f"{pointer}/{index}")
    return found


def mutate_boundaries(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    if not fmt.schema:
        raise NotApplicable("the format registers no schema to read bounds from")
    schema = load_schema(fmt.schema)
    variants = []
    for pointer, key, node in integer_scalars(compose(text)):
        bounds = integer_bounds(schema, pointer)
        if bounds is None:
            continue
        for value in (bounds[1] + 1, bounds[0] - 1):
            changed, start = replace_span(text, node, str(value))
            anchors = {"start": (1, 1), "value": position(changed, start)}
            if key is not None:
                anchors["key"] = mark(key.start_mark)
            variants.append(Variant(changed, [Site(anchors, site_values(pointer))]))
    if not variants:
        raise NotApplicable("the example has no integer member its schema bounds on both sides")
    return variants


def schema_declares_unique_set(schema: Any, pointer: str) -> bool:
    """Whether the schema declares the list at a document pointer a set."""
    lint = lint_module()
    candidates = lint.resolve_member(schema, pointer)
    if not candidates:
        return False
    return any(
        isinstance(node, dict) and node.get("uniqueItems") is True and "array" in lint.types_of(node)
        for node, _ in candidates
    )


def mappings(node: yaml.Node | None, pointer: str = "") -> list[str]:
    """The pointer of each mapping of a composed document, in document order."""
    found = []
    if isinstance(node, yaml.MappingNode):
        found.append(pointer)
        for key, value in node.value:
            if isinstance(key, yaml.ScalarNode):
                found += mappings(value, f"{pointer}/{key.value.replace('~', '~0').replace('/', '~1')}")
    elif isinstance(node, yaml.SequenceNode):
        for index, value in enumerate(node.value):
            found += mappings(value, f"{pointer}/{index}")
    return found


def names_member(part: dict, key: str) -> bool:
    """Whether a schema node itself names a member: a property, or a pattern the key matches."""
    if key in (part.get("properties") or {}):
        return True
    return any(re.search(pattern, key) for pattern in part.get("patternProperties") or {})


def in_place(schema: Any, node: Any, depth: int = 0) -> list[dict]:
    """A schema node and every subschema it applies to the same value."""
    if not isinstance(node, dict) or depth > 12:
        return []
    found = [node]
    if isinstance(node.get("$ref"), str):
        found += in_place(schema, lint_module().resolve_ref(schema, node["$ref"]), depth + 1)
    for keyword in ("allOf", "anyOf", "oneOf"):
        for branch in node.get(keyword) or []:
            found += in_place(schema, branch, depth + 1)
    for keyword in ("if", "then", "else"):
        found += in_place(schema, node.get(keyword), depth + 1)
    return found


def refuses(schema: Any, node: Any, key: str, depth: int = 0) -> bool:
    """Whether a schema node closes its mapping against `key`.

    It does when it states `additionalProperties: false` and does not name the
    key, when it states `unevaluatedProperties: false` and no subschema applied
    to the same value names the key or admits other members, when the schema it
    refers to or one it requires with `allOf` does, or when every mapping
    branch of an `anyOf` or `oneOf` does. A node that states none of these
    leaves the mapping open, and so does a union with one open mapping branch.
    """
    if not isinstance(node, dict) or depth > 12:
        return False
    lint = lint_module()
    if node.get("additionalProperties") is False and not names_member(node, key):
        return True
    if node.get("unevaluatedProperties") is False and not any(
        names_member(part, key) or part.get("additionalProperties") not in (None, False)
        for part in in_place(schema, node)
    ):
        return True
    if isinstance(node.get("$ref"), str) and refuses(schema, lint.resolve_ref(schema, node["$ref"]), key, depth + 1):
        return True
    if any(refuses(schema, branch, key, depth + 1) for branch in node.get("allOf") or []):
        return True
    for keyword in ("anyOf", "oneOf"):
        branches = []
        for branch in node.get(keyword) or []:
            types = set().union(*(lint.types_of(part) for part in lint.expand(schema, branch)))
            if not types or "object" in types:
                branches.append(branch)
        if branches and all(refuses(schema, branch, key, depth + 1) for branch in branches):
            return True
    return False


def union_dispatch(schema: Any, node: Any) -> bool:
    """Whether a schema node dispatches a union the member set alone picks:
    a union whose branches require members with no one member common to
    every branch, so adding any other key leaves no branch for the value to
    match and the reader refuses the value, never the key. A union whose
    branches share a discriminator (a `type` member each requires) keeps
    matching its branch under an extra key, and that branch refuses the key
    as a member."""
    lint = lint_module()
    for part in lint.expand(schema, node):
        for keyword in ("anyOf", "oneOf"):
            branches = part.get(keyword) or []
            if (
                branches
                and all(isinstance(branch, dict) and branch.get("required") for branch in branches)
            ):
                required = [set(branch["required"]) for branch in branches]
                if not set.intersection(*required):
                    return True
    return False


def closed_mappings(schema: Any, root: yaml.Node | None, key: str) -> list[str]:
    """The pointer of each mapping below the root that every schema node
    describing it closes against `key`, and that no schema node describing
    it dispatches as a tagged union."""
    found = []
    for pointer in mappings(root):
        candidates = lint_module().resolve_member(schema, pointer) if pointer else None
        if (
            candidates
            and all(refuses(schema, node, key) for node, _ in candidates)
            and not any(union_dispatch(schema, node) for node, _ in candidates)
        ):
            found.append(pointer)
    return found


def mutate_unknown_key(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    key = spec.get("key")
    if not isinstance(key, str) or not key:
        raise HarnessError("`unknownKey` needs a `key`")
    value = expand(str(spec.get("value", "")), {})
    root = compose(text)
    if "in" in spec:
        # A cell of the sweep: the planner named the one mapping it covers.
        pointers = [str(spec["in"])]
    elif not fmt.schema:
        raise NotApplicable("the format registers no schema to read closed mappings from")
    else:
        pointers = closed_mappings(load_schema(fmt.schema), root, key)
        if not pointers:
            raise NotApplicable("the example has no mapping below its root that its schema closes")
    variants = []
    for pointer in pointers:
        _, parent = find(root, pointer)
        if not isinstance(parent, yaml.MappingNode) or child(parent, key)[1] is not None:
            raise HarnessError(f"{fmt.id}: the example has no mapping at {pointer} that lacks `{key}`")
        changed = insert_member(text, parent, key, value)
        planted = f"{pointer}/{key.replace('~', '~0').replace('/', '~1')}"
        key_node, node = find_inserted(compose(changed), planted)
        anchors = {"start": (1, 1), "key": mark(key_node.start_mark), "value": mark(node.start_mark)}
        variants.append(Variant(changed, [Site(anchors, dict(site_values(planted), mapping=pointer))]))
    return variants


# --------------------------------------------------------------------------
# Schema limits
#
# A `limits` case compares two verdicts on values derived from the example and
# its schema: the JSON Schema verdict on the whole document, and the check
# command's. Nothing here names a format, a member, or a bound.

LIMITS = "limits"
LIMIT_KINDS = ("textLength", "textPattern", "enumeration", "itemCount", "entryCount")
# Sizes tried where the schema states no maximum.
MANY_CHARACTERS = 5_000
MANY_KEY_CHARACTERS = 500
MANY_MEMBERS = 300
# The shape each `format` keyword names. Validators may leave that keyword
# unasserted, so a value only `format` refuses is not tried.
FORMATS = {
    "uri": re.compile(r"[!-~]*"),
    "date-time": re.compile(r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(\.\d+)?([Zz]|[+-]\d\d:\d\d)"),
    "date": re.compile(r"\d{4}-\d\d-\d\d"),
    "time": re.compile(r"\d\d:\d\d:\d\d(\.\d+)?([Zz]|[+-]\d\d:\d\d)"),
}


@dataclass(frozen=True)
class Probe:
    """One changed value: its place, what it is, and the text to write."""

    pointer: str
    label: str
    value: Any
    span: tuple[int, int, str]


@dataclass(frozen=True)
class Spot:
    """A value of the example, with the schema nodes that describe it."""

    pointer: str
    key: yaml.Node | None
    node: yaml.Node
    value: Any
    schemas: tuple[Any, ...]


def resolved(node: yaml.Node) -> Any:
    """A composed node's value under the YAML 1.2 core schema (CFG-VAL-1)."""
    if isinstance(node, yaml.MappingNode):
        return {resolved(key): resolved(value) for key, value in node.value}
    if isinstance(node, yaml.SequenceNode):
        return [resolved(value) for value in node.value]
    text = node.value
    if node.style is None:
        if text in ("true", "false"):
            return text == "true"
        if text in ("", "~", "null"):
            return None
        if re.fullmatch(r"[-+]?[0-9]+", text):
            return int(text)
        if re.fullmatch(r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?", text):
            return float(text)
    return text


def flow(value: Any) -> str:
    """A value on one line, as JSON, which is YAML."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{flow(k)}: {flow(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(flow(item) for item in value) + "]"
    return json.dumps(value, ensure_ascii=False)


def value_span(text: str, spot_key: yaml.Node | None, node: yaml.Node, value: Any) -> tuple[int, int, str]:
    """The edit that writes `value` in place of a node, on one line."""
    block = isinstance(node, yaml.CollectionNode) and not node.flow_style
    if block or getattr(node, "style", None) in ("|", ">"):
        end = line_start(text, last_line(node) + 1)[1]
        if text[:end].endswith("\n"):
            end -= 1
    else:
        end = node.end_mark.index
    if spot_key is None:
        return node.start_mark.index, end, flow(value)
    return spot_key.end_mark.index, end, ": " + flow(value)


def with_values(document: Any, probes: list[Probe]) -> Any:
    """A copy of a document with each probe's value at its place."""

    def put(node: Any, path: list[str], value: Any) -> Any:
        if not path:
            return value
        if isinstance(node, dict):
            return {**node, path[0]: put(node[path[0]], path[1:], value)}
        index = int(path[0])
        return [*node[:index], put(node[index], path[1:], value), *node[index + 1:]]

    for probe in probes:
        document = put(document, segments(probe.pointer), probe.value)
    return document


def with_spans(text: str, probes: list[Probe]) -> str:
    for start, end, source in sorted((probe.span for probe in probes), reverse=True):
        text = text[:start] + source + text[end:]
    return text


@functools.cache
def limit_spots(schema_path: str, text: str) -> list[Spot]:
    """The example's values below its envelope, one per distinct set of schema nodes."""
    schema, root = load_schema(schema_path), compose(text)
    document = resolved(root) if root is not None else None
    found, seen = [], set()

    def visit(node: yaml.Node, pointer: str, key: yaml.Node | None) -> None:
        if pointer in ("/apiVersion", "/kind"):
            return
        if pointer:
            schemas = tuple(item for item, _ in lint_module().resolve_member(schema, pointer, document) or [])
            identity = (type(node), tuple(id(item) for item in schemas))
            if schemas and identity not in seen:
                seen.add(identity)
                found.append(Spot(pointer, key, node, resolved(node), schemas))
        if isinstance(node, yaml.MappingNode):
            for name, value in node.value:
                if isinstance(name, yaml.ScalarNode):
                    visit(value, f"{pointer}/{name.value.replace('~', '~0').replace('/', '~1')}", name)
        elif isinstance(node, yaml.SequenceNode):
            for index, value in enumerate(node.value):
                visit(value, f"{pointer}/{index}", None)

    if root is not None:
        visit(root, "", None)
    return found


def grown(text: str, size: int) -> str:
    """The text at `size` characters, its last letter or digit repeated so its shape holds."""
    for shape in ("[a-zA-Z]", "[0-9]"):
        places = [match.start() for match in re.finditer(shape, text)]
        if places:
            index = places[-1]
            return text[:index] + text[index] * (size - len(text) + 1) + text[index + 1:]
    return text + "x" * (size - len(text))


def longest(accepts: Callable[[str], bool], text: str, most: int) -> int | None:
    """The most characters accepted for a grown text, or None when `most` is."""
    low, high = len(text), most
    if low >= high or accepts(grown(text, high)):
        return None
    while high - low > 1:
        middle = (low + high) // 2
        if accepts(grown(text, middle)):
            low = middle
        else:
            high = middle
    return low


def text_edits(text: str) -> list[tuple[str, str]]:
    """The same small edits for every text, each a class of character or place a pattern can rule on."""
    half = (len(text) + 1) // 2
    return [
        ("a space inside", f"{text[:half]} {text[half:]}"),
        ("a space before", f" {text}"),
        ("a space after", f"{text} "),
        ("only spaces", "  "),
        ("a digit first", f"1{text}"),
        ("a capital letter last", f"{text}A"),
        ("a letter outside ASCII", f"{text}é"),
        *((f"`{mark}` last", f"{text}{mark}") for mark in "_-./\\#:"),
    ]


def stated_values(schema: Any, spot: Spot) -> list[str]:
    """The texts a value's schema lists with `enum` or `const`."""
    found = []
    for node in spot.schemas:
        for part in in_place(schema, node):
            listed = [*(part.get("enum") or []), *([part["const"]] if "const" in part else [])]
            found += [value for value in listed if isinstance(value, str)]
    return list(dict.fromkeys(found))


def stated_most(schema: Any, spot: Spot, keyword: str) -> int | None:
    found = [
        part[keyword] for node in spot.schemas for part in in_place(schema, node) if isinstance(part.get(keyword), int)
    ]
    return min(found) if found else None


def more_items(items: list[Any], size: int) -> list[Any]:
    """The list at `size` items: copies of its last one, told apart by a number."""

    def copy(index: int) -> Any:
        last = items[-1]
        if isinstance(last, str):
            return f"{last}{index}"
        if isinstance(last, dict) and isinstance(last.get("id"), str):
            return {**last, "id": f"{last['id']}{index}"}
        return last

    return [*items, *(copy(index) for index in range(size - len(items)))]


def more_keys(key: str, count: int, accepts: Callable[[str], bool]) -> list[str]:
    """`count` further keys: the key with a number after it, in letters where digits do not fit."""
    numbers = [f"{key}{index}" for index in range(count)]
    if not numbers or accepts(numbers[0]):
        return numbers
    return [f"{key}{chr(97 + index // 26)}{chr(97 + index % 26)}" for index in range(count)]


def spot_values(kind: str, schema: Any, spot: Spot, accepts: Callable[[Any], bool]) -> list[tuple[str, Any]]:
    """The values one kind of sweep tries at one place, each with its label."""
    value = spot.value
    if isinstance(value, str):
        if kind == "textLength":
            most = longest(accepts, value, MANY_CHARACTERS)
            sizes = [MANY_CHARACTERS] if most is None else [most, most + 1]
            return [("no text", ""), *((f"{size} characters", grown(value, size)) for size in sizes)]
        if kind == "textPattern":
            return text_edits(value)
        if kind == "enumeration" and (listed := stated_values(schema, spot)):
            others = [(f"the listed value `{item}`", item) for item in listed if item != value]
            return [*others, ("a value it does not list", f"{value}x")]
    if kind == "itemCount" and isinstance(value, list) and value:
        most = stated_most(schema, spot, "maxItems")
        sizes = [MANY_MEMBERS] if most is None else [most, most + 1]
        return [("no items", []), *((f"{size} items", more_items(value, size)) for size in sizes if size > len(value))]
    if kind == "entryCount" and isinstance(value, dict) and value:
        *_, (key, entry) = value.items()
        named = any(key in (part.get("properties") or {}) for node in spot.schemas for part in in_place(schema, node))
        if named or not isinstance(key, str):
            return []
        rest = {name: item for name, item in value.items() if name != key}
        most = stated_most(schema, spot, "maxProperties")
        sizes = [MANY_MEMBERS] if most is None else [most, most + 1]

        def fits(text: str) -> bool:
            return accepts({**rest, text: entry})

        longest_key = longest(fits, key, MANY_KEY_CHARACTERS)
        key_sizes = [MANY_KEY_CHARACTERS] if longest_key is None else [longest_key, longest_key + 1]
        return [
            ("no entries", {}),
            *(
                (f"{size} entries", {**value, **dict.fromkeys(more_keys(key, size - len(value), fits), entry)})
                for size in sizes
                if size > len(value)
            ),
            *((f"a key of {size} characters", {**rest, grown(key, size): entry}) for size in key_sizes),
            *((f"a key with {label}", {**rest, text: entry}) for label, text in text_edits(key)),
        ]
    return []


def only_format_refuses(schema: Any, spot: Spot, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    stated = {part["format"] for node in spot.schemas for part in in_place(schema, node) if part.get("format") in FORMATS}
    return any(not FORMATS[name].fullmatch(value) for name in stated)


def spread(spots: list[tuple[Spot, list[Probe]]]) -> list[Probe]:
    """Each probe label once per distinct constraint, and at least one per place.

    Places with one constraint take turns, so a schema that repeats a type a
    hundred times does not repeat every probe a hundred times.
    """
    groups: dict[str, list[list[Probe]]] = {}
    for spot, probes in spots:
        rule = [{k: v for k, v in node.items() if k not in ("description", "title", "default", "examples")}
                for node in spot.schemas if isinstance(node, dict)]
        labels = [probe.label for probe in probes]
        if probes:
            groups.setdefault(json.dumps([rule, labels], sort_keys=True), []).append(probes)
    chosen = []
    for places in groups.values():
        count = len(places[0])
        chosen += [places[turn % len(places)][turn % count] for turn in range(max(len(places), count))]
    return chosen


def apart(probes: list[Probe]) -> list[list[Probe]]:
    """Batches in which no probe's place holds another's."""
    batches: list[list[Probe]] = []
    for probe in probes:
        place = segments(probe.pointer)
        for batch in batches:
            others = [segments(other.pointer) for other in batch]
            if all(place[: len(o)] != o[: len(place)] for o in others):
                batch.append(probe)
                break
        else:
            batches.append([probe])
    return batches


def reader_code(code: str) -> bool:
    """A code of the shared reader about the value alone, not about its neighbours."""
    return code.startswith("config.") and "duplicate" not in code and not code.startswith("config.substitution")


def unfilled(value: Any) -> bool:
    """Whether a text holds a `${...}` expression, which the reader fills before it decodes."""
    return isinstance(value, str) and "${" in value


class LimitSweep:
    """One `limits` case against one staged format."""

    def __init__(self, fmt: Format, kind: str, text: str, read: Callable[[str], tuple[int | None, list[dict[str, Any]], str]]):
        import jsonschema  # The runner's other cases do not need it.

        self.schema = load_schema(str(fmt.schema))
        self.text = text if text.endswith("\n") else text + "\n"
        self.spots = limit_spots(str(fmt.schema), self.text)
        self.kind = kind
        self.read = read
        self.document = resolved(compose(self.text))
        self.validator = jsonschema.validators.validator_for(self.schema)(self.schema)
        self.problems: list[str] = []
        # Values a product rule refuses though the schema accepts them.
        self.unstated: list[str] = []

    def valid(self, probes: list[Probe]) -> bool:
        """The schema's verdict, which cannot judge an expression a deployment fills."""
        errors = self.validator.iter_errors(with_values(self.document, probes))
        return all(unfilled(error.instance) for error in errors)

    def run(self) -> "LimitSweep":
        if not self.valid([]):
            self.problems.append("the schema refuses the example the check accepts")
            return self
        accepted, refused = [], []
        for spot in self.spots:
            if unfilled(spot.value):
                continue
            nodes = [self.validator.evolve(schema=node) for node in spot.schemas]

            def accepts(value: Any, nodes: list[Any] = nodes) -> bool:
                return any(node.is_valid(value) for node in nodes)

            sides: dict[bool, list[Probe]] = {True: [], False: []}
            for label, value in spot_values(self.kind, self.schema, spot, accepts):
                if accepts(value) and only_format_refuses(self.schema, spot, value):
                    continue
                span = value_span(self.text, spot.key, spot.node, value)
                sides[accepts(value)].append(Probe(spot.pointer, label, value, span))
            accepted.append((spot, sides[True]))
            refused.append((spot, sides[False]))
        turns = self.kind in ("textPattern", "entryCount")
        to_accept = spread(accepted) if turns else [probe for _, probes in accepted for probe in probes]
        to_refuse = spread(refused) if turns else [probe for _, probes in refused for probe in probes]
        for batch in apart(to_accept):
            if self.valid(batch):
                self.accept(batch)
                continue
            # The value fits its own place but not the rest of the document.
            alone = [(probe, self.valid([probe])) for probe in batch]
            to_refuse += [probe for probe, valid in alone if not valid]
            for probe, valid in alone:
                if valid:
                    self.accept([probe])
        for probe in to_refuse:
            if self.valid([probe]):
                self.accept([probe])
            else:
                self.refuse(probe)
        return self

    def refuse(self, probe: Probe) -> None:
        code, _, error = self.read(with_spans(self.text, [probe]))
        if code == 0:
            self.problems.append(
                f"{probe.pointer}: the schema refuses {probe.label} and the check accepts it;"
                " enforce the schema's rule in the reader, or correct the schema"
            )
        elif code == 3:
            # The value made the file name something that is not there, and the
            # check stopped at that before it reached the limit.
            self.unstated.append(f"{probe.pointer}: {probe.label}: not decided, exit status 3")
        elif code != 1:
            self.problems += [f"{probe.pointer}: {probe.label}: {p}" for p in exit_problem(code, 1, error.encode())]

    def accept(self, batch: list[Probe]) -> None:
        """Read values the schema accepts, together: decoding reports what the
        reader refuses before any product rule runs."""
        if not batch:
            return
        code, errors, error = self.read(with_spans(self.text, batch))
        # Status 3: the file was read, and something it names was not there.
        if code in (0, 3):
            return
        if code != 1:
            if len(batch) > 1 and code is None:
                self.halves(batch)
                return
            self.problems += [f"{batch[0].pointer}: {batch[0].label}: {p}" for p in exit_problem(code, 1, error.encode())]
            return
        rest, decoded = [], True
        for probe in batch:
            here = [
                item["code"] for item in errors
                if item["path"] == probe.pointer or item["path"].startswith(probe.pointer + "/")
            ]
            typed = [item for item in here if reader_code(item)]
            decoded = decoded and not any(item.startswith(("config.", "yaml.")) for item in here)
            if typed:
                self.problems.append(
                    f"{probe.pointer}: the schema accepts {probe.label} and the reader refuses it with {typed[0]};"
                    " state the rule in the schema, or correct the reader"
                )
            elif not any(item.startswith(("config.", "yaml.")) for item in here):
                rest.append(probe)
                self.unstated += [f"{probe.pointer}: {probe.label}: {item}" for item in dict.fromkeys(here)]
        if decoded and any(item["code"].startswith(("config.", "yaml.")) for item in errors):
            # Refused at no probe's place: a document limit, or a neighbour.
            self.halves(batch)
        elif not decoded:
            self.accept(rest)

    def halves(self, batch: list[Probe]) -> None:
        if len(batch) > 1:
            middle = len(batch) // 2
            self.accept(batch[:middle])
            self.accept(batch[middle:])


def mutate_limits(text: str, spec: dict[str, Any], fmt: Format) -> list[Variant]:
    """Whether a limits case applies; `LimitSweep` makes and runs its probes."""
    if spec.get("kind") not in LIMIT_KINDS or set(spec) != {"kind"}:
        raise HarnessError(f"`limits` needs a `kind`, one of {', '.join(LIMIT_KINDS)}")
    if not fmt.schema:
        raise NotApplicable("the format registers no schema to read limits from")
    held = {"itemCount": list, "entryCount": dict}.get(spec["kind"], str)
    if not any(isinstance(spot.value, held) for spot in limit_spots(fmt.schema, text)):
        raise NotApplicable("the example has no value of this kind that its schema describes")
    return [Variant(text, [Site({"start": (1, 1)})])]


def mutate(text: str, mutation: dict[str, Any] | None, fmt: Format) -> list[Variant]:
    """The texts one mutation produces from an example, with their anchors."""
    if not mutation:
        return [Variant(text, [Site({"start": (1, 1)})])]
    if set(mutation) == MEMBER_AND_APPEND:
        variants = mutate_member(text, mutation["member"], fmt)
        for variant in variants:
            [appended] = mutate(variant.text, {"append": mutation["append"]}, fmt)
            variant.text = appended.text
            for site in variant.sites:
                site.anchors["appended"] = appended.sites[0].anchors["start"]
        return variants
    if len(mutation) != 1:
        raise HarnessError("a mutation has exactly one operation, or `member` with `append`")
    operation, spec = next(iter(mutation.items()))
    if operation in ("append", "prepend", "replace"):
        snippet = expand(str(spec), {})
        if operation == "prepend":
            return [Variant(snippet + text, [Site({"start": (1, 1)})])]
        if operation == "replace":
            return [Variant(snippet, [Site({"start": (1, 1)})])]
        if text and not text.endswith("\n"):
            text += "\n"
        start = (text.count("\n") + 1, 1)
        return [Variant(text + snippet, [Site({"start": start})])]
    handlers = {
        "member": mutate_member,
        "envelope": mutate_envelope,
        "removedKeys": mutate_removed_keys,
        "retiredApiVersion": mutate_retired,
        "spelling": mutate_spelling,
        "duplicateItem": mutate_duplicate_item,
        "duplicateSetItems": mutate_duplicate_set_items,
        "separatorCollision": mutate_separator_collision,
        "pathOutside": mutate_path_outside,
        "boundaries": mutate_boundaries,
        "unknownKey": mutate_unknown_key,
        "limits": mutate_limits,
    }
    if operation not in handlers:
        raise HarnessError(f"unknown mutation `{operation}`")
    return handlers[operation](text, spec or {}, fmt)


def encode(text: str, encoding: dict[str, Any] | None) -> bytes:
    """The bytes written for a mutated text."""
    encoding = encoding or {}
    if encoding.get("lineEndings") == "crlf":
        text = text.replace("\n", "\r\n")
    data = text.encode("utf-8")
    if encoding.get("byteOrderMark"):
        data = b"\xef\xbb\xbf" + data
    if "appendBytes" in encoding:
        data += bytes.fromhex(str(encoding["appendBytes"]))
    if "size" in encoding:
        need = int(encoding["size"]) - len(data)
        if need < 0:
            raise HarnessError(f"the text is already longer than {encoding['size']} bytes")
        if need and not data.endswith(b"\n"):
            data += b"\n"
            need -= 1
        while need >= 2:
            length = min(need, 1024)
            data += b"#" + b"-" * (length - 2) + b"\n"
            need -= length
        if need == 1:
            data += b"\n"
    return data


# --------------------------------------------------------------------------
# Expectations


def relative(anchor: tuple[int, int], at: dict[str, int]) -> tuple[int, int]:
    """A position stated relative to an anchor: line 1 is the anchor's line."""
    line = anchor[0] + at["line"] - 1
    column = anchor[1] + at["column"] - 1 if at["line"] == 1 else at["column"]
    return line, column


def resolve_position(spec: dict[str, Any], operation: str | None, site: Site) -> tuple[int | None, int | None]:
    at = spec["at"]
    if at in ("file", "project"):
        return None, None
    name = spec.get("from")
    if name is None:
        if operation not in DEFAULT_FROM:
            raise HarnessError(f"a `{operation}` expectation must say which anchor it is `from`")
        name = DEFAULT_FROM[operation]
    if name not in site.anchors:
        raise HarnessError(f"the mutation has no `{name}` anchor")
    return relative(site.anchors[name], at)


def resolve_expected(
    expect: dict[str, Any],
    operation: str | None,
    variant: Variant,
    target_file: str,
    format_id: str | None = None,
    project_file: str | None = None,
) -> list[dict[str, Any]]:
    """The diagnostics a conforming check reports, one per site per entry."""
    resolved = []
    for site in variant.sites:
        for spec in expect.get("diagnostics") or []:
            if "formats" in spec and format_id not in spec["formats"]:
                continue
            line, column = resolve_position(spec, operation, site)
            sibling = site.sibling_files.get(spec.get("from", DEFAULT_FROM.get(operation)))
            file = str(Path(target_file).with_name(sibling)) if sibling else target_file
            entry: dict[str, Any] = {
                "severity": spec.get("severity", "error"),
                "code": spec["code"],
                "path": expand(spec["path"], site.values),
                "file": project_file if spec["at"] == "project" else file,
                "line": line,
                "column": column,
            }
            for member in ("suggestedAction", "message"):
                if member in spec:
                    entry[member] = expand(str(spec[member]), site.values)
            entry["related"] = []
            for related in spec.get("related") or []:
                related_line, related_column = resolve_position(related, operation, site)
                entry["related"].append(
                    {
                        "file": target_file,
                        "line": related_line,
                        "column": related_column,
                        "path": expand(related["path"], site.values),
                    }
                )
            resolved.append(entry)
    return resolved


# --------------------------------------------------------------------------
# Reports


def parse_report(stdout: str, *, passive: bool = False) -> tuple[list[Any] | None, list[str]]:
    text = stdout.strip()
    if not text:
        return None, [NO_REPORT]
    try:
        value = json.loads(text)
    except ValueError:
        return None, [NOT_ONE_DOCUMENT]
    if not isinstance(value, dict):
        return None, [NOT_AN_OBJECT]
    if passive and value.get("assessment") != "owner-report-structure":
        return None, ["the JSON report has no owner-report-structure assessment"]
    diagnostics = value.get("diagnostics")
    if not isinstance(diagnostics, list):
        return None, [NO_DIAGNOSTICS]
    return diagnostics, []


REQUIRED_MEMBERS = ("severity", "code", "path", "message", "suggestedAction")
ALLOWED_MEMBERS = REQUIRED_MEMBERS + ("artifact", "source", "related", "rank", "scope", "acceptedReason", "advisory")
RELATED_MEMBERS = ("file", "line", "column", "path", "message")
FINDING_RANKS = ("widens-access", "performance", "hygiene")


def positive(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def shape_problems(diag: Any, kind: str | None) -> list[str]:
    """How a reported diagnostic departs from the one diagnostic shape."""
    if not isinstance(diag, dict):
        return ["the diagnostic is not a JSON object"]
    problems = [f"missing member `{m}`" for m in REQUIRED_MEMBERS if m not in diag]
    problems += [f"unknown member `{m}`" for m in diag if m not in ALLOWED_MEMBERS]
    if "severity" in diag and diag["severity"] not in ("error", "warning"):
        problems.append("severity is not error or warning")
    if "code" in diag and not (isinstance(diag["code"], str) and CODE.match(diag["code"])):
        problems.append("code is not dotted lowercase kebab-case")
    if "rank" in diag:
        if diag.get("severity") != "warning":
            problems.append("rank is present on an error")
        if diag["rank"] not in FINDING_RANKS:
            problems.append(f"rank is not {', '.join(FINDING_RANKS[:-1])}, or {FINDING_RANKS[-1]}")
    if "path" in diag:
        path = diag["path"]
        if not isinstance(path, str) or (path and not path.startswith("/")):
            problems.append("path is not a JSON pointer")
    for member in ("message", "suggestedAction"):
        if member in diag and not (isinstance(diag[member], str) and diag[member].strip()):
            problems.append(f"{member} is empty")
    if "artifact" in diag:
        if not isinstance(diag["artifact"], str):
            problems.append("artifact is not text")
        elif kind is not None and diag["artifact"] != kind:
            problems.append(f"artifact is not {kind}")
    if "scope" in diag:
        scope = diag["scope"]
        if diag.get("severity") != "warning":
            problems.append("scope is present on an error")
        if not isinstance(scope, dict) or set(scope) != {"file", "path"}:
            problems.append("scope must contain file and path")
        else:
            file, path = scope["file"], scope["path"]
            if not isinstance(file, str) or not file or Path(file).is_absolute() or ".." in Path(file).parts:
                problems.append("scope.file is not a project-relative path")
            if not isinstance(path, str) or (path and not path.startswith("/")):
                problems.append("scope.path is not a JSON pointer")
    if "acceptedReason" in diag:
        accepted = diag["acceptedReason"]
        if "scope" not in diag or not isinstance(accepted, str) or not accepted.strip():
            problems.append("acceptedReason requires a scope and nonblank text")
    if "advisory" in diag and (diag["advisory"] is not True or diag.get("severity") != "warning"):
        problems.append("advisory is not true on a warning")
    if "source" in diag:
        problems += source_problems(diag["source"])
    if "related" in diag:
        related = diag["related"]
        if not isinstance(related, list):
            problems.append("related is not a list")
        elif not related:
            problems.append("related is empty")
        else:
            for index, entry in enumerate(related):
                if not isinstance(entry, dict):
                    problems.append(f"related[{index}] is not an object")
                    continue
                problems += [f"related[{index}] has no {m}" for m in RELATED_MEMBERS if m not in entry]
                problems += [f"related[{index}] has unknown member `{m}`" for m in entry if m not in RELATED_MEMBERS]
    return problems


def source_problems(source: Any) -> list[str]:
    if not isinstance(source, dict):
        return ["source is not an object"]
    problems = [f"source has unknown member `{m}`" for m in source if m not in ("file", "line", "column")]
    if not (isinstance(source.get("file"), str) and source["file"]):
        problems.append("source has no file")
    if "line" in source and not positive(source["line"]):
        problems.append("source.line is not a positive integer")
    if "column" in source:
        if "line" not in source:
            problems.append("source.column without source.line")
        elif not positive(source["column"]):
            problems.append("source.column is not a positive integer")
    return problems


def normalized(file: Any) -> str | None:
    return os.path.normpath(file) if isinstance(file, str) and file else None


def describe(code: Any, path: Any, line: Any, column: Any) -> str:
    where = path or "the root"
    if code == ANY_CODE:
        code = "a diagnostic of any code"
    if line is None:
        return f"{code} at {where} (file)"
    return f"{code} at {where} {line}:{column}"


def actual_record(diag: dict[str, Any]) -> dict[str, Any]:
    source = diag.get("source")
    source = source if isinstance(source, dict) else {}
    related = diag.get("related")
    related = related if isinstance(related, list) else []
    return {
        "severity": diag.get("severity"),
        "code": diag.get("code"),
        "path": diag.get("path"),
        "file": normalized(source.get("file")),
        "line": source.get("line"),
        "column": source.get("column"),
        "suggestedAction": diag.get("suggestedAction"),
        "message": diag.get("message"),
        "related": sorted(
            (
                (normalized(r.get("file")), r.get("line"), r.get("column"), r.get("path"))
                for r in related
                if isinstance(r, dict)
            ),
            key=repr,
        ),
    }


def matches(want: dict[str, Any], got: dict[str, Any]) -> bool:
    for member in ("severity", "code", "path", "line", "column"):
        if want[member] != got[member] and not (member == "code" and want[member] == ANY_CODE):
            return False
    if normalized(want["file"]) != got["file"]:
        return False
    for member in ("suggestedAction", "message"):
        if member in want and want[member] != got[member]:
            return False
    if want.get("related"):
        stated = sorted(
            ((normalized(r["file"]), r["line"], r["column"], r["path"]) for r in want["related"]),
            key=repr,
        )
        if stated != got["related"]:
            return False
    return True


def match_problems(expected: list[dict[str, Any]], actual: list[Any]) -> list[str]:
    """Missing and unexpected diagnostics; the match is exact and counted."""
    records = [actual_record(d) for d in actual if isinstance(d, dict)]
    used = [False] * len(records)
    missing = []
    for want in expected:
        for index, got in enumerate(records):
            if not used[index] and matches(want, got):
                used[index] = True
                break
        else:
            missing.append(f"missing {describe(want['code'], want['path'], want['line'], want['column'])}")
    unexpected = [
        f"unexpected {describe(got['code'], got['path'], got['line'], got['column'])}"
        for index, got in enumerate(records)
        if not used[index]
    ]
    return missing + unexpected


def same_file(printed: str, wanted: str) -> bool:
    if os.path.normpath(printed) == os.path.normpath(wanted):
        return True
    return not os.path.isabs(printed) and os.path.normpath(wanted).endswith("/" + os.path.normpath(printed))


def location_matches(location: str, file: str, line: int | None, column: int | None) -> bool:
    if line is None:
        return same_file(location, file)
    suffix = f":{line}:{column}"
    return location.endswith(suffix) and same_file(location[: -len(suffix)], file)


def plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def human_problems(
    expected: list[dict[str, Any]], output: str, posture_warnings: int = 0
) -> list[str]:
    """Expected diagnostics the human output does not show position first."""
    lines = output.splitlines()
    problems = []
    for item in expected:
        code = r"[a-z0-9.-]+" if item["code"] == ANY_CODE else re.escape(item["code"])
        header = re.compile(rf"{re.escape(item['severity'])}\[{code}\] ")
        found = False
        for line in lines:
            if not (start := header.match(line)):
                continue
            location, _, path = line[start.end() :].partition(" ")
            if path == item["path"] and location_matches(location, item["file"], item["line"], item["column"]):
                found = True
                break
        if not found:
            problems.append(
                f"human output has no line for {describe(item['code'], item['path'], item['line'], item['column'])}"
            )
            continue
        for related in item.get("related") or []:
            if not any(note_matches(line, related) for line in lines):
                problems.append(f"human output has no note for {related['path']} {related['line']}:{related['column']}")
    errors = sum(1 for item in expected if item["severity"] == "error")
    warnings = posture_warnings + sum(1 for item in expected if item["severity"] == "warning")
    summary = f"{plural(errors, 'error')}, {plural(warnings, 'warning')}"
    if not any(line.startswith(summary) for line in lines):
        problems.append(f"human output has no summary line starting `{summary}`")
    return problems


def note_matches(line: str, related: dict[str, Any]) -> bool:
    _, marker, rest = line.partition("note: ")
    if not marker:
        return False
    location, _, remainder = rest.partition(" ")
    path = related["path"]
    return location_matches(location, related["file"], related["line"], related["column"]) and (
        remainder == path or remainder.startswith(path + " ")
    )


def marker_problems(stdout: bytes, stderr: bytes) -> list[str]:
    if MARKER.encode() in stdout or MARKER.encode() in stderr:
        return [LEAK]
    return []


def sanitize(text: str, work: str) -> str:
    return text.replace(work, "<work>").replace(MARKER, "<marker>")


# --------------------------------------------------------------------------
# Plan


def not_applicable(case: Case, fmt: Format) -> str | None:
    """Why a case does not apply to a format, or None when it does."""
    if fmt.bounded_json and case.id not in JSON_CASES:
        return "a bounded JSON document runs the baseline and integer boundary sweep"
    audiences = case.applies_to.get("audiences")
    if audiences and fmt.audience not in audiences:
        return f"the case applies to {' and '.join(audiences)} files"
    if case.applies_to.get("envelope") and fmt.kind is None:
        return "the format has no envelope"
    formats = case.applies_to.get("formats")
    if formats and fmt.id not in formats:
        return f"the case applies to {', '.join(formats)}"
    if case.run == "init" and not fmt.harness.get("init"):
        return "the harness declares no init command"
    return None


def partition_formats(formats: list[Format]) -> tuple[list[Format], dict[str, str]]:
    reached, skipped = [], {}
    for fmt in formats:
        if not fmt.check:
            skipped[fmt.id] = "no check command"
        elif not fmt.example:
            skipped[fmt.id] = "no example"
        elif fmt.syntax != "yaml" and not (fmt.syntax == "json" and fmt.bounded_json):
            skipped[fmt.id] = f"syntax {fmt.syntax}; the corpus mutates YAML text"
        else:
            reached.append(fmt)
    return reached, skipped


def inapplicable_reason(case: Case, reasons: list[str]) -> str:
    audiences = case.applies_to.get("audiences")
    if audiences and all(r.startswith("the case applies to") and r.endswith(" files") for r in reasons):
        words = " or ".join(audiences)
        article = "an" if words[:1] in "aeiou" else "a"
        return f"no reached format is {article} {words} file"
    return "; ".join(sorted(set(reasons))) or "no format is reached"


# --------------------------------------------------------------------------
# Expected failures


@dataclass(frozen=True)
class Listed:
    """An expected failure: why the cell fails, and a digest of its problems."""

    reason: str
    digest: str


@dataclass
class ExpectedFailures:
    failures: dict[tuple[str, str], Listed]
    unreached: dict[str, str]
    inapplicable: dict[str, str]


def digest(problems: list[str]) -> str:
    """A short digest of a cell's problems, independent of their order."""
    return hashlib.sha256("\n".join(sorted(problems)).encode("utf-8")).hexdigest()[:12]


def unmaskable(problem: str) -> bool:
    """A leak, a crash, a hang, or a failure of the harness: never an expected failure."""
    if problem.startswith(BREG_WARNING_CONTROL) or problem.endswith(LEAK) or HARNESS.fullmatch(problem):
        return True
    match = UNMASKABLE.search(problem)
    return match is not None and (match.group(1) is None or int(match.group(1)) > 3)


def unmasked(problems: list[str], listed: Listed) -> str | None:
    """Why a listed cell's problems still fail the run, or None when the entry covers them."""
    if any(unmaskable(problem) for problem in problems):
        return NEVER_EXPECTED
    if digest(problems) != listed.digest:
        return (
            f"its problems changed since expected-failures.yaml recorded digest {listed.digest};"
            " rerun with --write-expected-failures if the change is intended"
        )
    return None


def statuses(
    results: dict[tuple[str, str], list[str]], expected: ExpectedFailures
) -> dict[tuple[str, str], str]:
    status = {}
    for cell, problems in results.items():
        listed = expected.failures.get(cell)
        if problems:
            status[cell] = "expected failure" if listed and unmasked(problems, listed) is None else "fail"
        else:
            status[cell] = "stale" if listed else "pass"
    return status


def reason(problems: list[str]) -> str:
    """The first two problems, which name the exit status and the diagnostics that did not match."""
    shown = "; ".join(problems[:2])
    rest = len(problems) - 2
    if rest <= 0:
        return shown
    return f"{shown} (and {rest} more problem{'' if rest == 1 else 's'})"


EXPECTED_HEADER = """\
# Configuration conformance cells that fail today, and why.
#
# Written by `products/platform/scripts/run-config-conformance.sh
# --write-expected-failures` against binaries built from this tree. A failing
# cell is a format whose reader has not yet converged on the conventions in
# products/platform/CONFIG-CONVENTIONS.md, not a reason to weaken a case:
# remove the entry when the product conforms. Each entry's digest covers the
# cell's sorted problems, so a listed cell whose problems change fails the run;
# a leak, a crash, a timeout, or a failure of the harness is never listed. A
# format whose baseline fails has only its baseline entry: its other cells do
# not run. The runner fails on a failing cell missing here, and with --strict
# on an entry that no longer holds.
"""


def write_expected_failures(path: Path, value: ExpectedFailures, case_order: list[str]) -> None:
    order = {case: index for index, case in enumerate(case_order)}
    document = {
        "expectedFailures": [
            {"format": fmt, "case": case, "reason": listed.reason, "digest": listed.digest}
            for (fmt, case), listed in sorted(
                value.failures.items(), key=lambda item: (item[0][0], order.get(item[0][1], len(order)), item[0][1])
            )
        ],
        "unreachedFormats": [{"format": fmt, "reason": text} for fmt, text in sorted(value.unreached.items())],
        "inapplicableCases": [
            {"case": case, "reason": text}
            for case, text in sorted(value.inapplicable.items(), key=lambda item: (order.get(item[0], len(order)), item[0]))
        ],
    }
    body = yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=4096)
    path.write_text(EXPECTED_HEADER + "\n" + body, encoding="utf-8")


EXPECTED_SECTIONS = {
    "expectedFailures": ("format", "case", "reason", "digest"),
    "unreachedFormats": ("format", "reason"),
    "inapplicableCases": ("case", "reason"),
}


def load_expected_failures(path: Path) -> ExpectedFailures:
    value = ExpectedFailures({}, {}, {})
    if not path.is_file():
        return value
    document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(document, dict):
        raise HarnessError(f"{path.name} is not a mapping")
    for section in document:
        if section not in EXPECTED_SECTIONS:
            raise HarnessError(f"{path.name}: unknown member `{section}`")
    targets = {
        "expectedFailures": value.failures,
        "unreachedFormats": value.unreached,
        "inapplicableCases": value.inapplicable,
    }
    for section, members in EXPECTED_SECTIONS.items():
        entries = document.get(section) or []
        if not isinstance(entries, list):
            raise HarnessError(f"{path.name}: `{section}` is not a list")
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != set(members):
                raise HarnessError(f"{path.name}: a `{section}` entry needs exactly {', '.join(members)}")
            if not all(isinstance(entry[m], str) and entry[m] for m in members):
                raise HarnessError(f"{path.name}: a `{section}` entry has an empty member")
            if "digest" in entry and not re.fullmatch(r"[0-9a-f]{12}", entry["digest"]):
                raise HarnessError(f"{path.name}: a `{section}` digest is not 12 lowercase hexadecimal digits")
            names = [m for m in members if m not in ("reason", "digest")]
            values = tuple(entry[m] for m in names)
            key = values[0] if len(names) == 1 else values
            if key in targets[section]:
                raise HarnessError(f"{path.name}: `{section}` lists {key} twice")
            targets[section][key] = Listed(entry["reason"], entry["digest"]) if "digest" in entry else entry["reason"]
    return value


# --------------------------------------------------------------------------
# Loading


def load_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise HarnessError(f"cannot read {path}: {error}") from error


def load_cases(directory: Path) -> list[Case]:
    cases = [Case.from_document(load_yaml(path), path.stem) for path in sorted(directory.glob("*.yaml"))]
    return sorted(cases, key=lambda case: (case.id != BASELINE, case.id))


def none(value: Any) -> Any:
    return None if value in (None, "none") else value


def load_registry(path: Path) -> list[Format]:
    document = load_yaml(path)
    if not isinstance(document, dict) or not isinstance(document.get("formats"), list):
        raise HarnessError(f"{path} has no `formats` list")
    root = path.parents[2]
    formats = []
    entries = []
    for primary in document["formats"]:
        entries.append(primary)
        for version in primary.get("additionalVersions", []):
            header = version.get("target", {}).get("apiVersion")
            if not isinstance(header, str):
                raise HarnessError(f"{path}: additionalVersions needs a target apiVersion")
            # Keep the existing selector and corpus unmodified for the primary version.
            entries.append(primary | version | {"id": primary["id"] + "@" + header.rsplit("/", 1)[-1]})
    for entry in entries:
        target = entry.get("target")
        current = entry.get("current")
        # The reader reports the kind it accepts today, which is the current
        # kind where the registry names one and the target kind otherwise.
        kind = none(current.get("kind")) if isinstance(current, dict) else None
        if kind is None and isinstance(target, dict):
            kind = target.get("kind")
        roles = entry.get("conformance")
        schema = entry.get("schema") if isinstance(entry.get("schema"), dict) else {}
        formats.append(
            Format(
                id=entry["id"],
                syntax=entry.get("syntax", "yaml"),
                audience=entry.get("audience", "authored"),
                check=none(entry.get("check")),
                example=none(entry.get("example")),
                kind=kind,
                roles={role: none(pointer) for role, pointer in roles.items()} if isinstance(roles, dict) else {},
                harness={},
                schema=str(root / schema["path"]) if isinstance(schema.get("path"), str) else None,
                schema_id=schema["id"] if isinstance(schema.get("id"), str) else None,
                passive_report=entry.get("passiveReport") is True,
            )
        )
    return formats


HARNESS_KEYS = {
    "project", "copies", "set", "write", "values", "prepare", "afterWrite", "digests",
    "digestChain", "removedKeys", "retiredApiVersions", "postureWarningArtifacts", "init",
}


def load_harness(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        return {}
    document = load_yaml(path) or {}
    formats = document.get("formats") if isinstance(document, dict) else None
    if not isinstance(formats, dict) or set(document) != {"formats"}:
        raise HarnessError(f"{path.name} needs one member, `formats`, a mapping")
    for format_id, harness in formats.items():
        if not isinstance(harness, dict) or set(harness) - HARNESS_KEYS:
            raise HarnessError(f"{path.name}: {format_id} has an unknown member")
        prepare = harness.get("prepare", [])
        if not isinstance(prepare, list) or not all(isinstance(command, str) for command in prepare):
            raise HarnessError(f"{path.name}: {format_id}: `prepare` is not a list of commands")
        after_write = harness.get("afterWrite", [])
        if not isinstance(after_write, list) or not all(isinstance(command, str) for command in after_write):
            raise HarnessError(f"{path.name}: {format_id}: `afterWrite` is not a list of commands")
        chain = harness.get("digestChain", [])
        if not isinstance(chain, list) or not all(
            isinstance(pin, dict) and set(pin) == {"file", "pointer"}
            and all(isinstance(value, str) and value for value in pin.values())
            and pin["pointer"].startswith("/")
            for pin in chain
        ):
            raise HarnessError(f"{path.name}: {format_id}: invalid digest chain")
        warning_artifacts = harness.get("postureWarningArtifacts", {})
        if not isinstance(warning_artifacts, dict) or not all(
            isinstance(code, str) and CODE.fullmatch(code) and code.partition(".")[2].startswith("posture.")
            and isinstance(kind, str) and kind
            for code, kind in warning_artifacts.items()
        ):
            raise HarnessError(f"{path.name}: {format_id}: invalid posture warning artifact map")
        init = harness.get("init")
        if init is not None and not (
            isinstance(init, dict)
            and {"command", "file"} <= set(init) <= {"command", "file", "association"}
            and all(isinstance(v, str) for v in init.values())
            and ("association" not in init or (format_id == "breg/project" and init["association"] == "native-kind"))
        ):
            raise HarnessError(f"{path.name}: {format_id}: `init` needs command and file; only breg/project may select association: native-kind")
    return formats


def set_members(text: str, members: dict[str, str], values: dict[str, str], fmt: Format) -> str:
    for pointer, template in members.items():
        _, node = scalar_at(compose(text), pointer, fmt)
        text, _ = replace_span(text, node, json.dumps(expand(template, values)))
    return text


def prepare_example(text: str, fmt: Format, values: dict[str, str]) -> str:
    """The example as the harness stages it, before any mutation."""
    return set_members(text, fmt.harness.get("set") or {}, values, fmt)


# --------------------------------------------------------------------------
# Running


@dataclass
class Staged:
    work: Path
    target: Path
    project: Path
    values: dict[str, str]


def under(path: Path, directory: Path) -> Path | None:
    try:
        return path.relative_to(directory)
    except ValueError:
        return None


def copy_tree(source: Path, destination: Path) -> None:
    shutil.copytree(source, destination, symlinks=True, copy_function=shutil.copyfile)


def stage(root: Path, fmt: Format) -> Staged:
    """Copy what the check command reads into a fresh work directory."""
    harness = fmt.harness
    example = root / str(fmt.example)
    work = Path(os.path.realpath(tempfile.mkdtemp(prefix="config-conformance.")))
    project_source = root / harness["project"] if "project" in harness else example.parent
    project = work / "project"
    copy_tree(project_source, project)
    values = {"work": str(work), "project": str(project), "directory": str(project)}
    target = project / inside if (inside := under(example, project_source)) is not None else None
    copied_files = {}
    for name, spec in (harness.get("copies") or {}).items():
        source = root / spec["from"]
        if source.is_dir():
            destination = work / name
            copy_tree(source, destination)
            if (inside := under(example, source)) is not None:
                target = destination / inside
        else:
            destination = work / name / source.name
            destination.parent.mkdir()
            shutil.copyfile(source, destination)
            copied_files[name] = destination
        values[name] = str(destination)
    if target is None:
        raise HarnessError(f"{fmt.id}: the example is in neither the project nor a copy")
    values["file"] = str(target)
    for name, template in (harness.get("values") or {}).items():
        values[name] = expand(template, values)
    for relative_path, content in (harness.get("write") or {}).items():
        path = project / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(expand(content, values), encoding="utf-8")
    for name, spec in (harness.get("copies") or {}).items():
        if spec.get("set"):
            path = copied_files.get(name)
            if path is None:
                raise HarnessError(f"{fmt.id}: copy {name} is a directory; `set` needs a file")
            path.write_text(set_members(path.read_text(encoding="utf-8"), spec["set"], values, fmt), encoding="utf-8")
    return Staged(work, target, project, values)


def refresh_pins(staged: Staged, fmt: Format) -> None:
    """Update only enclosing files. A mutated example may not even parse."""
    source = staged.target
    seen = {source}
    for pin in fmt.harness.get("digestChain", []):
        path = staged.project / pin["file"]
        if (
            not path.is_relative_to(staged.project) or path.resolve() != path
            or path in seen or not path.is_file()
        ):
            raise HarnessError(f"{fmt.id}: invalid digest chain file")
        digest = "sha256:" + hashlib.sha256(source.read_bytes()).hexdigest()
        text = set_members(path.read_text(encoding="utf-8"), {pin["pointer"]: digest}, {}, fmt)
        path.write_text(text, encoding="utf-8")
        seen.add(path)
        source = path


def refresh_digests(staged: Staged, digests: str) -> None:
    sums = staged.project / digests
    directory = sums.parent
    name = under(staged.target, directory)
    if name is None:
        raise HarnessError(f"{digests} does not cover the example")
    lines = sums.read_text(encoding="utf-8").splitlines(keepends=True)
    digest = hashlib.sha256(staged.target.read_bytes()).hexdigest()
    for index, line in enumerate(lines):
        if line.rstrip("\n").split("  ", 1)[-1] == name.as_posix():
            lines[index] = f"{digest}  {name.as_posix()}\n"
            break
    else:
        raise HarnessError(f"{digests} has no line for {name.as_posix()}")
    sums.write_text("".join(lines), encoding="utf-8")


def forget_digest(staged: Staged, digests: str, path: Path) -> None:
    """Drop the digests line for a file the project no longer holds."""
    sums = staged.project / digests
    name = under(path, sums.parent)
    if name is None:
        # The digests file does not cover the path, so it names nothing to drop.
        return
    lines = sums.read_text(encoding="utf-8").splitlines(keepends=True)
    kept = [line for line in lines if line.rstrip("\n").split("  ", 1)[-1] != name.as_posix()]
    sums.write_text("".join(kept), encoding="utf-8")


def remove_tree(path: Path) -> None:
    for directory, _, files in os.walk(path):
        os.chmod(directory, os.stat(directory).st_mode | stat.S_IRWXU)
        for name in files:
            file = os.path.join(directory, name)
            if not os.path.islink(file):
                os.chmod(file, os.stat(file).st_mode | stat.S_IWUSR)
    shutil.rmtree(path)


def command_argv(
    command: str, fmt: Format, values: dict[str, str], bin_dir: Path
) -> tuple[list[str] | None, str | None]:
    """A command template's arguments, its program taken from the binary directory."""
    argv = [expand(part, values) for part in shlex.split(command)]
    for part in argv:
        leftover = LEFTOVER.search(part)
        if leftover:
            raise HarnessError(f"{fmt.id}: no value for {leftover.group(0)} in `{command}`")
    program = bin_dir / argv[0]
    if not (program.is_file() and os.access(program, os.X_OK)):
        return None, f"{argv[0]} {NOT_BUILT}"
    return [str(program), *argv[1:]], None


def check_argv(fmt: Format, values: dict[str, str], bin_dir: Path) -> tuple[list[str] | None, str | None]:
    return command_argv(str(fmt.check), fmt, values, bin_dir)


def prepare_problems(fmt: Format, staged: "Staged", env: dict[str, str], bin_dir: Path) -> list[str]:
    """Run the harness's `prepare` commands in order; the first one's problems."""
    for command in fmt.harness.get("prepare") or []:
        prefix = f"{PREPARING}{command}`: "
        argv, missing = command_argv(command, fmt, staged.values, bin_dir)
        if argv is None:
            return [prefix + str(missing)]
        code, _, stderr = run_command(argv, staged.work, env)
        problems = exit_problem(code, 0, stderr, prefix)
        if problems:
            return problems
    return []


def check_environment(bin_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
    bregctl = bin_dir / "bregctl"
    if bregctl.is_file():
        env["RSTACK_BREGCTL_BIN"] = str(bregctl)
    env["NO_COLOR"] = "1"
    env[VARIABLE] = MARKER
    env.pop(UNSET_VARIABLE, None)
    runtime = env.get("REGISTRY_CARGO_RUNTIME_LIBRARY_PATH")
    if sys.platform == "darwin" and runtime:
        previous = env.get("DYLD_LIBRARY_PATH")
        env["DYLD_LIBRARY_PATH"] = runtime + (os.pathsep + previous if previous else "")
    return env


def run_command(argv: list[str], work: Path, env: dict[str, str]) -> tuple[int | None, bytes, bytes]:
    try:
        process = subprocess.run(
            argv, cwd=work, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        return None, error.stdout or b"", error.stderr or b""
    return process.returncode, process.stdout, process.stderr


def exit_problem(code: int | None, wanted: int, stderr: bytes, prefix: str = "") -> list[str]:
    if code is None:
        return [f"{prefix}the command did not finish within {TIMEOUT_SECONDS} seconds"]
    if code == wanted:
        return []
    if code < 0:
        return [f"{prefix}killed by signal {-code}"]
    first = next((line.strip() for line in stderr.decode("utf-8", "replace").splitlines() if line.strip()), "")
    return [f"{prefix}exit status {code}, expected {wanted}" + (f": {first}" if first else "")]


def absolute(diag: Any, work: Path) -> Any:
    """A diagnostic whose relative files are joined to the command's directory."""
    if not isinstance(diag, dict):
        return diag
    diag = dict(diag)
    source = diag.get("source")
    if isinstance(source, dict) and isinstance(source.get("file"), str) and not os.path.isabs(source["file"]):
        diag["source"] = dict(source, file=str(work / source["file"]))
    if isinstance(diag.get("related"), list):
        diag["related"] = [
            dict(r, file=str(work / r["file"]))
            if isinstance(r, dict) and isinstance(r.get("file"), str) and not os.path.isabs(r["file"])
            else r
            for r in diag["related"]
        ]
    return diag


def posture_listing(diagnostic: Any) -> bool:
    if not isinstance(diagnostic, dict) or diagnostic.get("severity") != "warning":
        return False
    code = diagnostic.get("code")
    return isinstance(code, str) and code.partition(".")[2].startswith("posture.")


def check_variant(
    fmt: Format, case: Case, argv: list[str], staged: Staged, env: dict[str, str], expected: list[dict[str, Any]]
) -> list[str]:
    wanted = case.expect["exit"]
    code, stdout, stderr = run_command([*argv, "--format", "json", *case.args], staged.work, env)
    problems = exit_problem(code, wanted, stderr)
    problems += marker_problems(stdout, stderr)
    posture_warnings = 0
    if case.expect.get("report", True):
        diagnostics, report = parse_report(stdout.decode("utf-8", "replace"), passive=fmt.passive_report)
        problems += report
        if diagnostics is not None:
            compared = diagnostics
            development = any(argv[index:index + 2] == ["--posture", "development"] for index in range(len(argv)))
            if development:
                compared = [diag for diag in diagnostics if not posture_listing(diag)]
                posture_warnings = len(diagnostics) - len(compared)
            problems += match_problems(expected, [absolute(d, staged.work) for d in compared])
            for index, diag in enumerate(diagnostics):
                kind = fmt.kind
                if development and posture_listing(diag):
                    kind = fmt.harness.get("postureWarningArtifacts", {}).get(diag["code"], kind)
                problems += [f"diagnostic {index}: {p}" for p in shape_problems(diag, kind)]
    if case.human:
        code, stdout, stderr = run_command([*argv, *case.args], staged.work, env)
        problems += exit_problem(code, wanted, stderr, "human run: ")
        problems += marker_problems(stdout, stderr)
        output = stdout.decode("utf-8", "replace") + "\n" + stderr.decode("utf-8", "replace")
        problems += human_problems(expected, output, posture_warnings)
    return problems


def modeline_problems(path: Path, name: str, schema_id: str | None) -> list[str]:
    """How the first line of a file init wrote departs from the schema modeline (CFG-SCHEMA-7)."""
    if schema_id is None:
        return ["the format registers no schema `$id` for the modeline to name"]
    if not path.is_file():
        return [f"init wrote no {name}"]
    first = path.read_text(encoding="utf-8", errors="replace").split("\n", 1)[0].rstrip("\r")
    if not first.startswith(MODELINE):
        return [f"the first line of {name} is not a `{MODELINE}` modeline"]
    named = first[len(MODELINE) :].strip()
    if named == schema_id:
        return []
    local = path.parent / named
    if "://" not in named and local.is_file():
        try:
            document = json.loads(local.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            document = None
        if isinstance(document, dict) and document.get("$id") == schema_id:
            return []
    return [f"the modeline in {name} names neither the format's schema `$id` nor a local copy of that schema"]


def native_kind_schema_problems(path: Path, name: str, kind: str | None, schema_path: str | None, schema_id: str | None) -> list[str]:
    """Bind BReg init's native envelope to the schema selected by its editor kind catalog.

    The native LSP catalog recognizes BRegProject and its exact project version;
    no modeline or generated runtime scaffold is needed for that association.
    Other products retain their existing modeline proof.
    """
    if not path.is_file():
        return [f"init wrote no {name}"]
    if schema_path is None or schema_id is None:
        return ["the native kind association needs a registered schema"]
    document = load_yaml(path)
    schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    if not isinstance(schema, dict) or schema.get("$id") != schema_id:
        return ["the registered schema does not declare its registered identifier"]
    properties = schema.get("properties", {})
    if kind != "BRegProject" or properties.get("kind", {}).get("const") != kind:
        return ["the native editor kind is not bound to the registered schema"]
    if not isinstance(document, dict):
        return ["init did not write a native project mapping"]
    for member in ("apiVersion", "kind"):
        expected = properties.get(member, {}).get("const")
        if expected is None or document.get(member) != expected:
            return [f"init's {member} does not select the registered native schema"]
    return []


def run_init_cell(fmt: Format, bin_dir: Path) -> list[str]:
    """Run the format's init command in a fresh directory and check the modeline of the file it writes."""
    init = fmt.harness["init"]
    work = Path(os.path.realpath(tempfile.mkdtemp(prefix="config-conformance.")))
    try:
        values = {"work": str(work), "directory": str(work / "init")}
        argv, missing = command_argv(init["command"], fmt, values, bin_dir)
        if argv is None:
            return [str(missing)]
        code, stdout, stderr = run_command(argv, work, check_environment(bin_dir))
        problems = exit_problem(code, 0, stderr, "init: ") + marker_problems(stdout, stderr)
        if code == 0:
            if init.get("association") == "native-kind":
                problems += native_kind_schema_problems(work / "init" / init["file"], init["file"], fmt.kind, fmt.schema, fmt.schema_id)
            else:
                problems += modeline_problems(work / "init" / init["file"], init["file"], fmt.schema_id)
        return list(dict.fromkeys(sanitize(problem, str(work)) for problem in problems))
    finally:
        remove_tree(work)


def breg_authored_warnings(registry_file: Path) -> list[dict[str, Any]]:
    """The complete reviewed finding sequence for the external-views example."""
    document = compose(registry_file.read_text(encoding="utf-8"))
    diagnostics = []
    for profile, record_index, record_type, field_index in (
        ("projection-refresh", 0, "licence", 0),
        ("projection-refresh", 1, "licensed-business", 0),
        ("staff-refresh", 0, "licence", 0),
        ("staff-refresh", 1, "licensed-business", 0),
        ("fixture-editor", 0, "licence", 1),
        ("fixture-editor", 1, "licensed-business", 1),
    ):
        prefix = f"/accessProfiles/{profile}/permissions/records"
        suffix = f"readableFields/{field_index}"
        pointer = f"{prefix}/{record_index}/{suffix}"
        _, field = find(document, pointer)
        if not isinstance(field, yaml.ScalarNode):
            raise HarnessError(f"the warning control has no authored scalar at `{pointer}`")
        line, column = mark(field.start_mark)
        diagnostics.append({
            "artifact": "BRegProject",
            "code": "breg.access.profile-higher-classification",
            "message": "this field is more sensitive than its record type's classification; "
                       "verify the profile's scope and purpose before disclosing it",
            "path": pointer,
            "rank": "hygiene",
            "scope": {"file": "registry.yaml", "path": f"{prefix}/@recordType={record_type}/{suffix}"},
            "severity": "warning",
            "source": {"file": str(registry_file), "line": line, "column": column},
            "suggestedAction": "Remove the field from readableFields, or confirm that the "
                               "profile scopes and purposes admit only callers cleared for this classification.",
        })
    return diagnostics


def breg_duplicate_key(file: Path, artifact: str, pointer: str, first: tuple[int, int],
                       second: tuple[int, int]) -> dict[str, Any]:
    return {
        "artifact": artifact,
        "code": "yaml.duplicate-key",
        "message": "the key is already defined in this mapping",
        "path": pointer,
        "related": [{"column": first[1], "file": str(file), "line": first[0],
                     "message": "the first definition", "path": pointer}],
        "severity": "error",
        "source": {"column": second[1], "file": str(file), "line": second[0]},
        "suggestedAction": "Keep one definition of the key.",
    }


def check_breg_warning_answer(argv: list[str], work: Path, env: dict[str, str], phase: str,
                              diagnostics: list[dict[str, Any]], *, refusal: bool = False) -> list[str]:
    code, stdout, stderr = run_command(argv, work, env)
    if marker_problems(stdout, stderr) or any(
        OPERATOR_WARNING_CANARY.encode() in stream for stream in (stdout, stderr)
    ):
        return [f"{BREG_WARNING_CONTROL}{phase}: captured a synthetic input canary"]
    if code != int(refusal) or stderr:
        return [f"{BREG_WARNING_CONTROL}{phase}: unexpected exit status or stderr"]
    status = "domain-refusal" if refusal else "complete"
    try:
        report = json.loads(stdout)
    except ValueError:
        return [f"{BREG_WARNING_CONTROL}{phase}: invalid JSON report"]
    expected_ok = not refusal
    if (not isinstance(report, dict) or report.get("ok") is not expected_ok or report.get("status") != status
            or json.dumps(report.get("diagnostics"), sort_keys=True) != json.dumps(diagnostics, sort_keys=True)):
        return [f"{BREG_WARNING_CONTROL}{phase}: exact diagnostics or report status changed"]
    return []


def breg_warning_controls(root: Path, bin_dir: Path, env: dict[str, str]) -> list[str]:
    """Prove BReg's located warning and duplicate-key diagnostics in a Unicode directory."""
    try:
        authored = (root / "products/breg/examples/external-views/registry.yaml").read_bytes()
        operator = load_yaml(root / "products/breg/examples/minimal/runtime.example.yaml")
        operator["authentication"]["oidc"]["issuers"]["primary"]["allowedClients"] = [
            "licensing-refresh", "officer", "restricted", "staff-app",
        ]
        operator_text = json.dumps(operator, indent=2, ensure_ascii=False) + "\n"
        member = '"maximumConnections": 4'
        if operator_text.count(member) != 1:
            return [f"{BREG_WARNING_CONTROL}the operator example must declare the test pool size"]
        with tempfile.TemporaryDirectory(prefix="config-conformance-é-") as directory:
            work = Path(directory).resolve()
            project = work / "project"
            project.mkdir()
            registry = project / "registry.yaml"
            runtime = work / "runtime.yaml"
            command = [str(bin_dir / "bregctl"), "--format", "json", "check", str(project), "--posture", "production"]
            env = {**env, "REGISTRY_STACK_POSTURE": "production"}
            registry.write_bytes(authored)
            warnings = breg_authored_warnings(registry)
            problems = check_breg_warning_answer(command, work, env, "authored warning baseline", warnings)
            registry.write_bytes(f"kind: {MARKER}\n".encode() + authored)
            duplicate = breg_duplicate_key(registry, "BRegProject", "/kind", (1, 1), (4, 1))
            problems += check_breg_warning_answer(
                command, work, env, "authored duplicate refusal", [duplicate], refusal=True,
            )
            registry.write_bytes(authored)
            command += ["--runtime-config", str(runtime)]
            runtime.write_text(operator_text, encoding="utf-8")
            problems += check_breg_warning_answer(command, work, env, "operator warning baseline", warnings)
            duplicate_member = f'{member}, "maximumConnections": "{OPERATOR_WARNING_CANARY}"'
            runtime.write_text(operator_text.replace(member, duplicate_member), encoding="utf-8")
            duplicate = breg_duplicate_key(
                runtime, "BRegRuntimeConfig", "/database/pool/maximumConnections", (23, 7), (23, 32),
            )
            problems += check_breg_warning_answer(
                command, work, env, "operator duplicate refusal", [*warnings, duplicate], refusal=True,
            )
            return problems
    except (HarnessError, OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as error:
        return [f"{BREG_WARNING_CONTROL}could not stage or run an input ({type(error).__name__})"]


def write_target(fmt: Format, staged: Staged, data: bytes, env: dict[str, str], bin_dir: Path) -> list[str]:
    """Write the mutated example and refresh what the harness derives from it; the problems found."""
    for prefix, code, stderr in after_write(fmt, staged, data, env, bin_dir):
        if problems := exit_problem(code, 0, stderr, prefix):
            return problems
    return []


# The status a shell gives for a command it cannot find.
COMMAND_NOT_FOUND = 127


def after_write(
    fmt: Format, staged: Staged, data: bytes, env: dict[str, str], bin_dir: Path
) -> Iterator[tuple[str, int | None, bytes]]:
    """Write the example, then answer for each `afterWrite` command as it runs."""
    staged.target.write_bytes(data)
    if fmt.harness.get("digests"):
        refresh_digests(staged, fmt.harness["digests"])
    if fmt.harness.get("digestChain"):
        refresh_pins(staged, fmt)
    for command in fmt.harness.get("afterWrite") or []:
        prefix = f"{AFTERWRITE}{command}`: "
        argv, missing = command_argv(command, fmt, staged.values, bin_dir)
        if argv is None:
            yield prefix, COMMAND_NOT_FOUND, str(missing).encode()
            return
        code, _, stderr = run_command(argv, staged.work, env)
        yield prefix, code, stderr


def sweep_limits(
    fmt: Format, case: Case, argv: list[str], staged: Staged, env: dict[str, str], bin_dir: Path, text: str
) -> LimitSweep:
    """Run a limits case: each probe's text through the check command."""

    def read(changed: str) -> tuple[int | None, list[dict[str, Any]], str]:
        for _, prepared, error in after_write(fmt, staged, changed.encode("utf-8"), env, bin_dir):
            # A command that prepares the file reads it too. Where it refuses
            # the file, or finds something the file names missing, the check
            # still runs, to answer for each value. A crash or a timeout says
            # nothing about a value.
            if prepared in (1, 3):
                break
            if prepared != 0:
                return prepared, [], error.decode("utf-8", "replace")
        code, stdout, stderr = run_command([*argv, "--format", "json", *case.args], staged.work, env)
        diagnostics, _ = parse_report(stdout.decode("utf-8", "replace"))
        errors = []
        for diag in (absolute(item, staged.work) for item in diagnostics or []):
            place = diag.get("source") if isinstance(diag, dict) else None
            if isinstance(place, dict) and diag.get("severity") == "error" and normalized(place.get("file")) == str(staged.target):
                errors.append({"code": str(diag.get("code")), "path": str(diag.get("path"))})
        return code, errors, stderr.decode("utf-8", "replace")

    return LimitSweep(fmt, case.mutation[LIMITS]["kind"], text, read).run()


def run_cell(root: Path, fmt: Format, case: Case, bin_dir: Path, unstated: list[str] | None = None) -> list[str]:
    """Run one case against one format; the problems found, sanitized."""
    if case.run == "init":
        return run_init_cell(fmt, bin_dir)
    staged = stage(root, fmt)
    try:
        argv, missing = check_argv(fmt, staged.values, bin_dir)
        if argv is None:
            return [str(missing)]
        env = check_environment(bin_dir)
        problems = prepare_problems(fmt, staged, env, bin_dir)
        if problems:
            return [sanitize(problem, str(staged.work)) for problem in problems]
        if fmt.id == "breg/project" and case.id == BASELINE:
            problems = breg_warning_controls(root, bin_dir, env)
        text = prepare_example(staged.target.read_text(encoding="utf-8"), fmt, staged.values)
        if case.operation == LIMITS:
            sweep = sweep_limits(fmt, case, argv, staged, env, bin_dir, text)
            if unstated is not None:
                unstated += [f"{fmt.id} {line}" for line in sweep.unstated]
            return [sanitize(problem, str(staged.work)) for problem in sweep.problems]
        for variant in mutate(text, case.mutation, fmt):
            if staged.target.is_symlink():
                staged.target.unlink()
            written = variant.finish(variant.text, staged) if variant.finish else variant.text
            after = write_target(fmt, staged, encode(written, case.encoding), env, bin_dir)
            if after:
                return [sanitize(problem, str(staged.work)) for problem in after]
            expected = resolve_expected(
                case.expect, case.operation, variant, str(staged.target), fmt.id, str(staged.project)
            )
            problems += check_variant(fmt, case, argv, staged, env, expected)
        return list(dict.fromkeys(sanitize(problem, str(staged.work)) for problem in problems))
    finally:
        remove_tree(staged.work)


def run_cells(
    root: Path, cells: list[tuple[Format, Case]], bin_dir: Path, jobs: int, unstated: list[str] | None = None
) -> dict[tuple[str, str], list[str]]:
    def run(cell: tuple[Format, Case]) -> tuple[tuple[str, str], list[str]]:
        fmt, case = cell
        return (fmt.id, case.id), run_cell(root, fmt, case, bin_dir, unstated)

    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        return dict(pool.map(run, cells))


# --------------------------------------------------------------------------
# Command line


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root")
    parser.add_argument("--bin-dir", type=Path, help="directory of built binaries (default: $CARGO_TARGET_DIR/debug, else <root>/target/debug)")
    parser.add_argument("--strict", action="store_true", help="also fail on stale or unacknowledged entries")
    parser.add_argument("--matrix", action="store_true", help="print one `format<TAB>case<TAB>status` line per cell")
    parser.add_argument("--verbose", action="store_true", help="also print expected failures and inapplicable cells")
    parser.add_argument(
        "--write-expected-failures", action="store_true", help="rewrite expected-failures.yaml from this run"
    )
    parser.add_argument(
        "--unstated", action="store_true",
        help="also list values the `limits` cases found a product rule refuses and the schema accepts",
    )
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1), help="cells run at once")
    parser.add_argument("--only-format", action="append", default=[], help="run only this format (repeatable)")
    parser.add_argument("--only-case", action="append", default=[], help="run only this case (repeatable)")
    return parser.parse_args(argv)


@dataclass
class Plan:
    reached: list[Format]
    skipped: dict[str, str]
    cases: list[Case]
    cells: list[tuple[Format, Case]]
    inapplicable: dict[tuple[str, str], str]
    # Formats whose check is not reached but whose harness declares `init`:
    # they get the `run: init` cells only.
    init_only: list[Format] = field(default_factory=list)


def sweep_cell(case: Case, mapping: str) -> Case:
    """The cell of a sweep case that covers one mapping."""
    mutation = {SWEEP: dict(case.mutation[SWEEP], **{"in": mapping})}
    return dataclasses.replace(case, id=f"{case.id}#{mapping}", of=case.id, mutation=mutation)


def names_case(case_id: str, cases: list[Case]) -> bool:
    """Whether an id names a corpus case, or one mapping of a sweep case (`<case>#<pointer>`)."""
    base, separator, _ = case_id.partition("#")
    return any(case.id == base and (not separator or case.operation == SWEEP) for case in cases)


def plan(root: Path, formats: list[Format], cases: list[Case], harness: dict[str, dict[str, Any]]) -> Plan:
    reached, skipped = partition_formats(formats)
    reached = [fmt.with_harness(harness.get(fmt.id, {})) for fmt in reached]
    init_only = [
        fmt.with_harness(harness[fmt.id]) for fmt in formats if fmt.id in skipped and harness.get(fmt.id, {}).get("init")
    ]
    cells, inapplicable = [], {}
    # The cells of each sweep case, by the mapping each covers, in the order
    # the reached formats first show them.
    swept: dict[str, dict[str, Case]] = {case.id: {} for case in cases}
    for fmt in reached:
        text = prepare_example((root / str(fmt.example)).read_text(encoding="utf-8"), fmt, {})
        if fmt.bounded_json:
            try:
                json.loads(text)
            except ValueError:
                raise HarnessError(f"{fmt.id}: the example is not JSON") from None
        for case in cases:
            if fmt.passive_report and case.id in JSON_CASES:
                case = dataclasses.replace(
                    case, args=[*case.args, "--deny-warnings"], human=case.id == INTEGER_BOUNDARY_SWEEP,
                )
            why = not_applicable(case, fmt)
            variants = []
            if why is None and case.run is None:
                try:
                    variants = mutate(text, case.mutation, fmt)
                except NotApplicable as error:
                    why = str(error)
            if why is not None:
                if fmt.bounded_json and case.id in JSON_CASES:
                    raise HarnessError(f"{fmt.id}: JSON check must exercise {case.id}: {why}")
                inapplicable[(fmt.id, case.id)] = why
            elif case.operation == SWEEP:
                for variant in variants:
                    mapping = variant.sites[0].values["mapping"]
                    if mapping not in swept[case.id]:
                        swept[case.id][mapping] = sweep_cell(case, mapping)
                    cells.append((fmt, swept[case.id][mapping]))
            else:
                cells.append((fmt, case))
    for fmt in init_only:
        for case in cases:
            if case.run is not None:
                why = not_applicable(case, fmt)
                if why is None:
                    cells.append((fmt, case))
                else:
                    inapplicable[(fmt.id, case.id)] = why
    listed = [item for case in cases for item in (case, *swept[case.id].values())]
    return Plan(reached, skipped, listed, cells, inapplicable, init_only)


def validate_ids(
    expected: ExpectedFailures,
    formats: list[Format],
    cases: list[Case],
    harness: dict[str, Any],
    only_formats: set[str] | None = None,
) -> None:
    """Validate the whole registry, or references applicable to selected formats.

    Corpus-wide inapplicable case references remain shared in either mode.
    Unknown selectors are refused separately before a scoped validation.
    """
    format_ids = {fmt.id for fmt in formats}
    case_ids = {case.id for case in cases}
    passive = {fmt.id for fmt in formats if fmt.passive_report}
    if any(fmt.bounded_json for fmt in formats) and not JSON_CASES <= case_ids:
        raise HarnessError("the corpus needs the baseline and integer boundary sweep for bounded JSON")
    for format_id in harness:
        if only_formats is not None and format_id not in only_formats:
            continue
        if format_id not in format_ids:
            raise HarnessError(f"formats.yaml names {format_id}, which the registry does not")
    for format_id, case_id in expected.failures:
        if only_formats is not None and format_id not in only_formats:
            continue
        if format_id not in format_ids:
            raise HarnessError(f"expected-failures.yaml names format {format_id}, which the registry does not")
        if format_id in passive:
            raise HarnessError(f"passive report {format_id} cannot have an expected-failure waiver")
        if not names_case(case_id, cases):
            raise HarnessError(f"expected-failures.yaml names case {case_id}, which the corpus does not")
    for format_id in expected.unreached:
        if only_formats is not None and format_id not in only_formats:
            continue
        if format_id not in format_ids:
            raise HarnessError(f"expected-failures.yaml names format {format_id}, which the registry does not")
        if format_id in passive:
            raise HarnessError(f"passive report {format_id} cannot have an unreached waiver")
    for case_id in expected.inapplicable:
        if case_id not in case_ids:
            raise HarnessError(f"expected-failures.yaml names case {case_id}, which the corpus does not")
    for case in cases:
        for diagnostic in case.expect.get("diagnostics") or []:
            for format_id in diagnostic.get("formats") or []:
                if only_formats is not None and format_id not in only_formats:
                    continue
                if format_id not in format_ids:
                    raise HarnessError(f"case {case.id} names format {format_id}, which the registry does not")


def validate_selectors(args: argparse.Namespace, formats: list[Format], cases: list[Case]) -> None:
    """A selector that names nothing would run no cell and report a clean run."""
    format_ids = {fmt.id for fmt in formats}
    case_ids = {case.id for case in cases}
    for format_id in args.only_format:
        if format_id not in format_ids:
            raise HarnessError(f"--only-format names {format_id}, which the registry does not")
    for case_id in args.only_case:
        if case_id not in case_ids:
            raise HarnessError(f"--only-case names {case_id}, which the corpus does not")


def default_bin_dir(root: Path) -> Path:
    """Where cargo puts debug binaries: `CARGO_TARGET_DIR` when set, else `<root>/target`."""
    target = os.environ.get("CARGO_TARGET_DIR")
    return (Path(target) if target else root / "target") / "debug"


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if (args.only_format or args.only_case) and (args.strict or args.write_expected_failures):
        print("run-config-conformance: error: --only-format and --only-case run part of the matrix;"
              " they cannot be combined with --strict or --write-expected-failures", file=sys.stderr)
        return 2
    root = Path(os.path.realpath(args.root))
    bin_dir = Path(os.path.realpath(args.bin_dir or default_bin_dir(root)))
    corpus = root / CORPUS
    expected_path = corpus / "expected-failures.yaml"
    try:
        formats = load_registry(root / REGISTRY)
        cases = load_cases(corpus / "cases")
        harness = load_harness(corpus / "formats.yaml")
        expected = load_expected_failures(expected_path)
        validate_selectors(args, formats, cases)
        validate_ids(expected, formats, cases, harness, set(args.only_format) if args.only_format else None)
        if not any(case.id == BASELINE for case in cases):
            raise HarnessError(f"the corpus has no `{BASELINE}` case")
        selected = [f for f in formats if not args.only_format or f.id in args.only_format]
        chosen = [c for c in cases if not args.only_case or c.id in args.only_case or c.id == BASELINE]
        work = plan(root, selected, chosen, harness)
        baselines = [(fmt, case) for fmt, case in work.cells if case.id == BASELINE]
        results = run_cells(root, baselines, bin_dir, args.jobs)
        # A format whose baseline fails gets no other check cell: its one
        # expected failure is the baseline's. An init cell does not read the
        # example, so it runs regardless.
        others, blocked = [], []
        for fmt, case in work.cells:
            if case.id == BASELINE:
                continue
            if case.run is None and results[(fmt.id, BASELINE)]:
                blocked.append((fmt.id, case.id))
            else:
                others.append((fmt, case))
        unstated: list[str] = []
        results.update(run_cells(root, others, bin_dir, args.jobs, unstated))
        if args.unstated:
            print("\n".join(f"unstated {line}" for line in sorted(set(unstated))))
    except HarnessError as error:
        print(f"run-config-conformance: error: {error}", file=sys.stderr)
        return 1
    return report(args, work, results, expected, expected_path, blocked)


def report(
    args: argparse.Namespace,
    work: Plan,
    results: dict[tuple[str, str], list[str]],
    expected: ExpectedFailures,
    expected_path: Path,
    blocked: list[tuple[str, str]] | None = None,
) -> int:
    status = statuses(results, expected)
    for cell in blocked or []:
        status[cell] = "blocked"
    for cell in work.inapplicable:
        status[cell] = "not applicable"
    partial = bool(args.only_format or args.only_case)
    for format_id, why in work.skipped.items():
        print(f"skipped {format_id}: {why}")
    unreached = {f: why for f, why in work.skipped.items() if why != "no check command"}
    applies = Counter(case.corpus_id for _, case in work.cells)
    inapplicable = {}
    for case in work.cases:
        if not applies[case.corpus_id]:
            reasons = [why for (_, case_id), why in work.inapplicable.items() if case_id == case.id]
            inapplicable[case.id] = inapplicable_reason(case, reasons)

    if args.write_expected_failures:
        failures, refused = {}, []
        passive = {fmt.id for fmt in work.reached if fmt.passive_report}
        for cell, problems in results.items():
            if problems and (cell[0] in passive or any(unmaskable(problem) for problem in problems)):
                refused.append(cell)
            elif problems:
                failures[cell] = Listed(reason(problems), digest(problems))
        value = ExpectedFailures(failures, unreached, inapplicable)
        write_expected_failures(expected_path, value, [case.id for case in work.cases])
        for format_id, case_id in refused:
            print(f"FAIL {format_id} {case_id}")
            print(f"  not recorded: {NEVER_EXPECTED}")
            for problem in results[(format_id, case_id)]:
                print(f"  {problem}")
        print(
            f"wrote {expected_path.name}: {plural(len(failures), 'expected failure')}, "
            f"{plural(len(unreached), 'unreached format')}, {plural(len(inapplicable), 'inapplicable case')}"
        )
        return 1 if refused else 0

    if args.matrix:
        for fmt in work.reached + work.init_only:
            for case in work.cases:
                if (fmt.id, case.id) in status:
                    print(f"{fmt.id}\t{case.id}\t{status[(fmt.id, case.id)]}")
    for (format_id, case_id), problems in results.items():
        cell_status = status[(format_id, case_id)]
        if cell_status == "fail" or (cell_status == "expected failure" and args.verbose):
            print(f"{cell_status.upper()} {format_id} {case_id}")
            listed = expected.failures.get((format_id, case_id))
            if cell_status == "fail" and listed is not None:
                print(f"  listed in expected-failures.yaml, but {unmasked(problems, listed)}")
            for problem in problems:
                print(f"  {problem}")
    if args.verbose:
        for (format_id, case_id), why in work.inapplicable.items():
            print(f"not applicable {format_id} {case_id}: {why}")

    stale = [f"stale: {f} {c} now passes" for (f, c), s in status.items() if s == "stale"]
    stale += [f"stale: {f} {c} is blocked by its failing baseline" for (f, c) in expected.failures if status.get((f, c)) == "blocked"]
    stale += [f"stale: {f} {c} no longer applies" for (f, c) in expected.failures if status.get((f, c)) == "not applicable"]
    strict_problems = []
    if not partial:
        stale += [f"stale: {f} {c} no longer runs" for (f, c) in expected.failures if (f, c) not in status]
        stale += [f"stale: {f} is now reached" for f in expected.unreached if f not in unreached]
        stale += [f"stale: case {c} now applies" for c in expected.inapplicable if c not in inapplicable]
        strict_problems += [
            f"{f} has a check command but is not reached: {why}" for f, why in unreached.items() if f not in expected.unreached
        ]
        strict_problems += [
            f"case {c} applies to no format: {why}" for c, why in inapplicable.items() if c not in expected.inapplicable
        ]
    for line in stale + strict_problems:
        print(line)

    counts = Counter(status.values())
    print(
        f"{plural(len(status), 'cell')}: {counts['pass']} pass, {plural(counts['expected failure'], 'expected failure')}, "
        f"{counts['fail']} fail, {counts['stale']} stale, {counts['blocked']} blocked, "
        f"{counts['not applicable']} not applicable"
    )
    if counts["fail"]:
        return 1
    if args.strict and (stale or strict_problems):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
