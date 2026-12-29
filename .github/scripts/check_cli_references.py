#!/usr/bin/env python3
"""Refuse a written command whose subcommand or flag does not exist.

Help text, refusals, scripts and documentation name commands for a person to
run. When a command is renamed or removed, nothing else tells that text. This
gate reads each command written in the places below and looks up its
subcommands and long flags in `crates/registry-cli-docs/catalog.json` and the
two Flow workspace references. Tests hold these to the binaries' own Clap trees.

It reads a command:

- in backticks, in Rust source and in Markdown;
- on a line of a shell block in Markdown;
- on a line of a shell script.

Limits:

- Text that starts with a binary name and continues with a placeholder or a
  word that no command could be, such as `bregctl <COMMAND>`, ends there.
- A value is checked only for a flag that is limited to named values, and
  positional arguments are not checked. Neither is what follows a hidden
  command or flag, which the catalog leaves out.
- A changelog, a release note and an archived page describe older releases, so
  they are left out. So is a line that names an old command on purpose, or that
  quotes a label or a message, when it or the line above carries `cli-reference: allow <reason>`.
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CATALOG = "crates/registry-cli-docs/catalog.json"
FLOW_REFERENCES = ("crates/registry-flow/cli-reference.json", "crates/registry-flow-host/cli-reference.json")
RSTACK = "crates/registry-rstack/src/cli.rs"
ALLOW = re.compile(r"cli-reference: allow \w")
# These hold text about older releases, or test text that is wrong on purpose.
LEFT_OUT = re.compile(
    r"(?:^|/)(?:CHANGELOG|SECURITY-REVIEW-NOTES)[^/]*$|changelog|release-notes|^release/(?!docker)|^external/|^prototypes/"
    r"|(?:^|/)archive|^docs/site/src/content/docs/(?:reference/)?api-stability|test_check_cli_references\.py$"
)
SPAN = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
FENCE = re.compile(r"^\s*(```+|~~~+)\s*(\w*)")
SHELL = {"", "sh", "bash", "shell", "console", "zsh"}
WORD = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
LONG = re.compile(r"--[a-z][a-z0-9-]*")
# `rstack <product>` runs the product's own tool, as `product_help` in its cli.rs maps them.
DELEGATED = re.compile(rf'"({WORD.pattern})" => "([\w-]+)",')
# These binary names are also ordinary words, so a span in prose can start with one.
PLAIN_WORD = re.compile(r"[a-z]+(?<!ctl)(?<!rstack)$")
HIDDEN = re.compile(r"#\[(?:command|arg)\(([^\]]*\bhide = true[^\]]*)\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\(crate\))? )?(\w+)")


@dataclass
class Command:
    invocation: str
    # Each long flag: None when it takes no value, else the values it is limited to, if any.
    options: dict[str, tuple[str, ...] | None] = field(default_factory=dict)
    subcommands: dict[str, "Command"] = field(default_factory=dict)
    takes_arguments: bool = False

    def anywhere(self, flag: str) -> bool:
        return flag in self.options or any(child.anywhere(flag) for child in self.subcommands.values())


def read_command(entry: Mapping, inherited: Mapping[str, tuple[str, ...] | None] | None = None, *,
                 inherit_options: bool = True) -> Command:
    options: dict[str, tuple[str, ...] | None] = {"--help": None, "--version": None, **(inherited or {})}
    for option in entry["options"]:
        values = tuple(option["possible_values"]) if "<" in option["display"] else None
        options |= {name: values for name in LONG.findall(option["display"])}
    command = Command(entry["invocation"], options, takes_arguments=bool(entry["arguments"]))
    for child in entry["subcommands"]:
        command.subcommands[child["name"]] = read_command(
            child, options if inherit_options else None, inherit_options=inherit_options
        )
    if command.subcommands:
        command.subcommands.setdefault("help", Command(f"{command.invocation} help", options, takes_arguments=True))
    return command


def managed_flow(command: Command) -> Command:
    # The launcher accepts --format on either side of the action and translates
    # human to text. Keep the original command trees strict for native calls.
    return replace(
        command,
        options={**command.options, "--format": ("human", "text", "json")},
        subcommands={name: managed_flow(child) for name, child in command.subcommands.items()},
    )


def read_catalog(text: str, delegated: Mapping[str, str], companions: Iterable[Mapping] = ()) -> dict[str, Command]:
    catalog = {entry["name"]: read_command(entry) for entry in json.loads(text)["binaries"]}
    for entry in companions:
        catalog[entry["name"]] = read_command(entry, inherit_options=False)
    for product, tool in delegated.items():
        catalog["rstack"].subcommands[product] = catalog[tool]
    # Only the launcher selects these companions.
    if "flow" in delegated:
        flow = catalog["flow"]
        commands = {**flow.subcommands, "host": catalog["flow-host"], "runtime": catalog["flow-runtime"]}
        catalog["rstack"].subcommands["flow"] = managed_flow(replace(flow, subcommands=commands))
    # Everything after `evidencectl runtime` goes to `evidence` as it stands.
    catalog["evidencectl"].subcommands["runtime"] = catalog["evidence"]
    return catalog


def hidden_names(sources: Iterable[str]) -> frozenset[str]:
    """Name the commands and flags that Clap leaves out of the catalog."""
    names = set()
    for text in sources:
        for match in HIDDEN.finditer(text):
            flag = "--" if match[0].startswith("#[arg") else ""
            given = re.search(r'\b(?:name|long) = "([^"]+)"', match[1])
            kebab = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", match[2]).lower().replace("_", "-")
            names.add(flag + (given[1] if given else kebab))
            if "registry_rstack_dev::COMMAND" in match[1]:
                names.add("rstack-dev")
    return frozenset(names)


def problem(text: str, catalog: Mapping[str, Command], hidden: frozenset[str] = frozenset(), *, is_prose: bool = False) -> str | None:
    """Say what is wrong with one written command, or None."""
    text = re.sub(r"\s+#\s.*$", "", text.strip().removeprefix("$ "))
    text = re.sub(r"<[^<>]+>", "<value>", text)
    try:
        words = shlex.split(text, posix=True)
    except ValueError:
        words = text.split()
    if words and re.match(r"\w+=\(", words[0]):
        return None
    while words and re.fullmatch(r"\w+=.*", words[0]):
        words = words[1:]
    if not words or words[0] not in catalog:
        return None
    command = catalog[words[0]]
    words_only = is_prose and PLAIN_WORD.match(words[0]) is not None
    index = 1
    while index < len(words):
        word = words[index]
        index += 1
        if word in {"|", "||", "&&", ";", "&", "--", ">", ">>", "<", "2>&1"} or word.startswith(("|", ">")):
            break
        if LONG.fullmatch(flag := word.split("=", 1)[0]):
            if flag in hidden:
                break
            if flag not in command.options:
                # Prose may name a flag beside its binary and leave the command out.
                if index == 2 and is_prose and command.anywhere(flag):
                    break
                return f"`{command.invocation}` has no flag `{flag}`"
            limited = command.options[flag]
            if limited is None:
                continue
            value = word.partition("=")[2]
            if "=" not in word and index < len(words):
                value = words[index]
                index += 1
            # An upper-case word without a digit is a placeholder.
            if limited and value not in limited and WORD.fullmatch(value.lower()) and not re.fullmatch(r"[A-Z]+", value):
                return f"`{command.invocation} {flag}` does not take `{value}`"
        elif word in command.subcommands:
            command = command.subcommands[word]
        elif command.takes_arguments:
            continue
        elif not WORD.fullmatch(word) or word in hidden or words_only:
            break
        else:
            return f"`{command.invocation}` has no command `{word}`"
    return None


def markdown_commands(text: str) -> Iterator[tuple[int, str]]:
    fence, language, pending, start = "", "", "", 0
    for number, line in enumerate(text.splitlines(), 1):
        mark = FENCE.match(line)
        if mark and not fence:
            fence, language = mark[1], mark[2].lower()
        elif mark and mark[1].startswith(fence):
            fence, pending = "", ""
        elif fence:
            if language in SHELL:
                start = start if pending else number
                pending += line.strip()
                if pending.endswith("\\"):
                    pending = pending[:-1] + " "
                else:
                    yield start, pending
                    pending = ""
        else:
            for span in SPAN.finditer(line):
                yield number, span[1]


def rust_commands(text: str) -> Iterator[tuple[int, str]]:
    # A string literal continues over a line that ends in a backslash.
    for match in re.finditer(r"(?<!`)`([a-z][^`\"{}]{2,300})`(?!`)", text):
        code = re.sub(r"\\\n\s*|\n\s*(?://[/!]?)?\s*", " ", match[1])
        yield text.count("\n", 0, match.start()) + 1, code


def shell_commands(text: str) -> Iterator[tuple[int, str]]:
    pending, start, heredoc = "", 0, ""
    for number, line in enumerate(text.splitlines(), 1):
        if heredoc:
            heredoc = "" if line.strip() == heredoc else heredoc
            continue
        if opened := re.search(r"<<-?\s*['\"]?(\w+)['\"]?", line):
            heredoc = opened[1]
        start = start if pending else number
        pending += line.strip()
        if pending.endswith("\\"):
            pending = pending[:-1] + " "
        else:
            yield start, pending
            pending = ""


READERS = {".md": markdown_commands, ".mdx": markdown_commands, ".rs": rust_commands, ".sh": shell_commands}


def violations(
    path: str, text: str, catalog: Mapping[str, Command], hidden: frozenset[str] = frozenset()
) -> Iterator[str]:
    reader = READERS.get(Path(path).suffix)
    if reader is None or LEFT_OUT.search(path):
        return
    lines = text.splitlines()
    for number, code in reader(text):
        if any(ALLOW.search(near) for near in lines[max(0, number - 2) : number]):
            continue
        if wrong := problem(code, catalog, hidden, is_prose=path.endswith((".md", ".mdx"))):
            yield f"{path}:{number}: {wrong}"


def main() -> int:
    launcher = (ROOT / RSTACK).read_text(encoding="utf-8")
    delegated = dict(DELEGATED.findall(launcher[launcher.index("fn product_help(") :].split("};", 1)[0]))
    companions = [json.loads((ROOT / path).read_text(encoding="utf-8")) for path in FLOW_REFERENCES]
    catalog = read_catalog((ROOT / CATALOG).read_text(encoding="utf-8"), delegated, companions)
    hidden = hidden_names(path.read_text(encoding="utf-8") for path in sorted((ROOT / "crates").glob("*/src/**/*.rs")))
    tracked = subprocess.run(
        ("git", "ls-files", "-z", "*.md", "*.mdx", "*.rs", "*.sh"), cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.split("\0")
    found = [
        violation
        for path in tracked
        if path and (ROOT / path).is_file() and not (ROOT / path).is_symlink()
        for violation in violations(path, (ROOT / path).read_text(encoding="utf-8", errors="replace"), catalog, hidden)
    ]
    if found:
        print("written commands that no binary accepts:", file=sys.stderr)
        for violation in found:
            print(f"- {violation}", file=sys.stderr)
        print(f"\nThe commands are listed in {CATALOG} and the Flow CLI references. Correct the text, or mark a deliberate mention of a "
              "removed command with `cli-reference: allow <reason>`.", file=sys.stderr)
        return 1
    print(f"every command written in {len(tracked) - 1} files exists in {len(catalog)} binaries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
