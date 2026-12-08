#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Move legacy display members in authored BReg projects and modules."""

import argparse
import os
import stat
import sys
import tempfile
from pathlib import Path

import yaml

API_VERSIONS = {
    "BRegProject": "id.registrystack.org/formats/breg/project/v1",
    "BRegModule": "id.registrystack.org/formats/breg/module/v1",
}
# Match the authored reader bounds in CFG-YAML-6.
MAX_DOCUMENT_BYTES = 1024 * 1024
MAX_DOCUMENT_DEPTH = 128
WORDS = frozenset(("label", "description"))
DISPLAY = WORDS | {"titleField"}
PRESENTATION = frozenset(("purpose", "group"))
MODEL = DISPLAY | PRESENTATION

# These are authored positions in the pre-conversion project and module
# schemas. Payloads, such as a literal in an Action effect, have no entry.
RECORD_MEMBERS = {
    ("fields", "[]"): DISPLAY,
    ("derived", "[]", "fields", "[]"): DISPLAY,
    ("accessProfiles", "*"): WORDS,
    ("hooks", "[]"): WORDS,
}
COMMON_TARGETS = {
    ("recordTypes", "*"): MODEL,
    **{("recordTypes", "*", *path): keys for path, keys in RECORD_MEMBERS.items()},
    ("actions", "*"): MODEL,
    ("actions", "*", "inputs", "[]"): DISPLAY,
    ("actions", "*", "execution", "proposal", "additionalForms", "*", "inputs", "[]"): DISPLAY,
    ("actions", "*", "execution", "proposal", "hooks", "[]"): WORDS,
    ("actions", "*", "execution", "proposal", "submitGuards", "identity", "[]"): {"label"},
}
PROJECT_TARGETS = {
    ("project",): DISPLAY,
    ("datasets", "*"): DISPLAY,
    ("reviewAuthorities", "*"): DISPLAY,
    ("externalRecordTypes", "*"): DISPLAY,
    ("accessProfiles", "*"): WORDS,
    ("statisticalDatasets", "*"): WORDS,
    ("statisticalDatasets", "*", "measures", "*"): WORDS,
}
MODULE_TARGETS = {
    ("extendRecordTypes", "*", *path): keys for path, keys in RECORD_MEMBERS.items()
}


class ConversionError(Exception):
    """The input cannot be converted without an author decision."""


def pointer(path):
    return "/" + "/".join(str(part).replace("~", "~0").replace("/", "~1") for part in path)


def at(path, message):
    return ConversionError(f"{pointer(path)} {message}")


def parse(text):
    try:
        tokens = list(yaml.scan(text, Loader=yaml.BaseLoader))
        refused = {
            yaml.tokens.AnchorToken: "anchor",
            yaml.tokens.AliasToken: "alias",
            yaml.tokens.TagToken: "explicit tag",
        }
        for token in tokens:
            if name := refused.get(type(token)):
                mark = token.start_mark
                raise ConversionError(
                    f"{mark.line + 1}:{mark.column + 1} expand the YAML {name} before conversion"
                )
        return yaml.compose(text, Loader=yaml.BaseLoader), tokens
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        place = f"{mark.line + 1}:{mark.column + 1} " if mark is not None else ""
        raise ConversionError(f"{place}invalid YAML") from None
    except RecursionError:
        raise ConversionError("the YAML is too deeply nested") from None


def mapping(node, path):
    if not isinstance(node, yaml.MappingNode):
        raise at(path, "expected a mapping")
    result = {}
    for key, value in node.value:
        if not isinstance(key, yaml.ScalarNode) or (key.style is None and key.value == "<<"):
            raise at(path, "expected scalar keys without YAML merge keys")
        if key.value in result:
            mark = key.start_mark
            raise at(path, f"duplicate key at {mark.line + 1}:{mark.column + 1}")
        result[key.value] = key, value
    return result


def structure(node, path=()):
    # Reparse and compare these trees after the source edits. This keeps
    # ordering of lists and decoded scalar spellings in every payload.
    if isinstance(node, (yaml.MappingNode, yaml.SequenceNode)) and len(path) >= MAX_DOCUMENT_DEPTH:
        raise at(path, "the YAML is too deeply nested")
    if isinstance(node, yaml.MappingNode):
        return {
            name: structure(child, (*path, name))
            for name, (_, child) in mapping(node, path).items()
        }
    if isinstance(node, yaml.SequenceNode):
        return [structure(child, (*path, index)) for index, child in enumerate(node.value)]
    return node.value if isinstance(node, yaml.ScalarNode) else None


def authored_nodes(node, pattern, path=()):
    if not pattern:
        yield path, node
        return
    segment, *rest = pattern
    if segment == "[]":
        if not isinstance(node, yaml.SequenceNode):
            raise at(path, "expected a list")
        for index, child in enumerate(node.value):
            yield from authored_nodes(child, rest, (*path, index))
    else:
        members = mapping(node, path)
        names = members if segment == "*" else (segment,)
        for name in names:
            if name in members:
                yield from authored_nodes(members[name][1], rest, (*path, name))


def line_start(text, index):
    return text.rfind("\n", 0, index) + 1


def after_line(text, index):
    end = text.find("\n", index)
    return len(text) if end < 0 else end + 1


def dedent(text, amount):
    prefix = " " * amount
    return "".join(
        line[len(prefix):] if line.startswith(prefix) else line
        for line in text.splitlines(keepends=True)
    )


def flow_entries(text, value, path):
    start = value.start_mark.index + 1
    entries = []
    for key, child in value.value:
        key_at = key.start_mark.index
        if "#" in text[start:key_at] or "#" in text[key.end_mark.index:child.start_mark.index]:
            raise at(path, "put comments beside the display mapping before converting it")
        start = child.end_mark.index
        entries.append((key.value, text[key_at:start]))
    if "#" in text[start:value.end_mark.index - 1]:
        raise at(path, "put comments beside the display mapping before converting it")
    return entries


def flow_edits(text, tokens, parent, key, value, path):
    start, end = key.start_mark.index, value.end_mark.index
    flat = []
    presentation = []
    for name, entry in flow_entries(text, value, path):
        (presentation if name in PRESENTATION else flat).append(entry)
    if presentation:
        quote = key.style or ""
        flat.append(f"{quote}presentation{quote}: {{" + ", ".join(presentation) + "}")
    if not flat:
        index = next(i for i, (member, _) in enumerate(parent.value) if member is key)
        before = parent.value[index - 1][1].end_mark.index if index else start
        after = (
            parent.value[index + 1][0].start_mark.index
            if index + 1 < len(parent.value)
            else parent.end_mark.index
        )
        commas = [
            token.start_mark.index
            for token in tokens
            if isinstance(token, yaml.tokens.FlowEntryToken)
            and (before <= token.start_mark.index < start or end <= token.start_mark.index < after)
        ]
        if commas:
            yield commas[-1], commas[-1] + 1, ""
    yield start, end, ", ".join(flat)


def block_edit(text, parent, key, value, path):
    start = line_start(text, key.start_mark.index)
    prefix = text[start:key.start_mark.index]
    if prefix.strip() not in ("", "-"):
        raise at(path, "write the display mapping as an ordinary named member before converting it")
    indent = " " * key.start_mark.column
    header_end = after_line(text, key.start_mark.index)
    newline = "\r\n" if text[start:header_end].endswith("\r\n") else "\n"
    parts = []
    if value.flow_style:
        end = after_line(text, value.end_mark.index)
        comment = text[value.end_mark.index:end].strip()
        fields = flow_entries(text, value, path)
        children = [
            (name, indent + entry + newline, indent + "  " + entry + newline)
            for name, entry in fields
        ]
    else:
        members = value.value
        first = members[0][0]
        shift = first.start_mark.column - key.start_mark.column
        if shift <= 0:
            raise at(path, "indent the display members below the display key")
        comment = text[key.end_mark.index:header_end].partition(":")[2].strip()
        first_line = line_start(text, first.start_mark.index)
        previous_comments = text[header_end:first_line]
        end_mark = members[-1][1].end_mark
        end = end_mark.index if end_mark.column == 0 else after_line(text, end_mark.index)
        children = []
        for index, (member, _) in enumerate(members):
            next_line = end
            if index + 1 < len(members):
                next_line = line_start(text, members[index + 1][0].start_mark.index)
            chunk = text[line_start(text, member.start_mark.index):next_line]
            if not chunk.endswith("\n"):
                chunk += newline
            children.append((member.value, dedent(chunk, shift), chunk))
    if comment:
        if not comment.startswith("#"):
            raise at(path, "move the display members onto their own lines before converting")
        parts.append(indent + comment + newline)
    if not value.flow_style:
        parts.append(dedent(previous_comments, shift))
    grouped = "".join(nested for name, _, nested in children if name in PRESENTATION)
    for name, flat, _ in children:
        if name in PRESENTATION:
            if grouped:
                parts.append(indent + "presentation:" + newline + grouped)
                grouped = ""
        else:
            parts.append(flat)
    if not children and len(parent.value) == 1:
        parts.append(indent + "{}" + newline)
    replacement = "".join(parts)
    if replacement:
        if prefix.strip() == "-":
            # Keep the sequence marker when display was the first entry.
            if replacement.startswith(indent):
                replacement = prefix + replacement[len(indent):]
            else:
                replacement = prefix.rstrip() + newline + replacement
        if end == len(text) and not text.endswith("\n"):
            replacement = replacement.rstrip("\r\n")
    elif prefix.strip() == "-":
        replacement = prefix.rstrip() + newline
    return start, end, replacement


def convert(text):
    root, tokens = parse(text)
    expected = structure(root)
    kind = expected.get("kind") if isinstance(expected, dict) else None
    if (
        not isinstance(kind, str)
        or kind not in API_VERSIONS
        or expected.get("apiVersion") != API_VERSIONS[kind]
    ):
        raise ConversionError("expected a v1 authored BRegProject or BRegModule")
    targets = PROJECT_TARGETS if kind == "BRegProject" else MODULE_TARGETS
    edits = []
    for pattern, allowed in (COMMON_TARGETS | targets).items():
        for path, parent in authored_nodes(root, pattern):
            members = mapping(parent, path)
            if "display" not in members:
                continue
            key, value = members["display"]
            fields = mapping(value, (*path, "display"))
            for name, (_, child) in fields.items():
                if name not in allowed or not isinstance(child, yaml.ScalarNode):
                    raise at(
                        (*path, "display"),
                        "resolve unknown or non-scalar display members before converting",
                    )
                if name not in PRESENTATION and name in members:
                    raise at((*path, name), "resolve the conflict with display before converting")
            if fields.keys() & PRESENTATION and "presentation" in members:
                raise at(
                    (*path, "presentation"), "resolve the conflict with display before converting"
                )
            block = expected
            for part in path:
                block = block[part]
            grouping = {}
            for name, member in block.pop("display").items():
                (grouping if name in PRESENTATION else block)[name] = member
            if grouping:
                block["presentation"] = grouping
            if parent.flow_style:
                edits.extend(flow_edits(text, tokens, parent, key, value, path))
            else:
                edits.append(block_edit(text, parent, key, value, path))
    converted = text
    boundary = len(text)
    for start, end, replacement in sorted(edits, reverse=True):
        if end > boundary:
            raise ConversionError("the display edits overlap")
        converted = converted[:start] + replacement + converted[end:]
        boundary = start
    if edits and structure(parse(converted)[0]) != expected:
        raise ConversionError("the source layout would change other values during conversion")
    return converted


def replace_source(path, before, after):
    mode = stat.S_IMODE(path.stat().st_mode)
    pending = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            pending = Path(output.name)
            output.write(after)
            os.fchmod(output.fileno(), mode)
            output.flush()
            os.fsync(output.fileno())
        if path.is_symlink() or path.read_bytes() != before:
            raise ConversionError("the file changed during conversion; rerun the command")
        os.replace(pending, path)
        pending = None
    finally:
        if pending is not None:
            pending.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Run without --write to preview the files that would change.",
    )
    parser.add_argument(
        "--write", action="store_true", help="replace changed files after all inputs pass"
    )
    parser.add_argument(
        "files", metavar="FILE", nargs="+", type=Path, help="authored project or module YAML or JSON"
    )
    args = parser.parse_args(argv)
    changed = {}
    try:
        for path in sorted(set(args.files)):
            if path.is_symlink() or not path.is_file():
                raise ConversionError("expected a regular authored file")
            path = path.resolve()
            if any(
                (parent / "SHA256SUMS").is_file() and (parent / "package.json").is_file()
                for parent in path.parents
            ):
                raise ConversionError("use the authored project files outside the sealed package")
            with path.open("rb") as source:
                before = source.read(MAX_DOCUMENT_BYTES + 1)
            if len(before) > MAX_DOCUMENT_BYTES:
                raise ConversionError("the authored file exceeds 1 MiB")
            after = convert(before.decode("utf-8")).encode("utf-8")
            if len(after) > MAX_DOCUMENT_BYTES:
                raise ConversionError("the converted file would exceed 1 MiB")
            if before != after:
                changed[path] = before, after
    except UnicodeDecodeError:
        print(f"{path}: expected UTF-8", file=sys.stderr)
        return 1
    except (OSError, ConversionError) as error:
        print(f"{path}: {error}", file=sys.stderr)
        return 1
    for path, (before, after) in changed.items():
        if args.write:
            try:
                replace_source(path, before, after)
            except (OSError, ConversionError) as error:
                print(f"{path}: {error}", file=sys.stderr)
                return 1
        print(f"{'converted' if args.write else 'would convert'} {path}")
    print(f"{len(changed)} file(s) {'converted' if args.write else 'would change'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
