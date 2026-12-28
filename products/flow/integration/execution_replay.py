# SPDX-License-Identifier: Apache-2.0
"""Check captured Flow executions offline. No evaluation or owner calls.

    python3 execution_replay.py expected.json actual.json
    python3 execution_replay.py expected.json actual.json --restart-dir restarts

Supply independently captured traces. The sample corpus only tests the checker.
Each restart file, e.g. restarts/0-2.json, is the full case object with its
checkpoints starting at boundary 2, inclusive. Keep original boundary numbers.

Exit 0 means the supplied traces agree and meet the invariants checked here.
The checker cannot establish provenance or confirm that a replay ran. Exit 1
means missing, unreadable, malformed, inconsistent or different input. Exit 2
means incorrect usage. Success is silent. On failure, positions are zero-based.
Occurrence numbers count distinct checkpoint occurrences in first-seen order
per case. '-' means unavailable. An @N path segment hides the Nth member name.
Arrays are ordered, object keys match by name, and number spellings are exact.

The expected file defines the required format and capability pairs.
Each case is a separate history. A completed or spent key remains consumed
even across gaps. Unknown claims must stay in the snapshots until completed
or spent. Neither can return to available, dispatched or reserved. Other
dispositions are compared verbatim and do not clear these constraints.
"""

import argparse
import json
import sys
from pathlib import Path

# Only fixed field names can enter diagnostics. Extension names can be private.
FIELDS = {
    "required", "cases", "format", "capability", "id", "writer", "packageDigest",
    "bindingDigest", "checkpoints", "boundary", "occurrence", "state", "effects",
    "logicalTime", "next", "key", "requestDigest", "disposition", "receipt",
    "deadline", "ticket",
}


class Number(str):
    """Retain the JSON number token without rounding or mixing it with text."""


class Refusal(Exception):
    """Carry only a safe path."""


def require(condition, path):
    if not condition:
        raise Refusal(path)


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def reject_constant(_):
    raise ValueError


def read(path, location=()):
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text, object_pairs_hook=unique_object, parse_constant=reject_constant,
                          parse_int=Number, parse_float=Number)
        # The JSON decoder accepts escaped lone surrogates, including in keys.
        if "\\u" in text:
            json.dumps(data, ensure_ascii=False).encode("utf-8")
        return data
    except (OSError, ValueError, RecursionError):
        raise Refusal(location) from None


def compare(expected, actual, path=()):
    require(type(expected) is type(actual), path)
    if isinstance(expected, dict):
        for index, (key, value) in enumerate(expected.items()):
            child = path + (key if key in FIELDS else f"@{index}",)
            require(key in actual, child)
            compare(value, actual[key], child)
        if len(expected) != len(actual):
            for index, key in enumerate(actual):
                require(key in expected, path + (key if key in FIELDS else f"@{index}",))
    elif isinstance(expected, list):
        for index, (left, right) in enumerate(zip(expected, actual, strict=False)):
            compare(left, right, path + (index,))
        require(len(expected) == len(actual), path + (min(len(expected), len(actual)),))
    else:
        require(expected == actual, path)


def strings(obj, path, *names):
    require(isinstance(obj, dict), path)
    for name in names:
        require(type(obj.get(name)) is str and obj[name], path + (name,))


def nonempty_list(obj, name, path):
    require(isinstance(obj, dict), path)
    items = obj.get(name)
    require(isinstance(items, list) and items, path + (name,))
    return items


def check_history(case, index, ordinals):
    bindings = {}
    spent = set()
    unknown = set()
    occurrences = {}
    previous = None
    for boundary, step in enumerate(nonempty_list(case, "checkpoints", ("cases", index))):
        path = ("cases", index, "checkpoints", boundary)
        strings(step, path, "occurrence")
        ordinals[index, boundary] = occurrences.setdefault(step["occurrence"], len(occurrences))
        number = step.get("boundary")
        require(type(number) is Number and number == str(boundary), path + ("boundary",))
        now = step.get("logicalTime")
        require(type(now) is Number, path + ("logicalTime",))
        try:
            now = int(now)
        except ValueError:
            raise Refusal(path + ("logicalTime",)) from None
        require(previous is None or now >= previous, path + ("logicalTime",))
        previous = now
        for field in ("state", "next"):
            require(isinstance(step.get(field), dict), path + (field,))
        require(isinstance(step.get("effects"), list), path + ("effects",))
        seen = set()
        for position, effect in enumerate(step["effects"]):
            at = path + ("effects", position)
            strings(effect, at, "key", "occurrence", "requestDigest", "disposition")
            key = effect["key"]
            require(key not in seen, at + ("key",))
            seen.add(key)
            first = bindings.setdefault(key, effect)
            for field in ("occurrence", "requestDigest"):
                require(first[field] == effect[field], at + (field,))
            status = effect["disposition"]
            if key in spent or key in unknown:
                require(status not in {"available", "dispatched", "reserved"},
                        at + ("disposition",))
            if status in {"completed", "spent", "confirmed", "committed", "closed", "prevented"}:
                spent.add(key)
                unknown.discard(key)
            elif status == "unknown":
                unknown.add(key)
        require(unknown <= seen, path + ("effects",))


def validate(document, ordinals):
    required = {}
    for index, item in enumerate(nonempty_list(document, "required", ())):
        path = ("required", index)
        strings(item, path, "format", "capability")
        pair = (item["format"], item["capability"])
        require(pair not in required, path)
        required[pair] = path
    ids = set()
    for index, case in enumerate(nonempty_list(document, "cases", ())):
        path = ("cases", index)
        strings(case, path, "id", "format", "capability", "writer",
                "packageDigest", "bindingDigest")
        require(case["id"] not in ids, path + ("id",))
        ids.add(case["id"])
        required.pop((case["format"], case["capability"]), None)
        check_history(case, index, ordinals)
    if required:
        raise Refusal(next(iter(required.values())))


def report(path, ordinals, split):
    parts = list(path)
    case = boundary = occurrence = "-"
    if len(parts) >= 2 and parts[0] == "cases" and type(parts[1]) is int:
        case = parts[1]
        if len(parts) >= 4 and parts[2] == "checkpoints" and type(parts[3]) is int:
            # Suffix indices are local to the file. Report the original position.
            boundary = parts[3] = parts[3] + (split or 0)
            occurrence = ordinals.get((case, boundary), "-")
    if split is not None:
        parts[:0] = ["restart", split]
    pointer = "/" + "/".join(map(str, parts))
    print(f"case={case} boundary={boundary} occurrence={occurrence} path={pointer}",
          file=sys.stderr)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default diagnostic can include raw paths and option values.
        self.print_usage(sys.stderr)
        self.exit(2)


def main():
    parser = Parser(prog="execution_replay.py", description=__doc__, allow_abbrev=False,
                    formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("expected", type=Path)
    parser.add_argument("actual", type=Path)
    parser.add_argument("--restart-dir", metavar="DIR", type=Path)
    args = parser.parse_args()
    ordinals = {}
    split = None
    try:
        expected = read(args.expected)
        validate(expected, ordinals)
        # Exact equality transfers all the validated invariants to the replay.
        compare(expected, read(args.actual))
        if args.restart_dir is not None:
            for index, case in enumerate(expected["cases"]):
                steps = case["checkpoints"]
                for split in range(len(steps)):
                    file = args.restart_dir / f"{index}-{split}.json"
                    replay = read(file, ("cases", index, "checkpoints", 0))
                    compare(dict(case, checkpoints=steps[split:]), replay, ("cases", index))
    except Refusal as error:
        report(error.args[0], ordinals, split)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
