#!/usr/bin/env python3
"""Check that each test a product contract cites is one its runner selects.

A Rust citation is read from the source, through the `mod` declarations of the
target that owns it and under the features the citation names, so nothing is
compiled. A Python citation uses unittest discovery. Neither runs a test body:
the jobs that own the tests do, and `check_test_runs.py` refuses a citation of
a test that no job runs.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path

from rust_tests import RustTest, SourceError, read_crate


PYTHON_TEST_INVENTORY = """\
import inspect
import json
from pathlib import Path
import sys
import unittest

source = Path(sys.argv[1]).resolve()
loader = unittest.TestLoader()
suite = loader.discover(str(source.parent), pattern=source.name)
if loader.errors:
    raise RuntimeError("unittest discovery failed")

def names(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from names(test)
        else:
            method = getattr(test, test._testMethodName)
            if Path(inspect.getfile(method)).resolve() == source:
                yield test.id()

print(json.dumps(list(names(suite))))
"""


def owning_crate(root: Path, source: Path) -> Path:
    for parent in source.parents:
        if not parent.is_relative_to(root):
            break
        if (parent / "Cargo.toml").is_file():
            return parent
    raise ValueError("no Cargo manifest for cited test")


def runner_violations(root: Path, citations: Iterable[Mapping]) -> list[str]:
    """Report each citation that its runner would not select as one test."""
    root = root.resolve()
    crates: dict[Path, list[RustTest]] = {}
    inventories: dict[Path, list[str]] = {}
    failures: list[str] = []
    for path, name, features in sorted({
        (test["path"], test["name"], tuple(test.get("features", []))) for test in citations
    }):
        source = (root / path).resolve()
        if not source.is_relative_to(root) or not source.is_file():
            failures.append(f"{path}: cited test source is missing or outside the repository")
            continue
        try:
            if source.suffix == ".rs":
                crate = owning_crate(root, source)
                if crate not in crates:
                    crates[crate] = read_crate(root, crate)
                # Cargo refuses a feature the crate does not define.
                defined = {feature for test in crates[crate] for feature in test.features}
                if undefined := sorted(set(features) - defined):
                    failures.append(f"{path}: {name} cites {', '.join(undefined)}, which is no feature of its crate")
                    continue
                file = source.relative_to(root).as_posix()
                # Several targets may load the file, and each runs it alone.
                matches = Counter(
                    (test.kind, test.target) for test in crates[crate]
                    if test.file == file and f"::{test.path}".endswith(f"::{name}")
                    and test.builds_with((*test.required_features, *features))
                )
                selectable = set(matches.values()) == {1}
            elif source.suffix == ".py":
                if source not in inventories:
                    # A separate interpreter keeps discovery imports and load_tests
                    # hooks out of the validator's own module namespace.
                    result = subprocess.run(
                        [sys.executable, "-c", PYTHON_TEST_INVENTORY, str(source)],
                        cwd=root, check=True, capture_output=True, text=True,
                    )
                    inventories[source] = json.loads(result.stdout)
                selectable = sum(
                    f".{test}".endswith(f".{name}") for test in inventories[source]
                ) == 1
            else:
                raise ValueError("cited file is neither Rust nor Python")
            if not selectable:
                failures.append(f"{path}: {name} is not selectable as one test by its runner")
        except (OSError, ValueError, SourceError, subprocess.CalledProcessError) as error:
            # Do not turn an unreadable source into an empty passing inventory.
            failures.append(f"{path}: test inventory failed ({type(error).__name__})")
    return failures
