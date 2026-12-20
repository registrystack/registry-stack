"""The function host's runtime modules ship together everywhere they are listed.

host.mjs and the files it imports, followed through their own relative imports,
are the modules the function host needs at run time. The release candidate
check, the release image build, the recipe's Dockerfile, the reference smoke
run, the reference host's Node.js test copy and the CI path selection each list
them by hand. A module missing from any one list fails here, before a candidate
is built.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

RECIPE = Path(__file__).resolve().parents[1]
ROOT = RECIPE.parents[2]
RECIPE_PREFIX = "deploy/examples/business-registration/"

# A static import or re-export of a file beside the importing module.
RELATIVE_IMPORT = re.compile(r"""(?:^|\s)(?:import|from)\s*['"](\./[^'"]+)['"]""", re.MULTILINE)


def shipped_modules(entry: str = "host.mjs") -> set[str]:
    """The recipe files host.mjs reaches through relative imports."""
    found: set[str] = set()
    pending = [entry]
    while pending:
        name = pending.pop()
        if name in found:
            continue
        found.add(name)
        source = RECIPE / name
        if source.suffix != ".mjs":
            continue
        for target in RELATIVE_IMPORT.findall(source.read_text(encoding="utf-8")):
            resolved = (source.parent / target).resolve().relative_to(RECIPE)
            pending.append(resolved.as_posix())
    return found


def modules_of(names: list[str]) -> set[str]:
    """The runtime modules among a list of shipped files: its scripts and data
    files, without the package manifest and lock the install reads."""
    return {
        name
        for name in names
        if name.endswith(".mjs")
        or (name.endswith(".json") and name not in {"package.json", "package-lock.json"})
    }


def loop_lists(path: Path, target: str) -> list[list[str]]:
    """The literal tuples a Python file loops over with the given loop variable."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    lists = [
        [element.value for element in node.iter.elts]
        for node in ast.walk(tree)
        if isinstance(node, ast.For)
        and isinstance(node.target, ast.Name)
        and node.target.id == target
        and isinstance(node.iter, ast.Tuple)
        and all(isinstance(element, ast.Constant) for element in node.iter.elts)
    ]
    return [names for names in lists if "host.mjs" in names]


def release_candidate_list() -> list[str]:
    """The files release_candidate.py requires for the functions-host image."""
    return one_list("release_candidate.py", loop_lists(ROOT / "release/scripts/release_candidate.py", "filename"))


def host_node_test_list() -> list[str]:
    """The files test_host_node.py copies to run the reference host's Node.js tests."""
    return one_list("test_host_node.py", loop_lists(RECIPE / "tests/test_host_node.py", "name"))


def build_release_image_list() -> list[str]:
    """The files build-release-image.sh compares in the functions-host context."""
    text = (ROOT / "release/scripts/build-release-image.sh").read_text(encoding="utf-8")
    lists = [line.split() for line in re.findall(r"^\s*for input in (.+); do$", text, re.MULTILINE)]
    return one_list("build-release-image.sh", [names for names in lists if "host.mjs" in names])


def dockerfile_list() -> list[str]:
    """The files the recipe's Dockerfile copies into the image."""
    text = (RECIPE / "Dockerfile").read_text(encoding="utf-8")
    lists = [line.split()[:-1] for line in re.findall(r"^COPY (.+)$", text, re.MULTILINE)]
    return one_list("Dockerfile", [names for names in lists if "host.mjs" in names])


def run_reference_list() -> list[str]:
    """The files run-reference.sh copies beside the reference host."""
    text = (RECIPE / "tests/run-reference.sh").read_text(encoding="utf-8")
    lists = [group.split(",") for group in re.findall(r'cp "\$recipe/"\{([^}]+)\}', text)]
    return one_list("run-reference.sh", [names for names in lists if "host.mjs" in names])


def ci_changes_list() -> list[str]:
    """The recipe files whose change selects the service preview checks."""
    tree = ast.parse((ROOT / ".github/scripts/ci_changes.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and [target.id for target in node.targets if isinstance(target, ast.Name)] == ["SERVICE_PREVIEW_INPUTS"]
        ):
            paths = ast.literal_eval(node.value)
            return [path.removeprefix(RECIPE_PREFIX) for path in paths if path.startswith(RECIPE_PREFIX)]
    raise AssertionError("ci_changes.py: SERVICE_PREVIEW_INPUTS is missing")


def one_list(label: str, lists: list[list[str]]) -> list[str]:
    if len(lists) != 1:
        raise AssertionError(f"{label}: expected one list naming host.mjs, found {len(lists)}")
    return lists[0]


LISTS = {
    "release/scripts/release_candidate.py": release_candidate_list,
    "release/scripts/build-release-image.sh": build_release_image_list,
    "deploy/examples/business-registration/Dockerfile": dockerfile_list,
    "deploy/examples/business-registration/tests/run-reference.sh": run_reference_list,
    "deploy/examples/business-registration/tests/test_host_node.py": host_node_test_list,
    ".github/scripts/ci_changes.py": ci_changes_list,
}


class RuntimeModuleListsTest(unittest.TestCase):
    def test_nonroot_host_can_read_modules_from_a_private_checkout(self) -> None:
        # Docker preserves a checkout's 0600 permissions on root-owned copies.
        self.assertIn("--chmod=0444", dockerfile_list())

    def test_the_import_walk_finds_the_host_and_every_module_it_loads(self) -> None:
        modules = shipped_modules()
        # The walk reaches past host.mjs: these are its direct imports today.
        self.assertLessEqual(
            {"host.mjs", "egress-fetch.mjs", "migrations.mjs", "store.mjs", "static-types.json"}, modules
        )
        for name in modules:
            with self.subTest(module=name):
                self.assertTrue((RECIPE / name).is_file(), f"{name} is imported but not in the recipe")

    def test_each_list_ships_exactly_the_modules_the_host_imports(self) -> None:
        expected = shipped_modules()
        for label, read in LISTS.items():
            with self.subTest(list=label):
                listed = modules_of(read())
                self.assertEqual(
                    listed,
                    expected,
                    f"{label}: missing {sorted(expected - listed)}, not imported {sorted(listed - expected)}",
                )


if __name__ == "__main__":
    unittest.main()
