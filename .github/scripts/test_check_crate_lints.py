#!/usr/bin/env python3
"""Tests for the gate on crate lint tables."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import check_crate_lints as gate


WORKSPACE = """
[workspace]
members = ["crates/*"]

[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
todo = "warn"
"""
CLIPPY = 'disallowed-methods = [{ path = "a::read", reason = "use b" }]\n'
OWN = '[lints.rust]\nunsafe_code = "deny"\n[lints.clippy]\n'


class CrateLintsTest(unittest.TestCase):
    def problems(self, lints: str, clippy: str | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            crate = root / "crates" / "example"
            crate.mkdir(parents=True)
            (root / "Cargo.toml").write_text(WORKSPACE)
            (root / "clippy.toml").write_text(CLIPPY)
            (crate / "Cargo.toml").write_text(f'[package]\nname = "example"\n{lints}')
            if clippy is not None:
                (crate / "clippy.toml").write_text(clippy)
            crates, found = gate.problems(root)
            self.assertEqual(1, crates)
            return found

    def test_an_inherited_table_passes(self) -> None:
        self.assertEqual([], self.problems("[lints]\nworkspace = true\n"))

    def test_a_missing_table_is_refused(self) -> None:
        [problem] = self.problems("")
        self.assertIn("crates/example/Cargo.toml has no [lints] table", problem)

    def test_a_copy_may_only_deny_unsafe_code(self) -> None:
        self.assertEqual([], self.problems(OWN + 'todo = "warn"\n'))

    def test_a_copy_that_dropped_a_lint_is_refused(self) -> None:
        [problem] = self.problems(OWN)
        self.assertIn("differs from [workspace.lints] in: clippy.todo.", problem)

    def test_a_copy_that_allows_unsafe_code_is_refused(self) -> None:
        [problem] = self.problems('[lints.rust]\nunsafe_code = "allow"\n[lints.clippy]\ntodo = "warn"\n')
        self.assertIn("in: rust.unsafe_code.", problem)

    def test_a_node_binding_also_checks_its_casts(self) -> None:
        binding = "[dependencies]\nnapi-derive.workspace = true\n" + OWN + 'todo = "warn"\n'
        [problem] = self.problems(binding)
        self.assertIn("in: clippy.cast_possible_truncation.", problem)
        self.assertEqual([], self.problems(binding + 'cast_possible_truncation = "warn"\n'))

    def test_a_disabled_inheritance_is_refused(self) -> None:
        self.assertEqual(1, len(self.problems("[lints]\nworkspace = false\n")))

    def test_a_nearer_clippy_file_repeats_every_root_entry(self) -> None:
        inherited = "[lints]\nworkspace = true\n"
        self.assertEqual([], self.problems(inherited, CLIPPY))
        [problem] = self.problems(inherited, "disallowed-methods = []\n")
        self.assertIn("lacks the disallowed-methods entry for `a::read`", problem)

    def test_the_repository_passes(self) -> None:
        crates, found = gate.problems(gate.ROOT)
        self.assertGreater(crates, 100)
        self.assertEqual([], found)


if __name__ == "__main__":
    unittest.main()
