#!/usr/bin/env python3
"""Tests for lint_scripts.py. They need git, and no linter."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lint_scripts


class FindScriptsTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        subprocess.run(["git", "init", "--quiet", str(self.root)], check=True)

    def write(self, name: str, text: str = "") -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_finds_scripts_by_extension_and_by_first_line(self) -> None:
        self.write("a/run.sh", "echo hi\n")
        self.write("a/tool.py")
        self.write("a/build", "#!/usr/bin/env bash\n")
        self.write("a/posix", "#!/bin/sh -eu\n")
        self.write("a/release", "#!/usr/bin/env -S python3\n")
        self.write("a/versioned", "#!/usr/bin/python3.12\n")
        self.assertEqual(
            lint_scripts.find_scripts(self.root),
            {"shell": ["a/build", "a/posix", "a/run.sh"], "python": ["a/release", "a/tool.py", "a/versioned"]},
        )

    def test_leaves_other_files_ignored_files_and_deleted_files(self) -> None:
        self.write(".gitignore", "node_modules/\n")
        self.write("node_modules/x.sh")
        self.write("guide.md", "#!/usr/bin/env bash\n")
        self.write("tool", "#!/usr/bin/env node\n")
        self.write("shellfish", "#!/usr/bin/env shellfish\n")
        self.write("gone.sh")
        subprocess.run(["git", "add", "gone.sh"], cwd=self.root, check=True)
        (self.root / "gone.sh").unlink()
        (self.root / "link.sh").symlink_to("guide.md")
        self.assertEqual(lint_scripts.find_scripts(self.root), {"shell": [], "python": []})

    def test_the_repository_scripts_without_an_extension_are_found(self) -> None:
        found = lint_scripts.find_scripts(lint_scripts.ROOT)
        self.assertIn("release/scripts/registry-release", found["python"])
        self.assertIn("release/scripts/rehearse-release", found["shell"])

    def test_the_rules_behind_past_bugs_stay_selected(self) -> None:
        rules = tomllib.loads((lint_scripts.ROOT / "ruff.toml").read_text(encoding="utf-8"))["lint"]
        self.assertLessEqual({"F", "B", "PLW", "RET502", "RET503", "DTZ011"}, set(rules["select"]))
        self.assertFalse({"F401", "F821", "B905", "PLW1510"} & set(rules["ignore"]))


if __name__ == "__main__":
    unittest.main()
