#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("check_advisory_baseline_sources.py")


def load_module():
    spec = importlib.util.spec_from_file_location("check_advisory_baseline_sources", SCRIPT)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write(root: Path, path: str, text: str) -> None:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


class AdvisoryBaselineSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        root = self.root
        git(root, "init", "-q")
        git(root, "config", "user.email", "test@example.test")
        git(root, "config", "user.name", "Test")
        write(root, "Cargo.toml", "[workspace]\n")
        write(root, "Cargo.lock", "# lock\n")
        write(root, "release/glibc-floor.env", "# floor\n")
        write(root, "crates/app/src/main.rs", "fn main() {}\n")
        write(root, "crates/app/tests/app.rs", "\n")
        write(root, "docs/guide.md", "guide\n")
        git(root, "add", ".")
        git(root, "commit", "-q", "-m", "reviewed")
        self.reviewed = git(root, "rev-parse", "HEAD")
        baseline = {
            "service": "app",
            "exceptions": [
                {"exposure_assertion": {"reference_source_revision": self.reviewed}}
            ],
        }
        write(root, "release/security/app-advisory-baseline.json", json.dumps(baseline))
        write(root, "release/security/bare-advisory-baseline.json", json.dumps({"exceptions": []}))
        git(root, "add", ".")
        git(root, "commit", "-q", "-m", "bind")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def commit(self, path: str) -> None:
        target = self.root / path
        target.write_text(target.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8")
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", f"change {path}")

    def test_unrelated_and_test_only_changes_keep_the_baseline_current(self) -> None:
        for path in ("docs/guide.md", "crates/app/tests/app.rs"):
            self.commit(path)
        self.assertEqual([], self.module.stale_baselines(self.root, {"app", "bare"}))

    def test_a_crate_or_toolchain_change_marks_the_baseline_stale(self) -> None:
        for path in ("crates/app/src/main.rs", "release/glibc-floor.env"):
            with self.subTest(path=path):
                head = git(self.root, "rev-parse", "HEAD")
                self.commit(path)
                findings = self.module.stale_baselines(self.root, {"app"})
                self.assertEqual(1, len(findings), findings)
                self.assertIn(path, findings[0])
                self.assertIn(self.reviewed[:12], findings[0])
                git(self.root, "reset", "-q", "--hard", head)

    def test_a_recorded_source_outside_the_history_is_stale(self) -> None:
        baseline = {
            "exceptions": [{"exposure_assertion": {"reference_source_revision": "1" * 40}}]
        }
        write(self.root, "release/security/app-advisory-baseline.json", json.dumps(baseline))
        findings = self.module.stale_baselines(self.root, {"app"})
        self.assertEqual(1, len(findings))
        self.assertIn("not in this checkout's history", findings[0])

    def test_every_selected_image_recipe_is_an_input(self) -> None:
        root = SCRIPT.parents[2]
        workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
        version = workspace["workspace"]["package"]["version"]
        # Source coverage includes selected recipes even before their baselines
        # are reviewed. ReleaseCandidateTest checks strict onboarding separately.
        images = self.module.release_candidate._candidate_image_names(version)
        self.assertIn("functions-host", images)
        self.assertIn("registry-service-runtime", images)
        for spec in self.module.INPUTS:
            if not spec.startswith(":("):
                self.assertTrue((root / spec).exists(), spec)
        tracked = set(git(root, "ls-files", "--", *self.module.INPUTS).splitlines())
        for image in sorted(images):
            recipe = (
                "deploy/examples/business-registration/Dockerfile"
                if image == "functions-host"
                else f"release/docker/Dockerfile.{image}"
            )
            with self.subTest(image=image):
                self.assertIn(recipe, tracked)


if __name__ == "__main__":
    unittest.main()
