"""A failed preview start can leave a container attached to its project volume."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


RECIPE = Path(__file__).resolve().parents[1]
DOCKER = """#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  "volume ls -q --filter label=org.registrystack.rstack.state-root=$PREVIEW_STATE")
    if [[ -f "$TEST_ROOT/preview-volume" ]]; then printf '%s\n' preview-volume; fi ;;
  "ps -aq --filter label=org.registrystack.rstack.dev-run --filter volume=preview-volume")
    if [[ -f "$TEST_ROOT/preview-container" ]]; then printf '%s\n' preview-container; fi ;;
  "ps -aq --filter label=org.registrystack.rstack.dev-run --filter label=org.registrystack.rstack.state-root=$PREVIEW_STATE" | \
  "ps -aq --filter label=org.registrystack.rstack.state-root=$PREVIEW_STATE")
    if [[ -f "$TEST_ROOT/function-container" ]]; then printf '%s\n' function-container; fi ;;
  "ps -aq" | "ps -aq --filter label=org.registrystack.rstack.dev-run")
    for name in preview-container function-container another-container; do
      if [[ -f "$TEST_ROOT/$name" ]]; then printf '%s\n' "$name"; fi
    done ;;
  "rm --force "*)
    if [[ -f "$TEST_ROOT/refuse-removal" ]]; then exit 1; fi
    shift 2
    volumes=false
    if [[ "$1" == --volumes || "$1" == -v ]]; then volumes=true; shift; fi
    for name in "$@"; do
      case "$name" in
        function-container)
          if [[ -f "$TEST_ROOT/leave-running" ]]; then exit 0; fi
          rm -- "$TEST_ROOT/$name"
          if [[ "$volumes" == true ]]; then rm -- "$TEST_ROOT/function-data"; fi ;;
        preview-container | another-container) rm -- "$TEST_ROOT/$name" ;;
        *) printf 'Unexpected container: %s\n' "$name" >&2; exit 2 ;;
      esac
    done ;;
  "volume rm preview-volume")
    [[ ! -f "$TEST_ROOT/preview-container" ]]
    rm -- "$TEST_ROOT/preview-volume" ;;
  *) printf 'Unexpected Docker command: %s\n' "$*" >&2; exit 2 ;;
esac
"""


class PreviewCleanup(unittest.TestCase):
    def run_cleanup(self, root, refuse=False, with_volume=True):
        (root / "another-container").touch()
        if with_volume:
            (root / "preview-volume").touch()
            (root / "preview-container").touch()
        if refuse:
            (root / "refuse-removal").touch()
        docker = root / "docker"
        docker.write_text(DOCKER)
        docker.chmod(0o700)
        state = str(root / "dev-state")
        return subprocess.run(
            ["bash", str(RECIPE / "tests/cleanup-preview.sh"), state],
            env=dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", TEST_ROOT=str(root), PREVIEW_STATE=state),
            capture_output=True, text=True,
            check=False,
        )

    def test_removes_only_the_disposable_preview_resources(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            result = self.run_cleanup(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((root / "preview-container").exists())
            self.assertFalse((root / "preview-volume").exists())
            self.assertTrue((root / "another-container").exists())

    def test_removes_function_container_and_data_by_state_root_without_a_project_volume(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "function-container").touch()
            (root / "function-data").touch()
            result = self.run_cleanup(root, with_volume=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((root / "function-container").exists())
            self.assertFalse((root / "function-data").exists())
            self.assertTrue((root / "another-container").exists())

    def test_detects_surviving_function_container_before_removing_project_volume(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "function-container").touch()
            (root / "leave-running").touch()
            result = self.run_cleanup(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("preview container survived cleanup", result.stderr)
            self.assertTrue((root / "function-container").exists())
            self.assertTrue((root / "preview-volume").exists())
            self.assertTrue((root / "another-container").exists())

    def test_cleanup_refuses_to_pass_if_the_container_survives(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            result = self.run_cleanup(root, refuse=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue((root / "preview-container").exists())
            self.assertIn("preview container", result.stderr)


if __name__ == "__main__":
    unittest.main()
