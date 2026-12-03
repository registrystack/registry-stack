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
  "ps -aq" | "ps -aq --filter label=org.registrystack.rstack.dev-run")
    for name in preview-container another-container; do
      if [[ -f "$TEST_ROOT/$name" ]]; then printf '%s\n' "$name"; fi
    done ;;
  "rm --force "*)
    if [[ -f "$TEST_ROOT/refuse-removal" ]]; then exit 1; fi
    shift 2
    for name in "$@"; do
      case "$name" in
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
    def run_cleanup(self, root, refuse=False):
        for name in ("preview-volume", "preview-container", "another-container"):
            (root / name).touch()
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
        )

    def test_removes_only_the_disposable_preview_resources(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            result = self.run_cleanup(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((root / "preview-container").exists())
            self.assertFalse((root / "preview-volume").exists())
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
