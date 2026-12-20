# SPDX-License-Identifier: Apache-2.0
"""A production image check must use its entrypoint without private signing material."""

from pathlib import Path
import runpy
from unittest import TestCase
from unittest.mock import patch

import production_image as trial


class ProductionImageTest(TestCase):
    def test_the_production_probe_loads_without_the_development_benchmark(self):
        with patch.dict("sys.modules", {"bench": None, "image_trial": None}):
            runpy.run_path(trial.__file__)

    def test_only_audit_is_writable_and_only_the_fixture_gets_tools(self):
        command = trial.serving_command("probe", "volume", "image", "tmpabcd")
        self.assertIn("--read-only", command)
        self.assertIn("--pull=never", command)
        self.assertIn("--network=container:probe", command)
        self.assertFalse(
            any(arg.startswith(("--user", "--entrypoint")) for arg in command)
        )
        self.assertEqual(
            command[-4:],
            [
                "image",
                "evidence",
                "--runtime-config",
                "/tmp/tmpabcd/candidate/runtime.yaml",
            ],
        )
        mounts = [arg for arg in command if arg.startswith("type=")]
        self.assertEqual(len(mounts), 2)
        self.assertIn("volume-subpath=tmpabcd,", mounts[0])
        self.assertIn("readonly", mounts[0])
        self.assertIn("volume-subpath=tmpabcd/audit,", mounts[1])
        self.assertIn("dst=/tmp/tmpabcd/audit,", mounts[1])
        self.assertFalse(any("/bins" in arg or "type=bind" in arg for arg in command))

    def test_untrusted_paths_cannot_add_another_mount(self):
        for path in ("../test-key", "tmpx,src=other", "/tmp/a", "", "other"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                trial.serving_command("probe", "volume", "image", path)

    def test_no_handoff_before_both_keys_are_outside_the_mount(self):
        with (
            patch.object(
                trial.shutil, "move", side_effect=[None, OSError("key")]
            ) as move,
            patch.object(trial, "exchange") as notify,
            self.assertRaises(OSError),
        ):
            trial.prepare_handoff(Path("/tmp/tmpabc"))
        self.assertEqual(
            [call.args[0].name for call in move.call_args_list],
            ["test-key", "test-identity.pem"],
        )
        notify.assert_not_called()
