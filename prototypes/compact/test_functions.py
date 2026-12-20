# SPDX-License-Identifier: Apache-2.0
import unittest
from unittest.mock import patch
from pathlib import Path
import os

from run_functions import startup, host_environment


class FunctionTests(unittest.TestCase):
    @patch("run_functions.shutil.which", return_value="/runtime/node")
    def test_function_receives_no_product_or_loader_environment(self, _which):
        with patch.dict(
            os.environ,
            {"NODE_OPTIONS": "unused", "PGHOST": "unused", "RUST_LOG": "unused"},
        ):
            self.assertEqual(
                host_environment(Path("/scratch")),
                {"HOME": "/scratch", "TMPDIR": "/scratch", "PATH": "/runtime"},
            )

    def test_a_success_without_the_coordinator_key_is_a_failure(self):
        with patch("run_functions.HTTPConnection") as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 200
            with self.assertRaisesRegex(RuntimeError, "refuse"):
                startup(61234)
            response.status = 401
            startup(61234)
            conn.return_value.close.assert_called()
