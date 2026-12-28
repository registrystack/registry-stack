from __future__ import annotations

import socket
import subprocess
import sys
import unittest
from pathlib import Path

DISCOVERY = Path(__file__).resolve().parents[1]


class PublicationServerTest(unittest.TestCase):
    def test_an_occupied_port_is_named_with_the_option_that_changes_it(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as occupied:
            port = str(occupied.getsockname()[1])
            result = subprocess.run(
                [
                    sys.executable,
                    str(DISCOVERY / "tutorial/publication_server.py"),
                    "--descriptions",
                    str(DISCOVERY / "fixtures/descriptions"),
                    "--port",
                    port,
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"cannot listen on 127.0.0.1 port {port}", result.stderr)
        self.assertIn("--port", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
