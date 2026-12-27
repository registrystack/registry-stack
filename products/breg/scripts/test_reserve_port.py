"""Tests for the loopback port reservation the BReg scripts share."""

import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("reserve_port.py")
sys.path.insert(0, str(SCRIPT.parent))

from reserve_port import ReservedPort  # noqa: E402


def listen(port: int) -> socket.socket:
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen()
    return listener


@unittest.skipUnless(sys.platform == "linux", "a reservation is held on Linux only")
class ReservePortTests(unittest.TestCase):
    def assert_taken(self, port: int) -> None:
        with socket.socket() as other, self.assertRaises(OSError):
            other.bind(("127.0.0.1", port))

    def test_the_owner_listens_and_restarts_while_others_are_refused(self) -> None:
        with ReservedPort() as port:
            self.assert_taken(port.number)
            for _ in range(2):
                with listen(port.number):
                    socket.create_connection(("127.0.0.1", port.number)).close()
            self.assert_taken(port.number)

    def test_the_command_holds_the_port_until_its_process_has_gone(self) -> None:
        owner = subprocess.Popen(["sleep", "60"])
        try:
            printed = subprocess.run(
                [sys.executable, SCRIPT, "--for-process", str(owner.pid)],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            ).stdout
            host, port = printed.strip().split(":")
            self.assertEqual(host, "127.0.0.1")
            self.assert_taken(int(port))
        finally:
            owner.kill()
            owner.wait()
        deadline = time.monotonic() + 30
        while True:
            with socket.socket() as other:
                try:
                    other.bind(("127.0.0.1", int(port)))
                    return
                except OSError:
                    self.assertLess(time.monotonic(), deadline, "the port is still held")
            time.sleep(0.02)


if __name__ == "__main__":
    unittest.main()
