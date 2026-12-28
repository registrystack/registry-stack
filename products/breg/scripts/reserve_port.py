#!/usr/bin/env python3
"""Reserve a loopback port for a process that will listen on it by number.

Binding port 0, reading the number and closing the socket gives the port back
to the system, which can hand it to any other process before its intended owner
binds it. A reservation keeps the socket bound, and never listens on it. On
Linux a socket that set SO_REUSEADDR, as the BReg listener does, may still
listen on the port. Other systems refuse that second bind, so there the
reservation is given up at once and only the number is kept.

From a shell script, `reserve_port.py --for-process $$` prints
`127.0.0.1:<port>` and holds the reservation until that process has gone.
"""

from __future__ import annotations

import argparse
import os
import select
import socket
import sys


class ReservedPort:
    """A reserved port. Close it once its owner has stopped for good."""

    def __init__(self) -> None:
        self._socket = socket.socket()
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("127.0.0.1", 0))
        self.number: int = self._socket.getsockname()[1]
        if sys.platform != "linux":
            self._socket.close()

    def __enter__(self) -> ReservedPort:
        return self

    def __exit__(self, *_error: object) -> None:
        self._socket.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--for-process", type=int, required=True, metavar="PID")
    owner = parser.parse_args().for_process
    port = ReservedPort()
    print(f"127.0.0.1:{port.number}", flush=True)
    if sys.platform != "linux":
        return
    process = os.pidfd_open(owner)
    if os.fork():
        return
    # Leave the caller's session and its output, which it reads to the end.
    os.setsid()
    with open(os.devnull, "r+b", buffering=0) as quiet:
        for descriptor in (0, 1, 2):
            os.dup2(quiet.fileno(), descriptor)
    select.select([process], [], [])


if __name__ == "__main__":
    main()
