# SPDX-License-Identifier: Apache-2.0
"""Exercise the platform's disposable TLS cluster without an existing server."""

import os
import socket
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlparse

from services import database


class PostgresTests(unittest.TestCase):
    def test_isolated_tls_cluster(self):
        import psycopg

        with tempfile.TemporaryDirectory() as root:
            with database(Path(root), Path(os.environ["FLOW_PG_BIN"])) as env:
                url = env["RSTACK_DEV_DATABASE_URL"]
                address = urlparse(url)
                self.assertEqual(address.hostname, "127.0.0.1")
                with psycopg.connect(url, sslmode="verify-full",
                                     sslrootcert=env["RSTACK_DEV_DATABASE_CA"]) as db:
                    self.assertTrue(db.pgconn.ssl_in_use)
                    self.assertGreaterEqual(db.info.server_version, 170000)
                    self.assertEqual(db.execute("SELECT 1").fetchone(), (1,))
                    print(f"PostgreSQL {db.info.server_version} verified over TLS")
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection((address.hostname, address.port), timeout=1)


if __name__ == "__main__":
    unittest.main()
