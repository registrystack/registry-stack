# SPDX-License-Identifier: Apache-2.0
"""Verify the collection listener certificate without starting a service."""

from pathlib import Path
import ssl
import tempfile
import unittest

from collection_runs import certificates


class CollectionCertificates(unittest.TestCase):
    def test_strict_client_accepts_loopback_certificate(self):
        with tempfile.TemporaryDirectory(prefix="collection-cert-") as root:
            server_context, bundle = certificates(Path(root))
            client_context = ssl.create_default_context(cafile=bundle)
            client_context.verify_flags |= ssl.VERIFY_X509_STRICT

        to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = client_context.wrap_bio(to_client, to_server, server_hostname="127.0.0.1")
        server = server_context.wrap_bio(to_server, to_client, server_side=True)
        for _ in range(10):
            for peer in (client, server):
                try:
                    peer.do_handshake()
                except ssl.SSLWantReadError:
                    continue
            if client.version() and server.version():
                self.assertTrue(client.getpeercert())
                return
        self.fail("TLS handshake stalled")


if __name__ == "__main__":
    unittest.main()
