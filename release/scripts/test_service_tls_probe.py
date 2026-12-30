"""Exercise the local issuer over real TLS, without a Docker daemon."""

from contextlib import contextmanager
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl
import sys
import threading
import unittest
from urllib.parse import urlsplit

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import service_tls_probe as smoke


class ServiceTLSProbeTest(unittest.TestCase):
    def test_readiness_without_a_tls_exchange_fails(self):
        @contextmanager
        def ready(*args):
            yield

        with self.assertRaisesRegex(RuntimeError, "registry-mcp.*TLS"):
            smoke.probe("image", Path(), Path(), ready)

    def test_every_selector_has_an_isolated_root_and_trusted_issuer(self):
        seen = []

        @contextmanager
        def start(image, root, product, args, env, origin):
            self.assertEqual(image, "image")
            self.assertEqual(set(env), {"SSL_CERT_FILE"})
            self.assertTrue(root.is_absolute())
            self.assertFalse(any(path.exists() for _, path in seen))
            seen.append((product, root))
            self.assertEqual(set(args), {"serve", "--runtime-config", str(root / "runtime.yaml")})
            config = yaml.safe_load((root / "runtime.yaml").read_text())
            self.assertEqual(origin, "http://" + config["listener"]["bind"])
            self.assertEqual(config["audit"]["destination"], "file")
            self.assertFalse(list(root.glob("*.key")))
            secrets = Path(config["secretProviders"]["file"]["root"])
            self.assertTrue(secrets.is_relative_to(root))
            for path in secrets.iterdir():
                self.assertEqual(path.stat().st_mode & 0o077, 0)
            ca = Path(env["SSL_CERT_FILE"])
            self.assertTrue(ca.is_relative_to(root))
            trusted = ssl.create_default_context(cafile=str(ca))

            def request(url, method="GET", body=None, headers=None, context=trusted):
                target = urlsplit(url)
                self.assertEqual((target.scheme, target.hostname), ("https", "127.0.0.1"))
                client = HTTPSConnection(target.hostname, target.port, context=context, timeout=3)
                try:
                    client.request(method, target.path, body, headers or {})
                    response = client.getresponse()
                    self.assertEqual(response.status, 200)
                    return json.loads(response.read())
                finally:
                    client.close()

            if product == "evidence-oid4vci":
                tokens = request(config["tokenClient"]["tokenEndpoint"], "POST", b"client_id=test")
                self.assertEqual(tokens["token_type"], "Bearer")
                document = request(config["evidence"]["baseUrl"] + "/v1/evidence-definitions")
                self.assertEqual(document["schema"], "registry.evidence-definitions/v1")

                class Metadata(BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        return

                    def do_GET(self):
                        self.send_response(200 if self.path == "/.well-known/openid-credential-issuer" else 404)
                        self.end_headers()
                        self.wfile.write(json.dumps({"credential_issuer": config["credentialIssuer"]}).encode())

                with HTTPServer(("127.0.0.1", urlsplit(origin).port), Metadata) as server:
                    server.timeout = 3
                    thread = threading.Thread(target=server.handle_request)
                    thread.start()
                    try:
                        yield
                    finally:
                        thread.join()
                return
            if product == "registry-mcp":
                issuer = config["resourceServer"]["issuers"]["main"]
                self.assertEqual(issuer["jwksSource"]["type"], "discovery")
            elif product == "confirmation":
                issuer = config["signIn"]
            else:
                issuer = config["applicantTokens"]["issuers"]["primary"]
                self.assertEqual(issuer["allowedClients"], ["portal"])
            endpoint = issuer["issuer"] + "/.well-known/openid-configuration"
            with self.assertRaises(ssl.SSLCertVerificationError):
                request(endpoint, context=ssl.create_default_context())
            self.assertEqual(request(endpoint)["issuer"], issuer["issuer"])
            yield

        smoke.probe("image", Path(), Path(), start)
        self.assertCountEqual([name for name, _ in seen], [
            "registry-mcp", "confirmation", "evidence-oid4vci", "evidence-oid4vp",
        ])
        self.assertFalse(any(path.exists() for _, path in seen))


if __name__ == "__main__":
    unittest.main()
