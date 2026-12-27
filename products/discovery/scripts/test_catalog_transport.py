#!/usr/bin/env python3
# manual-test: Gap: the Discovery job builds discoveryctl and does not pass it to this script.
# SPDX-License-Identifier: Apache-2.0
"""Check Discovery catalog transport using a verified discoveryctl executable.

Run with --discoveryctl <binary> --scratch <existing private directory>.
The regression needs IPv4 and IPv6 loopback and performs no external fetches.
"""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

PRODUCT = Path(__file__).resolve().parents[1]
PROFILE = "registry-discovery-v1"
MEDIA_TYPE = 'application/ld+json;profile="https://registrystack.org/discovery/profile/v1"'
CATALOG = PRODUCT / "fixtures/descriptions/v1/evidence.jsonld"


@contextmanager
def catalog_server(host, url_host, family):
    seen = []
    connections = []
    description = CATALOG.read_bytes()

    class CatalogHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Accept"), "Authorization" in self.headers))
            if self.path == "/redirect":
                self.send_response_only(302)
                self.send_header("Location", "/catalog.jsonld")
                self.end_headers()
            elif self.path == "/catalog.jsonld":
                self.send_response_only(200)
                self.send_header("Content-Type", MEDIA_TYPE)
                self.send_header("Content-Length", str(len(description)))
                self.end_headers()
                self.wfile.write(description)
            else:
                self.send_response_only(404)
                self.end_headers()

    class CatalogServer(HTTPServer):
        address_family = family

        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(3)
            connections.append(address)
            return connection, address

    with CatalogServer((host, 0), CatalogHandler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"{url_host}:{server.server_port}", seen, connections
        finally:
            server.shutdown()
            thread.join()


def project_for(directory, url):
    project = directory / "project"
    project.mkdir(parents=True)
    (project / "origins.yaml").write_text(f"""\
apiVersion: id.registrystack.org/formats/discovery/origins/v1
kind: DiscoveryOrigins
origins:
  fixture:
    catalogUrl: {json.dumps(url)}
    profile: {PROFILE}
""")
    (project / "mappings").mkdir()
    mapping = PRODUCT / "examples/starter/mappings/adult-status.yaml"
    (project / "mappings/adult-status.yaml").write_bytes(mapping.read_bytes())
    return project


def run_package(binary, directory, url, posture, *, proxy=None):
    project = project_for(directory, url)
    output = directory / "package"
    env = os.environ.copy()
    env.pop("REGISTRY_STACK_POSTURE", None)
    if proxy is not None:
        for key in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            env[key] = proxy
        for key in ("NO_PROXY", "no_proxy"):
            env.pop(key, None)
    result = subprocess.run(
        [binary, "package", project, "--output", output, "--posture", posture],
        capture_output=True, text=True, timeout=30, env=env,
        check=False,
    )
    return result, output


def require_refusal(result, output, diagnostic):
    assert result.returncode == 1, (result.returncode, result.stdout, result.stderr)
    assert diagnostic in result.stderr, result.stderr
    assert not output.exists(), output


def loopback_cases(binary, directory, host, url_host, family):
    with catalog_server(host, url_host, family) as (authority, seen, connections):
        url = f"http://{authority}/catalog.jsonld"
        request = ("/catalog.jsonld", MEDIA_TYPE, False)
        result, output = run_package(
            binary, directory / "development", url, "development",
            proxy=f"http://{authority}",
        )
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert seen == [request], seen
        assert len(connections) == 1, connections
        index_path = output / "discovery-index.json"
        index_bytes = index_path.read_bytes()
        index = json.loads(index_bytes)
        assert len(index["services"]) == 1, index
        assert index["origins"][0]["catalogUrl"] == url, index["origins"]
        digest = hashlib.sha256(index_bytes).hexdigest()
        checksums = (output / "SHA256SUMS").read_text().splitlines()
        assert f"{digest}  {index_path.name}" in checksums, checksums

        for scheme in ("http", "https"):
            result, output = run_package(
                binary, directory / f"production-{scheme}",
                f"{scheme}://{authority}/catalog.jsonld", "production",
            )
            require_refusal(result, output, "discovery.posture.loopback-catalog-url")
            assert seen == [request], seen
            assert len(connections) == 1, connections

        result, output = run_package(
            binary, directory / "redirect", f"http://{authority}/redirect", "development",
        )
        require_refusal(result, output, "an approved Discovery origin could not be fetched safely")
        assert seen == [request, ("/redirect", MEDIA_TYPE, False)], seen
        assert len(connections) == 2, connections


def spelling_cases(binary, directory):
    for label, url, expected in (
        ("short-ipv4", "http://127.1:9/catalog.jsonld", "config.invalid-value"),
        ("other-ipv4", "http://127.0.0.2:9/catalog.jsonld",
         "discovery.origins.catalog-url-not-allowed"),
        ("mapped-ipv6", "http://[::ffff:127.0.0.1]:9/catalog.jsonld",
         "discovery.origins.catalog-url-not-allowed"),
    ):
        project = project_for(directory / label, url)
        result = subprocess.run(
            [binary, "check", project, "--posture", "development", "--format", "json"],
            capture_output=True, text=True, timeout=10,
            check=False,
        )
        assert result.returncode == 1, (result.returncode, result.stdout, result.stderr)
        diagnostics = json.loads(result.stdout)["diagnostics"]
        assert [(item["code"], item["path"]) for item in diagnostics] == [
            (expected, "/origins/fixture/catalogUrl")
        ], diagnostics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--discoveryctl", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    binary = args.discoveryctl.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="discovery-transport-", dir=args.scratch) as temporary:
        directory = Path(temporary).resolve()
        loopback_cases(binary, directory / "v4", "127.0.0.1", "127.0.0.1", socket.AF_INET)
        loopback_cases(binary, directory / "v6", "::1", "[::1]", socket.AF_INET6)
        spelling_cases(binary, directory)
    print("Discovery catalog transport passed: two exact loopback fetches and nine refusal cases")


if __name__ == "__main__":
    main()
