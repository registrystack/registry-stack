"""Exercise the shared image's TLS clients against isolated loopback services."""

from base64 import urlsafe_b64encode
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
import secrets
import socket
import ssl
from tempfile import TemporaryDirectory
import threading
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
import yaml


PRODUCTS = Path(__file__).resolve().parents[2] / "products"
EXAMPLES = {
    "registry-mcp": "platform/examples/mcp-runtime/runtime.example.yaml",
    "confirmation": "breg/examples/confirmation-runtime/runtime.yaml",
    "evidence-oid4vci": "evidence/examples/oid4vci-runtime/runtime.yaml",
    "evidence-oid4vp": "evidence/examples/oid4vp-runtime/runtime.yaml",
}
DISCOVERY = "/.well-known/openid-configuration"
DEFINITIONS = "/v1/evidence-definitions"


def write_private(path: Path, data: bytes):
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(data)


def tls_context(directory: Path, ca_file: Path):
    # Only the public trust anchor is mounted in the product container.
    now = datetime.now(timezone.utc)
    ca = ec.generate_private_key(ec.SECP256R1())
    leaf = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Registry Stack smoke CA")])

    def certificate(key, subject, is_ca):
        builder = (x509.CertificateBuilder().issuer_name(name).subject_name(subject)
                   .serial_number(x509.random_serial_number()).public_key(key.public_key())
                   .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
                   .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False))
        if is_ca:
            usage = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
            builder = builder.add_extension(usage, critical=True)
        else:
            san = x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))])
            builder = builder.add_extension(san, critical=False)
        return builder.sign(ca, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    ca_file.write_bytes(certificate(ca, name, True))
    host = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
    chain = directory / "server.pem"
    chain.write_bytes(certificate(leaf, host, False))
    key = directory / "server.key"
    write_private(key, leaf.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain, key)
    return context


@contextmanager
def issuer(directory: Path, ca_file: Path):
    """Only completed TLS connections can dispatch a request to this handler."""
    seen = set()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            # Neither client assertions nor request headers belong in CI logs.
            return

        def respond(self, document):
            seen.add(self.path)
            data = json.dumps(document).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("traceparent", f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == DISCOVERY:
                self.respond({"issuer": origin, "jwks_uri": origin + "/jwks",
                              "authorization_endpoint": origin + "/authorize", "token_endpoint": origin + "/token"})
            elif self.path == DEFINITIONS:
                self.respond({"schema": "registry.evidence-definitions/v1", "assuranceProfile": "local",
                              "audience": "https://wallet.example.org", "issuedBy": origin, "providedBy": origin,
                              "maximumHolderBoundBatchSize": 1, "definitions": []})
            else:
                self.send_error(404)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if self.path != "/token" or not 0 < length <= 65536:
                self.send_error(400)
                return
            self.rfile.read(length)
            self.respond({"access_token": secrets.token_hex(24), "token_type": "Bearer", "expires_in": 300})

    class Server(HTTPServer):
        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(5)
            return context.wrap_socket(connection, server_side=True), address

    context = tls_context(directory, ca_file)
    with Server(("127.0.0.1", 0), Handler) as server:
        origin = f"https://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield origin, seen
        finally:
            server.shutdown()
            thread.join()


def private_jwk():
    key = ed25519.Ed25519PrivateKey.generate()
    raw = serialization.Encoding.Raw
    seed = key.private_bytes(raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    public = key.public_key().public_bytes(raw, serialization.PublicFormat.Raw)
    return json.dumps({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "smoke",
                       "x": urlsafe_b64encode(public).decode().rstrip("="),
                       "d": urlsafe_b64encode(seed).decode().rstrip("=")}).encode()


def runtime(root: Path, product: str, authority: str):
    config = yaml.safe_load((PRODUCTS / EXAMPLES[product]).read_text())
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        bind = f"127.0.0.1:{listener.getsockname()[1]}"
    config["listener"]["bind"] = bind
    secret_dir = root / "secrets"
    secret_dir.mkdir(mode=0o700)
    config["secretProviders"] = {"file": {"root": str(secret_dir)}}
    config["audit"] = {"destination": "file", "retentionDays": 90, "path": str(root / "audit.jsonl"),
                       "hashKeyRef": "secret:file/audit-key"}
    write_private(secret_dir / "audit-key", secrets.token_hex(32).encode())
    write_private(secret_dir / "client.jwk", private_jwk())
    signing_key = "secret:file/client.jwk"
    if product == "registry-mcp":
        config["resourceServer"]["issuers"]["main"].update(issuer=authority, jwksSource={"type": "discovery"})
        provider = config["bindings"][0]["provider"]
        provider["registry"]["baseUrl"] = authority + "/"
        provider["exchange"].update(tokenEndpoint=authority + "/token", assertionAudience=authority,
                                    privateKeyRef=signing_key)
    elif product == "confirmation":
        config["signIn"].update(issuer=authority, clientKeyRef=signing_key)
        config["registry"]["baseUrl"] = authority + "/"
    elif product == "evidence-oid4vci":
        config["tokenClient"].update(tokenEndpoint=authority + "/token", clientAssertionAudience=authority,
                                     privateKeyRef=signing_key, resource=authority)
        config["offers"]["issuers"]["primary"].update(issuer=authority,
                                                       jwksSource={"type": "uri", "uri": authority + "/jwks"})
        config["evidence"]["baseUrl"] = authority
    else:
        for role in ("applicantTokens", "evidenceCredentials"):
            config[role]["issuers"]["primary"].update(issuer=authority, jwksSource={"type": "discovery"})
        config["applicantTokens"]["issuers"]["primary"]["allowedClients"] = ["portal"]
        # The DID profile uses a local Ed25519 key and no wallet signing certificate.
        identifier, = [entry for entry in config["clientIdentifiers"] if entry["type"] == "decentralized-identifier"]
        identifier["signingKeyRef"] = signing_key
        config["clientIdentifiers"] = [identifier]
        config["policies"] = [policy for policy in config["policies"] if policy["clientIdentifier"] == identifier["id"]]
    path = root / "runtime.yaml"
    write_private(path, yaml.safe_dump(config, sort_keys=False).encode())
    command = ["--runtime-config", str(path)]
    args = ["serve", *command] if product.startswith("evidence-") else [*command, "serve"]
    return args, "http://" + bind, config


def request_metadata(origin: str, expected: str):
    client = HTTPConnection(urlsplit(origin).netloc, timeout=15)
    try:
        client.request("GET", "/.well-known/openid-credential-issuer")
        response = client.getresponse()
        if response.status != 200 or json.loads(response.read(65536)).get("credential_issuer") != expected:
            raise RuntimeError("evidence-oid4vci did not publish its configured issuer metadata")
    finally:
        client.close()


def probe(image: str, bin_dir: Path, pg: Path, start):
    """Use fresh issuer, keys and request evidence for each serving process."""
    for product in EXAMPLES:
        with TemporaryDirectory(prefix="service-tls-") as work:
            root = Path(work).resolve() / "runtime"
            root.mkdir(mode=0o700)
            ca = root / "ca.pem"
            with issuer(root.parent, ca) as (authority, seen):
                args, origin, config = runtime(root, product, authority)
                with start(image, root, product, args, {"SSL_CERT_FILE": str(ca)}, origin):
                    required = {DISCOVERY}
                    if product == "evidence-oid4vci":
                        # This service fetches its authenticated catalog on demand.
                        request_metadata(origin, config["credentialIssuer"])
                        required = {"/token", DEFINITIONS}
                    if not required.issubset(seen):
                        raise RuntimeError(f"{product} did not complete its expected TLS requests")
