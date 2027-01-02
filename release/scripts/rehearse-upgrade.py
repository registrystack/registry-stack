#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Rehearse the forward state path from the previous release to this source.

The rehearsal downloads the previous release's published Evidence, Messaging,
BReg, Casework and Scheduling binaries and authenticates them as
release/VERIFY.md describes.
Evidence continues the predecessor's installed deployment and checks its
authority and audit while verifying a signed disclosure. Notifications continues its
database and both audit streams and checks that retained views still agree and
no table lost a row. BReg applies a tested successor to the active sealed
predecessor and reads a Record written before the upgrade. Casework checks the
active package, completes a retained review and checks audit continuity.
Booking restores the predecessor's ledger into a second database, converts
list-form supply under the active package, activates a successor with the same
policy, reapplies the converted records, and checks that a retained
appointment and the availability view still agree and no table lost a row.
Notifications checks the corrected dispatch job shape after the upgrade. A product
that publishes no asset for the platform is omitted, and the report says why.

The first published release from v0.64.0 onward requires a new installation.
Rehearsals resume from that release. They fail if the list of published
releases is unavailable or empty, or if the run selects no leg.

Only the release download reaches the network. PostgreSQL runs in one
disposable, loopback-bound container, and every credential is synthetic,
generated for the run, and kept in owner-only files.
"""

from __future__ import annotations

import argparse
import base64
import collections
import contextlib
import functools
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.request
import urllib.parse
import uuid
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import breg_answers  # noqa: E402
import release_roster  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "registrystack/registry-stack"
SIGNER_IDENTITY = (
    "https://github.com/registrystack/registry-stack/"
    ".github/workflows/release.yml@refs/heads/main"
)
SIGNER_ISSUER = "https://token.actions.githubusercontent.com"
SEMVER_TAG = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SHA256_LINE = re.compile(r"^([0-9a-f]{64})  ([^/\s][^/]*)$")
FIPS_LIBRARY = re.compile(r"^libaws_lc_fips_[A-Za-z0-9_]+\.dylib$")

# Before 1.0, the forward path starts with the immediate predecessor, subject
# to product-specific state boundaries. FORWARD_PATH_FLOOR is the earliest
# release the rehearsal accepts.
# docs/site/src/content/docs/reference/api-stability.mdx states the same.
# check_floor_is_current holds it to the release before the workspace version's
# minor line, so a patch release does not move it, or to a later release up to
# the workspace version: the forward state path then starts at that release,
# and this source reads no state an earlier release wrote.
# release/OPERATIONS.md records what each earlier step of that path did.
# Only crossing this boundary starts fresh. The normal forward path floor
# keeps moving on subsequent releases.
NEW_INSTALLATION_BOUNDARY = (0, 64, 0)
FORWARD_PATH_FLOOR = (0, 64, 0)
# Resume the untouched BReg package check at the new installation baseline.
BREG_UNTOUCHED_PACKAGE_FIRST_PREDECESSOR = (0, 64, 0)
# The comparison of the answers is an entry of its own in the legs of the
# report, so that a run without it does not read as one that passed it.
BREG_ANSWERS_LEG = "breg-answers"

BINARIES = (
    "evidence", "evidencectl", "messaging", "messagingctl", "breg", "bregctl",
    "casework", "caseworkctl", "scheduling", "schedulingctl",
)
# Compact predecessors before retirement also shipped Coordinator.
COMPACT_BINARIES = (
    "rstack", "breg", "bregctl", "casework", "caseworkctl",
    "messaging", "messagingctl", "registry-session",
)
PLATFORMS = ("linux-amd64", "macos-arm64")
PRODUCTS = ("evidence", "notifications", "breg", "casework", "booking")
# Download each product only for the platforms that publish its binaries.
PRODUCT_PLATFORMS = {"notifications": ("linux-amd64",)}
POSTGRES_IMAGE = (
    "docker.io/library/postgres:17.11@sha256:"
    "67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675"
)
# The server key must be owned by postgres with mode 0600, which a bind mount
# cannot guarantee, so the container copies it before starting the server.
POSTGRES_TLS_ENTRYPOINT = (
    "install -o postgres -m 0600 /tls/server.key.source /tmp/server.key && "
    "exec docker-entrypoint.sh postgres -c ssl=on "
    "-c ssl_cert_file=/tls/server.pem -c ssl_key_file=/tmp/server.key"
)
COMMAND_TIMEOUT_SECONDS = 600
READY_TIMEOUT_SECONDS = 90
HTTP_TIMEOUT_SECONDS = 30
DOWNLOAD_ATTEMPTS = 4


class RehearsalError(RuntimeError):
    """The rehearsal cannot continue, or the upgraded state is not intact."""


# ---------------------------------------------------------------------------
# Release selection and asset authentication. These functions are pure or
# touch only local files, so the unit tests exercise them directly.


def parse_tag(tag: str) -> tuple[int, int, int]:
    match = SEMVER_TAG.fullmatch(tag)
    if match is None:
        raise RehearsalError(f"release tag must be vMAJOR.MINOR.PATCH, got {tag!r}")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def parse_version(version: str) -> tuple[int, int, int]:
    match = SEMVER.fullmatch(version)
    if match is None:
        raise RehearsalError(
            f"workspace version must be MAJOR.MINOR.PATCH, got {version!r}"
        )
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def workspace_version(repo: Path) -> str:
    with (repo / "Cargo.toml").open("rb") as handle:
        document = tomllib.load(handle)
    version = document.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str):
        raise RehearsalError("Cargo.toml must declare workspace.package.version")
    parse_version(version)
    return version


def select_from_tag(published: list[str], version: str) -> str:
    """Pick the newest published release that this source succeeds.

    That is the newest release at or below the workspace version: before the
    post-release bump the source still carries the version it was released as,
    and after it the source names the next release.
    """

    ceiling = parse_version(version)
    eligible = sorted(
        (parse_tag(tag), tag)
        for tag in published
        if SEMVER_TAG.fullmatch(tag) is not None and parse_tag(tag) <= ceiling
    )
    if not eligible:
        raise RehearsalError(
            f"no published release at or below workspace version {version}"
        )
    return eligible[-1][1]


def check_forward_path(from_tag: str, version: str) -> None:
    """Refuse a starting release the forward state path does not cover."""

    start = parse_tag(from_tag)
    if start > parse_version(version):
        raise RehearsalError(
            f"{from_tag} is newer than workspace version {version}; "
            "a rehearsal only moves state forward"
        )
    if start < FORWARD_PATH_FLOOR:
        floor = "v{}.{}.{}".format(*FORWARD_PATH_FLOOR)
        raise RehearsalError(
            f"refusing {from_tag}: before 1.0 a release reads only the state its "
            "immediate predecessor wrote, and this source reads no state written "
            f"before {floor}. A release that starts a new baseline installs on fresh state. "
            "See the upgrade section of release/OPERATIONS.md"
        )


def released_versions(repo: Path) -> list[str]:
    """Read the stack version of each release manifest recorded as released.

    A manifest gains `status: released` when its publication is recorded. One
    that never does, because its release was abandoned, is not a release this
    source succeeds.
    """

    import yaml

    versions = []
    for path in sorted((repo / "release/manifests").glob("registry-stack-*.yaml")):
        try:
            manifest = load_yaml(path)
        except yaml.YAMLError as error:
            raise RehearsalError(f"invalid release manifest {path.name}") from error
        stack = manifest.get("stack") if isinstance(manifest, dict) else None
        if not isinstance(stack, dict) or not isinstance(stack.get("version"), str):
            raise RehearsalError(f"release manifest {path.name} names no stack version")
        if stack.get("status") == "released":
            versions.append(stack["version"])
    return versions


def check_floor_is_current(released: list[str], version: str) -> None:
    """Refuse a floor the workspace version has left behind, or not reached.

    The floor is one of two things. It is the release before the workspace
    minor line: the newest released manifest version below the first release
    of that line, so a patch release keeps the floor its minor line opened
    with. That floor changes once main both records a release as published and
    names the next minor version, and the change that completes the two has to
    move it. Or the forward state path starts later than that release: the
    floor is newer than it and no newer than the workspace version. Such a
    floor needs no move when its release is published and the next minor
    version is named, because it is then the release before the minor line.
    """

    workspace = parse_version(version)
    major, minor, _ = workspace
    earlier = sorted(
        candidate
        for candidate in map(parse_version, released)
        if candidate < (major, minor, 0)
    )
    if not earlier:
        raise RehearsalError(
            "no released manifest precedes the minor line of workspace version "
            f"{version}"
        )
    if FORWARD_PATH_FLOOR < earlier[-1]:
        raise RehearsalError(
            "FORWARD_PATH_FLOOR is v{}.{}.{}, but the release before the minor "
            "line of workspace version {} is v{}.{}.{}; move the floor as "
            "release/OPERATIONS.md describes".format(
                *FORWARD_PATH_FLOOR, version, *earlier[-1]
            )
        )
    if FORWARD_PATH_FLOOR > workspace:
        raise RehearsalError(
            "FORWARD_PATH_FLOOR is v{}.{}.{}, newer than workspace version {}; "
            "set it to the release this source reads state from, at most the "
            "workspace version".format(*FORWARD_PATH_FLOOR, version)
        )


def select_products(requested: list[str] | None, platform: str,
                    downloading: bool) -> tuple[list[str], dict[str, str]]:
    """The legs to run, and the reason for every default omission.

    A product named with --product whose rehearsal is unavailable is refused
    rather than omitted, so a focused run never passes empty.
    """

    products: list[str] = []
    omitted: dict[str, str] = {}
    for product in requested or PRODUCTS:
        reason = None
        platforms = PRODUCT_PLATFORMS.get(product, PLATFORMS)
        if downloading and platform not in platforms:
            reason = f"{product} publishes no {platform} asset to download"
        if reason is None:
            products.append(product)
        elif requested:
            raise RehearsalError(reason)
        else:
            omitted[product] = reason
    return products, omitted


def product_binaries(products: list[str], version: tuple[int, int, int] =
                     release_roster.PRODUCT_NAMES_FIRST_RELEASE) -> tuple[str, ...]:
    """Select canonical legs, then resolve their tools for just this side."""
    return tuple(release_roster.release_name(version, binary) for binary in BINARIES
                 if release_roster.PRODUCT_NAMES.get(binary.removesuffix("ctl"),
                                                     binary.removesuffix("ctl")) in products)


def compact_binaries(version: tuple[int, int, int]) -> tuple[str, ...]:
    binaries = tuple(release_roster.release_name(version, name) for name in COMPACT_BINARIES)
    if release_roster.coordinator_binaries_in_release(version):
        binaries += ("coordinator", "coordinatorctl")
    return binaries


def asset_names(tag: str, platform: str,
                binaries: tuple[str, ...] = BINARIES) -> dict[str, str]:
    """Map each rehearsed binary to the release asset that carries it."""

    parse_tag(tag)
    if platform not in PLATFORMS:
        raise RehearsalError(f"unsupported platform {platform!r}")
    suffix = ".tar.gz" if platform == "macos-arm64" else ""
    return {binary: f"{binary}-{tag}-{platform}{suffix}" for binary in binaries}


def parse_sha256sums(text: str) -> dict[str, str]:
    digests: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        match = SHA256_LINE.fullmatch(line)
        if match is None:
            raise RehearsalError(f"SHA256SUMS line {number} is not '<sha256>  <name>'")
        digest, name = match.groups()
        if name in digests:
            raise RehearsalError(f"SHA256SUMS names {name} more than once")
        digests[name] = digest
    return digests


def verify_assets_by_name(directory: Path, names: list[str], digests: dict[str, str]) -> None:
    """Check every named asset against SHA256SUMS; an absent entry is a failure."""

    for name in names:
        expected = digests.get(name)
        if expected is None:
            raise RehearsalError(f"SHA256SUMS does not cover {name}")
        path = directory / name
        if not path.is_file() or path.is_symlink():
            raise RehearsalError(f"release asset {name} was not downloaded")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            raise RehearsalError(f"{name} does not match its SHA256SUMS entry")


def install_asset(asset: Path, binary: str, destination: Path) -> None:
    """Install one authenticated asset as `destination/binary`.

    A macOS bundle must hold exactly the same-stem executable, its notices, and
    AWS-LC FIPS libraries, as release/VERIFY.md requires; anything else is
    refused before extraction.
    """

    target = destination / binary
    if not asset.name.endswith(".tar.gz"):
        shutil.copyfile(asset, target)
        target.chmod(0o755)
        return
    stem = asset.name[: -len(".tar.gz")]
    with tarfile.open(asset, "r:gz") as archive:
        members = archive.getmembers()
        names = [member.name for member in members]
        if len(names) != len(set(names)):
            raise RehearsalError(f"{asset.name} repeats a member")
        executables = [name for name in names if name == stem]
        notices = [name for name in names if name == "THIRD_PARTY_NOTICES"]
        libraries = [name for name in names if FIPS_LIBRARY.fullmatch(name)]
        if (
            len(executables) != 1
            or len(notices) != 1
            or not libraries
            or len(names) != 2 + len(libraries)
            or not all(member.isfile() for member in members)
        ):
            raise RehearsalError(f"{asset.name} is not a closed macOS native bundle")
        for member in members:
            if member.name == "THIRD_PARTY_NOTICES":
                continue
            source = archive.extractfile(member)
            if source is None:
                raise RehearsalError(f"{asset.name} member {member.name} is unreadable")
            output = target if member.name == stem else destination / member.name
            if output.exists() and member.name != stem:
                if output.read_bytes() != source.read():
                    raise RehearsalError(f"{asset.name} ships a conflicting {member.name}")
                continue
            with output.open("wb") as handle:
                shutil.copyfileobj(source, handle)
            output.chmod(0o755)


def row_count_losses(before: dict[str, int], after: dict[str, int]) -> list[str]:
    """Name every table that disappeared or lost rows."""

    losses = []
    for table, count in sorted(before.items()):
        if table not in after:
            losses.append(f"{table} disappeared (held {count} rows)")
        elif after[table] < count:
            losses.append(f"{table} dropped from {count} to {after[table]} rows")
    return losses


def audit_paths(directory: Path, name: str) -> list[Path]:
    return sorted(path for path in directory.iterdir() if path.is_file()
                  and (path.name == name or re.fullmatch(re.escape(name) + r"\.[0-9]+", path.name)))


def audit_record_count(directory: Path, name: str, *, schemas: set[str] | None = None) -> int:
    count = 0
    for path in audit_paths(directory, name):
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as error:
                raise RehearsalError("audit stream contains an invalid JSON line") from error
            if not isinstance(entry, dict):
                raise RehearsalError("audit stream contains a non-object entry")
            if schemas is not None and (
                entry.get("schema") not in schemas
                or entry.get("phase") not in ("request", "response")
                or not all(isinstance(entry.get(key), str) and entry[key]
                           for key in ("eventId", "time", "correlation"))
                or not isinstance(entry.get("record"), dict)
            ):
                raise RehearsalError("audit stream contains an invalid current envelope")
            count += 1
    return count


def audit_stream_losses(product: str, before: int, after: int, written: int) -> list[str]:
    """Name an audit stream that lost the previous release's records, or that
    the upgraded binaries did not continue with at least `written` records."""

    if before == 0 or after < before + written:
        return [f"the {product} audit stream held {before} records before the upgrade and "
                f"{after} after it, where the upgraded binaries write at least {written}"]
    return []


def audit_event_count(directory: Path, name: str, event: str) -> int:
    """Count the records of one stream whose `record.event` is `event`."""

    count = 0
    for path in audit_paths(directory, name):
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as error:
                raise RehearsalError("audit stream contains an invalid JSON line") from error
            record = entry.get("record") if isinstance(entry, dict) else None
            if isinstance(record, dict) and record.get("event") == event:
                count += 1
    return count


def ledger_digest_differences(activated: str | None, planned: dict[str, Any]) -> list[str]:
    """Name what keeps a `messagingctl plan` report from describing the
    settled upgrade. `activated` is the package digest the previous release's
    `messagingctl status` reported active: the plan must name it both as
    active and as the package on disk, with no change to apply."""

    if not activated:
        return ["the previous release's ledger recorded no active package"]
    differences = []
    for member in ("activeDigest", "packageDigest"):
        if planned.get(member) != activated:
            differences.append(f"the ledger {member} is not the package the previous release activated")
    if planned.get("change") != "none":
        differences.append("the package ledger still names a change to apply")
    return differences


def retention_audit_losses(requested_before: int, erased_before: int,
                           requested_after: int, erased_after: int,
                           product: str = "messaging") -> list[str]:
    """The one operator erase run must append each event exactly once."""

    losses = []
    if requested_after != requested_before + 1:
        losses.append(f"expected one {product}.retention.requested record")
    if erased_after != erased_before + 1:
        losses.append(f"expected one {product}.retention.erased record")
    return losses




def view_differences(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Name every captured view that the upgraded binary serves differently."""

    differences = []
    for key in sorted(set(before) | set(after)):
        if key not in after:
            differences.append(f"{key} is no longer served")
        elif key not in before:
            differences.append(f"{key} was not captured before the upgrade")
        elif before[key] != after[key]:
            differences.append(f"{key} changed across the upgrade")
    return differences


# ---------------------------------------------------------------------------
# Process, HTTP, and credential helpers.


# Sockets that keep each chosen port until the rehearsal ends.
RESERVED_PORTS: list[socket.socket] = []


def free_port() -> int:
    """Choose a port that a product started later listens on by number.

    A port given back to the system can go to an outgoing connection before the
    product listens. On Linux a bound socket that never listens keeps it, and
    the product may still listen because both sides set SO_REUSEADDR. Other
    systems refuse that second bind, so the port is given back there.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    probe.bind(("127.0.0.1", 0))
    port = int(probe.getsockname()[1])
    if sys.platform == "linux":
        RESERVED_PORTS.append(probe)
    else:
        probe.close()
    return port


def write_secret(path: Path, value: str | bytes) -> Path:
    data = value.encode() if isinstance(value, str) else value
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(descriptor, data)
    finally:
        os.close(descriptor)
    path.chmod(0o600)
    return path


def private_directory(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def run(
    command: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    stdin: str | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        cwd=cwd,
        timeout=COMMAND_TIMEOUT_SECONDS,
        check=False,
    )
    if check and result.returncode != 0:
        raise command_failure(command, result)
    return result


def command_failure(command: list[str],
                    result: subprocess.CompletedProcess[str]) -> RehearsalError:
    detail = (result.stderr or result.stdout).strip().splitlines()[-15:]
    return RehearsalError(
        f"{Path(command[0]).name} {' '.join(command[1:3])} exited "
        f"{result.returncode}:\n" + "\n".join(detail)
    )


def run_json(command: list[str], **kwargs: Any) -> Any:
    result = run(command, **kwargs)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RehearsalError(f"{Path(command[0]).name} did not print JSON: {exc}") from exc


def http(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: Any = None,
    content_type: str = "application/json",
) -> tuple[int, dict[str, str], Any]:
    data = None
    request_headers = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        request_headers["Content-Type"] = content_type
    request = urllib.request.Request(url, data=data, method=method, headers=request_headers)
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            status, raw, response_headers = response.status, response.read(), response.headers
    except urllib.error.HTTPError as exc:
        status, raw, response_headers = exc.code, exc.read(), exc.headers
    lowered = {key.lower(): value for key, value in response_headers.items()}
    try:
        parsed: Any = json.loads(raw) if raw else None
    except json.JSONDecodeError:
        parsed = raw.decode(errors="replace")[:500]
    return status, lowered, parsed


def expect_status(label: str, status: int, body: Any, *expected: int) -> None:
    if status not in expected:
        detail = body if not isinstance(body, dict) else {
            key: body.get(key) for key in ("type", "title", "status", "detail", "code")
        }
        raise RehearsalError(f"{label} returned {status}, expected {expected}: {detail}")


class Keys:
    """Synthetic signing keys generated for one run, never printed."""

    def __init__(self, directory: Path) -> None:
        self.directory = private_directory(directory)
        self.rsa = directory / "issuer-rsa.pem"
        self.ed25519 = directory / "issuer-ed25519.pem"
        run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
             "rsa_keygen_bits:2048", "-out", str(self.rsa)])
        run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.ed25519)])
        for path in (self.rsa, self.ed25519):
            path.chmod(0o600)

    @staticmethod
    def ed25519_x(private_key: Path) -> str:
        der = subprocess.run(
            ["openssl", "pkey", "-in", str(private_key), "-pubout", "-outform", "DER"],
            capture_output=True, check=True, timeout=COMMAND_TIMEOUT_SECONDS,
        ).stdout
        return b64url(der[-32:])

    def rsa_jwk(self, kid: str) -> dict[str, str]:
        modulus = run(["openssl", "rsa", "-in", str(self.rsa), "-noout", "-modulus"]).stdout
        n = bytes.fromhex(modulus.strip().split("=", 1)[1])
        return {"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
                "n": b64url(n), "e": "AQAB"}

    def ed25519_jwk(self, kid: str) -> dict[str, str]:
        return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "alg": "EdDSA", "use": "sig",
                "x": self.ed25519_x(self.ed25519)}

    @staticmethod
    def sign_ed25519(private_key: Path, message: bytes) -> bytes:
        with tempfile.NamedTemporaryFile() as handle:
            handle.write(message)
            handle.flush()
            return subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(private_key),
                 "-in", handle.name],
                capture_output=True, check=True, timeout=COMMAND_TIMEOUT_SECONDS,
            ).stdout

    def mint(self, alg: str, kid: str, claims: dict[str, Any], lifetime: int = 240) -> str:
        now = int(time.time())
        body = {"iat": now, "nbf": now, "exp": now + lifetime,
                "jti": "upgrade-rehearsal-" + secrets.token_hex(8), **claims}
        header = {"alg": alg, "typ": "at+jwt", "kid": kid}
        signing_input = (
            b64url(json.dumps(header, separators=(",", ":")).encode()) + "."
            + b64url(json.dumps(body, separators=(",", ":")).encode())
        ).encode()
        if alg == "EdDSA":
            signature = self.sign_ed25519(self.ed25519, signing_input)
        else:
            signature = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(self.rsa)],
                input=signing_input, capture_output=True, check=True,
                timeout=COMMAND_TIMEOUT_SECONDS,
            ).stdout
        return signing_input.decode() + "." + b64url(signature)


class Side:
    """One side of the upgrade: the previous release or this source."""

    def __init__(self, label: str, bin_dir: Path, ca_file: Path,
                 version: tuple[int, int, int] = FORWARD_PATH_FLOOR) -> None:
        self.version = version
        self.label = label
        self.bin_dir = bin_dir
        self.ca_file = ca_file

    def path(self, binary: str) -> str:
        return str(self.bin_dir / release_roster.release_name(self.version, binary))

    def env(self) -> dict[str, str]:
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("DYLD_", "REGISTRY_", "CASEWORK_", "BREG_",
                                      "MESSAGING_", "SCHEDULING_", "NOTIFICATIONS_", "BOOKING_"))}
        env["SSL_CERT_FILE"] = str(self.ca_file)
        # Tools that delegate to a runtime (evidencectl to evidence) must reach
        # this side's binary, never one from the caller's environment.
        env["EVIDENCE_BIN"] = self.path("evidence")
        env["PATH"] = os.pathsep.join([str(self.bin_dir), env.get("PATH", os.defpath)])
        if sys.platform == "darwin":
            env["DYLD_FALLBACK_LIBRARY_PATH"] = str(self.bin_dir)
        return env

    def run(self, binary: str, *args: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return run([self.path(binary), *args], env=self.env(), **kwargs)

    def run_json(self, binary: str, *args: str, **kwargs: Any) -> Any:
        return run_json([self.path(binary), *args], env=self.env(), **kwargs)


class Service:
    """A product server started in the background and stopped gracefully."""

    def __init__(self, side: Side, name: str, args: list[str], log: Path, ready_url: str) -> None:
        self.name = f"{side.label} {name}"
        self.log = log
        self.handle = log.open("ab")
        self.process = subprocess.Popen(
            [side.path(name), *args], env=side.env(), stdout=self.handle,
            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + READY_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self.handle.close()
                raise RehearsalError(f"{self.name} exited before ready:\n{self.tail()}")
            try:
                with urllib.request.urlopen(ready_url, timeout=2) as response:
                    if response.status == 200:
                        return
            except (urllib.error.URLError, OSError):
                # Not listening yet is the expected state while the service
                # starts; the deadline below reports it with the log tail.
                pass
            time.sleep(0.5)
        self.stop()
        raise RehearsalError(f"{self.name} was not ready in time:\n{self.tail()}")

    def tail(self) -> str:
        lines = self.log.read_text(errors="replace").splitlines()[-12:]
        return "\n".join(lines)

    def stop(self) -> None:
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        self.handle.close()


class Postgres:
    """One disposable, TLS-only PostgreSQL container bound to loopback."""

    def __init__(self, name: str, tls: Path) -> None:
        self.name = name
        self.ca_file = tls / "ca.pem"
        self._admin_password = secrets.token_hex(16)
        self._make_certificates(tls)
        run(["docker", "rm", "--force", "--volumes", name], check=False)
        run(["docker", "run", "-d", "--name", name, "-p", "127.0.0.1::5432",
             "-e", "POSTGRES_PASSWORD",
             "-v", f"{tls / 'server.pem'}:/tls/server.pem:ro",
             "-v", f"{tls / 'server.key'}:/tls/server.key.source:ro",
             "--entrypoint", "bash", POSTGRES_IMAGE, "-c", POSTGRES_TLS_ENTRYPOINT],
            env={**os.environ, "POSTGRES_PASSWORD": self._admin_password})
        mapped = run(["docker", "port", name, "5432/tcp"]).stdout.strip().splitlines()[0]
        self.port = int(mapped.rsplit(":", 1)[1])
        deadline = time.monotonic() + READY_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            probe = run(["docker", "exec", name, "pg_isready", "-h", "127.0.0.1",
                         "-U", "postgres"], check=False)
            if probe.returncode == 0:
                return
            time.sleep(1)
        raise RehearsalError("PostgreSQL did not accept TCP connections in time")

    @staticmethod
    def _make_certificates(tls: Path) -> None:
        private_directory(tls)
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", "/CN=upgrade-rehearsal-ca", "-keyout", str(tls / "ca.key"),
             "-out", str(tls / "ca.pem")])
        run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
             "-keyout", str(tls / "server.key"), "-out", str(tls / "server.csr")])
        (tls / "san.ext").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
        run(["openssl", "x509", "-req", "-in", str(tls / "server.csr"), "-CA",
             str(tls / "ca.pem"), "-CAkey", str(tls / "ca.key"), "-CAcreateserial",
             "-days", "2", "-extfile", str(tls / "san.ext"), "-out", str(tls / "server.pem")])
        (tls / "ca.pem").chmod(0o644)
        (tls / "server.pem").chmod(0o644)

    def sql(self, database: str, statements: str) -> str:
        return run(["docker", "exec", "-i", self.name, "psql", "-v", "ON_ERROR_STOP=1",
                    "-q", "-AtX", "-U", "postgres", "-d", database],
                   stdin=statements).stdout

    def url(self, role: str, password: str, database: str) -> str:
        return f"postgresql://{role}:{password}@localhost:{self.port}/{database}"

    def admin_url(self) -> str:
        return self.url("postgres", self._admin_password, "postgres")

    def restore_database(self, source: str, target: str) -> None:
        """Copy one database into another that holds the same roles and no tables."""

        # The dump stays inside the container, out of the work directory and the report.
        copy = ('set -o pipefail; pg_dump -U postgres --format=custom "$1" | '
                'pg_restore -U postgres --exit-on-error --single-transaction -d "$2"')
        run(["docker", "exec", self.name, "bash", "-c", copy, "restore", source, target])

    def keep_database(self, database: str) -> None:
        """Keep a copy of a database nobody is connected to, for `rewind_database`."""
        self.sql("postgres", f"CREATE DATABASE {database}_kept TEMPLATE {database};")

    def rewind_database(self, database: str) -> None:
        """Put a database back to its kept copy.

        BReg binds its instance to the database's OID, so the copy takes the
        OID of the database it replaces.
        """
        oid, owner = self.sql("postgres", (
            "SELECT oid, pg_get_userbyid(datdba) FROM pg_database "
            f"WHERE datname = '{database}';")).strip().split("|")
        self.sql("postgres", f"DROP DATABASE {database};")
        self.sql("postgres", f"CREATE DATABASE {database} TEMPLATE {database}_kept OWNER {owner} OID {oid};")

    def row_counts(self, database: str) -> dict[str, int]:
        output = self.sql(database, """
            SELECT format('%I.%I', table_schema, table_name) || ' ' ||
              (xpath('/row/c/text()', query_to_xml(
                format('SELECT count(*) AS c FROM %I.%I', table_schema, table_name),
                false, true, '')))[1]::text
            FROM information_schema.tables
            WHERE table_type = 'BASE TABLE'
              AND table_schema NOT IN ('pg_catalog', 'information_schema')
            ORDER BY 1;
        """)
        counts = {}
        for line in output.splitlines():
            table, count = line.rsplit(" ", 1)
            counts[table] = int(count)
        if not counts:
            raise RehearsalError(f"database {database} holds no tables to compare")
        return counts

    def remove(self) -> None:
        run(["docker", "rm", "--force", "--volumes", self.name], check=False)


class JwksServer:
    """Serve one static key set over loopback HTTP, or HTTPS with the
    rehearsal's server certificate, for the Evidence issuer."""

    def __init__(self, document: dict[str, Any], tls: Path | None = None) -> None:
        body = json.dumps(document).encode()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/oauth2/jwks":
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: Any) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(tls / "server.pem", tls / "server.key")
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def ecdsa_der_to_raw(der: bytes) -> bytes:
    """Turn an ASN.1 P-256 ECDSA signature into the fixed-width r||s JWS form."""

    def integer(offset: int) -> tuple[bytes, int]:
        if der[offset] != 0x02 or der[offset + 1] & 0x80:
            raise RehearsalError("ECDSA signature is not a short DER INTEGER")
        length = der[offset + 1]
        value = der[offset + 2:offset + 2 + length].lstrip(b"\0")
        if len(value) > 32:
            raise RehearsalError("ECDSA signature component is wider than P-256")
        return value.rjust(32, b"\0"), offset + 2 + length

    if len(der) < 8 or der[0] != 0x30 or der[1] & 0x80 or der[1] != len(der) - 2:
        raise RehearsalError("ECDSA signature is not a short DER SEQUENCE")
    r, offset = integer(2)
    s, offset = integer(offset)
    if offset != len(der):
        raise RehearsalError("ECDSA signature has trailing bytes")
    return r + s


def ec_public_jwk(private_key: Path) -> dict[str, str]:
    """Describe a P-256 key as the ES256 public JWK Evidence publishes."""

    der = subprocess.run(["openssl", "ec", "-in", str(private_key), "-pubout", "-outform",
                          "DER"], check=True, capture_output=True).stdout
    point = der[-65:]
    if point[0] != 0x04:
        raise RehearsalError("P-256 public key is not an uncompressed point")
    members = {"crv": "P-256", "kty": "EC", "x": b64url(point[1:33]), "y": b64url(point[33:])}
    thumbprint = hashlib.sha256(json.dumps(members, separators=(",", ":"),
                                           sort_keys=True).encode()).digest()
    return {"alg": "ES256", **members, "kid": b64url(thumbprint)}


class TransitServer:
    """Answer the two Transit calls an Evidence `transit` signer makes, over a
    Unix socket, with one P-256 key held in a local file."""

    KEY_NAME = "evidence-signing"

    def __init__(self, private_key: Path) -> None:
        public_pem = subprocess.run(["openssl", "ec", "-in", str(private_key), "-pubout"],
                                    check=True, capture_output=True, text=True).stdout
        metadata = json.dumps({"data": {
            "type": "ecdsa-p256", "derived": False, "exportable": False,
            "allow_plaintext_backup": False, "supports_signing": True, "latest_version": 1,
            "min_encryption_version": 1, "keys": {"1": {"public_key": public_pem}}}}).encode()
        key_path = f"/v1/transit/keys/{self.KEY_NAME}"
        sign_path = f"/v1/transit/sign/{self.KEY_NAME}/sha2-256"

        class Handler(BaseHTTPRequestHandler):
            def reply(self, status: int, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def refuse(self, message: str) -> None:
                self.reply(400, json.dumps({"errors": [message]}).encode())

            def do_GET(self) -> None:  # noqa: N802
                if self.path != key_path:
                    self.refuse("unknown path")
                    return
                self.reply(200, metadata)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                try:
                    request = json.loads(self.rfile.read(length))
                    digest = base64.b64decode(request["input"], validate=True)
                except (ValueError, KeyError, TypeError):
                    self.refuse("malformed sign request")
                    return
                if (self.path != sign_path or request.get("key_version") != "1"
                        or request.get("prehashed") is not True
                        or request.get("marshaling_algorithm") != "jws" or len(digest) != 32):
                    self.refuse("sign request does not match the rehearsal key")
                    return
                der = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey",
                                      str(private_key)], input=digest, check=True,
                                     capture_output=True).stdout
                signature = "vault:v1:" + b64url(ecdsa_der_to_raw(der))
                self.reply(200, json.dumps({"data": {"signature": signature}}).encode())

            def address_string(self) -> str:
                return "transit"

            def log_message(self, *_args: Any) -> None:
                return

        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        # A Unix socket path is limited to about 104 bytes on macOS.
        self.directory = Path(tempfile.mkdtemp(prefix="rehearsal-transit-", dir="/tmp"))
        self.socket_path = self.directory / "transit.sock"
        self.server = Server(str(self.socket_path), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.directory)


def load_yaml(path: Path) -> Any:
    import yaml  # PyYAML; CI runs this script through `uv run --with PyYAML`.

    return yaml.safe_load(path.read_text(encoding="utf-8"))


def dump_yaml(path: Path, document: Any) -> None:
    import yaml

    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")


# ---------------------------------------------------------------------------
# Messaging: activate the starter, schedule and cancel messages, upgrade,
# compare.


MESSAGING_ISSUER_ID = "main"
MESSAGING_ISSUER = "https://issuer.upgrade-rehearsal.invalid"
MESSAGING_AUDIENCE = "urn:upgrade-rehearsal:messaging"
MESSAGING_KID = "upgrade-rehearsal-messaging-rsa"
MESSAGING_SENDER = {"sub": "upgrade-rehearsal-sender", "azp": "case-system",
                    "registry_actor_kind": "service"}
MESSAGING_TEMPLATES = {"email": "appointment-reminder", "sms": "appointment-reminder-sms"}
MESSAGING_RECIPIENTS = {"email": {"email": "upgrade-rehearsal@example.invalid"},
                        "sms": {"phone": "+15555550100"}}
MESSAGING_SENDER_PROFILES = {"email": "transactional", "sms": "reminders-sms"}
MESSAGING_IDEMPOTENCY = "public.messaging_idempotency"
MESSAGING_AUDIT = "messaging.ndjson"
# The shared audit writer keeps the messagingctl suffix for notificationsctl.
# Only the event names follow the executable version.
MESSAGING_OPERATOR_AUDIT = "messaging.messagingctl.ndjson"
# The records the upgraded binaries append to each audit stream in
# `rehearse_messaging`, at the least. The runtime writes its start record, and
# a request record and an outcome record each for the idempotent resubmission,
# the cancellation, and the new submission. `messagingctl` writes the retention erase run's requested
# and erased records.
MESSAGING_UPGRADED_AUDIT_RECORDS = {MESSAGING_AUDIT: 7, MESSAGING_OPERATOR_AUDIT: 2}


def check_gateway_attempts(attempts: list[str], uncertain: str, accepted: str) -> None:
    if attempts != [uncertain, accepted] or uncertain == accepted:
        raise RehearsalError("notification provider received missing, repeated or unexpected sends")


class SmsGateway:
    """A loopback gateway that takes two messages but loses its first acknowledgement."""

    def __init__(self) -> None:
        self.attempts: list[str] = []
        self.callback_key = secrets.token_hex(32)
        attempts = self.attempts

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                attempts.append(self.headers.get("x-request-id", ""))
                self.send_response(500 if len(attempts) == 1 else 200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{}' if len(attempts) == 1 else b'{"id":"gateway-accepted"}')

            def log_message(self, *_args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def config(self, directory: Path) -> dict[str, Any]:
        write_secret(directory / "gateway-callback-key", self.callback_key)
        return {"type": "http", "baseUrl": f"http://127.0.0.1:{self.server.server_port}/v1/",
                "attemptTimeoutMilliseconds": 3000, "maximumResponseBytes": 65536,
                "maximumConcurrentRequests": 1, "redirects": "deny",
                "authentication": {"type": "none"},
                "callbackVerifier": {"type": "hmac-sha256-body", "header": "x-signature",
                                     "encoding": "hex", "secretRef": "secret:file/gateway-callback-key"}}

    def deliver(self, port: int) -> None:
        body = {"id": "gateway-accepted", "status": "delivered"}
        signature = hmac.new(self.callback_key.encode(), json.dumps(body).encode(),
                             hashlib.sha256).hexdigest()
        status, _, response = http("POST", f"http://127.0.0.1:{port}/v1/provider-callbacks/sms-gateway",
                                   headers={"x-signature": signature}, body=body)
        expect_status("verified delivery report", status, response, 204)

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()


class Messaging:
    def __init__(self, work: Path, keys: Keys, postgres: Postgres) -> None:
        self.work = private_directory(work)
        self.keys = keys
        self.postgres = postgres
        self.secrets = private_directory(work / "secrets")
        self.audit = private_directory(work / "audit")
        self.project = work / "project"
        self.package = work / "package"
        self.runtime = work / "runtime.yaml"
        self.product = "messaging"
        self.port = free_port()
        # Keep the queued messages out of dispatch while the two immediate sends run.
        now = time.time()
        self.not_before = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + 86400))
        self.expires_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + 2 * 86400))

    def provision(self) -> None:
        migration, runtime = secrets.token_hex(16), secrets.token_hex(16)
        self.postgres.sql("postgres", f"""
            CREATE ROLE messaging_migration LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
              NOINHERIT NOBYPASSRLS PASSWORD '{migration}';
            CREATE ROLE messaging_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
              NOINHERIT NOBYPASSRLS PASSWORD '{runtime}';
        """)
        self.postgres.sql("postgres", "CREATE DATABASE messaging;")
        self.postgres.sql("messaging", """
            REVOKE ALL ON DATABASE messaging FROM PUBLIC;
            GRANT CONNECT ON DATABASE messaging TO messaging_migration, messaging_runtime;
            ALTER SCHEMA public OWNER TO messaging_migration;
            REVOKE ALL ON SCHEMA public FROM PUBLIC;
            GRANT USAGE ON SCHEMA public TO messaging_runtime;
        """)
        write_secret(self.secrets / "runtime-database-url",
                     self.postgres.url("messaging_runtime", runtime, "messaging"))
        write_secret(self.secrets / "migration-database-url",
                     self.postgres.url("messaging_migration", migration, "messaging"))
        write_secret(self.secrets / "postgres-ca.pem", self.postgres.ca_file.read_bytes())
        write_secret(self.secrets / "messaging-audit-key", secrets.token_hex(32))
        write_secret(self.secrets / "jwks.json",
                     json.dumps({"keys": [self.keys.rsa_jwk(MESSAGING_KID)]}))

    def author(self, side: Side, gateway: SmsGateway) -> None:
        side.run("messagingctl", "init", str(self.project))
        self.product = release_roster.release_name(side.version, "messaging")
        source = self.project / f"{self.product}.yaml"
        project = load_yaml(source)
        # Bind the sender to the package we activate. Checking a new starter
        # or changing the runtime file does not replace its access profile.
        self.sender_scope, = project["accessProfiles"]["case-notices"]["requiredScopes"]
        project["providers"]["sms-gateway"]["idempotentSubmit"] = False
        dump_yaml(source, project)
        side.run("messagingctl", "check", str(self.project))
        side.run("messagingctl", "package", str(self.project), "--output", str(self.package))
        side.run("messagingctl", "check", "--package", str(self.package))
        issuer = {
            "issuer": MESSAGING_ISSUER, "audience": MESSAGING_AUDIENCE,
            "allowedClients": ["case-system", "operations-console"],
            "scopeClaim": "registry_scopes",
            "jwksSource": {"type": "static", "documentRef": "secret:file/jwks.json"}}
        dump_yaml(self.runtime, {
            "apiVersion": f"id.registrystack.org/formats/{self.product}/runtime/v1alpha1",
            "kind": f"{self.product.title()}RuntimeConfig",
            "identity": {"databaseId": "messaging-upgrade-rehearsal"},
            "providers": {"sms-gateway": gateway.config(self.secrets)},
            "package": {"root": str(self.package)},
            "listener": {"bind": f"127.0.0.1:{self.port}",
                         "tlsTermination": "development-loopback",
                         "networkExposure": "private-address"},
            "secretProviders": {"file": {"root": str(self.secrets)}},
            "database": {"runtimeUrlRef": "secret:file/runtime-database-url",
                         "migrationUrlRef": "secret:file/migration-database-url",
                         "caBundleRef": "secret:file/postgres-ca.pem"},
            "authentication": {"oidc": {"issuers": {MESSAGING_ISSUER_ID: issuer}}},
            "audit": {"path": str(self.audit / MESSAGING_AUDIT),
                      "hashKeyRef": "secret:file/messaging-audit-key", "retentionDays": 90},
        })

    def prepare_successor(self, side: Side) -> None:
        product = release_roster.release_name(side.version, "messaging")
        if product == self.product:
            return
        # A separate authored runtime file points to the original, unmodified
        # package and keeps the exact audience, database and provider identities.
        document = load_yaml(self.runtime)
        document.update(apiVersion=f"id.registrystack.org/formats/{product}/runtime/v1alpha1",
                        kind=f"{product.title()}RuntimeConfig")
        self.runtime = self.work / "runtime-to.yaml"
        dump_yaml(self.runtime, document)
        self.product = product
        side.run("messagingctl", "check", "--package", str(self.package))
        starter, package = self.work / "successor", self.work / "successor-package"
        side.run("messagingctl", "init", str(starter))
        side.run("messagingctl", "check", str(starter))
        side.run("messagingctl", "package", str(starter), "--output", str(package))
        side.run("messagingctl", "check", "--package", str(package))

    def call(self, method: str, path: str, body: Any = None,
             headers: dict[str, str] | None = None, *,
             scope: str | None = None) -> tuple[int, dict[str, str], Any]:
        claims = {"iss": MESSAGING_ISSUER, "aud": MESSAGING_AUDIENCE, **MESSAGING_SENDER,
                  "registry_scopes": self.sender_scope if scope is None else scope}
        request_headers = {
            "Authorization": "Bearer " + self.keys.mint("RS256", MESSAGING_KID, claims),
            "Accept": "application/json", **(headers or {})}
        return http(method, f"http://127.0.0.1:{self.port}{path}",
                    headers=request_headers, body=body)

    def submission(self, channel: str, reference: str) -> dict[str, Any]:
        template = MESSAGING_TEMPLATES[channel]
        sample = self.project / "templates" / template / "1" / "sample.json"
        return {"senderProfile": MESSAGING_SENDER_PROFILES[channel],
                "to": MESSAGING_RECIPIENTS[channel],
                "template": {"id": template, "version": "1"}, "locale": "en",
                "data": json.loads(sample.read_text(encoding="utf-8")),
                "correlationId": reference,
                "notBefore": self.not_before, "expiresAt": self.expires_at}

    def submit(self, key: str, body: dict[str, Any]) -> dict[str, Any]:
        status, _headers, receipt = self.call("POST", "/v1/messages", body,
                                              {"Idempotency-Key": key})
        expect_status("message submission", status, receipt, 202)
        return receipt

    def send_now(self, dispatch: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
        key = str(uuid.uuid4())
        body = self.submission("sms", "gateway-" + dispatch)
        del body["notBefore"]
        receipt = self.submit(key, body)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            view, = self.views([receipt["id"]]).values()
            if view["dispatch"] == dispatch:
                return key, body, receipt
            time.sleep(0.25)
        raise RehearsalError(f"expected dispatch {dispatch}, got {view['dispatch']}")

    def cancel(self, message_id: str) -> None:
        status, _headers, body = self.call("POST", f"/v1/messages/{message_id}/cancel")
        expect_status("message cancellation", status, body, 200)

    def views(self, message_ids: list[str]) -> dict[str, Any]:
        views: dict[str, Any] = {}
        for message_id in message_ids:
            status, _headers, body = self.call("GET", f"/v1/messages/{message_id}")
            expect_status("read message", status, body, 200)
            views[f"message/{message_id}"] = body
        return views

    def upgrade(self, side: Side, activated: str | None) -> list[str]:
        """Check the runtime file and plan with `side` over the package the
        previous release activated. When the plan keeps that activation and has
        schema versions pending, apply with the migration credential, the
        upgrade step the Messaging changelog names, and plan again. Returns
        what keeps the settled plan from naming the package on disk as active
        with nothing left to change."""
        config = ["--runtime-config", str(self.runtime)]
        side.run("messagingctl", "check", *config)
        planned = side.run_json("messagingctl", "--format", "json", "plan", *config)
        if planned.get("pendingSchemaVersions") and activated and (
                planned.get("activeDigest") == activated
                and planned.get("packageDigest") == activated):
            side.run("messagingctl", "apply", *config)
            planned = side.run_json("messagingctl", "--format", "json", "plan", *config)
        return ledger_digest_differences(activated, planned)


def dispatch_shape_differences(definition: str | None) -> list[str]:
    """Name a dispatch job shape that still accepts a lease without an expiry.

    Messaging's version 101 migration replaces the version 100 shape, whose
    leased arm a NULL lease expiry passed. definition is the constraint's
    pg_get_constraintdef text after the upgrade, or None when it is absent.
    """
    if definition is None:
        return ["the upgraded ledger has no messaging_dispatch_jobs_shape constraint"]
    if "(lease_expires_at IS NOT NULL)" not in definition:
        return ["the upgraded messaging_dispatch_jobs_shape constraint still accepts "
                "a leased job without a lease_expires_at"]
    return []


def rehearse_messaging(work: Path, keys: Keys, postgres: Postgres, old: Side, new: Side,
                       report: dict[str, Any]) -> None:
    with contextlib.closing(SmsGateway()) as gateway:
        rehearse_delivery(work, keys, postgres, old, new, report, gateway)


def rehearse_delivery(work: Path, keys: Keys, postgres: Postgres, old: Side, new: Side,
                      report: dict[str, Any], gateway: SmsGateway) -> None:
    messaging = Messaging(work, keys, postgres)
    messaging.provision()
    messaging.author(old, gateway)
    runtime = ["--runtime-config", str(messaging.runtime)]
    old.run("messagingctl", "plan", *runtime)
    old.run("messagingctl", "apply", *runtime)
    status = old.run_json("messagingctl", "--format", "json", "status", *runtime)
    activated = (status.get("active") or {}).get("packageDigest")
    ready = f"http://127.0.0.1:{messaging.port}/ready"
    service = Service(old, "messaging", [*runtime, "serve"], work / "messaging-old.log", ready)
    try:
        submitted = []
        for index, channel in enumerate(("email", "sms", "email")):
            key = str(uuid.uuid4())
            body = messaging.submission(channel, f"upgrade-rehearsal-{index}")
            submitted.append((key, body, messaging.submit(key, body)))
        uncertain = messaging.send_now("unknown")
        accepted = messaging.send_now("submitted")
        submitted.extend((uncertain, accepted))
        message_ids = [receipt["id"] for _key, _body, receipt in submitted]
        check_gateway_attempts(gateway.attempts, message_ids[3], message_ids[4])
        messaging.cancel(message_ids[0])
        before_views = messaging.views(message_ids)
    finally:
        service.stop()
    before_counts = postgres.row_counts("messaging")
    previous_product = release_roster.release_name(old.version, "messaging")
    product = release_roster.release_name(new.version, "messaging")
    records_before = {stream: audit_record_count(messaging.audit, stream)
                      for stream in (MESSAGING_AUDIT, MESSAGING_OPERATOR_AUDIT)}
    previous_runtime = messaging.runtime
    postgres.keep_database("messaging")
    postgres.rewind_database("messaging")
    messaging.prepare_successor(new)
    runtime = ["--runtime-config", str(messaging.runtime)]
    # The new runtime file points to the package the previous release wrote. The ledger must still name that package as active: a plan
    # that reports a change once any pending schema versions are applied means
    # the upgrade lost the activation.
    differences = messaging.upgrade(new, activated)
    differences += messaging.upgrade(new, activated)
    differences += dispatch_shape_differences(postgres.sql("messaging", """
        SELECT pg_get_constraintdef(oid) FROM pg_constraint
        WHERE conname = 'messaging_dispatch_jobs_shape';
    """).strip() or None)
    losses = row_count_losses(before_counts, postgres.row_counts("messaging"))
    service = Service(new, "messaging", [*runtime, "serve"], work / "messaging-new.log", ready)
    try:
        if product != previous_product:
            status, _, problem = messaging.call(
                "GET", f"/v1/messages/{message_ids[1]}", scope=f"{product}:send")
            expect_status("unconverted package with successor scope", status, problem, 403)
            if not isinstance(problem, dict) or problem.get("code") != "profile.not-authorized":
                raise RehearsalError("unexpected refusal for successor scope on the active package")
        after_views = messaging.views(message_ids)
        differences += view_differences(before_views, after_views)
        key, body, receipt = submitted[1]
        if messaging.submit(key, body) != receipt:
            differences.append("an idempotent resubmission no longer answers its "
                               "stored receipt")
        for key, body, receipt in (uncertain, accepted):
            if messaging.submit(key, body) != receipt:
                differences.append("an immediate send lost its original receipt")
        # The gateway accepted the first request but returned no reference.
        # Only an operator can settle it. The second has a callback reference.
        settle = ["messages", "settle", *runtime, "--outcome", "sent", message_ids[3]]
        new.run("messagingctl", *settle)
        new.run("messagingctl", *settle, "--apply")
        gateway.deliver(messaging.port)
        gateway.deliver(messaging.port)
        final = messaging.views(message_ids[3:])
        if (final["message/" + message_ids[3]]["dispatch"] != "submitted"
                or final["message/" + message_ids[4]]["report"] != "delivered"):
            differences.append("settlement or replayed callback did not reconcile")
        messaging.cancel(message_ids[1])
        messaging.submit(str(uuid.uuid4()), messaging.submission("sms", "after-upgrade"))
    finally:
        service.stop()
    # The operator erase run is audited even when nothing has expired, so the
    # operator stream must gain its requested and erased records.
    events = (f"{product}.retention.requested", f"{product}.retention.erased")
    counts_before = [audit_event_count(messaging.audit, MESSAGING_OPERATOR_AUDIT, event)
                     for event in events]
    new.run("messagingctl", "retention", "erase-expired", *runtime,
            "--before", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 60)),
            "--apply")
    counts_after = [audit_event_count(messaging.audit, MESSAGING_OPERATOR_AUDIT, event)
                    for event in events]
    losses += retention_audit_losses(*counts_before, *counts_after, product=product)
    records_after = {stream: audit_record_count(messaging.audit, stream)
                     for stream in records_before}
    for label, stream in (("Notifications", MESSAGING_AUDIT),
                          ("Notifications operator", MESSAGING_OPERATOR_AUDIT)):
        losses += audit_stream_losses(label, records_before[stream], records_after[stream],
                                      MESSAGING_UPGRADED_AUDIT_RECORDS[stream])
    losses += row_count_losses(before_counts, postgres.row_counts("messaging"))

    # Reopen only the untouched snapshot. A live provider must never be connected
    # during a rewind. The loopback sink still detects a repeated submission.
    postgres.rewind_database("messaging")
    if postgres.row_counts("messaging") != before_counts:
        losses.append("restoring the stopped predecessor changed its counts")
    messaging.runtime, messaging.product = previous_runtime, previous_product
    service = Service(old, "messaging", ["--runtime-config", str(previous_runtime), "serve"],
                      work / "rollback.log", ready)
    try:
        rollback = view_differences(before_views, messaging.views(message_ids))
        differences += rollback
    finally:
        service.stop()
    check_gateway_attempts(gateway.attempts, message_ids[3], message_ids[4])
    report["notifications"] = {
        "providerRequests": len(gateway.attempts), "uncertainSettled": 1,
        "callbacksReplayed": 1, "queuedRetained": 2, "rollbackVerified": not rollback,
        "messages": len(message_ids),
        "tables": len(before_counts),
        "auditRecordsBefore": records_before,
        "auditRecordsAfter": records_after,
        # A view difference can name a message. Keep diagnostics out of the artifact.
        "viewDifferences": len(differences),
        "rowLosses": len(losses),
    }
    if differences or losses:
        raise RehearsalError("Notifications state did not survive the upgrade: "
                             + "; ".join(differences + losses))


# ---------------------------------------------------------------------------
# BReg: activate a sealed baseline, write a Record, and verify its successor.


BREG_EXAMPLE = ROOT / "products/breg/examples/minimal"
# BReg from this release requires `listener.tlsTermination`, and an earlier one refuses it.
BREG_LISTENER_PLACEMENT_FIRST_RELEASE = (0, 63, 0)
BREG_KID = "upgrade-rehearsal-breg-issuer"
# The requests each project gets before and after the upgrade.
BREG_REQUESTS = ROOT / "products/breg/contracts/rebuild-requests.yaml"
BREG_PURPOSE_CLAIM = "registry_purpose"
BREG_RUNTIME_ROLE = "breg_runtime"
BREG_HOOK_TABLES = (
    "registry_internal.registry_outbox",
    "registry_internal.registry_webhook_deliveries",
    "registry_internal.registry_webhook_delivery_state",
)
BREG_HOOK_RETENTION_FUNCTION = (
    "registry_internal.prune_terminal_hook_deliveries(integer, integer)"
)
BREG_PROPOSAL_ACTION = "register-contact"
BREG_AUTO_PROPOSAL_ACTION = "auto-register-contact"
# Proposal effects create contacts in their own jurisdiction so they leave the
# scoped sequences the Record checks allocate from untouched.
BREG_PROPOSAL_JURISDICTION = "zone-p"


def prepare_breg_auto_proposal_action(model: dict[str, Any]) -> None:
    """Add an automatic Proposal Action beside the manual Proposal Action."""
    if BREG_AUTO_PROPOSAL_ACTION in model["actions"]:
        return
    base = model["actions"][BREG_PROPOSAL_ACTION]
    auto_action = json.loads(json.dumps(base))
    auto_action["label"] = "Auto-register contact"
    auto_action["execution"]["proposal"]["application"] = {"mode": "automatic"}
    auto_action["execution"]["proposal"]["review"] = {"type": "none"}
    model["actions"][BREG_AUTO_PROPOSAL_ACTION] = auto_action
    permissions = model["accessProfiles"]["directory-editor"]["permissions"]
    for section in ("actions", "proposals"):
        if any(grant["action"] == BREG_AUTO_PROPOSAL_ACTION for grant in permissions[section]):
            continue
        source_grants = [grant for grant in permissions[section] if grant["action"] == BREG_PROPOSAL_ACTION]
        if len(source_grants) != 1:
            raise RehearsalError(
                f"BReg example must grant {BREG_PROPOSAL_ACTION} {section} to one editor rule"
            )
        cloned = json.loads(json.dumps(source_grants[0]))
        cloned["action"] = BREG_AUTO_PROPOSAL_ACTION
        if section == "proposals":
            cloned["operations"] = [op for op in cloned["operations"] if op != "apply"]
        permissions[section].append(cloned)


def prepare_breg_carried_action_project(source_project: Path, target_project: Path) -> None:
    """Copy a project and add an optional unused input to change actionRevision compatibly."""
    shutil.copytree(source_project, target_project)
    manifest = target_project / "registry.yaml"
    model = load_yaml(manifest)
    inputs = model["actions"][BREG_PROPOSAL_ACTION]["inputs"]
    if not any(item["id"] == "note" for item in inputs):
        inputs.append({
            "id": "note",
            "type": "string",
            "required": False,
            "maximumLength": 80,
            "classification": "internal",
        })
    for profile in model.get("accessProfiles", {}).values():
        for grant in profile.get("permissions", {}).get("proposals", []):
            if grant.get("action") == BREG_PROPOSAL_ACTION and "readableInputs" in grant:
                if "note" not in grant["readableInputs"]:
                    grant["readableInputs"].append("note")
    dump_yaml(manifest, model)


def add_breg_conditional_field(project: Path, field_id: str) -> None:
    """Change the contact write rules. An unread optional field alone carries the submission."""
    manifest = project / "registry.yaml"
    model = load_yaml(manifest)
    model["recordTypes"]["contact"]["fields"].append({
        "id": field_id, "type": "string", "maximumLength": 120, "classification": "internal",
        # The number is generated. No profile writes it or needs another grant.
        "allowedWhen": {"field": "number", "equals": "SEQ-0001"},
    })
    dump_yaml(manifest, model)


def prepare_breg_blocked_action_project(source_project: Path, target_project: Path) -> None:
    """Copy a project and change the contact shape so open submissions block."""
    shutil.copytree(source_project, target_project)
    # Not the field prepare_breg_successor adds: a package without a change has nothing to apply.
    add_breg_conditional_field(target_project, "remarks")


def breg_contact_table(package: Path) -> str:
    """Return the compiled physical table name for the contact Record type."""
    inventory = json.loads((package / "inventories/physical-names.json").read_text(encoding="utf-8"))
    table = inventory.get("entities", {}).get("contact", {}).get("table")
    if not isinstance(table, str) or not re.fullmatch(r"[a-z_][a-z0-9_]*", table):
        raise RehearsalError("BReg package physical-names inventory has an invalid contact table identifier")
    return table


def breg_role_isolation_query(contact_table: str) -> str:
    """Return a transaction-local query proving breg_runtime sees zero rows directly."""
    if not re.fullmatch(r"[a-z_][a-z0-9_]*", contact_table):
        raise RehearsalError(f"BReg role isolation check received an invalid table identifier: {contact_table!r}")
    return (
        "BEGIN READ ONLY;\n"
        f"SET LOCAL ROLE {BREG_RUNTIME_ROLE};\n"
        f'SELECT count(*) FROM registry_data."{contact_table}";\n'
        "ROLLBACK;\n"
    )


def check_breg_role_isolation(output: str) -> None:
    """Verify breg_runtime sees zero rows directly on the governed record table."""
    if not isinstance(output, str):
        raise RehearsalError("BReg role isolation check returned a non-text result")
    value = output.strip()
    if value != "0":
        raise RehearsalError(
            f"BReg role isolation check expected zero rows visible directly to {BREG_RUNTIME_ROLE}, got {value!r}"
        )


def verify_breg_automatic_proposal(origin: str, headers: dict[str, str], *, timeout_seconds: int = 15) -> str:
    """Create and submit an automatic Proposal and wait for the system apply worker."""
    status, _, body = http(
        "POST", f"{origin}/v1/actions/{BREG_AUTO_PROPOSAL_ACTION}/proposals",
        headers={**headers, "Idempotency-Key": "rehearsal-auto-proposal-create"},
        body={"input": {"name": "Proposal automatic", "email": "proposal-auto@example.test",
                        "jurisdiction": BREG_PROPOSAL_JURISDICTION}},
    )
    expect_status("BReg start automatic Proposal", status, body, 201)
    proposal_id = body.get("id") if isinstance(body, dict) else None
    if not isinstance(proposal_id, str):
        raise RehearsalError("BReg start automatic Proposal did not return a Proposal ID")
    submitted = breg_proposal_transition(
        origin, headers, proposal_id, "submit", "rehearsal-auto-proposal-submit", {}
    )
    deadline = time.monotonic() + timeout_seconds
    current = submitted
    while current.get("state") != "applied":
        if time.monotonic() >= deadline:
            raise RehearsalError(
                f"BReg automatic Proposal remained {current.get('state')!r} after {timeout_seconds}s"
            )
        time.sleep(0.25)
        current, _ = breg_proposal(origin, headers, proposal_id)
    return check_breg_applied_proposal(submitted, current)


def check_breg_blocked_apply_refused(origin: str, headers: dict[str, str], proposal_id: str,
                                     submission_version: int, effect_digest: str) -> None:
    """Verify Apply refuses a blocked Proposal with 412 precondition.failed."""
    _, etag = breg_proposal(origin, headers, proposal_id)
    status, _, body = http(
        "POST", f"{origin}/v1/proposals/{proposal_id}/apply",
        headers={**headers, "Idempotency-Key": f"rehearsal-blocked-apply-{proposal_id}", "If-Match": etag},
        body={"submissionVersion": submission_version, "effectDigest": effect_digest},
    )
    expect_status("BReg Apply blocked Proposal", status, body, 412)
    if not isinstance(body, dict) or body.get("code") != "precondition.failed":
        raise RehearsalError(
            f"BReg Apply blocked Proposal returned unexpected code: {body!r}"
        )


def prepare_breg_proposal_action(model: dict[str, Any]) -> None:
    """Hold the example's Proposal Action for a manual Apply.

    A submission then stays open across the upgrade instead of applying on
    Submit, and the editor profile can apply or rebase it afterwards.
    """
    proposal = model["actions"][BREG_PROPOSAL_ACTION]["execution"]["proposal"]
    proposal["application"] = {"mode": "manual"}
    grants = [grant for grant in model["accessProfiles"]["directory-editor"]["permissions"]["proposals"]
              if grant["action"] == BREG_PROPOSAL_ACTION]
    if len(grants) != 1:
        raise RehearsalError(f"BReg example must grant {BREG_PROPOSAL_ACTION} Proposals to one editor rule")
    for operation in ("apply", "rebase"):
        if operation not in grants[0]["operations"]:
            grants[0]["operations"].append(operation)


def breg_proposal_retention_failures(label: str, before: dict[str, Any],
                                     after: dict[str, Any], *, expect_package_block: bool = False) -> list[str]:
    """Check predecessor state and the expected package block independently."""
    failures = []
    for key in ("state", "submissionVersion", "effectDigest"):
        if after.get(key) != before.get(key):
            failures.append(f"{label} Proposal {key} changed from {before.get(key)!r} to {after.get(key)!r}")
    if expect_package_block:
        if after.get("blockedReason") != "package-changed":
            failures.append(f"{label} Proposal is not blocked by the package change")
        return failures
    if "blockedReason" in after:
        failures.append(f"{label} Proposal is blocked: {after['blockedReason']}")
    status = after.get("applicationStatus")
    if isinstance(status, dict) and status.get("state") == "blocked":
        failures.append(f"{label} Proposal application is blocked")
    return failures


def check_breg_applied_proposal(before: dict[str, Any], after: dict[str, Any]) -> str:
    """Check that Apply kept the predecessor's submission and return the created Record ID."""
    application = after.get("application")
    if after.get("state") != "applied" or not isinstance(application, dict):
        raise RehearsalError(f"BReg submitted Proposal is {after.get('state')!r} after Apply, expected applied")
    for key in ("submissionVersion", "effectDigest"):
        if application.get(key) != before[key]:
            raise RehearsalError(f"BReg applied the Proposal with {key} {application.get(key)!r}, "
                                 f"not the predecessor's {before[key]!r}")
    links = [link for link in application.get("resultLinks", []) if link.get("recordType") == "contact"]
    if len(links) != 1:
        raise RehearsalError("BReg applied Proposal did not link exactly one created contact")
    return links[0]["recordId"]


def breg_proposal(origin: str, headers: dict[str, str], proposal_id: str) -> tuple[dict[str, Any], str]:
    status, response_headers, body = http("GET", f"{origin}/v1/proposals/{proposal_id}", headers=headers)
    expect_status("BReg GET Proposal", status, body, 200)
    etag = response_headers.get("etag")
    if not isinstance(body, dict) or not etag:
        raise RehearsalError("BReg GET Proposal did not return a document and its ETag")
    return body, etag


def breg_proposal_transition(origin: str, headers: dict[str, str], proposal_id: str,
                             operation: str, key: str, body: dict[str, Any]) -> dict[str, Any]:
    _, etag = breg_proposal(origin, headers, proposal_id)
    status, _, response = http("POST", f"{origin}/v1/proposals/{proposal_id}/{operation}",
                               headers={**headers, "Idempotency-Key": key, "If-Match": etag},
                               body=body)
    expect_status(f"BReg Proposal {operation}", status, response, 200)
    return breg_proposal(origin, headers, proposal_id)[0]


def open_breg_proposals(origin: str, headers: dict[str, str]) -> dict[str, dict[str, Any]]:
    """Leave one draft and one submitted Proposal open under the running predecessor."""
    opened = {}
    for label in ("draft", "submitted"):
        status, _, body = http(
            "POST", f"{origin}/v1/actions/{BREG_PROPOSAL_ACTION}/proposals",
            headers={**headers, "Idempotency-Key": f"rehearsal-proposal-{label}"},
            body={"input": {"name": f"Proposal {label}", "email": f"proposal-{label}@example.test",
                            "jurisdiction": BREG_PROPOSAL_JURISDICTION}})
        expect_status("BReg start Proposal", status, body, 201)
        proposal_id = body.get("id") if isinstance(body, dict) else None
        if not isinstance(proposal_id, str):
            raise RehearsalError("BReg start Proposal did not return a Proposal ID")
        if label == "submitted":
            breg_proposal_transition(origin, headers, proposal_id, "submit",
                                     "rehearsal-proposal-submit", {})
        opened[label] = breg_proposal(origin, headers, proposal_id)[0]
        if opened[label].get("state") != label or "blockedReason" in opened[label]:
            raise RehearsalError(f"BReg predecessor left the {label} Proposal {opened[label].get('state')!r}")
    if not opened["submitted"].get("effectDigest") or opened["submitted"].get("submissionVersion") != 1:
        raise RehearsalError("BReg predecessor submission has no effect digest or first version")
    return opened


def finish_breg_proposals(origin: str, headers: dict[str, str], opened: dict[str, dict[str, Any]],
                          *, action_changed: bool) -> dict[str, Any]:
    """Finish the predecessor's open Proposals under the candidate.

    The conditional field changes the shape of the contact the submission creates.
    Only that submission needs recovery. The draft follows the active Action.
    """
    draft, submitted = opened["draft"], opened["submitted"]
    carried, _ = breg_proposal(origin, headers, draft["id"])
    frozen, _ = breg_proposal(origin, headers, submitted["id"])
    failures = breg_proposal_retention_failures("draft", draft, carried)
    failures += breg_proposal_retention_failures("submitted", submitted, frozen,
                                                 expect_package_block=action_changed)
    if not draft.get("input") or carried.get("input") != draft["input"]:
        failures.append("draft Proposal lost its saved input")
    # Both predecessor Proposals were opened on the same Action. Check the
    # public revision format before using it as evidence of carry or recovery.
    for label, document in (("original draft", draft), ("original submission", submitted),
                            ("retained draft", carried), ("retained submission", frozen)):
        value = document.get("actionRevision")
        if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
            failures.append(f"{label} Proposal has an invalid actionRevision")
    previous_revision = draft.get("actionRevision")
    revision = carried.get("actionRevision")
    if previous_revision != submitted.get("actionRevision"):
        failures.append("predecessor Proposals disagree on actionRevision")
    if action_changed and revision == previous_revision:
        failures.append("draft Proposal did not take the new actionRevision")
    if failures:
        raise RehearsalError("BReg open Proposals did not survive the upgrade: " + "; ".join(failures))

    if action_changed:
        cancelled = breg_proposal_transition(origin, headers, submitted["id"], "cancel",
                                             "rehearsal-proposal-cancel-submitted", {})
        if cancelled.get("state") != "cancelled":
            raise RehearsalError("BReg candidate did not cancel the blocked submitted Proposal")
        counts = {"openProposalsRetained": 1, "openProposalsBlocked": 1, "blockedProposalsCancelled": 1}
    else:
        counts = {"openProposalsRetained": 2}
        applied = breg_proposal_transition(
            origin, headers, submitted["id"], "apply", "rehearsal-proposal-apply",
            {"submissionVersion": submitted["submissionVersion"], "effectDigest": submitted["effectDigest"]})
        record_id = check_breg_applied_proposal(submitted, applied)
        status, _, body = http("GET", f"{origin}/v1/records/contacts/{record_id}", headers=headers)
        expect_status("BReg GET applied contact", status, body, 200)
        effect = {key: body["data"]["domainData"].get(key) for key in ("name", "email", "jurisdiction")}
        if effect != {"name": "Proposal submitted", "email": "proposal-submitted@example.test",
                      "jurisdiction": BREG_PROPOSAL_JURISDICTION}:
            raise RehearsalError("BReg applied Proposal's contact does not hold the submitted input")
        counts["proposalsAppliedAfterUpgrade"] = 1

    edited_input = {"name": "Proposal draft", "email": "proposal-draft-edited@example.test",
                    "jurisdiction": BREG_PROPOSAL_JURISDICTION}
    edited = breg_proposal_transition(origin, headers, draft["id"], "edit",
                                      "rehearsal-proposal-edit", {"input": edited_input})
    if edited.get("state") != "draft" or edited.get("input") != edited_input:
        raise RehearsalError("BReg candidate did not edit the predecessor's draft Proposal")
    resubmitted = breg_proposal_transition(origin, headers, draft["id"], "submit",
                                           "rehearsal-proposal-draft-submit", {})
    if resubmitted.get("state") != "submitted" or "blockedReason" in resubmitted:
        raise RehearsalError("BReg candidate did not submit the predecessor's draft Proposal")
    if action_changed and resubmitted.get("actionRevision") != revision:
        raise RehearsalError("BReg did not submit the draft under its retained actionRevision")
    # On a cross-release upgrade, a new revision shows an applied original
    # submission went through its activation carry.
    return {**counts, "draftProposalsSubmittedAfterUpgrade": 1,
            "proposalActionRevisionChanged": revision != previous_revision}


def prepare_breg_successor(project: Path, previous_tool: str, candidate_tool: str) -> bool:
    """Return whether the successor leaves the registry model unchanged."""
    if previous_tool.removesuffix("-dev") != candidate_tool.removesuffix("-dev"):
        return True
    # Identical compiler releases need an additive change to exercise activation.
    add_breg_conditional_field(project, "notes")
    return False


def breg_change_name(change: dict[str, Any]) -> str:
    target = change.get("target", {})
    return " ".join(str(part) for part in (change.get("code"), target.get("recordTypeId"), target.get("memberId"))
                    if part)


def check_breg_release_only_plan(changes: list[dict[str, Any]]) -> None:
    """Refuse a successor of an unchanged project that changes the registry model."""
    if changes:
        raise RehearsalError("BReg release-only successor changed the registry model: "
                             + "; ".join(breg_change_name(change) for change in changes))


def tool_version(tool: str) -> tuple[int, int, int]:
    parts = tool.split()
    if len(parts) < 2:
        raise RehearsalError(f"bregctl version output {tool!r} is missing a version")
    return parse_version(parts[-1].removesuffix("-dev"))


def breg_untouched_package_skipped(previous_tool: str) -> str | None:
    """Why the candidate does not start on the package the predecessor sealed, if it does not."""
    if tool_version(previous_tool) >= BREG_UNTOUCHED_PACKAGE_FIRST_PREDECESSOR:
        return None
    return "the predecessor is before v{}.{}.{}".format(*BREG_UNTOUCHED_PACKAGE_FIRST_PREDECESSOR)


def breg_answers_skipped(previous_tool: str, candidate_tool: str) -> str | None:
    """Why the answers are not compared, if they are not.

    One of the three points is the candidate on the untouched package. A
    release refuses to rebuild its own unchanged package, so there is no third
    point when both sides are the same release.
    """
    if reason := breg_untouched_package_skipped(previous_tool):
        return reason
    if tool_version(previous_tool) == tool_version(candidate_tool):
        return "both sides are v{}.{}.{}".format(*tool_version(candidate_tool))
    return None


def breg_hook_privilege_query() -> str:
    """Return the PostgreSQL admin query verifying BReg runtime hook privileges."""
    checks = [
        f"SELECT 'table', '{table}', has_table_privilege('{BREG_RUNTIME_ROLE}', '{table}', 'DELETE')"
        for table in BREG_HOOK_TABLES
    ]
    checks.append(
        f"SELECT 'function', '{BREG_HOOK_RETENTION_FUNCTION}', "
        f"has_function_privilege('{BREG_RUNTIME_ROLE}', '{BREG_HOOK_RETENTION_FUNCTION}', 'EXECUTE')"
    )
    return "\nUNION ALL\n".join(checks) + ";\n"


def check_breg_hook_privileges(output: str) -> None:
    """Verify breg_runtime lacks DELETE on all three hook tables and has EXECUTE on the prune function."""
    if not isinstance(output, str):
        raise RehearsalError("BReg post-apply hook privilege check returned a non-text result")
    expected = {("table", table): "f" for table in BREG_HOOK_TABLES}
    expected[("function", BREG_HOOK_RETENTION_FUNCTION)] = "t"
    lines = output.splitlines()
    if not lines:
        raise RehearsalError("BReg post-apply hook privilege check returned no rows")
    observed: dict[tuple[str, str], str] = {}
    for line_number, line in enumerate(lines, start=1):
        parts = line.split("|")
        if len(parts) != 3:
            raise RehearsalError(
                f"BReg post-apply hook privilege check returned a malformed row at line {line_number}")
        kind, target, raw_value = parts
        key = (kind, target)
        if key not in expected:
            raise RehearsalError(
                f"BReg post-apply hook privilege check returned an unexpected entry at line {line_number}")
        if key in observed:
            raise RehearsalError(
                f"BReg post-apply hook privilege check returned a duplicate entry for {kind} {target}")
        if raw_value not in ("t", "f"):
            raise RehearsalError(
                f"BReg post-apply hook privilege check returned an unexpected boolean for {kind} {target}")
        observed[key] = raw_value
    failures = [
        f"missing {kind} privilege check result for {target}" if (kind, target) not in observed
        else (f"{BREG_RUNTIME_ROLE} still holds DELETE on {target}" if kind == "table"
              else f"{BREG_RUNTIME_ROLE} lacks EXECUTE on {target}")
        for (kind, target), wanted in expected.items()
        if observed.get((kind, target)) != wanted
    ]
    if failures:
        raise RehearsalError("BReg post-apply hook privilege check failed: " + "; ".join(failures))


class BregFiles:
    """The secrets, database logins and runtime files of one rehearsed BReg."""

    def __init__(self, work: Path, keys: Keys, postgres: Postgres) -> None:
        self.work = private_directory(work)
        self.postgres = postgres
        self.secrets = private_directory(work / "secrets")
        self.secret("audit-key", secrets.token_hex(32))
        self.secret("cursor-key", secrets.token_hex(32))
        self.secret("postgres-ca.pem", postgres.ca_file.read_bytes())
        self.secret("jwks.json", json.dumps({"keys": [keys.ed25519_jwk(BREG_KID)]}))
        self.admin_url = write_secret(work / "admin-url", postgres.admin_url())
        self.passwords = {role: secrets.token_hex(16) for role in ("runtime", "migration")}
        self.empty_package = private_directory(work / "empty-package")
        self.port = free_port()
        self.origin = f"http://127.0.0.1:{self.port}"

    def secret(self, name: str, value: str | bytes) -> str:
        write_secret(self.secrets / name, value)
        return f"secret:file/{name}"

    def runtime(self, name: str, login: str, database: str, package: Path, digest: str | None,
                complete: Callable[[dict[str, Any]], None]) -> Path:
        """Write one runtime file from the example's. `complete` adds what depends on the project."""
        runtime = load_yaml(BREG_EXAMPLE / "runtime.example.yaml")
        runtime["listener"]["bind"] = f"127.0.0.1:{self.port}" if digest else "127.0.0.1:0"
        runtime["identity"]["databaseId"] = database
        runtime["secretProviders"]["file"]["root"] = str(self.secrets)
        runtime["database"]["caBundleRef"] = "secret:file/postgres-ca.pem"
        for role, password in self.passwords.items():
            runtime["database"]["roles"][role] = f"{login}_{role}"
            runtime["database"][f"{role}UrlRef"] = self.secret(
                f"{database}-{role}-url", self.postgres.url(f"{login}_{role}", password, database))
        runtime["audit"]["path"] = str(self.work / f"{database}-audit.jsonl")
        runtime["package"]["root"] = str(package)
        if digest:
            runtime["package"]["expectedDigest"] = digest
        complete(runtime)
        path = self.work / f"{name}.yaml"
        dump_yaml(path, runtime)
        return path


def rehearse_breg(work: Path, keys: Keys, postgres: Postgres, old: Side, new: Side,
                  report: dict[str, Any]) -> None:
    files = BregFiles(work, keys, postgres)
    secret_dir, admin_url, empty_package, origin = (
        files.secrets, files.admin_url, files.empty_package, files.origin)
    example_runtime = BREG_EXAMPLE / "runtime.example.yaml"

    previous_tool = report["fromVersions"]["bregctl"]
    candidate_tool = report["toVersions"]["bregctl"]
    placement_unread = tool_version(previous_tool) < BREG_LISTENER_PLACEMENT_FIRST_RELEASE

    def runtime_config(side: Side, name: str, database: str, package: Path,
                       digest: str | None = None) -> Path:
        """Write a runtime file that the BReg of `side` reads."""
        def complete(runtime: dict[str, Any]) -> None:
            if side is old and placement_unread:
                del runtime["listener"]["tlsTermination"]
            issuer = runtime["authentication"]["oidc"]["issuers"]["primary"]
            issuer.update(accessTokenType="at+jwt", actorKind="service",
                          jwksSource={"type": "static", "documentRef": "secret:file/jwks.json"})

        # The schema-test databases have their own logins. Policy roles belong to
        # a runtime login, so testing a package does not create the live ones.
        login = "breg" if database == "breg_rehearsal" else "breg_test"
        return files.runtime(name, login, database, package, digest, complete)

    predecessor_project = work / "predecessor-project"
    shutil.copytree(BREG_EXAMPLE, predecessor_project)
    project_path = predecessor_project / "registry.yaml"
    model = load_yaml(project_path)
    model["recordTypes"]["contact"]["fields"].extend([
        {"id": "code", "type": "string", "required": True, "minimumLength": 12,
         "maximumLength": 12, "classification": "internal",
         "generate": {"type": "random", "prefix": "REF-", "length": 8}},
        {"id": "number", "type": "string", "required": True, "minimumLength": 8,
         "maximumLength": 32, "classification": "internal",
         "generate": {"type": "sequence", "prefix": "SEQ-", "minimumDigits": 4,
                      "scope": ["jurisdiction"]}},
    ])
    editor = model["accessProfiles"]["directory-editor"]
    editor["permissions"]["records"][0]["readableFields"].extend(["code", "number"])
    prepare_breg_proposal_action(model)
    prepare_breg_auto_proposal_action(model)
    dump_yaml(project_path, model)
    journey_path = predecessor_project / "tests/journeys.yaml"
    journeys = load_yaml(journey_path)
    journey = journeys["journeys"][0]
    journey["steps"] = journey["steps"][:2]
    first_number = "SEQ-0001"
    for step in journey["steps"]:
        step["expect"]["fields"]["number"] = first_number
    dump_yaml(journey_path, journeys)
    create, read = journey["steps"]
    seed = create["request"]["data"]
    retained_jurisdiction = seed["jurisdiction"]
    claims = create["claims"]
    issuer = load_yaml(example_runtime)["authentication"]["oidc"]["issuers"]["primary"]

    def token(jurisdiction: str) -> str:
        return keys.mint("EdDSA", BREG_KID, {
            "iss": issuer["issuer"], "aud": issuer["audience"],
            "sub": claims["principal"], "client_id": issuer["allowedClients"][0],
            "registry_actor_kind": "service", "registry_principal": claims["principal"],
            "registry_purpose": claims["purpose"], "scope": " ".join(claims["scopes"]),
            **claims["directClaims"], "jurisdiction": jurisdiction,
        }, lifetime=COMMAND_TIMEOUT_SECONDS)

    credentials = work / "schema-test-credentials.yaml"
    dump_yaml(credentials, {
        "apiVersion": "id.registrystack.org/formats/breg/schema-test-credentials/v1",
        "kind": "BRegSchemaTestCredentials",
        "bindings": [
            {"journeyId": journey["id"], "stepId": step["id"],
             "credential": {"type": "bearer", "tokenRef": "secret:file/schema-test-token"}}
            for step in (create, read)
        ],
    })

    def build(
        side: Side,
        name: str,
        project: Path,
        baseline: Path | None = None,
        *,
        draft_migration_id: str | None = None,
    ) -> tuple[Path, str]:
        runtime = runtime_config(side, name, f"breg_{name}", empty_package)
        project_args = [str(project)]
        if baseline is not None:
            project_args += ["--baseline-package", str(baseline)]
        side.run("bregctl", "provision", "--runtime-config", str(runtime),
                 *project_args, "--admin-url-file", str(admin_url))
        reviewed_args: list[str] = []
        if draft_migration_id is not None:
            if baseline is None:
                raise RehearsalError("BReg migration draft requires a baseline package")
            draft_runtime = runtime_config(side, f"{name}-draft", f"breg_{name}_draft", empty_package)
            side.run("bregctl", "provision", "--runtime-config", str(draft_runtime),
                     *project_args, "--admin-url-file", str(admin_url))
            reviewed_dir = work / f"{name}-reviewed-migrations"
            side.run("bregctl", "migration", "draft", str(project),
                     "--baseline-package", str(baseline),
                     "--runtime-config", str(draft_runtime),
                     "--output", str(reviewed_dir),
                     "--id", draft_migration_id)
            for descriptor in reviewed_dir.rglob("descriptor.json"):
                text = descriptor.read_text(encoding="utf-8")
                if "choose-continue-or-resubmit" in text:
                    descriptor.write_text(
                        text.replace("choose-continue-or-resubmit", "continue"),
                        encoding="utf-8",
                    )
            reviewed_args = ["--reviewed-migrations", str(reviewed_dir)]
        write_secret(secret_dir / "schema-test-token", token(retained_jurisdiction))
        baseline_args = ["--baseline-package", str(baseline)] if baseline else []
        receipt = work / f"{name}-receipt.json"
        output = work / name
        side.run("bregctl", "test", str(project), *baseline_args, *reviewed_args,
                 "--runtime-config", str(runtime), "--credentials", str(credentials),
                 "--output", str(receipt))
        built = side.run_json("bregctl", "package", str(project), *baseline_args, *reviewed_args,
                              "--test-receipt", str(receipt), "--output", str(output),
                              "--format", "json")
        return output / "package", built["packageDigest"]

    baseline, old_digest = build(old, "baseline", predecessor_project)
    provision = runtime_config(old, "provision", "breg_rehearsal", empty_package)
    old.run("bregctl", "provision", "--runtime-config", str(provision),
            "--admin-url-file", str(admin_url), "--package", str(baseline))
    old_runtime = ["--runtime-config",
                   str(runtime_config(old, "runtime-from", "breg_rehearsal", baseline, old_digest))]
    # The same package and database, in the file the candidate reads.
    active_runtime = ["--runtime-config",
                      str(runtime_config(new, "runtime-from-candidate", "breg_rehearsal", baseline, old_digest))]
    old.run("bregctl", "apply", *old_runtime, "--package", str(baseline),
            "--expected-digest", old_digest, "--initial")

    def record(method: str, url: str, expected: int, **kwargs: Any) -> dict[str, Any]:
        status, _, body = http(method, url, **kwargs)
        expect_status(f"BReg {method} contact", status, body, expected)
        data = body["data"]
        return {key: data[key] for key in ("recordId", "revisionId", "domainData")}

    contacts = origin + "/v1/records/contacts"
    service = Service(old, "breg", old_runtime, work / "breg-from.log", origin + "/ready")
    try:
        headers = {"Authorization": f"Bearer {token(retained_jurisdiction)}"}
        created = record("POST", contacts, 201,
                         headers={**headers, "Idempotency-Key": create["id"]},
                         body={"data": seed})
        contact = f"{contacts}/{created['recordId']}"
        before = record("GET", contact, 200, headers=headers)
        code = before["domainData"].get("code")
        if not isinstance(code, str) or not code.startswith("REF-") or len(code) != 12:
            raise RehearsalError("BReg did not generate the predecessor Record code")
        if before != created or before["domainData"] != {**read["expect"]["fields"], "code": code}:
            raise RehearsalError("BReg did not read back the Record the predecessor created")
        proposal_headers = {"Authorization": f"Bearer {token(BREG_PROPOSAL_JURISDICTION)}"}
        opened = open_breg_proposals(origin, proposal_headers)
    finally:
        service.stop()
    rows_before = postgres.row_counts("breg_rehearsal")
    audit_before = audit_record_count(work, "breg_rehearsal-audit.jsonl")

    # An operator who changes only the image starts the candidate on the
    # package and the database the predecessor left. A candidate that cannot
    # serve them fails here, before any successor exists. From a predecessor
    # before the floor, the operator first builds the package again, as the
    # steps below do.
    untouched_skipped = breg_untouched_package_skipped(previous_tool)
    untouched_seconds: float | None = None
    if untouched_skipped:
        print(f"breg: candidate not started on the untouched predecessor package: {untouched_skipped}",
              flush=True)
    else:
        started = time.monotonic()
        service = Service(new, "breg", active_runtime, work / "breg-to-untouched.log", origin + "/ready")
        try:
            untouched = record("GET", contact, 200,
                               headers={"Authorization": f"Bearer {token(retained_jurisdiction)}"})
            if untouched != before:
                raise RehearsalError(
                    "BReg candidate did not serve the untouched predecessor package accurately")
        finally:
            service.stop()
        new.run("bregctl", "doctor", *active_runtime)
        untouched_seconds = round(time.monotonic() - started, 1)

    successor_project = work / "successor-project"
    shutil.copytree(predecessor_project, successor_project)
    release_only = prepare_breg_successor(successor_project, previous_tool, candidate_tool)
    successor, digest = build(new, "successor", successor_project, baseline)
    migration = json.loads((successor / "package.json").read_text(encoding="utf-8"))["manifest"]["migrationPlan"]
    changes = migration.get("changes", [])
    model_changes = len(changes)
    migration_statements = len(migration["statements"])
    if migration.get("fromPackageDigest") != old_digest:
        raise RehearsalError("BReg migration plan did not bind the predecessor package")
    if release_only:
        check_breg_release_only_plan(changes)
    new_runtime = ["--runtime-config",
                   str(runtime_config(new, "runtime-to", "breg_rehearsal", successor, digest))]
    new.run("bregctl", "verify", *new_runtime)
    target = ["--package", str(successor), "--expected-digest", digest]
    new.run("bregctl", "provision", *active_runtime, "--package", str(successor),
            "--admin-url-file", str(admin_url))
    plan = new.run_json("bregctl", "plan", *active_runtime, *target, "--format", "json")
    if (plan["activePackageDigest"] != old_digest or plan["packageDigest"] != digest
            or plan["activation"] != "successor" or plan["pending"] is not True):
        raise RehearsalError("BReg plan did not name the active predecessor and pending successor")
    # The plan prints the command that accepts the open work this upgrade blocks.
    accepted = shlex.split(plan.get("applyCommand", ""))[-2:]
    new.run("bregctl", "apply", *active_runtime, *target, *accepted)
    losses = row_count_losses(rows_before, postgres.row_counts("breg_rehearsal"))
    if losses:
        raise RehearsalError("BReg activation dropped rows: " + "; ".join(losses))
    check_breg_hook_privileges(postgres.sql("breg_rehearsal", breg_hook_privilege_query()))
    contact_table = breg_contact_table(successor)
    check_breg_role_isolation(postgres.sql("breg_rehearsal", breg_role_isolation_query(contact_table)))
    # The retained jurisdiction continues its sequence while the new jurisdiction starts independently.
    expected_allocations = (("zone-b", first_number), (retained_jurisdiction, "SEQ-0002"),
                            ("zone-b", "SEQ-0002"))
    service = Service(new, "breg", new_runtime, work / "breg-to.log", origin + "/ready")
    try:
        status = new.run_json("bregctl", "status", *new_runtime, "--format", "json")
        if status["activePackageDigest"] != digest or status["maintenanceStatus"] != "ready":
            raise RehearsalError("BReg status did not show the successor active and ready")
        after = record("GET", contact, 200,
                       headers={"Authorization": f"Bearer {token(retained_jurisdiction)}"})
        if after != before:
            raise RehearsalError("BReg Record changed across the upgrade")
        for jurisdiction, number in expected_allocations:
            key = f"successor-{jurisdiction}-{number}"
            allocated = record("POST", contacts, 201,
                               headers={"Authorization": f"Bearer {token(jurisdiction)}",
                                        "Idempotency-Key": key},
                               body={"data": {**seed, "jurisdiction": jurisdiction,
                                              "email": f"{key}@example.test"}})["domainData"]
            if (allocated.get("jurisdiction"), allocated.get("number")) != (jurisdiction, number):
                raise RehearsalError(f"BReg successor did not allocate {number} in {jurisdiction}")
        proposals = finish_breg_proposals(origin, proposal_headers, opened,
                                          action_changed=not release_only)
        verify_breg_automatic_proposal(origin, proposal_headers)
    finally:
        service.stop()
    # Exercise a carried Proposal across an intermediate compatible actionRevision change.
    service = Service(new, "breg", new_runtime, work / "breg-to-carry-open.log", origin + "/ready")
    try:
        status, _, carry_body = http(
            "POST", f"{origin}/v1/actions/{BREG_PROPOSAL_ACTION}/proposals",
            headers={**proposal_headers, "Idempotency-Key": "rehearsal-carry-open"},
            body={"input": {"name": "Proposal carried", "email": "proposal-carried@example.test",
                            "jurisdiction": BREG_PROPOSAL_JURISDICTION}})
        expect_status("BReg start carried Proposal", status, carry_body, 201)
        carry_id = carry_body["id"]
        carry_submitted = breg_proposal_transition(
            origin, proposal_headers, carry_id, "submit", "rehearsal-carry-submit", {})
    finally:
        service.stop()
    carried_project = work / "carried-project"
    prepare_breg_carried_action_project(successor_project, carried_project)
    carried_pkg, carried_digest = build(
        new, "carried", carried_project, successor,
        draft_migration_id="carry-proposal-input",
    )
    new.run("bregctl", "provision", *new_runtime, "--package", str(carried_pkg),
            "--admin-url-file", str(admin_url))
    carried_runtime = ["--runtime-config",
                       str(runtime_config(new, "runtime-carried", "breg_rehearsal", carried_pkg, carried_digest))]
    new.run("bregctl", "verify", *carried_runtime)
    carried_target = ["--package", str(carried_pkg), "--expected-digest", carried_digest]
    new.run_json("bregctl", "plan", *new_runtime, *carried_target, "--format", "json")
    new.run("bregctl", "apply", *new_runtime, *carried_target)
    service = Service(new, "breg", carried_runtime, work / "breg-to-carried.log", origin + "/ready")
    try:
        carried_after_read, _ = breg_proposal(origin, proposal_headers, carry_id)
        if "blockedReason" in carried_after_read:
            raise RehearsalError(
                f"BReg compatible actionRevision change blocked Proposal: {carried_after_read['blockedReason']}"
            )
        if carried_after_read.get("actionRevision") == carry_submitted.get("actionRevision"):
            raise RehearsalError("BReg carried step did not advance actionRevision")
        carried_applied = breg_proposal_transition(
            origin, proposal_headers, carry_id, "apply", "rehearsal-carry-apply",
            {"submissionVersion": carry_submitted["submissionVersion"],
             "effectDigest": carry_submitted["effectDigest"]})
        check_breg_applied_proposal(carry_submitted, carried_applied)
        # Open one more submission to prove an incompatible change blocks it and refuses Apply.
        status, _, block_body = http(
            "POST", f"{origin}/v1/actions/{BREG_PROPOSAL_ACTION}/proposals",
            headers={**proposal_headers, "Idempotency-Key": "rehearsal-block-open"},
            body={"input": {"name": "Proposal blocked", "email": "proposal-blocked@example.test",
                            "jurisdiction": BREG_PROPOSAL_JURISDICTION}})
        expect_status("BReg start blocked Proposal", status, block_body, 201)
        block_id = block_body["id"]
        block_submitted = breg_proposal_transition(
            origin, proposal_headers, block_id, "submit", "rehearsal-block-submit", {})
    finally:
        service.stop()
    blocked_project = work / "blocked-project"
    prepare_breg_blocked_action_project(carried_project, blocked_project)
    blocked_pkg, blocked_digest = build(new, "blocked", blocked_project, carried_pkg)
    new.run("bregctl", "provision", *carried_runtime, "--package", str(blocked_pkg),
            "--admin-url-file", str(admin_url))
    blocked_runtime = ["--runtime-config",
                       str(runtime_config(new, "runtime-blocked", "breg_rehearsal", blocked_pkg, blocked_digest))]
    new.run("bregctl", "verify", *blocked_runtime)
    blocked_target = ["--package", str(blocked_pkg), "--expected-digest", blocked_digest]
    blocked_plan = new.run_json("bregctl", "plan", *carried_runtime, *blocked_target, "--format", "json")
    new.run("bregctl", "apply", *carried_runtime, *blocked_target,
            *shlex.split(blocked_plan.get("applyCommand", ""))[-2:])
    service = Service(new, "breg", blocked_runtime, work / "breg-to-blocked.log", origin + "/ready")
    try:
        blocked_after, _ = breg_proposal(origin, proposal_headers, block_id)
        if blocked_after.get("blockedReason") != "package-changed":
            raise RehearsalError("BReg incompatible change did not block the open submission")
        check_breg_blocked_apply_refused(
            origin, proposal_headers, block_id,
            block_submitted["submissionVersion"], block_submitted["effectDigest"])
        cancelled = breg_proposal_transition(
            origin, proposal_headers, block_id, "cancel", "rehearsal-block-cancel", {})
        if cancelled.get("state") != "cancelled":
            raise RehearsalError("BReg did not cancel the blocked Proposal after refusing Apply")
    finally:
        service.stop()
    # Each candidate request writes a request and a response record: the Record
    # read, the allocations, two Proposal reads and three transitions (each
    # a read, write and read). A release-only upgrade adds one read of the
    # created Record after Apply. The start on the untouched predecessor package
    # adds one Record read.
    proposal_calls = 2 + 3 * 3 + int(release_only)
    candidate_records = 2 * (1 + len(expected_allocations) + proposal_calls
                             + int(not untouched_skipped))
    losses = audit_stream_losses("BReg", audit_before,
                                 audit_record_count(work, "breg_rehearsal-audit.jsonl"),
                                 candidate_records)
    if losses:
        raise RehearsalError("; ".join(losses))
    breg_report: dict[str, Any] = {
        "predecessorPackageDigest": old_digest, "activePackageDigest": digest,
        "recordsRetained": 1, "releaseOnly": release_only,
        "successorVerified": True,
        "scopedSequenceAllocations": len(expected_allocations),
        "modelChanges": model_changes, "migrationStatements": migration_statements,
        **proposals,
        "hookRetentionPrivilegesVerified": True, "roleScopedPoliciesVerified": True,
        "roleIsolationVerified": True, "automaticProposalApplied": True,
        "carriedProposalApplied": True, "blockedProposalApplyRefused": True,
    }
    if untouched_skipped:
        breg_report["untouchedPackageSkipped"] = untouched_skipped
    else:
        breg_report["untouchedPackageServed"] = True
        breg_report["untouchedPackageSeconds"] = untouched_seconds
    report["breg"] = breg_report


class BregAnswers:
    """One project of the request file, asked at the points A, B and C."""

    def __init__(self, work: Path, keys: Keys, postgres: Postgres, project: dict[str, Any],
                 receiver: breg_answers.HookReceiver, authority: breg_answers.ReviewAuthority) -> None:
        self.files = BregFiles(work, keys, postgres)
        self.keys = keys
        self.postgres = postgres
        self.project = project
        self.source = ROOT / project["path"]
        self.model = load_yaml(self.source / "registry.yaml")
        self.profiles = self.model["accessProfiles"]
        self.receiver = receiver
        self.authority = authority
        self.destinations = {
            destination: self.files.secret(f"{destination}-key", secrets.token_hex(16))
            for destination in sorted(set(re.findall(r'"destinationId": "([^"]+)"', json.dumps(self.model))))}
        self.review_token = self.files.secret("review-token", secrets.token_hex(16))
        self.login = "breg_" + project["id"].replace("-", "_")
        self.database = self.login

    def complete(self, runtime: dict[str, Any]) -> None:
        """Bind the callers, the event destinations and the review services of the project."""
        # The token states the kind of the caller, so a request can change nothing
        # but that. BReg wants it declared for the client of a profile without scopes.
        self.issuer = runtime["authentication"]["oidc"]["issuers"]["primary"]
        self.issuer.update(
            allowedClients=breg_answers.clients(self.profiles, self.project["requests"]),
            accessTokenType="at+jwt", jwksSource={"type": "static", "documentRef": "secret:file/jwks.json"})
        declared = {client: profile["actorKind"] for profile in self.profiles.values()
                    if profile["requiredScopes"] == "unrestricted" for client in profile.get("requesterClients", [])}
        if declared:
            self.issuer["clientActorKinds"] = declared
        # BReg takes a purpose claim only when an access profile asks for a purpose.
        runtime["authentication"]["authorityClaims"] = {"principal": self.principal_claim()}
        if any(isinstance(profile.get("requiredPurposes"), list) for profile in self.profiles.values()):
            runtime["authentication"]["authorityClaims"]["purpose"] = BREG_PURPOSE_CLAIM
        runtime["destinations"] = {"hooks": {destination: {
            "origin": self.receiver.origin, "path": "/events", "networkProfile": "loopback-http",
            "dnsFamily": "dual-stack-strict", "allowedPrivateCidrs": [], "classificationCeiling": "restricted",
            "hmacSha256KeyRef": key, "deliveryCeilings": {"attemptTimeoutMilliseconds": 1000},
        } for destination, key in self.destinations.items()}}
        if "reviewAuthorities" in self.model:
            runtime["reviewAuthorities"] = {name: {
                "endpoint": self.authority.origin, "profile": "producer",
                "tokenRef": self.review_token,
                "producerId": self.authority.PRODUCER, "recoveryDays": 7,
            } for name in self.model["reviewAuthorities"]}

    def principal_claim(self) -> str:
        claims = {profile["principalClaim"] for profile in self.profiles.values()}
        if len(claims) != 1:
            raise RehearsalError(f"BReg project {self.project['id']} reads its principal from {len(claims)} claims")
        return claims.pop()

    def token(self, caller: dict[str, Any]) -> str:
        purpose = {BREG_PURPOSE_CLAIM: caller["purpose"]} if caller["purpose"] else {}
        return self.keys.mint("EdDSA", BREG_KID, {
            "iss": self.issuer["issuer"], "aud": self.issuer["audience"],
            "client_id": caller["client"], "sub": caller["principal"],
            self.principal_claim(): caller["principal"], "scope": " ".join(caller["scopes"]),
            "registry_actor_kind": caller["actorKind"], **purpose, **caller["claims"],
        }, lifetime=COMMAND_TIMEOUT_SECONDS)

    def runtime(self, name: str, database: str, package: Path, digest: str | None = None) -> Path:
        login = self.login if database == self.database else f"{self.login}_test"
        return self.files.runtime(name, login, database, package, digest, self.complete)

    def build(self, side: Side, name: str, baseline: Path | None = None) -> tuple[Path, str]:
        """Test and seal the project, unchanged, with the tools of one side."""
        runtime = self.runtime(f"test-{name}", f"{self.database}_{name}", self.files.empty_package)
        against = ["--baseline-package", str(baseline)] if baseline else []
        side.run("bregctl", "provision", "--runtime-config", str(runtime), str(self.source), *against,
                 "--admin-url-file", str(self.files.admin_url))
        bindings = []
        for journey in load_yaml(self.source / "tests/journeys.yaml")["journeys"]:
            for step in journey["steps"]:
                claims = step["claims"]
                token = self.files.secret(f"journey-{len(bindings)}", self.token({
                    "principal": claims["principal"], "client": claims.get("requesterClient", breg_answers.CLIENT),
                    "actorKind": claims.get("actorKind", "service"), "scopes": claims.get("scopes", []),
                    "purpose": claims.get("purpose"), "claims": claims.get("directClaims", {})}))
                bindings.append({"journeyId": journey["id"], "stepId": step["id"],
                                 "credential": {"type": "bearer", "tokenRef": token}})
        credentials = self.files.work / f"credentials-{name}.yaml"
        dump_yaml(credentials, {
            "apiVersion": "id.registrystack.org/formats/breg/schema-test-credentials/v1",
            "kind": "BRegSchemaTestCredentials", "bindings": bindings})
        receipt, output = self.files.work / f"receipt-{name}.json", self.files.work / f"package-{name}"
        side.run("bregctl", "test", str(self.source), *against, "--runtime-config", str(runtime),
                 "--credentials", str(credentials), "--output", str(receipt))
        built = side.run_json("bregctl", "package", str(self.source), *against, "--test-receipt", str(receipt),
                              "--output", str(output), "--format", "json")
        return output / "package", built["packageDigest"]

    def provision(self, side: Side, runtime: Path, package: Path) -> None:
        side.run("bregctl", "provision", "--runtime-config", str(runtime), "--package", str(package),
                 "--admin-url-file", str(self.files.admin_url))

    @contextlib.contextmanager
    def serving(self, side: Side, runtime: Path, point: str) -> Iterator[breg_answers.Conversation]:
        service = Service(side, "breg", ["--runtime-config", str(runtime)],
                          self.files.work / f"breg-{point}.log", self.files.origin + "/ready")
        try:
            yield breg_answers.Conversation(
                self.files.origin, http, self.token, self.profiles,
                breg_answers.Database(lambda statement: self.postgres.sql(self.database, statement)),
                self.receiver, self.authority,
                functools.partial(self.export, side, Path(load_yaml(runtime)["package"]["root"])))
        finally:
            service.stop()

    def export(self, side: Side, package: Path, send: dict[str, Any], token: str) -> tuple[int, dict[str, str], Any]:
        """Export with `bregctl`, which reads in the package whether the access profile may.

        The command has no HTTP status. 200 stands for done and 403 for refused.
        """
        with tempfile.TemporaryDirectory(dir=self.files.work) as directory:
            output = Path(directory) / "records.jsonl"
            token_file = write_secret(Path(directory) / "token", token)
            result = run([
                side.path("bregctl"), "data", "export", "--format", "json", "--package", str(package),
                "--breg-url", self.files.origin, "--access-token-file", str(token_file),
                "--record-type", send["export"]["recordType"], "--profile", send["profile"],
                *(part for field in send["export"]["fields"] for part in ("--field", field)),
                "--output", str(output), "--checkpoint", str(Path(directory) / "checkpoint.json"),
            ], env=side.env(), check=False)
            if result.returncode:
                return 403, {}, {"code": json.loads(result.stdout)["diagnostics"][0]["code"]}
            return 200, {}, {"items": [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]}

    def compare(self, old: Side, new: Side) -> dict[str, Any]:
        """Send the requests at the three points and compare B and C with A."""
        requests = self.project["requests"]
        package, digest = self.build(old, "from")
        runtime = self.runtime("runtime-from", self.database, package, digest)
        self.provision(old, runtime, package)
        old.run("bregctl", "apply", "--runtime-config", str(runtime), "--package", str(package),
                "--expected-digest", digest, "--initial")
        with self.serving(old, runtime, "seed") as conversation:
            seeded = [conversation.send(request) for request in requests if request["send"].get("seed")]
        first_calls, kept = conversation.first_calls, conversation.kept
        reviews = self.authority.saved()
        held = breg_answers.Database(lambda statement: self.postgres.sql(self.database, statement)).held
        self.postgres.keep_database(self.database)
        shared = set(breg_answers.UUID.findall(json.dumps(seeded)))

        effective = json.loads((package / "effective-model.json").read_text(encoding="utf-8"))
        routes = json.loads((package / "inventories/routes.json").read_text(encoding="utf-8"))["routes"]
        tables = json.loads((package / "inventories/physical-names.json").read_text(encoding="utf-8"))["entities"]
        records = {name: self.postgres.sql(self.database, (
            f'SELECT record_id FROM registry_data."{entity["table"]}" ORDER BY record_id LIMIT 3;')).split()
            for name, entity in tables.items()}
        proposals = self.postgres.sql(self.database, (
            "SELECT proposal_id FROM registry_internal.registry_proposal_state ORDER BY proposal_id;")).split()

        rebuilt, rebuilt_digest = self.build(new, "to", package)

        def ask(day: breg_answers.Day) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
            sent, recorded, role_changes, served = [], {}, [], runtime
            for point, side in (("A", old), ("B", new), ("C", new)):
                self.postgres.rewind_database(self.database)
                self.authority.restore(reviews)
                self.provision(old, runtime, package)
                if point == "C":
                    role_changes = self.activate(new, runtime, rebuilt, rebuilt_digest)
                    served = self.runtime("runtime-to", self.database, rebuilt, rebuilt_digest)
                with self.serving(side, served, point) as conversation:
                    # What the way to this point removed, before any request.
                    start = {"id": "start of the program", "profile": "operator",
                             "lost": breg_answers.gone(held, conversation.database.held)}
                    conversation.first_calls, conversation.kept = dict(first_calls), {**kept, **day.kept()}
                    if not sent:
                        # The reads come first, while every point holds the same rows.
                        sent = breg_answers.derived_requests(
                            effective, routes, records, proposals, requests,
                            lambda request, ask=conversation: ask.send(request)["answer"]["body"]) + requests
                    recorded[point] = [conversation.send(request) for request in sent]
                problems = breg_answers.withheld_problems(sent, recorded[point])
                if problems:
                    raise breg_answers.AnswersError(f"point {point}: " + "; ".join(problems))
                recorded[point].insert(0, start)
            return sent, recorded, role_changes

        zone = self.model["project"].get("timezone", "UTC")
        (sent, recorded, role_changes), day = breg_answers.within_one_day(zone, ask)
        write_secret(self.files.work / "recorded.json", json.dumps(recorded))
        compared = {point: breg_answers.compare(recorded["A"], recorded[point], point, shared)
                    for point in ("B", "C")}
        differences = [f"point {point}: {difference}" for point, result in compared.items()
                       for difference in result.differences]
        return {
            "requests": len(sent), "statedRequests": len(requests), **day.report(),
            "byProfile": dict(sorted(collections.Counter(
                request["send"]["profile"] for request in sent).items())),
            "expectedDifferences": {point: dict(sorted(result.expected.items()))
                                    for point, result in compared.items()},
            "roleChanges": role_changes, "differences": differences,
        }

    def activate(self, new: Side, runtime: Path, package: Path, digest: str) -> list[str]:
        """Activate the rebuilt package and return what its `provision` changed in the roles."""
        def roles() -> dict[str, Any]:
            return json.loads(self.postgres.sql(self.database, breg_answers.ROLE_SNAPSHOT))

        before = roles()
        self.provision(new, runtime, package)
        changes = breg_answers.role_changes(before, roles())
        target = ["--runtime-config", str(runtime), "--package", str(package), "--expected-digest", digest]
        plan = new.run_json("bregctl", "plan", *target, "--format", "json")
        if plan["pending"]:
            new.run("bregctl", "apply", *target, *shlex.split(plan.get("applyCommand", ""))[-2:])
        return changes


def rehearse_breg_answers(work: Path, keys: Keys, postgres: Postgres, old: Side, new: Side) -> dict[str, Any]:
    """Compare what BReg answers, stores, removes and sends before and after the upgrade."""
    projects = breg_answers.check_requests(load_yaml(BREG_REQUESTS))
    private_directory(work)
    report: dict[str, Any] = {}
    for project in projects:
        started = time.monotonic()
        with (contextlib.closing(breg_answers.HookReceiver()) as receiver,
              contextlib.closing(breg_answers.ReviewAuthority()) as authority):
            answers = BregAnswers(work / project["id"], keys, postgres, project, receiver, authority)
            report[project["id"]] = answers.compare(old, new)
        report[project["id"]]["seconds"] = round(time.monotonic() - started, 1)
    failures = [f"{name}: {difference}" for name, compared in report.items()
                for difference in compared["differences"]]
    if failures:
        raise RehearsalError("BReg gave other answers after the upgrade:\n" + "\n".join(failures))
    return report


def rehearse_breg_answers_leg(work: Path, keys: Keys, postgres: Postgres, old: Side, new: Side,
                              report: dict[str, Any]) -> None:
    """Compare the answers, or print and report why this upgrade does not compare them."""
    legs = report["legs"]
    skipped = breg_answers_skipped(report["fromVersions"]["bregctl"], report["toVersions"]["bregctl"])
    if skipped:
        legs[BREG_ANSWERS_LEG] = f"not compared: {skipped}"
    else:
        legs[BREG_ANSWERS_LEG] = "failed"
        report["breg"]["answers"] = rehearse_breg_answers(work, keys, postgres, old, new)
        legs[BREG_ANSWERS_LEG] = "passed"
    print(f"{BREG_ANSWERS_LEG}: {legs[BREG_ANSWERS_LEG]}", flush=True)


# ---------------------------------------------------------------------------
# Casework: activate a package, upgrade its ledger, and finish a retained review.
# ---------------------------------------------------------------------------


def advance_casework_schema(new: Side, runtime: list[str], before: dict[str, Any],
                             *, require_203: bool) -> dict[str, Any]:
    original = before["active"]
    digest = original["packageDigest"]
    plan = new.run_json("caseworkctl", "--format", "json", "plan", *runtime)["plan"]
    pending = plan["pendingSchemaVersions"]
    if require_203 and (before["schemaVersion"] != 202 or 203 not in pending):
        raise RehearsalError("Casework v0.53.0 fixture did not plan migration 203 from schema 202")
    if (plan["active"] != original or plan["candidatePackageDigest"] != digest
            or plan["schemaVersion"] != before["schemaVersion"]
            or plan["planKind"] != "successor" or plan["databaseIdCheck"] != "matches"
            or plan["runtimeRoleMode"] != "split"):
        raise RehearsalError("Casework plan did not retain the active package and split database roles")

    refusals = [refusal["code"] for refusal in plan["refusals"]]
    expected_history = before["history"]
    if pending:
        if refusals:
            raise RehearsalError("Casework plan refused pending schema migrations")
        applied = new.run_json("caseworkctl", "--format", "json", "apply", *runtime)
        next_active = applied["activation"]
        if (applied["schemaVersionsApplied"] != pending
                or next_active["packageDigest"] != digest
                or next_active["predecessorPackageDigest"] != digest):
            raise RehearsalError("Casework apply did not report the planned migrations on the active package")
        expected_history = [*expected_history, next_active]
    else:
        if refusals != ["casework.activation.already-active"]:
            raise RehearsalError("Casework plan did not confirm the schema and package were already current")
        next_active = original

    status = new.run_json("caseworkctl", "--format", "json", "status", *runtime)["activation"]
    if (status["schemaVersion"] != plan["supportedSchemaVersion"]
            or status["active"] != next_active or status["history"] != expected_history
            or status["roleMode"] != "split"):
        raise RehearsalError("Casework status did not show the current schema and retained activation history")
    return {"predecessorSchemaVersion": before["schemaVersion"],
            "schemaVersion": status["schemaVersion"], "schemaVersionsApplied": pending,
            "activePackageDigest": digest, "activationCount": len(status["history"])}


def check_casework_audit(before: bytes, after: bytes) -> None:
    if not before.endswith(b"\n") or not after.startswith(before):
        raise RehearsalError("Casework audit lost or changed predecessor entries")

    def committed(data: bytes, events: tuple[str, ...]) -> list[dict[str, Any]]:
        records = []
        for line in data.splitlines():
            try:
                entry = json.loads(line)
                record = entry["record"]
                if (entry["phase"] == "response" and record["event"] in events
                        and "outcome" not in record):
                    records.append(record)
            except (ValueError, KeyError, TypeError) as exc:
                raise RehearsalError("Casework audit contains an invalid entry") from exc
        if [record["event"] for record in records] != list(events):
            raise RehearsalError("Casework audit lacks the committed events in order: "
                                 + ", ".join(events))
        return records

    created, = committed(before, ("casework.request-created",))
    claimed, decided = committed(after[len(before):], ("casework.task-claimed", "casework.review-decided"))
    request = created.get("reviewRequestPseudonym")
    task = claimed.get("reviewTaskPseudonym")
    if (not request or not task or decided.get("reviewTaskPseudonym") != task
            or any(record.get("reviewRequestPseudonym") != request for record in (claimed, decided))):
        raise RehearsalError("Casework audit did not continue the same review and task")


def rehearse_casework(work: Path, keys: Keys, postgres: Postgres, old: Side, new: Side,
                      report: dict[str, Any], *, require_203: bool = False) -> None:
    private_directory(work)
    secret_dir = private_directory(work / "secrets")
    project = work / "project"
    package = work / "package"
    old.run("caseworkctl", "init", str(project), "--template", "standalone-decision")
    built = old.run_json("caseworkctl", "--format", "json", "package", str(project),
                         "--output", str(package))
    digest = built["packageDigest"]
    producer = load_yaml(project / "casework.yaml")["trustedProducers"]["requester"]
    issuer = producer["issuer"]
    audience = "urn:example:casework-upgrade-rehearsal"
    kid = "casework-upgrade-rehearsal-issuer"
    database = "casework_migration_203" if require_203 else "casework_rehearsal"
    for role in ("runtime", "migration"):
        write_secret(secret_dir / f"{role}-database-url",
                     postgres.url(f"{database}_{role}", secrets.token_hex(16), database))
    write_secret(secret_dir / "postgres-ca.pem", postgres.ca_file.read_bytes())
    write_secret(secret_dir / "audit-key", secrets.token_hex(32))
    write_secret(secret_dir / "jwks.json", json.dumps({"keys": [keys.rsa_jwk(kid)]}))
    admin = write_secret(work / "admin-url", postgres.admin_url())
    port = free_port()
    origin = f"http://127.0.0.1:{port}"
    runtime_path = work / "runtime.yaml"
    audit = work / "casework-audit.jsonl"
    dump_yaml(runtime_path, {
        "apiVersion": "id.registrystack.org/formats/casework/runtime/v1",
        "kind": "CaseworkRuntimeConfig",
        "identity": {"databaseId": "casework-upgrade-rehearsal"},
        "package": {"root": str(package), "expectedDigest": digest},
        "listener": {"bind": f"127.0.0.1:{port}", "tlsTermination": "loopback-plaintext"},
        "secretProviders": {"file": {"root": str(secret_dir)}},
        "database": {"runtimeUrlRef": "secret:file/runtime-database-url",
                     "migrationUrlRef": "secret:file/migration-database-url",
                     "caBundleRef": "secret:file/postgres-ca.pem"},
        "audit": {"path": str(audit),
                  "hashKeyRef": "secret:file/audit-key", "retentionDays": 90},
        "authentication": {"oidc": {"issuers": {"main": {
            "issuer": issuer, "audience": audience,
            "allowedClients": ["requester", "administrator", "staff"], "scopeClaim": "scope",
            "jwksSource": {"type": "static", "documentRef": "secret:file/jwks.json"},
        }}}},
    })
    runtime = ["--runtime-config", str(runtime_path), "--posture", "development"]
    old.run("caseworkctl", "provision", *runtime, "--admin-url-file", str(admin))
    old.run("caseworkctl", "apply", *runtime)
    before = old.run_json("caseworkctl", "--format", "json", "status", *runtime)["activation"]
    if before["active"]["packageDigest"] != digest or before["roleMode"] != "split":
        raise RehearsalError("Casework predecessor did not activate its package with split roles")

    def call(method: str, path: str, client: str, scope: str, expected: int,
             *, body: Any = None, headers: dict[str, str] | None = None) -> Any:
        token = keys.mint("RS256", kid, {
            "iss": issuer, "aud": audience, "client_id": client, "scope": scope,
            "sub": producer["subject"] if client == "requester" else client,
            "registry_actor_kind": "service" if client == "requester" else "human",
        })
        status, _, response = http(method, origin + path, body=body,
                                   headers={**(headers or {}), "Authorization": f"Bearer {token}"})
        expect_status(f"Casework {method} {path}", status, response, expected)
        return response

    def retained(request_id: str, task_id: str) -> tuple[dict[str, Any], Any, dict[str, Any]]:
        request_path = f"/v1/review-requests/{request_id}"
        request = call("GET", request_path, "requester", "casework:request", 200)
        if request["requestId"] != request_id or request["lifecycle"] != "reviewing":
            raise RehearsalError("Casework did not serve the expected pending Review request")
        result = call("GET", request_path + "/result", "requester", "casework:request", 202)
        task = call("GET", f"/v1/review-tasks/{task_id}", "staff", "casework:staff", 200)
        # Newer Casework versions add presentation fields to ReviewTask.
        return request, result, {key: task[key] for key in ("taskId", "requestId", "revision", "state")}

    ready = origin + "/ready"
    service = Service(old, "casework", [*runtime, "serve"], work / "casework-from.log", ready)
    try:
        call("POST", "/v1/directory/bootstrap", "administrator", "casework:admin", 200,
             body={"teamId": "decisions-team", "queueId": "decisions",
                   "staff": [{"issuer": issuer, "subject": "staff"}], "supervisors": []},
             headers={"If-Match": '"0"', "Idempotency-Key": "rehearsal-bootstrap"})
        accepted = call("POST", "/v1/review-requests", "requester", "casework:request", 201,
                        body={"policy": {"id": "decision"},
                              "subject": {"source": "standalone", "type": "batch",
                                          "id": "upgrade-rehearsal", "version": "1",
                                          "digest": "sha256:" + hashlib.sha256(
                                              b"casework-upgrade-rehearsal").hexdigest()},
                              "requesterReference": "upgrade-rehearsal",
                              "context": {"mode": "submitted",
                                          "snapshot": {"summary": "Check the synthetic batch",
                                                       "reference": "upgrade-rehearsal"}}},
                        headers={"Idempotency-Key": "rehearsal-review"})
        request_id = accepted["requestId"]
        inbox = call("GET", "/v1/review-tasks?queue=decisions&limit=1",
                     "staff", "casework:staff", 200)
        task_ids = [task["taskId"] for task in inbox["items"] if task["requestId"] == request_id]
        if len(task_ids) != 1:
            raise RehearsalError("Casework predecessor did not serve the accepted Review request")
        task_id = task_ids[0]
        before_view = retained(request_id, task_id)
    finally:
        service.stop()
    before_audit = audit.read_bytes()
    before_counts = postgres.row_counts(database)
    upgraded = advance_casework_schema(new, runtime, before, require_203=require_203)
    losses = row_count_losses(before_counts, postgres.row_counts(database))
    if losses:
        raise RehearsalError("Casework database lost rows across the upgrade: " + "; ".join(losses))
    service = Service(new, "casework", [*runtime, "serve"], work / "casework-to.log", ready)
    try:
        if retained(request_id, task_id) != before_view:
            raise RehearsalError("Casework did not serve the retained Review request and task unchanged")
        request, _, task = before_view
        path = f"/v1/review-tasks/{task_id}"
        claimed = call("POST", path + "/claim", "staff", "casework:staff", 200,
                       headers={"If-Match": f'"{task["revision"]}"', "Idempotency-Key": "rehearsal-claim"})
        if claimed["taskId"] != task_id or claimed["requestId"] != request_id:
            raise RehearsalError("Casework claimed a different task")
        call("POST", path + "/decisions", "staff", "casework:staff", 204,
             headers={"If-Match": f'"{claimed["revision"]}"', "Idempotency-Key": "rehearsal-decision"},
             body={"decision": {"type": "answer", "outcome": "confirmed"}})
        result = call("GET", f"/v1/review-requests/{request_id}/result",
                      "requester", "casework:request", 200)
        if (result["status"] != "answered" or result.get("outcome") != "confirmed"
                or any(result[key] != request[key]
                       for key in ("requestId", "subject", "policy", "submissionDigest"))):
            raise RehearsalError("Casework result did not confirm the retained Review request")
    finally:
        service.stop()
    after_audit = audit.read_bytes()
    check_casework_audit(before_audit, after_audit)
    report["casework"] = {
        **upgraded, "reviewRequestsRetained": 1, "reviewsCompleted": 1, "tables": len(before_counts),
        "auditRecordsBefore": len(before_audit.splitlines()), "auditRecordsAfter": len(after_audit.splitlines()),
    }


# ---------------------------------------------------------------------------
# Scheduling: activate a policy, book an appointment, activate a successor
# package with the same policy, and read the appointment and availability.
# ---------------------------------------------------------------------------


SCHEDULING_ISSUER = "https://issuer.upgrade-rehearsal.invalid/scheduling"
SCHEDULING_AUDIENCE = "urn:upgrade-rehearsal:scheduling"
SCHEDULING_KID = "upgrade-rehearsal-scheduling-rsa"
SCHEDULING_CLIENT = "upgrade-rehearsal-booker"
SCHEDULING_SUBJECT = "upgrade-rehearsal-recipient"
SCHEDULING_OFFERING = "registry-update-30"
# The candidate rebuilds the same project under this revision. The package
# digest changes and the policy digest does not, so the candidate's apply
# records a successor activation over the retained ledger.
SCHEDULING_REVISION = "upgrade-rehearsal"
# `taskGrantStatus: unchecked-final-fifteen-minutes` accepts only a grant with
# at most fifteen minutes left.
SCHEDULING_GRANT_SECONDS = 600
# The required members of an appointment. Newer releases may add others.
SCHEDULING_APPOINTMENT_FIELDS = ("appointmentId", "offering", "start", "end", "units",
                                 "revision", "state", "policyRevision", "createdAt")


# The shallow workflow checkout has no historic tags. Keep the exact bytes of
# v0.55.1:products/scheduling/examples/standalone-exact-time/records.yaml.
SCHEDULING_LIST_RECORDS = SCRIPT_DIR / "fixtures/scheduling-v0.55.1/records.yaml"
SCHEDULING_LIST_SHA256 = "d5c88054dfc3c1d7736f8f16fcb683141ec49eb8b3073071cdecc9078cf74e8f"


def convert_scheduling_supply(records: Path) -> None:
    """Convert the exact-time sample, which has no arrival windows or subquotas."""
    if hashlib.sha256(SCHEDULING_LIST_RECORDS.read_bytes()).hexdigest() != SCHEDULING_LIST_SHA256:
        raise RehearsalError("Scheduling v0.55.1 list fixture differs from the tagged records")
    supply = load_yaml(SCHEDULING_LIST_RECORDS)
    for name in ("locations", "pools", "exceptions"):
        supply[name] = {item.pop("id"): item for item in supply[name]}
    for pool in supply["pools"].values():
        pool["members"] = {item.pop("resourceId"): item for item in pool["members"]}

    # init moves the hall closure to the next New York clock change. Only
    # that date moves in records.yaml. Every other value must match the release.
    active = load_yaml(records)
    if active.get("kind") == "BookingRecords":
        supply.update(apiVersion="id.registrystack.org/formats/booking/records/v1alpha1",
                      kind="BookingRecords")
    supply["exceptions"]["hall-prep"]["date"] = active["exceptions"]["hall-prep"]["date"]
    if supply != active:
        raise RehearsalError("Scheduling converted supply differs from the predecessor starter")
    dump_yaml(records, supply)


def rehearse_scheduling(work: Path, keys: Keys, postgres: Postgres, old: Side, new: Side,
                        report: dict[str, Any]) -> None:
    private_directory(work)
    secret_dir = private_directory(work / "secrets")
    project = work / "project"
    records = project / "records.yaml"
    old.run("schedulingctl", "init", str(project), "--template", "standalone-exact-time")
    product = release_roster.release_name(old.version, "scheduling")
    successor_name = release_roster.release_name(new.version, "scheduling")
    policy_source = load_yaml(project / f"{product}.yaml")
    offering = policy_source["offerings"][SCHEDULING_OFFERING]
    package = work / "package"
    digest = old.run_json("schedulingctl", "--format", "json", "package", str(project),
                          "--output", str(package))["packageDigest"]
    database = "scheduling_rehearsal"
    restored = "scheduling_restored"
    for role in ("runtime", "migration"):
        password = secrets.token_hex(16)
        for target in (database, restored):
            write_secret(secret_dir / f"{target}-{role}",
                         postgres.url(f"{database}_{role}", password, target))
    write_secret(secret_dir / "postgres-ca.pem", postgres.ca_file.read_bytes())
    write_secret(secret_dir / "audit-key", secrets.token_hex(32))
    write_secret(secret_dir / "jwks.json", json.dumps({"keys": [keys.rsa_jwk(SCHEDULING_KID)]}))
    admin = write_secret(work / "admin-url", postgres.admin_url())
    port = free_port()
    origin = f"http://127.0.0.1:{port}"

    def runtime_config(name: str, root: Path, expected: str, target: str) -> list[str]:
        path = work / f"{name}.yaml"
        dump_yaml(path, {
            "apiVersion": f"id.registrystack.org/formats/{product}/runtime/v1alpha1",
            "kind": f"{product.title()}RuntimeConfig",
            "package": {"root": str(root), "expectedDigest": expected},
            "identity": {"databaseId": "scheduling-upgrade-rehearsal"},
            "listener": {"bind": f"127.0.0.1:{port}", "tlsTermination": "loopback-plaintext"},
            "secretProviders": {"file": {"root": str(secret_dir)}},
            "database": {"runtimeUrlRef": f"secret:file/{target}-runtime",
                         "migrationUrlRef": f"secret:file/{target}-migration",
                         "caBundleRef": "secret:file/postgres-ca.pem"},
            "authentication": {"oidc": {"issuers": {"main": {
                "issuer": SCHEDULING_ISSUER, "audience": SCHEDULING_AUDIENCE,
                "allowedClients": [SCHEDULING_CLIENT],
                "jwksSource": {"type": "static", "documentRef": "secret:file/jwks.json"},
            }}}},
            "taskGrantStatus": "unchecked-final-fifteen-minutes",
            "audit": {"path": str(work / "scheduling-audit.ndjson"),
                      "hashKeyRef": "secret:file/audit-key", "retentionDays": 90},
            "retention": {},
            "destinations": {"hooks": {}},
        })
        return ["--runtime-config", str(path)]

    old_runtime = runtime_config("runtime-from", package, digest, database)
    old.run("schedulingctl", "provision", *old_runtime, "--admin-url-file", str(admin))
    activated = old.run_json("schedulingctl", "--format", "json", "apply", *old_runtime,
                             "--operator-reference", "upgrade-rehearsal")
    policy = activated["effects"]["policyDigest"]
    if not policy:
        raise RehearsalError("Scheduling predecessor did not report a policy digest")
    applied = old.run_json("schedulingctl", "--format", "json", "records", "apply",
                           *old_runtime, str(records))["applied"]
    before = old.run_json("schedulingctl", "--format", "json", "status", *old_runtime)
    if (activated["packageDigest"] != digest or before["activePackage"]["packageDigest"] != digest
            or before["roleMode"] != "split" or before["pendingSchemaVersions"]):
        raise RehearsalError("Scheduling predecessor did not activate its package with split roles")

    def call(method: str, path: str, expected: int, *, scope: str = "read",
             grant: bool = False, body: Any = None, headers: dict[str, str] | None = None,
             subject: str = SCHEDULING_SUBJECT) -> Any:
        claims: dict[str, Any] = {
            "iss": SCHEDULING_ISSUER, "aud": SCHEDULING_AUDIENCE, "sub": subject,
            "client_id": SCHEDULING_CLIENT, "registry_actor_kind": "service", "scope": f"{product}:{scope}",
        }
        if grant:
            claims.update({
                "registry_grant_id": "upgrade-rehearsal-" + secrets.token_hex(8),
                "registry_grant_source_issuer": SCHEDULING_ISSUER,
                "registry_grant_client": SCHEDULING_CLIENT,
                "registry_grant_resource": SCHEDULING_AUDIENCE,
                "registry_grant_exp": int(time.time()) + SCHEDULING_GRANT_SECONDS,
                "registry_grant_bounds": {"type": product, "permissions": [{
                    "service": offering["service"], "location": offering["location"],
                    "actions": ["appointment.create", "hold.create"]}]},
                "registry_purpose": offering["service"],
                "registry_approver": "upgrade-rehearsal-approver",
            })
        token = keys.mint("RS256", SCHEDULING_KID, claims)
        status, _, response = http(method, origin + path, body=body,
                                   headers={**(headers or {}), "Authorization": f"Bearer {token}"})
        expect_status(f"Scheduling {method} {path}", status, response, expected)
        return response

    # Bookable days start beyond the offering's lead time and stay inside its
    # horizon, so the view does not move while the rehearsal runs.
    first_day = datetime.now(timezone.utc).date() + timedelta(days=2)
    availability = "/v1/availability?" + urllib.parse.urlencode({
        "offering": SCHEDULING_OFFERING, "start": f"{first_day.isoformat()}T00:00:00Z",
        "end": f"{(first_day + timedelta(days=7)).isoformat()}T00:00:00Z"})

    def retained(appointment_id: str) -> dict[str, Any]:
        service_document = call("GET", f"/v1/{product}", 200)
        if product == "scheduling":
            service_document["projectId"] = service_document.pop("schedulingId")
        elif "projectId" not in service_document or "schedulingId" in service_document:
            raise RehearsalError("Booking did not expose the project under projectId")
        appointment = call("GET", f"/v1/appointments/{appointment_id}", 200)
        return {"service": service_document,
                "appointment": {key: appointment.get(key) for key in SCHEDULING_APPOINTMENT_FIELDS},
                "availability": call("GET", availability, 200)["items"]}

    ready = origin + "/ready"
    service = Service(old, "scheduling", [*old_runtime, "serve"], work / "scheduling-from.log",
                      ready)
    try:
        revision = call("GET", f"/v1/{product}", 200)["policyRevision"]
        slots = [item for item in call("GET", availability, 200)["items"]
                 if item.get("kind") == "slot" and item.get("free", 0) > 0]
        if not slots:
            raise RehearsalError("Scheduling predecessor published no bookable slot")
        booked = call("POST", "/v1/appointments", 201, scope="commit", grant=True,
                      headers={"Idempotency-Key": "upgrade-rehearsal-appointment"},
                      body={"admission": {
                          "offering": SCHEDULING_OFFERING, "start": slots[0]["start"],
                          "party": {"recipients": 1, "attendees": 1},
                          "duplicateKey": SCHEDULING_SUBJECT, "policyRevision": revision,
                          "capabilities": [], "prerequisites": []}})
        appointment_id = booked["appointmentId"]
        hold_subject = SCHEDULING_SUBJECT + "-hold"
        # One appointment and one live hold exhaust the starter's two stations.
        if slots[0]["free"] != 2:
            raise RehearsalError("expected two stations in the exact-time starter")
        admission = {"offering": SCHEDULING_OFFERING, "start": slots[0]["start"],
                     "party": {"recipients": 1, "attendees": 1}, "duplicateKey": hold_subject,
                     "policyRevision": revision, "capabilities": [], "prerequisites": []}
        held = call("POST", "/v1/holds", 201, scope="commit", grant=True,
                    subject=hold_subject, headers={"Idempotency-Key": "upgrade-rehearsal-hold"},
                    body=admission)
        before_view = retained(appointment_id)
    finally:
        service.stop()
    before_counts = postgres.row_counts(database)
    restored_runtime = runtime_config("runtime-restored", package, digest, restored)
    old.run("schedulingctl", "provision", *restored_runtime, "--admin-url-file", str(admin))
    postgres.restore_database(database, restored)
    restored_counts = postgres.row_counts(restored)
    if restored_counts != before_counts:
        raise RehearsalError("Scheduling restored table counts differ from the predecessor")

    # Convert under the unchanged package before the candidate can migrate the schema.
    convert_scheduling_supply(records)
    if product != successor_name:
        product = successor_name
        project = work / "successor"
        new.run("schedulingctl", "init", str(project), "--template", "standalone-exact-time")
        # Convert only two first-party envelopes on copies. Keep policy IDs,
        # scheduling rules and every row of supply, even when IDs contain old words.
        policy_source.update(apiVersion="id.registrystack.org/formats/booking/project/v1alpha1",
                             kind="BookingProject")
        dump_yaml(project / "booking.yaml", policy_source)
        supply = load_yaml(records)
        supply.update(apiVersion="id.registrystack.org/formats/booking/records/v1alpha1",
                      kind="BookingRecords")
        dump_yaml(project / "records.yaml", supply)
    new.run("schedulingctl", "check", str(project))
    new.run("schedulingctl", "test", str(project))
    converted = old.run_json("schedulingctl", "--format", "json", "records", "apply",
                             *restored_runtime, str(records))
    if converted["applied"] != applied or converted["resourceImpacts"]["total"] != 0:
        raise RehearsalError("Scheduling converted supply changed counts or had a resource impact")

    records = project / "records.yaml"
    successor = work / "successor-package"
    successor_digest = new.run_json("schedulingctl", "--format", "json", "package", str(project),
                                    "--output", str(successor),
                                    "--revision", SCHEDULING_REVISION)["packageDigest"]
    new_runtime = runtime_config("runtime-to", successor, successor_digest, restored)
    unsafe = runtime_config("runtime-mismatched", successor, "sha256:" + "0" * 64, restored)
    rejected = new.run("schedulingctl", "plan", *unsafe, check=False)
    if not rejected.returncode or "digest" not in rejected.stderr.lower():
        raise RehearsalError("unsafe package digest was not refused by the plan")
    if postgres.row_counts(restored) != restored_counts:
        raise RehearsalError("refused plan changed the restored database")
    plan = new.run_json("schedulingctl", "--format", "json", "plan", *new_runtime)
    pending = plan["pendingSchemaVersions"]
    if (successor_digest == digest or not plan["activePackage"]
            or plan["activePackage"]["packageDigest"] != digest
            or plan["candidatePackageDigest"] != successor_digest
            or plan["databaseIdCheck"] != "match" or plan["changesPending"] is not True
            or plan["refusals"]):
        raise RehearsalError("Scheduling plan did not name the active predecessor and a pending "
                             "successor package")
    upgraded = new.run_json("schedulingctl", "--format", "json", "apply", *new_runtime,
                            "--operator-reference", "upgrade-rehearsal")
    if (upgraded["packageDigest"] != successor_digest
            or upgraded["predecessorPackageDigest"] != digest
            or upgraded["schemaVersionsApplied"] != pending or upgraded["roleMode"] != "split"
            or upgraded["effects"]["policyDigest"] != policy
            or upgraded["effects"]["policyRevisionAdvanced"] is not False):
        raise RehearsalError("Scheduling apply did not activate the successor with the same policy")
    reapplied = new.run_json("schedulingctl", "--format", "json", "records", "apply",
                             *new_runtime, str(records))
    if reapplied["applied"] != applied or reapplied["resourceImpacts"]["total"] != 0:
        raise RehearsalError("Scheduling did not reapply the same supply records without impact")
    settled = new.run_json("schedulingctl", "--format", "json", "plan", *new_runtime)
    if (settled["changesPending"] or settled["pendingSchemaVersions"]
            or any(item["code"] != f"{product}ctl.activation.package-already-active"
                   for item in settled["refusals"])
            or settled["activePackage"]["packageDigest"] != successor_digest):
        raise RehearsalError("second Booking plan did not settle")
    repeated = new.run("schedulingctl", "apply", *new_runtime,
                       "--operator-reference", "upgrade-rehearsal", check=False)
    if (repeated.returncode and
            f"{product}ctl.activation.package-already-active" not in repeated.stderr):
        raise RehearsalError("second Booking apply failed without an already-active result")
    status = new.run_json("schedulingctl", "--format", "json", "status", *new_runtime)
    history = status["history"]
    if (status["activePackage"]["packageDigest"] != successor_digest
            or status["pendingSchemaVersions"] or status["roleMode"] != "split"
            or history[:-1] != before["history"]
            or history[-1]["packageDigest"] != successor_digest):
        raise RehearsalError("Scheduling status did not show the successor over the retained "
                             "activation history")
    losses = row_count_losses(before_counts, postgres.row_counts(restored))
    if losses:
        raise RehearsalError("Scheduling database lost rows across the upgrade: " + "; ".join(losses))
    if postgres.row_counts(database) != before_counts:
        raise RehearsalError("Scheduling upgrade changed the source database row counts")
    service = Service(new, "scheduling", [*new_runtime, "serve"], work / "scheduling-to.log", ready)
    try:
        differences = view_differences(before_view, retained(appointment_id))
        replay = call("POST", "/v1/holds", 201, scope="commit", grant=True,
                      subject=hold_subject, headers={"Idempotency-Key": "upgrade-rehearsal-hold"},
                      body=admission)
        if replay["holdId"] != held["holdId"]:
            raise RehearsalError("the retained hold lost its original identity")
        competitor = SCHEDULING_SUBJECT + "-competitor"
        refused = call("POST", "/v1/appointments", 409, scope="commit", grant=True,
                       subject=competitor, headers={"Idempotency-Key": "compete-for-held-place"},
                       body={"admission": {**admission, "duplicateKey": competitor}})
        if refused.get("code") != "capacity.exhausted":
            raise RehearsalError("another caller was not refused for exhausted capacity")
        confirmed = [call("POST", "/v1/appointments", 201, scope="commit", grant=True,
                          subject=hold_subject, headers={"Idempotency-Key": "confirm-retained-hold"},
                          body={"hold": held["holdId"], "admission": None}) for _ in range(2)]
        if (confirmed[0]["appointmentId"] != confirmed[1]["appointmentId"]
                or confirmed[0]["appointmentId"] == appointment_id):
            raise RehearsalError("the retained hold did not confirm exactly once")
    finally:
        service.stop()
    if differences:
        raise RehearsalError("Scheduling did not serve the retained appointment and availability "
                             "unchanged: " + "; ".join(differences))
    report["booking"] = {
        "predecessorPackageDigest": digest, "activePackageDigest": successor_digest,
        "policyDigest": policy, "predecessorSchemaVersion": before["schemaVersion"],
        "schemaVersion": status["schemaVersion"], "schemaVersionsApplied": pending,
        "activationCount": len(history), "appointmentsRetained": 1,
        "liveHoldsRetained": 1, "holdConfirmations": 1, "unsafePlanRefused": True,
        "secondPlanClean": True, "lastPlaceProtected": True,
        "restoredTables": len(restored_counts), "supplySource": "v0.55.1",
        "convertedSupply": converted["applied"],
        "availabilityItems": len(before_view["availability"]), "tables": len(before_counts),
    }


# ---------------------------------------------------------------------------
# Evidence: sign a response, upgrade, sign again, inspect the audit stream.


EVIDENCE_KID = "upgrade-rehearsal-evidence-issuer"
EVIDENCE_REQUIREMENT = "urn:example:requirement:record-status:v1"
EVIDENCE_PURPOSE = "record-status-check"
EVIDENCE_PUBLIC_ORIGIN = "https://evidence.example.test"
EVIDENCE_ALPHA_RUNTIME_API_VERSION = "id.registrystack.org/formats/evidence/runtime/v1alpha1"
EVIDENCE_RUNTIME_API_VERSION = "id.registrystack.org/formats/evidence/runtime/v1"


def evidence_production_target(document: dict[str, Any], issuer: str,
                               public_jwk_file: str) -> dict[str, Any]:
    """Configure the normalized local target for production Transit signing.

    Complete grants remain in the target's separate authority document.
    """
    target = json.loads(json.dumps(document))
    target["assuranceProfile"] = "production"
    target["service"]["publicOrigin"] = EVIDENCE_PUBLIC_ORIGIN
    target["responseFormats"] = ["signed-jws"]
    target["signer"] = {"type": "transit", "algorithm": "ES256",
                        "publicJwkFile": public_jwk_file}
    oidc = target["authentication"]["oidc"]
    selected = evidence_issuer(oidc)
    selected.update({"issuer": issuer, "algorithms": ["RS256"],
                     "jwksSource": {"type": "uri", "uri": f"{issuer}/oauth2/jwks"}})
    if "issuers" in oidc:
        selected["actorKind"] = "service"
    return target


def evidence_arguments(runtime: Path, subcommand: str) -> list[str]:
    return [subcommand, "--runtime-config", str(runtime)]


def evidence_issuer(oidc: dict[str, Any]) -> dict[str, Any]:
    return oidc["issuers"]["primary"] if "issuers" in oidc else oidc


def evidence_activation_audit(service: Path) -> Path:
    return service.with_name(f"{service.stem}.activation{service.suffix}")


def evidence_audit_files(active: Path) -> list[Path]:
    sealed = sorted(
        (path for path in active.parent.iterdir()
         if re.fullmatch(re.escape(active.name) + r"\.[0-9]+", path.name)),
        key=lambda path: int(path.suffix[1:]),
    )
    return [*sealed, active]


def evidence_audit_file_counts(service: Path) -> dict[str, int]:
    return {"service": len(evidence_audit_files(service)),
            "activation": len(evidence_audit_files(evidence_activation_audit(service)))}


def evidence_file_bytes(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise RehearsalError("Evidence retention requires private regular files")
    return path.read_bytes()


def evidence_snapshot(authority: Path, audit: Path) -> dict[Path, tuple[int, int, bytes]]:
    state = authority / "authority-state.json"
    if not authority.is_dir() or authority.resolve() != authority or not state.is_file():
        raise RehearsalError("Evidence predecessor has no committed authority state")
    if not audit.parent.is_dir() or audit.parent.resolve() != audit.parent:
        raise RehearsalError("Evidence predecessor has no private audit directory")
    streams = [evidence_audit_files(active) for active in (audit, evidence_activation_audit(audit))]
    files = {}
    for path in [*authority.iterdir(), *streams[0], *streams[1]]:
        data = evidence_file_bytes(path)
        info = path.stat()
        files[path] = (info.st_dev, info.st_ino, data)
    if not files[state][2] or any(not any(files[path][2] for path in stream) for stream in streams):
        raise RehearsalError("Evidence predecessor has empty authority state or audit")
    return files


EVIDENCE_DIGEST = r"sha256:[0-9a-f]{64}"


def evidence_history(side: Side, runtime: Path,
                     activation: tuple[str, str]) -> tuple[str, str, str]:
    rows = side.run("evidence", "authority", "history", "--runtime-config",
                    str(runtime)).stdout.strip().splitlines()
    fields = rows[0].split() if len(rows) == 1 else []
    if (len(fields) != 4 or fields[0] != "1" or tuple(fields[1:3]) != activation
            or not re.fullmatch(EVIDENCE_DIGEST, fields[3])):
        raise RehearsalError("Evidence authority history does not match its initial activation")
    return fields[1], fields[2], fields[3]


def evidence_audit_entries(active: Path) -> list[dict[str, Any]]:
    entries = []
    for path in evidence_audit_files(active):
        data = evidence_file_bytes(path)
        if (data or path != active) and not data.endswith(b"\n"):
            raise ValueError
        entries.extend(json.loads(line) for line in data.splitlines())
    return entries


def verify_evidence_audit(active: Path, history: tuple[str, str, str],
                          evidence_id: str, signing_kid: str, *, continued: bool = False) -> None:
    try:
        activation_request, activation_response = evidence_audit_entries(evidence_activation_audit(active))
        service = evidence_audit_entries(active)
        # A continued stream starts with the verified predecessor's pair.
        preceding = service[:2] if continued else []
        request, response = service[len(preceding):]
        entries = (activation_request, activation_response, request, response)
        event_ids = [entry["eventId"] for entry in (*entries, *preceding)]
        if (len(set(event_ids)) != len(event_ids)
                or any(entry["correlation"] == request["correlation"] for entry in preceding)
                or not all(isinstance(entry[field], str) and entry[field]
                           for entry in entries for field in ("eventId", "correlation", "time"))
                or any(entry.get("posture") != "production"
                       for entry in entries)
                or [entry["phase"] for entry in entries] != ["request", "response"] * 2
                or activation_request["correlation"] == request["correlation"]):
            raise ValueError
        revision, digest, package = history
        for entry in (activation_request, activation_response):
            if (entry["schema"] != "evidence-activation-audit/v1"
                    or entry["correlation"] != activation_request["correlation"]
                    or entry["record"]["event"] != "evidence.authority-activation"
                    or entry["record"]["activationId"] != entry["correlation"]):
                raise ValueError
        activation = activation_request["record"]
        applied = activation_response["record"]
        if ((activation["authorityRevision"], activation["authorityDigest"],
             activation["packageDigest"]) != (revision, digest, package)
                or applied["outcome"] != "applied" or applied["activationSequence"] != 1):
            raise ValueError
        for entry, phase, decision in ((request, "access-attempt", "authorized"),
                                       (response, "disclosure-release", "released")):
            record = entry["record"]
            subject, = record["subjects"]
            if (entry["schema"] != "registry.evidence.audit/v3"
                    or entry["correlation"] != request["correlation"]
                    or record["operation"] != entry["correlation"]
                    or record["phase"] != phase or record["decision"] != decision
                    or record["authorityRevision"] != revision or record["bundleRevision"] != package
                    or subject["role"] != "subject" or subject["lookup"] != "record-reference"
                    or "selectorProfile" in subject
                    or record["responseProtection"] != "signed"
                    or record["assuranceProfile"] != "production"
                    or record["requirement"] != EVIDENCE_REQUIREMENT
                    or record["purpose"] != EVIDENCE_PURPOSE):
                raise ValueError
        if (response["record"]["evidenceId"] != evidence_id
                or response["record"]["signingKeyId"] != signing_kid):
            raise ValueError
    except (ValueError, TypeError, KeyError) as error:
        raise RehearsalError("Evidence audit does not contain the ordered, correlated "
                             "activation and signed disclosure pairs") from error


def evidence_jws_parts(body: Any) -> tuple[bytes, bytes, Any, Any]:
    def decode(value: str) -> bytes:
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError
        data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        if b64url(data) != value:
            raise ValueError
        return data

    if not isinstance(body, dict) or body.keys() != {"protected", "payload", "signature"}:
        raise ValueError
    header, payload, signature = (decode(body[key]) for key in ("protected", "payload", "signature"))
    if len(signature) != 64:
        raise ValueError
    # P-256 JOSE signatures use two fixed-width integers. OpenSSL verifies DER.
    integers = []
    for part in (signature[:32], signature[32:]):
        value = part.lstrip(b"\x00") or b"\x00"
        if value[0] & 0x80:
            value = b"\x00" + value
        integers.append(bytes([2, len(value)]) + value)
    pair = b"".join(integers)
    return (f"{body['protected']}.{body['payload']}".encode(), bytes([48, len(pair)]) + pair,
            json.loads(header), json.loads(payload))


def verify_evidence_jws(body: Any, nonce: str, audience: str, public_key: Path,
                        kid: str, work: Path) -> str:
    try:
        signing_input, der, header, payload = evidence_jws_parts(body)
        if header != {"alg": "ES256", "kid": kid, "typ": "evidence+jws",
                      "cty": "application/evidence+json"}:
            raise ValueError
        with tempfile.TemporaryDirectory(dir=work) as directory:
            signature = Path(directory) / "signature.der"
            signature.write_bytes(der)
            result = run(["openssl", "dgst", "-sha256", "-verify", str(public_key),
                          "-signature", str(signature)], stdin=signing_input.decode(), check=False)
            if result.returncode or result.stdout.strip() != "Verified OK":
                raise ValueError
        evidence_id = payload["id"]
        if (not isinstance(evidence_id, str) or not evidence_id
                or payload["requestNonce"] != nonce or payload["audience"] != audience
                or payload["assuranceProfile"] != "production"
                or payload["subjectBinding"] != "audience-scoped"
                or payload["supportsRequirement"] != EVIDENCE_REQUIREMENT
                or payload["purpose"] != EVIDENCE_PURPOSE
                or [subject["role"] for subject in payload["subjects"]] != ["subject"]
                or payload["supportedValues"] != [
                    {"providesValueFor": "urn:example:concept:record-status:v1", "value": True}]
                or payload["supportedValues"][0]["value"] is not True):
            raise ValueError
        return evidence_id
    except (ValueError, TypeError, KeyError) as error:
        raise RehearsalError("Evidence response failed signed fixture verification") from error


def verify_evidence_jwks(status: int, body: Any, expected: dict[str, Any]) -> None:
    if status != 200 or body != {"keys": [expected]}:
        raise RehearsalError("Evidence JWKS did not return the rehearsal signing key")


class Evidence:
    def __init__(self, work: Path, keys: Keys, tls: Path) -> None:
        self.work = private_directory(work)
        self.keys = keys
        self.project = work / "project"
        self.target = work / "target"
        self.candidate = work / "candidate"
        self.installed = work / "installed"
        self.runtime = work / "runtime.yaml"
        self.audit = private_directory(work / "audit")
        self.port = free_port()
        self.jwks = JwksServer({"keys": [keys.rsa_jwk(EVIDENCE_KID)]}, tls)
        self.issuer = f"https://127.0.0.1:{self.jwks.port}"
        signing_key = work / "transit-signing.pem"
        run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out",
             str(signing_key)])
        signing_key.chmod(0o600)
        self.signing_jwk = ec_public_jwk(signing_key)
        self.signing_public_key = work / "transit-public.pem"
        run(["openssl", "ec", "-in", str(signing_key), "-pubout", "-out",
             str(self.signing_public_key)])
        self.transit = TransitServer(signing_key)
        self.target_document: dict[str, Any] = {}
        self.authority: dict[str, Any] = {}
        self.ca_file = tls / "ca.pem"
        self.ca_file.chmod(0o444)

    def stop(self) -> None:
        self.jwks.stop()
        self.transit.stop()

    def deployment_target(self, target: dict[str, Any]) -> dict[str, Any]:
        """Bind authored target resources to the rehearsal's stable locations."""
        target["signer"].update({"unixSocketPath": str(self.transit.socket_path),
                                  "mount": "transit", "keyName": TransitServer.KEY_NAME,
                                  "keyVersion": 1, "attemptTimeoutMilliseconds": 2000})
        target["package"]["root"] = str(self.installed / "bundle")
        target["listener"].update({"bind": f"127.0.0.1:{self.port}",
                                    "tlsTermination": "operator-controlled-upstream"})
        target["audit"]["path"] = str(self.audit / "evidence.jsonl")
        target["secretProviders"]["file"]["root"] = str(self.project / ".generated" / "secrets")
        evidence_issuer(target["authentication"]["oidc"])["tlsTrustProfile"] = "rehearsal"
        target["outboundTls"] = {"systemRoots": True, "trustProfiles": {
            "rehearsal": {"caBundleFile": str(self.ca_file)}}}
        extract = self.work / "record-status.sqlite"
        if not extract.exists():
            self.extract()
        target["extracts"] = {"record-status": {"path": str(extract)}}
        # `evidencectl target new --local` writes no source connections, and
        # Evidence refuses a Source whose connection the target does not
        # declare. Bind the ones `evidencectl init` declared for the project.
        local_target = self.project / "local-target.yaml"
        if local_target.exists():
            declared = load_yaml(local_target).get("connections") or {}
            target["connections"] = {**declared, **(target.get("connections") or {})}
        return target

    def runtime_paths(self, runtime: dict[str, Any]) -> tuple[Path, Path, Path]:
        paths = (Path(runtime["authority"]["root"]), Path(runtime["package"]["root"]),
                 Path(runtime["audit"]["path"]))
        expected = (self.target / ".generated" / "authority", self.installed / "bundle",
                    self.audit / "evidence.jsonl")
        if paths != expected or any(path.resolve() != path for path in paths):
            raise RehearsalError("Evidence generated runtime does not use its private deployment paths")
        return paths

    def package(self, side: Side, candidate: Path) -> None:
        """Install and activate exactly one package in a fresh deployment."""
        if any(path.exists() or path.is_symlink()
               for path in (self.installed, self.runtime, candidate)):
            raise RehearsalError("Evidence deployment is already installed")
        side.run("evidencectl", "package", "--target", str(self.target), "--output",
                 str(candidate), str(self.project))
        if candidate.resolve() != candidate:
            raise RehearsalError("Evidence candidate resolves outside its intended path")
        for path in candidate.rglob("*"):
            if path.is_symlink() or (not path.is_dir()
                                     and (not path.is_file() or path.stat().st_nlink != 1)):
                raise RehearsalError("Evidence candidate contains an aliased or non-regular input")
        runtime = load_yaml(candidate / "runtime.yaml")
        authority, _, _ = self.runtime_paths(runtime)
        if (authority.exists() and any(authority.iterdir())) or any(self.audit.iterdir()):
            raise RehearsalError("Evidence deployment already contains authority state or audit")
        candidate.rename(self.installed)
        dump_yaml(self.runtime, runtime)
        # Evidence refuses a deployment input it could rewrite.
        self.runtime.chmod(0o444)
        activation = side.run("evidence", "authority", "activate",
                              "--runtime-config", str(self.runtime),
                              "--document", str(self.installed / "compiled-authority.yaml"))
        match = re.fullmatch(rf"ACTIVATED ({EVIDENCE_DIGEST}) ({EVIDENCE_DIGEST}) sequence=1",
                             activation.stdout.strip())
        if not match:
            raise RehearsalError("Evidence did not acknowledge an initial authority activation")
        self.activation = (match[1], match[2])

    def author(self, side: Side) -> None:
        side.run("evidencectl", "init", "--transport", "sqlite-extract", "--profile", "local",
                 str(self.project))
        side.run("evidencectl", "target", "new", str(self.target), str(self.project), "--local")
        # `evidencectl package` refuses a local target, so the rehearsal
        # deploys a production one signing through Transit.
        public_keys = self.target / "public-keys"
        public_keys.mkdir(exist_ok=True)
        public_jwk_file = f"public-keys/{self.signing_jwk['kid']}.jwk.json"
        (self.target / public_jwk_file).write_text(json.dumps(self.signing_jwk) + "\n")
        target_path = self.target / "target.yaml"
        self.target_document = self.deployment_target(evidence_production_target(
            load_yaml(target_path), self.issuer, public_jwk_file))
        dump_yaml(target_path, self.target_document)
        self.authority = load_yaml(self.target / self.target_document["authority"])
        self.package(side, self.candidate)

    def extract(self) -> Path:
        """Publish the starter's synthetic extract as a fresh read-only SQLite file."""

        fixture = load_yaml(self.project / "fixtures" / "record-status.yaml")
        statements = fixture["common"]["extract"]
        published = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        statements = re.sub(r"'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z'", f"'{published}'",
                            statements)
        path = self.work / "record-status.sqlite"
        connection = sqlite3.connect(path)
        try:
            connection.executescript(statements)
            connection.commit()
        finally:
            connection.close()
        path.chmod(0o444)
        return path

    def request(self, nonce: str) -> tuple[int, dict[str, str], Any]:
        authentication = self.target_document["authentication"]["oidc"]
        audience = evidence_issuer(authentication)["audience"]
        profile = next(iter(self.authority["accessProfiles"].values()))
        claims = {"iss": self.issuer, "aud": audience,
                  "sub": "upgrade-rehearsal-caller", "client_id": "upgrade-rehearsal-caller",
                  "scope": " ".join(authentication["requiredScopes"]),
                  "registry_actor_kind": "service",
                  authentication["requesterTagsClaim"]: profile["requesterTags"],
                  authentication["evidenceAudienceClaim"]: audience}
        token = self.keys.mint("RS256", EVIDENCE_KID, claims)
        return http(
            "POST", f"http://127.0.0.1:{self.port}/v1/evidence",
            headers={"Authorization": "Bearer " + token, "Accept": "application/jose+json"},
            body={"requestNonce": nonce,
                  "requirement": EVIDENCE_REQUIREMENT, "purpose": EVIDENCE_PURPOSE,
                  "subjects": [{"role": "subject", "selector": {
                      "profile": "record-reference",
                      "values": {"record-reference": "REC-0001"}}}]})

    def signed_use(self, side: Side, nonce: str, *, runtime: Path) -> tuple[str, str]:
        side.run("evidence", *evidence_arguments(runtime, "check"), "--require-runtime-dependencies")
        origin = f"http://127.0.0.1:{self.port}"
        service = Service(side, "evidence", evidence_arguments(runtime, "serve"),
                          self.work / "evidence.log", f"{origin}/ready")
        try:
            status, headers, body = self.request(nonce)
            if status != 200 or headers.get("content-type") != "application/jose+json":
                raise RehearsalError(f"Evidence did not return signed JWS (HTTP {status})")
            status, _, jwks = http("GET", f"{origin}/.well-known/evidence/jwks.json")
            verify_evidence_jwks(status, jwks, self.signing_jwk)
            audience = evidence_issuer(self.target_document["authentication"]["oidc"])["audience"]
            kid = self.signing_jwk["kid"]
            evidence_id = verify_evidence_jws(body, nonce, audience, self.signing_public_key,
                                              kid, self.work)
            return evidence_id, kid
        finally:
            service.stop()


def rehearse_evidence(work: Path, keys: Keys, tls: Path, old: Side, new: Side,
                      report: dict[str, Any]) -> None:
    evidence = Evidence(work, keys, tls)
    try:
        evidence.author(old)
        old_nonce = b64url(secrets.token_bytes(32))
        old_id, old_kid = evidence.signed_use(old, old_nonce, runtime=evidence.runtime)
        old_history = evidence_history(old, evidence.runtime, evidence.activation)
        runtime_document = load_yaml(evidence.runtime)
        authority, _, audit = evidence.runtime_paths(runtime_document)
        retained = evidence_snapshot(authority, audit)
        verify_evidence_audit(audit, old_history, old_id, old_kid)
        if runtime_document.get("apiVersion") not in (
            EVIDENCE_ALPHA_RUNTIME_API_VERSION, EVIDENCE_RUNTIME_API_VERSION
        ):
            raise RehearsalError("Evidence predecessor runtime has an unexpected apiVersion")
        # Keep the predecessor's runtime and carry its deployment bindings
        # into the successor with just the stable runtime envelope. Both
        # documents need the basename required by Evidence.
        successor_runtime = private_directory(evidence.work / "successor-runtime") / "runtime.yaml"
        successor_document = {**runtime_document, "apiVersion": EVIDENCE_RUNTIME_API_VERSION}
        audit_block = dict(successor_document.get("audit") or {})
        if audit_block.get("destination", "file") == "file" and "retentionDays" not in audit_block:
            audit_block["retentionDays"] = 90
            successor_document["audit"] = audit_block
        dump_yaml(successor_runtime, successor_document)
        successor_runtime.chmod(0o444)
        nonce = b64url(secrets.token_bytes(32))
        evidence_id, kid = evidence.signed_use(new, nonce, runtime=successor_runtime)
        after = evidence_snapshot(authority, audit)
        # This small fixture fits in one active segment. The earlier
        # disclosure stays as a byte prefix and every other file is intact.
        if (not after[audit][2].startswith(retained[audit][2])
                or {path: item for path, item in after.items() if path != audit}
                != {path: item for path, item in retained.items() if path != audit}):
            raise RehearsalError("retained Evidence state or audit changed")
        if evidence_history(new, successor_runtime, evidence.activation) != old_history:
            raise RehearsalError("Evidence predecessor authority history changed")
        if nonce == old_nonce or evidence_id == old_id or kid != old_kid:
            raise RehearsalError("Evidence did not produce a fresh assertion with the retained signing key")
        verify_evidence_audit(audit, old_history, evidence_id, kid, continued=True)
        report["evidence"] = {
            "scope": "in-place",
            "continuedCurrent": {"authorityHistoryReadable": True,
                                 "predecessorStateAndAuditRetained": True,
                                 "disclosureAuditVerified": True,
                                 "signedAssertionVerified": True,
                                 "signingKeyUnchanged": True,
                                 "auditFileCounts": evidence_audit_file_counts(audit)},
        }
    finally:
        evidence.stop()


# ---------------------------------------------------------------------------
# Release download and orchestration.


def published_tags() -> list[str]:
    entries = run_json(["gh", "release", "list", "--repo", REPOSITORY, "--limit", "100",
                        "--exclude-drafts", "--exclude-pre-releases", "--json", "tagName"])
    if not isinstance(entries, list) or not all(
        isinstance(entry, dict) and isinstance(entry.get("tagName"), str) for entry in entries
    ):
        raise RehearsalError("invalid published release list")
    return [entry["tagName"] for entry in entries]


def rehearsal_start(args: argparse.Namespace, version: str, released: list[str]) -> str | None:
    """Only the live published predecessor can establish a fresh installation."""
    if NEW_INSTALLATION_BOUNDARY > parse_version(version):
        raise RehearsalError(
            "NEW_INSTALLATION_BOUNDARY is v{}.{}.{}, newer than workspace version {}".format(
                *NEW_INSTALLATION_BOUNDARY, version))
    requested = args.from_tag
    if requested and not args.select_for_ci and (
            args.fetch_only or args.from_bin_dir or parse_tag(requested) >= NEW_INSTALLATION_BOUNDARY):
        check_forward_path(requested, version)
        return requested

    published = published_tags()
    latest = select_from_tag(published, version)
    if args.select_for_ci and requested and requested not in published:
        raise RehearsalError("the requested starting tag is absent from the published release list")
    if (not args.fetch_only and not args.from_bin_dir and requested in (None, latest)
            and parse_tag(latest) < NEW_INSTALLATION_BOUNDARY <= parse_version(version)):
        for recorded in released:
            if NEW_INSTALLATION_BOUNDARY <= parse_version(recorded) <= parse_version(version):
                raise RehearsalError(
                    f"the manifest records v{recorded} as released but it is missing "
                    "from the published release list. Publish it again, or correct its record "
                    "in release/manifests/.")
        return None
    if not requested and not args.from_bin_dir and parse_tag(latest) < FORWARD_PATH_FLOOR:
        raise RehearsalError(
            "no release from v{}.{}.{} onward is published, so there is no predecessor "
            "to rehearse workspace version {} from".format(*FORWARD_PATH_FLOOR, version))
    check_forward_path(requested or latest, version)
    return requested or latest


def download_assets(tag: str, download: Path, patterns: list[str],
                    pause: Callable[[float], None] = time.sleep) -> None:
    """Download release assets, again when GitHub answers with an error.

    The caller authenticates every file, so a repeated download cannot change
    what it accepts.
    """

    for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
        try:
            run(["gh", "release", "download", tag, "--repo", REPOSITORY, "--dir", str(download),
                 "--clobber",
                 *[argument for pattern in patterns for argument in ("--pattern", pattern)]])
            return
        except RehearsalError:
            if attempt == DOWNLOAD_ATTEMPTS:
                raise
            pause(5 * attempt)


def fetch_release(tag: str, platform: str, download: Path, bin_dir: Path,
                  binaries: tuple[str, ...], *, require_provenance: bool = False,
                  also: tuple[str, ...] = ()) -> None:
    """Download, authenticate, and install the previous release's binaries.

    The assets in `also` are authenticated too and stay in `download`.
    """

    view = json.loads(run(["gh", "release", "view", tag, "--repo", REPOSITORY, "--json",
                           "isDraft,isPrerelease,tagName"]).stdout)
    if view != {"isDraft": False, "isPrerelease": False, "tagName": tag}:
        raise RehearsalError(f"{tag} is not a public, non-prerelease release")
    assets = asset_names(tag, platform, binaries)
    bundle = f"registry-stack-{tag}-SHA256SUMS.sigstore.json"
    provenance = f"registry-stack-{tag}-SHA256SUMS.intoto.jsonl"
    private_directory(download)
    patterns = ["SHA256SUMS", bundle]
    if require_provenance:
        patterns.append(provenance)
    patterns.extend([*assets.values(), *also])
    download_assets(tag, download, patterns)
    checksums = download / "SHA256SUMS"
    run(["cosign", "verify-blob", str(checksums), "--bundle", str(download / bundle),
         "--certificate-identity", SIGNER_IDENTITY, "--certificate-oidc-issuer", SIGNER_ISSUER])
    if require_provenance:
        run(["gh", "attestation", "verify", str(checksums), "--bundle", str(download / provenance),
             "--repo", REPOSITORY, "--signer-workflow", f"{REPOSITORY}/.github/workflows/release.yml",
             "--source-ref", "refs/heads/main", "--deny-self-hosted-runners"])
    digests = parse_sha256sums(checksums.read_text(encoding="utf-8"))
    verify_assets_by_name(download, [*assets.values(), *also], digests)
    private_directory(bin_dir)
    for binary, asset in assets.items():
        install_asset(download / asset, binary, bin_dir)


def compact_image(manifest: Path) -> str:
    """Name the registry-compact image of an authenticated release manifest by digest."""

    images = json.loads(manifest.read_text(encoding="utf-8")).get("images", [])
    digests = [str(image.get("digest")) for image in images if image.get("name") == "registry-compact"]
    if len(digests) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", digests[0]):
        raise RehearsalError(f"{manifest.name} names no single registry-compact image by digest")
    return f"ghcr.io/registrystack/registry-compact@{digests[0]}"


def rehearse_casework_v053_migration(work: Path, platform: str, keys: Keys,
                                   postgres: Postgres, candidate: Side) -> dict[str, Any]:
    """Prove migration 203 separately from the supported predecessor path."""
    tag = "v0.53.0"
    work = private_directory(work)
    binaries = product_binaries(["casework"])
    bin_dir = work / "bin"
    fetch_release(tag, platform, work / "download", bin_dir, binaries, require_provenance=True)
    old = Side("migration fixture", bin_dir, postgres.ca_file)
    versions = check_binaries(old, tag[1:], binaries)
    fixture: dict[str, Any] = {}
    rehearse_casework(work / "rehearsal", keys, postgres, old, candidate, fixture, require_203=True)
    return {"from": tag, "fromVersions": versions,
            "fromProvenance": "cosign, checksum provenance, and SHA256SUMS verified",
            **fixture["casework"]}


def check_binaries(side: Side, expected_version: str | None,
                   binaries: tuple[str, ...]) -> dict[str, str]:
    versions = {}
    for binary in binaries:
        if not (side.bin_dir / binary).is_file():
            raise RehearsalError(f"{side.label} binaries lack {binary} in {side.bin_dir}")
        output = side.run(binary, "--version").stdout.strip()
        # Only the binary name and build version belong in the report.
        name, _, version = output.partition(" ")
        if name != binary or not re.fullmatch(
                r"[0-9]+\.[0-9]+\.[0-9]+(?:-dev|-nightly\.[0-9]{8}\.[0-9a-f]{40})?", version):
            raise RehearsalError(f"{side.label} {binary} returned invalid version output")
        if expected_version is not None and version != expected_version:
            raise RehearsalError(f"{side.label} {binary} reports {version}, expected version {expected_version}")
        versions[binary] = output
    return versions


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--to-bin-dir", type=Path,
                        help="directory holding the selected product binaries "
                             "built from this source")
    parser.add_argument("--fetch-only", action="store_true",
                        help="download and authenticate the previous release's binaries "
                             "into WORK_DIR/from-bin, check their versions, and stop")
    parser.add_argument("--compact-set", action="store_true",
                        help="with --fetch-only: fetch the programs of the compact "
                             "host instead, and report its image by digest")
    parser.add_argument("--casework-v053-migration", action="store_true",
                        help="also prove migration 203 with a verified v0.53.0 Casework fixture")
    parser.add_argument("--from-tag",
                        help="published release to upgrade from; defaults to the newest "
                             "release at or below the workspace version")
    parser.add_argument("--select-for-ci", type=Path, metavar="OUTPUT",
                        help="write the selected release tag or new-installation to the workflow output file and stop")
    parser.add_argument("--platform", choices=PLATFORMS,
                        help="release asset platform matching this host")
    parser.add_argument("--work-dir", type=Path,
                        help="new directory for the rehearsal's state and logs")
    parser.add_argument("--container-name", default="registry-upgrade-rehearsal-postgres",
                        help="name of the disposable PostgreSQL container")
    parser.add_argument("--product", action="append", choices=PRODUCTS,
                        help="rehearse only the named products; repeatable")
    parser.add_argument("--from-bin-dir", type=Path,
                        help="use these previous-release binaries instead of downloading "
                             "them; their provenance is NOT verified")
    parser.add_argument("--report", type=Path, help="write the JSON report here")
    args = parser.parse_args(argv)
    if args.select_for_ci:
        if args.fetch_only or args.from_bin_dir or args.to_bin_dir or args.report or args.compact_set:
            parser.error("--select-for-ci only selects a published predecessor")
        return args
    if not args.platform or not args.work_dir:
        parser.error("--platform and --work-dir are required for a rehearsal or download")
    if args.fetch_only and args.from_bin_dir is not None:
        parser.error("--fetch-only downloads the release, so it refuses --from-bin-dir")
    if args.compact_set and (not args.fetch_only or args.product):
        parser.error("--compact-set requires --fetch-only and takes no --product")
    if args.fetch_only and args.casework_v053_migration:
        parser.error("--casework-v053-migration requires a Casework rehearsal")
    if not args.fetch_only and args.to_bin_dir is None:
        parser.error("--to-bin-dir is required unless --fetch-only is given")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    report: dict[str, Any] = {"platform": args.platform}
    legs: dict[str, str] = {}
    if not args.fetch_only:
        report["legs"] = legs
    status = 0
    skipped = False
    try:
        version = workspace_version(ROOT)
        released = released_versions(ROOT)
        check_floor_is_current(released, version)
        from_tag = rehearsal_start(args, version, released)
        skipped = from_tag is None
        if args.select_for_ci:
            with args.select_for_ci.open("a", encoding="utf-8") as output:
                print(f"from_tag={from_tag or 'new-installation'}", file=output)
        if skipped:
            print(f"nothing to rehearse: v{version} is for new installations only")
        if args.select_for_ci or skipped:
            return 0
        products, omitted = select_products(args.product, args.platform, args.from_bin_dir is None)
        if not products:
            raise RehearsalError("no predecessor leg is selected: " + "; ".join(
                f"{product}: {reason}" for product, reason in omitted.items()))
        if args.casework_v053_migration and "casework" not in products:
            raise RehearsalError("--casework-v053-migration requires the Casework leg")
        if args.work_dir.exists():
            raise RehearsalError(f"{args.work_dir} already exists")
        work = private_directory(args.work_dir.resolve())
        tls = work / "tls"
        report.update({"from": from_tag, "toWorkspaceVersion": version, "omitted": omitted})
        if not args.fetch_only:
            legs.update(dict.fromkeys(products, "not run"))
            if "breg" in products:
                legs[BREG_ANSWERS_LEG] = "not run"
            if args.casework_v053_migration:
                legs["casework-v053-migration"] = "not run"
        for product, reason in omitted.items():
            print(f"omitting {product}: {reason}", flush=True)
        previous = parse_tag(from_tag)
        binaries = compact_binaries(previous) if args.compact_set else product_binaries(products, previous)
        if args.from_bin_dir is None:
            from_bin, download = work / "from-bin", work / "download"
            if args.compact_set:
                manifest = f"registry-stack-{from_tag}-release-manifest.json"
                fetch_release(from_tag, args.platform, download, from_bin, binaries, also=(manifest,))
                report["compactImage"] = compact_image(download / manifest)
            else:
                fetch_release(from_tag, args.platform, download, from_bin, binaries)
            report["fromProvenance"] = "cosign and SHA256SUMS verified"
        else:
            from_bin = args.from_bin_dir.resolve()
            report["fromProvenance"] = "UNVERIFIED local override"
            print(f"warning: {from_bin} is not authenticated as {from_tag}", file=sys.stderr)
        old = Side("from", from_bin, tls / "ca.pem", previous)
        # A build of this source reports a development version, not the tag.
        report["fromVersions"] = check_binaries(
            old, from_tag[1:], binaries)
        if args.fetch_only:
            report["fromBinDir"] = str(from_bin)
            if args.report:
                args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0
        current = parse_version(version)
        new = Side("to", args.to_bin_dir.resolve(), tls / "ca.pem", current)
        report["toVersions"] = check_binaries(new, None, product_binaries(products, current))
        if any(output.split()[1].split("-")[0] != version for output in report["toVersions"].values()):
            raise RehearsalError("candidate binaries must all match the workspace version")
        keys = Keys(work / "keys")
        postgres = None
        try:
            if any(product in products
                   for product in ("notifications", "breg", "casework", "booking")):
                postgres = Postgres(args.container_name, tls)
            else:
                Postgres._make_certificates(tls)
            # A leg is marked failed while it runs, so a report written after a
            # failure names it and the legs that never ran.
            for product in products:
                legs[product] = "failed"
                print(f"rehearsing {product}: {from_tag} -> workspace {version}", flush=True)
                leg_work = work / product
                if product == "notifications":
                    rehearse_messaging(leg_work, keys, postgres, old, new, report)
                    print("notifications: retained queue, settlement and callback verified", flush=True)
                elif product == "breg":
                    rehearse_breg(leg_work, keys, postgres, old, new, report)
                    print("breg: successor active and predecessor Record retained", flush=True)
                elif product == "casework":
                    rehearse_casework(leg_work, keys, postgres, old, new, report)
                    print("casework: active package and predecessor Review request retained", flush=True)
                elif product == "booking":
                    rehearse_scheduling(leg_work, keys, postgres, old, new, report)
                    print("booking: successor active and previous appointment and hold retained",
                          flush=True)
                else:
                    rehearse_evidence(leg_work, keys, tls, old, new, report)
                    print("evidence: predecessor state retained and signed use verified",
                          flush=True)
                legs[product] = "passed"
                if product == "breg":
                    rehearse_breg_answers_leg(leg_work / "answers", keys, postgres, old, new, report)
            if args.casework_v053_migration:
                legs["casework-v053-migration"] = "failed"
                report["caseworkV053Migration"] = rehearse_casework_v053_migration(
                    work / "casework-v053-migration", args.platform, keys, postgres, new)
                legs["casework-v053-migration"] = "passed"
                print("casework: migration 203 and retained Review request verified", flush=True)
        finally:
            if postgres is not None:
                postgres.remove()
    except (RehearsalError, subprocess.SubprocessError, OSError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        status = 1
    finally:
        if args.report and not args.fetch_only and not skipped:
            try:
                args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
            except OSError as exc:
                print(f"error: cannot write upgrade report: {exc}", file=sys.stderr)
                status = 1
    if status == 0:
        print(json.dumps(report, indent=2, sort_keys=True))
    return status


def end_on_sigterm(_signal: int, _frame: Any) -> None:
    """Leave through every `finally`, which ends the servers and removes the database container."""
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    sys.exit(128 + signal.SIGTERM)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, end_on_sigterm)
    sys.exit(main(sys.argv[1:]))
