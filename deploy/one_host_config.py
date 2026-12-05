#!/usr/bin/env python3
"""Generate the chart's Session runtime file and gateway from the Compose source.

The Compose reference host's session.yaml is the one source. The chart's copy
differs from it only in the public origin and the issuer origin, and only when
the operator passes them. The matching registry-session CLI checks the file,
generates the standalone Envoy gateway and verifies it, exactly as the Compose
recipe does. --check regenerates and compares byte for byte.

With --breg-runtime and --identity-deployment, the BReg runtime file and the
identity deployment beside it take the same origins: every place either names
session.yaml's public origin or issuer origin. The BReg copy also binds the
chart's fixed paths. Each must name session.yaml's origins first, so a file
from another deployment is refused rather than half rewritten.
"""

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

OUTPUTS = ("session.yaml", "envoy.json")
BREG_OUTPUT = "breg-runtime.yaml"
IDENTITY_OUTPUT = "identity-deployment.yaml"
ORIGIN = re.compile(r"https://[a-z0-9.-]+(:[0-9]{1,5})?")
TOP_LEVEL = re.compile(r"[A-Za-z]")
MEMBER = re.compile(r"( *)([A-Za-z][A-Za-z0-9]*):(?: (.*))?$")
# The container paths the chart's BReg input contract fixes.
BREG_CHART_PATHS = {
    ("listener", "bind"): "0.0.0.0:8080",
    ("secretProviders", "file", "root"): "/etc/breg-secrets",
    ("package", "root"): "/var/lib/breg/package",
    ("audit", "path"): "/var/log/breg/audit.jsonl",
}


class ConfigError(Exception):
    """The source or an argument was refused."""


def bare_origin(value, flag):
    if not ORIGIN.fullmatch(value):
        raise ConfigError(f"{flag} must be a lower-case https origin with no path, for example https://apply.example.org.")
    return value


def override_origins(source, public_origin, issuer_origin):
    """Replace the public origin line and the issuer block's origin, nothing else."""
    lines = source.split("\n")
    if public_origin is not None:
        bare_origin(public_origin, "--public-origin")
        matches = [i for i, line in enumerate(lines) if line.startswith("publicOrigin: ")]
        if len(matches) != 1:
            raise ConfigError("The source must hold exactly one top-level publicOrigin line.")
        lines[matches[0]] = "publicOrigin: " + public_origin
    if issuer_origin is not None:
        bare_origin(issuer_origin, "--issuer-origin")
        starts = [i for i, line in enumerate(lines) if line == "issuer:"]
        if len(starts) != 1:
            raise ConfigError("The source must hold exactly one top-level issuer block.")
        end = starts[0] + 1
        while end < len(lines) and not TOP_LEVEL.match(lines[end][:1]):
            end += 1
        block = lines[starts[0] + 1:end]
        ids = [line for line in block if line.startswith("  id: ")]
        if len(ids) != 1:
            raise ConfigError("The issuer block must name exactly one id.")
        current = urlsplit(ids[0].removeprefix("  id: ").strip())
        if current.scheme != "https" or not current.netloc:
            raise ConfigError("The source issuer id must be an https URL.")
        old = f"https://{current.netloc}"
        lines[starts[0] + 1:end] = [line.replace(" " + old, " " + issuer_origin, 1) for line in block]
    return "\n".join(lines)


def source_origins(source):
    """session.yaml's public origin and issuer origin, as written."""
    public = [line.removeprefix("publicOrigin: ").strip() for line in source.split("\n")
              if line.startswith("publicOrigin: ")]
    issuer = [line.removeprefix("  id: ").strip() for line in source.split("\n") if line.startswith("  id: https://")]
    if len(public) != 1 or len(issuer) != 1:
        raise ConfigError("session.yaml must name one public origin and one issuer id.")
    issuer_url = urlsplit(issuer[0])
    return public[0], f"https://{issuer_url.netloc}"


def replace_origin(text, old, new, name):
    """Replace old wherever it stands as a whole origin; refuse a file that never names it."""
    pattern = re.compile(re.escape(old) + r"(?=[/\]\s,'\"]|$)", re.MULTILINE)
    if not pattern.search(text):
        raise ConfigError(f"{name} does not name {old}, the origin session.yaml names, so it belongs to another deployment.")
    return text if new is None else pattern.sub(new, text)


def set_members(text, values, name):
    """Set each nested block-mapping member in values, found by its key path, once."""
    lines = text.split("\n")
    stack = []
    found = set()
    for index, line in enumerate(lines):
        match = MEMBER.match(line)
        if not match:
            continue
        indent, key, value = len(match[1]), match[2], match[3]
        while stack and stack[-1][0] >= indent:
            stack.pop()
        path = tuple(entry[1] for entry in stack) + (key,)
        if path in values:
            if path in found:
                raise ConfigError(f"{name} sets {'.'.join(path)} twice.")
            found.add(path)
            lines[index] = f"{match[1]}{key}: {values[path]}"
        elif not value:
            stack.append((indent, key))
    missing = [".".join(path) for path in values if path not in found]
    if missing:
        raise ConfigError(f"{name} must set {', '.join(missing)} as nested block members.")
    return "\n".join(lines)


def companion_files(args, source):
    """The BReg runtime file and identity deployment, with the chart's origins."""
    public, issuer = source_origins(source)
    files = {}
    if args.breg_runtime:
        name = f"The BReg runtime file {args.breg_runtime}"
        text = Path(args.breg_runtime).read_text(encoding="utf-8")
        text = replace_origin(text, public, args.public_origin, name)
        text = replace_origin(text, issuer, args.issuer_origin, name)
        files[BREG_OUTPUT] = set_members(text, BREG_CHART_PATHS, name)
    if args.identity_deployment:
        name = f"The identity deployment {args.identity_deployment}"
        text = Path(args.identity_deployment).read_text(encoding="utf-8")
        files[IDENTITY_OUTPUT] = replace_origin(text, public, args.public_origin, name)
    return files


def outputs(args):
    return OUTPUTS + ((BREG_OUTPUT,) if args.breg_runtime else ()) + \
        ((IDENTITY_OUTPUT,) if args.identity_deployment else ())


def run_session(session_bin, runtime, *arguments):
    command = [session_bin, "--runtime-config", str(runtime), *arguments]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stdout + result.stderr)
        raise ConfigError(f"registry-session {' '.join(arguments[:2])} refused the generated configuration.")


def generate(args, stage):
    """Write and check both files in stage, a new private directory."""
    source = Path(args.source).read_text(encoding="utf-8")
    for name, text in companion_files(args, source).items():
        (stage / name).write_text(text, encoding="utf-8")
    runtime = stage / "session.yaml"
    runtime.write_text(override_origins(source, args.public_origin, args.issuer_origin), encoding="utf-8")
    check = ["check", "--posture", "production", "--deny-warnings"]
    if args.identity_receipt:
        check += ["--identity-receipt", args.identity_receipt]
    run_session(args.session_bin, runtime, *check)
    gateway = stage / "envoy.json"
    standalone = ["gateway", "envoy", "--posture", "production", "--standalone-out", str(gateway),
                  "--listen", args.listen]
    for upstream in args.upstream:
        standalone += ["--upstream", upstream]
    if args.tls_certificate:
        standalone += ["--tls-certificate", args.tls_certificate, "--tls-key", args.tls_key]
    run_session(args.session_bin, runtime, *standalone)
    run_session(args.session_bin, runtime, "gateway", "envoy", "--posture", "production",
                "--verify-assembled", str(gateway))
    for name in outputs(args):
        (stage / name).chmod(0o644)


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--session-bin", required=True, help="registry-session from the release the chart runs")
    parser.add_argument("--source", required=True, help="the Compose reference host's session.yaml")
    parser.add_argument("--public-origin", help="the chart's public origin, when it differs from the source")
    parser.add_argument("--issuer-origin", help="the issuer origin, when it differs from the source")
    parser.add_argument("--listen", required=True, help="gateway loopback listener, 127.0.0.1:<session.gateway.listenPort>")
    parser.add_argument("--upstream", action="append", default=[], help="CLUSTER=127.0.0.1:<listenPort>, one per session.upstreams entry")
    parser.add_argument("--tls-certificate", help="certificate path inside the gateway container, under /run/tls")
    parser.add_argument("--tls-key", help="key path inside the gateway container, under /run/tls")
    parser.add_argument("--identity-receipt", help="identity generator receipt to check the runtime file against")
    parser.add_argument("--breg-runtime", help="the Compose BReg runtime file, to write the chart's breg-runtime.yaml")
    parser.add_argument("--identity-deployment", help="the Compose identity deployment, to write the chart's copy")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--output", help="new directory for session.yaml and envoy.json")
    target.add_argument("--check", help="directory to compare with a fresh generation")
    args = parser.parse_args(argv)
    if bool(args.tls_certificate) != bool(args.tls_key):
        parser.error("pass --tls-certificate and --tls-key together")
    return args


def remove_stage(stage):
    """Remove a staging directory this run created, holding only generated files."""
    if not stage.exists():
        return
    for path in stage.iterdir():
        path.unlink()
    stage.rmdir()


def compare(stage, destination, names):
    present = sorted(path.name for path in destination.iterdir())
    stale = [name for name in names
             if not (destination / name).is_file()
             or (destination / name).read_bytes() != (stage / name).read_bytes()]
    for name in stale:
        print(f"{destination / name} is missing or stale.", file=sys.stderr)
    for name in present:
        if name not in names:
            print(f"{destination / name} is not a generated file.", file=sys.stderr)
    if stale or set(present) - set(names):
        return 1
    print(f"{destination} is current.")
    return 0


def main(argv=None):
    args = parse(argv)
    destination = Path(args.output or args.check)
    if args.output and (destination.exists() or destination.is_symlink()):
        print(f"{destination} exists. Choose a new output directory.", file=sys.stderr)
        return 2
    # Stage beside the output so the finished directory is renamed into place.
    stage = Path(tempfile.mkdtemp(dir=destination.parent if args.output else None, prefix=".one-host-"))
    try:
        generate(args, stage)
        if args.check:
            return compare(stage, destination, outputs(args))
        stage.chmod(0o755)
        stage.rename(destination)
        print(f"Wrote {', '.join(outputs(args))} to {destination}.")
        return 0
    except (ConfigError, OSError) as error:
        print(error, file=sys.stderr)
        return 1
    finally:
        remove_stage(stage)

if __name__ == "__main__":
    sys.exit(main())
