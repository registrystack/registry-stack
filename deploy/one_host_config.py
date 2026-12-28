#!/usr/bin/env python3
"""Generate the chart's Session runtime file and gateway from the service runtime file.

The service's checked Session runtime file supplies the routes. The chart's copy
can take the public and issuer origins and the chart listener addresses.
The matching registry-session CLI checks the file, generates the standalone
Envoy gateway and verifies it, exactly as the Compose recipe does. --check regenerates and compares byte for byte.

With --breg-runtime and --identity-deployment, the BReg runtime file and the
identity deployment beside it take the same origins, in the members that hold
them: BReg's listener.publicOrigin and the one issuer of every entry under
authentication.oidc.issuers, and each session app's origin and redirect URIs.
Each such member must name session.yaml's origin first, so a file from another
deployment is refused rather than half rewritten, and each takes its new value
from its own original value. Those members must be plain block YAML: a line
there that is not a key with a one-line scalar or flow list of scalars, or a
plain list item, is refused by its line number. When an origin changes, a configuration line outside those members that still names
the old one is refused. The BReg copy also binds the chart's fixed paths and
states the listener placement the chart needs.
"""

import argparse
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

OUTPUTS = ("session.yaml", "envoy.json")
BREG_OUTPUT = "breg-runtime.yaml"
IDENTITY_OUTPUT = "identity-deployment.yaml"
# A DNS name or dotted IPv4 address of labels up to 63 characters, and an optional port.
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
ORIGIN = re.compile(rf"https://(?P<host>{LABEL}(?:\.{LABEL})*)(?::(?P<port>[0-9]{{1,5}}))?")
TOP_LEVEL = re.compile(r"[A-Za-z]")
KEY = re.compile(r"([A-Za-z][A-Za-z0-9_-]*):(?:[ \t]+(.*))?$")
# A one-line flow list or quoted scalar with a comment after it.
COMMENTED = re.compile(r"""(\[[^\[\]{}]*\]|"[^"\\]*"|'[^']*')[ \t]+#.*""")
# The listener placement and container paths the chart's BReg input contract fixes.
BREG_CHART_PATHS = {
    ("listener", "bind"): "0.0.0.0:8080",
    ("listener", "tlsTermination"): "operator-controlled-upstream",
    ("listener", "networkExposure"): "container-private",
    ("secretProviders", "file", "root"): "/etc/breg-secrets",
    ("package", "root"): "/var/lib/breg/package",
    ("audit", "path"): "/var/log/breg/audit.jsonl",
}


class ConfigError(Exception):
    """The source or an argument was refused."""


def valid_authority(host, port):
    """A host name of at most 253 characters, and a port from 1 to 65535.

    A URL parser reads a host whose last label is decimal, or 0x and hex
    digits, as an IPv4 address, so such a host must be a canonical dotted IPv4
    address.
    """
    if len(host) > 253 or (port is not None and not 1 <= int(port) <= 65535):
        return False
    last = host.rsplit(".", 1)[-1]
    if last.isdigit() or re.fullmatch(r"0x[0-9a-f]*", last):
        try:
            return str(ipaddress.IPv4Address(host)) == host
        except ValueError:
            return False
    return True


def bare_origin(value, flag):
    origin = ORIGIN.fullmatch(value)
    if not origin or not valid_authority(origin["host"], origin["port"]):
        raise ConfigError(f"{flag} must be a lower-case https origin with a valid host, an optional port from 1 "
                          "to 65535 and no path, for example https://apply.example.org.")
    # Session refuses these ports later, but names its own file instead of this input.
    if origin["port"] and origin["port"].startswith("0"):
        raise ConfigError(f"{flag} is {value}. Write its port without a leading zero.")
    if origin["port"] == "443":
        raise ConfigError(f"{flag} is {value}. Remove :443, because https uses it by default.")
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


def plain(raw):
    """Whether raw is empty, a one-line scalar or a one-line flow list of scalars.

    An unquoted value holding a mapping separator before any inline comment
    would be read as a mapping.
    """
    commented = COMMENTED.fullmatch(raw)
    if commented:
        raw = commented[1]
    if raw[:1] in ("&", "*", "!", "|", ">", "{", "%", "@", "`"):
        return False
    if raw.startswith("["):
        inner = raw[1:-1]
        return raw.endswith("]") and not any(c in inner for c in "[]{}") and \
            all(plain(item.strip()) for item in inner.split(","))
    if raw[:1] in ("'", '"'):
        return len(raw) >= 2 and raw[-1] == raw[0] and raw[0] not in raw[1:-1] and "\\" not in raw
    return not re.search(r":([ \t]|$)", re.split(r"[ \t]#", raw, maxsplit=1)[0])


def walk(lines):
    """Yield (index, path, raw value, bare item) for each block member and scalar list item.

    A list item's path is its list's, and only such an item is a bare item: a
    key after a dash starts a mapping item and is a member. Comments and blank
    lines are skipped, and a comment in place of a value leaves it empty, so
    nothing in a comment counts as configuration. A value ends before any spaces
    and tabs that close its line. A line that is not plain block YAML yields None
    as its value, under the path it falls in.
    """
    stack = []
    scalar = None
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line[indent:]
        if scalar and indent > scalar[0]:
            # A scalar continued on the next line.
            yield index, scalar[1], None, False
            continue
        scalar = None
        if body.startswith(("- ", "-\t")):
            while stack and stack[-1][0] > indent:
                stack.pop()
            # The item starts after all the spaces and tabs that follow its dash.
            dash = indent
            item = body[1:].lstrip(" \t")
            indent += len(body) - len(item)
            body = item.rstrip(" \t")
            # A comment after the dash leaves the item empty.
            if body.startswith("#"):
                body = ""
            key = KEY.match(body)
            if not key:
                path = tuple(name for _, name in stack)
                yield index, path, body if plain(body) and not body.startswith("-") else None, True
                scalar = (dash, path)
                continue
        else:
            key = KEY.match(body)
            if not key:
                while stack and stack[-1][0] >= indent:
                    stack.pop()
                yield index, tuple(name for _, name in stack), None, False
                continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        path = tuple(name for _, name in stack) + (key[1],)
        raw = (key[2] or "").rstrip(" \t")
        if raw.startswith("#"):
            raw = ""
        yield index, path, raw if plain(raw) else None, False
        if raw:
            scalar = (indent, path)
        else:
            stack.append((indent, key[1]))


def replace_value(line, raw, value):
    """Put value where a line holds raw, keeping what surrounds it."""
    if raw:
        end = len(line.rstrip(" \t"))
        return line[:end - len(raw)] + value + line[end:]
    # An empty member keeps the space after its colon.
    return line.split(":", 1)[0] + ": " + value


def matches(path, pattern):
    return len(path) == len(pattern) and all(want in ("*", got) for got, want in zip(path, pattern, strict=True))


def unquote(text):
    if len(text) >= 2 and text[0] in "\"'" and text[-1] == text[0]:
        return text[1:-1], text[0]
    return text, ""


def rewrite_value(raw, rewrite):
    """Apply rewrite to a scalar or to each item of a flow list, keeping quotes."""
    if raw.startswith("[") and raw.endswith("]"):
        items = [item.strip() for item in raw[1:-1].split(",") if item.strip()]
        return "[" + ", ".join(rewrite_value(item, rewrite) for item in items) + "]"
    value, quote = unquote(raw)
    return quote + rewrite(value) + quote


def rewrite_members(text, rules, name):
    """Check and rewrite the members that hold an origin, each from its original value.

    rules: (path pattern, old origin, new origin or None, whether a path may
    follow, whether the member is a list rather than one value).
    """
    lines = text.split("\n")
    events = list(walk(lines))
    roots = [pattern[:pattern.index("*")] if "*" in pattern else pattern for pattern, *_ in rules]
    for index, path, raw, _ in events:
        if raw is None and any(path[:len(root)] == root or root[:len(path)] == path for root in roots):
            raise ConfigError(f"{name}: line {index + 1}, under {'.'.join(path) or 'the top level'}, is not plain "
                              "block YAML, so this tool cannot check the origins there.")
    owned = set()
    for pattern, old, new, prefix, is_list in rules:
        shape = "a flat list of at least one URI." if is_list else "one value, not a list."
        for position, (index, path, raw, item) in enumerate(events):
            if raw != "" or not matches(path, pattern):
                continue
            if item:
                raise ConfigError(f"{name}: line {index + 1}, " + (
                    f"write a URI after the dash of this {'.'.join(path)} item." if is_list
                    else f"write {'.'.join(path)} as {shape}"))
            following = events[position + 1] if position + 1 < len(events) else None
            # What a member holds on later lines comes next: its items, or what the checks below refuse.
            if following is None or following[1][:len(path)] != path or (following[1] == path and not following[3]):
                raise ConfigError(f"{name}: line {index + 1}, {'.'.join(path)} has no value. Write it as {shape}")
        for index, path, _, _ in events:
            # A member holds its value or its items, never a mapping or list below them.
            if len(path) > len(pattern) and matches(path[:len(pattern)], pattern):
                raise ConfigError(f"{name}: line {index + 1}, write {'.'.join(path[:len(pattern)])} as {shape}")
        if "*" in pattern:
            # Every entry the wildcard stands for holds the member once.
            for line, entry, raw, _ in events:
                if matches(entry, pattern[:-1]) and (raw or sum(
                        1 for _, path, value, _ in events if path == entry + pattern[-1:] and value) != 1):
                    raise ConfigError(f"{name}: line {line + 1}, {'.'.join(entry)} must be a block mapping holding one "
                                      f"{pattern[-1]}, naming {old}, the origin session.yaml names.")
        seen = False
        for index, path, raw, item in events:
            # A block list's own line holds no value: its items follow.
            if not raw or not matches(path, pattern):
                continue
            seen = True
            if re.search(r"[ \t]#", raw):
                raise ConfigError(f"{name}: line {index + 1}, write {'.'.join(path)} without an inline comment.")
            flow = raw.startswith("[")
            if (flow or item) if not is_list else \
                    not (flow or item) or (flow and (item or not any(e.strip() for e in raw[1:-1].split(",")))):
                raise ConfigError(f"{name}: line {index + 1}, write {'.'.join(path)} as {shape}")
            # YAML allows one comma after the last entry.
            if flow and any(not e.strip() for e in re.sub(r",[ \t]*$", "", raw[1:-1]).split(",")):
                raise ConfigError(f"{name}: line {index + 1}, remove the empty entry from {'.'.join(path)}.")

            def rewrite(value, index=index, path=path, old=old, new=new, prefix=prefix):
                if value != old and not (prefix and value.startswith(old + "/")):
                    raise ConfigError(f"{name}: line {index + 1}, {'.'.join(path)} is {value}, not {old}, the origin "
                                      "session.yaml names, so it belongs to another deployment.")
                return value if new is None else new + value[len(old):]

            written = rewrite_value(raw, rewrite)
            lines[index] = replace_value(lines[index], raw, written)
            owned.add(index)
        if not seen:
            raise ConfigError(f"{name} has no {'.'.join(pattern)} naming {old}, the origin session.yaml names.")
    original = text.split("\n")
    for _, old, new, *_ in rules:
        if new is None or new == old:
            continue
        stray = re.compile(re.escape(old) + r"(?=[/\]}\s,'\"]|$)")
        for index, line in enumerate(original):
            if index not in owned and not line.strip().startswith("#") and stray.search(line):
                raise ConfigError(f"{name}: line {index + 1} ({line.strip()}) names {old}, the origin session.yaml "
                                  "names, outside the members this tool rewrites. Change or remove it first.")
    return "\n".join(lines)


def require_each_item(text, parent, members, name):
    """Each item of the block list at parent holds a value for every member."""
    lines = text.split("\n")
    items = []
    for index, path, raw, bare in walk(lines):
        if path[:len(parent)] != parent or len(path) > len(parent) + 1:
            continue
        if bare and path == parent:
            items.append((index, set()))
        elif len(path) == len(parent) + 1:
            if not bare and lines[index].lstrip(" ").startswith("-"):
                items.append((index, set()))
            if items and raw:
                items[-1][1].add(path[-1])
    for index, held in items:
        missing = [member for member in members if member not in held]
        if missing:
            raise ConfigError(f"{name}: line {index + 1}, the {'.'.join(parent)} entry there must hold "
                              f"{', '.join('.'.join(parent + (member,)) for member in missing)}.")


def set_members(text, values, name):
    """Set each nested block-mapping member in values, found by its key path, once."""
    lines = text.split("\n")
    found = set()
    for index, path, raw, _ in list(walk(lines)):
        held = [key for key in values if len(path) > len(key) and path[:len(key)] == key]
        if held:
            raise ConfigError(f"{name}: line {index + 1} sits under {'.'.join(held[0])}, which must be one value.")
        if path in values:
            if path in found or raw is None:
                raise ConfigError(f"{name} must set {'.'.join(path)} once, as a one-line block member.")
            found.add(path)
            lines[index] = replace_value(lines[index], raw, values[path])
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
        text = rewrite_members(text, [
            (("listener", "publicOrigin"), public, args.public_origin, True, False),
            (("authentication", "oidc", "issuers", "*", "issuer"), issuer, args.issuer_origin, True, False),
        ], name)
        files[BREG_OUTPUT] = set_members(text, BREG_CHART_PATHS, name)
    if args.identity_deployment:
        name = f"The identity deployment {args.identity_deployment}"
        text = Path(args.identity_deployment).read_text(encoding="utf-8")
        files[IDENTITY_OUTPUT] = rewrite_members(text, [
            (("sessionApps", "origin"), public, args.public_origin, False, False),
            (("sessionApps", "redirectUris"), public, args.public_origin, True, True),
            (("sessionApps", "postLogoutRedirectUris"), public, args.public_origin, True, True),
        ], name)
        # After the line checks, so a member written another way is refused at its own line.
        require_each_item(text, ("sessionApps",), ("origin", "redirectUris", "postLogoutRedirectUris"), name)
    return files


def outputs(args):
    return OUTPUTS + ((BREG_OUTPUT,) if args.breg_runtime else ()) + \
        ((IDENTITY_OUTPUT,) if args.identity_deployment else ())


def run_session(session_bin, runtime, *arguments):
    command = [session_bin, "--runtime-config", str(runtime), *arguments]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        sys.stderr.write(result.stdout + result.stderr)
        raise ConfigError(f"registry-session {' '.join(arguments[:2])} refused the generated configuration.")
    return result.stdout


def check_session(args, runtime):
    check = ["check", "--posture", "production"]
    chart_door = args.chart_functions_door or args.chart_review_door
    check += ["--format", "json"] if chart_door else ["--deny-warnings"]
    if args.identity_receipt:
        check += ["--identity-receipt", args.identity_receipt]
    report = run_session(args.session_bin, runtime, *check)
    if chart_door:
        # The chart requires a NetworkPolicy for its private door ports.
        diagnostics = json.loads(report)["diagnostics"]
        wildcard = "platform.session-runtime.internal-door-unspecified"
        allowed = set()
        if args.chart_functions_door:
            allowed.add(("/gateway/internalDoors/functions", wildcard))
        if args.chart_review_door:
            allowed.update({
                ("/gateway/internalDoors/review", wildcard),
                ("/gateway/internalDoors/review", "platform.session-runtime.review-door-unspecified"),
            })
        if any(diagnostic["severity"] != "warning" or (diagnostic["path"], diagnostic["code"]) not in allowed
               for diagnostic in diagnostics):
            sys.stderr.write(report)
            raise ConfigError("registry-session reported an unexpected diagnostic for the chart.")


def generate(args, stage):
    """Write and check both files in stage, a new private directory."""
    # Refuse a bad origin before reading any input, so its message is the one shown.
    for value, flag in ((args.public_origin, "--public-origin"), (args.issuer_origin, "--issuer-origin")):
        if value is not None:
            bare_origin(value, flag)
    source = Path(args.source).read_text(encoding="utf-8")
    for name, text in companion_files(args, source).items():
        (stage / name).write_text(text, encoding="utf-8")
    runtime = stage / "session.yaml"
    runtime_text = override_origins(source, args.public_origin, args.issuer_origin)
    addresses = {}
    if args.chart_pages:
        function_paths = {("functions",), ("gateway", "functionHost"), ("gateway", "internalDoors", "functions")}
        plain_blocks = {(), ("gateway",), ("gateway", "internalDoors")}
        for index, path, raw, _ in walk(runtime_text.splitlines()):
            if raw is None and path in plain_blocks:
                raise ConfigError(f"--chart-pages needs plain gateway and top-level keys at line {index + 1}.")
            if path in function_paths:
                raise ConfigError("--chart-pages needs a page-only Session source without function settings.")
    if args.chart_pages or args.chart_functions_door or args.chart_review_door:
        addresses[("listener", "networkExposure")] = "container-private"
    if args.chart_functions_door:
        addresses.update({
            ("gateway", "functionHost", "address"): "127.0.0.1:8300",
            ("gateway", "internalDoors", "functions"): "0.0.0.0:8130",
        })
    if args.chart_review_door:
        addresses[("gateway", "internalDoors", "review")] = "0.0.0.0:8131"
    if addresses:
        runtime_text = set_members(runtime_text, addresses, "Session chart listener and doors")
    runtime.write_text(runtime_text, encoding="utf-8")
    check_session(args, runtime)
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
    parser.add_argument("--source", required=True, help="the service's Session runtime file")
    parser.add_argument("--public-origin", help="the chart's public origin, when it differs from the source")
    parser.add_argument("--issuer-origin", help="the issuer origin, when it differs from the source")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--chart-pages", action="store_true",
                      help="set container-private listener exposure for a page-only Session source")
    mode.add_argument("--chart-functions-door", action="store_true",
                      help="replace the Compose functions sockets with the chart gateway and relay ports")
    parser.add_argument("--chart-review-door", action="store_true",
                        help="replace the Compose review socket with the chart gateway port")
    parser.add_argument("--listen", required=True, help="gateway loopback listener, 127.0.0.1:<session.gateway.listenPort>")
    parser.add_argument("--upstream", action="append", default=[], help="CLUSTER=127.0.0.1:<listenPort>, one per session.upstreams entry")
    parser.add_argument("--tls-certificate", help="certificate path inside the gateway container, under /run/tls")
    parser.add_argument("--tls-key", help="key path inside the gateway container, under /run/tls")
    parser.add_argument("--identity-receipt", help="identity generator receipt to check the runtime file against")
    parser.add_argument("--breg-runtime", help="the service's BReg runtime file, to write the chart's breg-runtime.yaml")
    parser.add_argument("--identity-deployment", help="the service's identity deployment, to write the chart's copy")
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
