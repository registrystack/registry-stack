"""Offline, one-shot gate for an already schema-validated synthetic export."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROFILE = ROOT / "profile-v1"
TIMEOUT_SECONDS = 5
MAX_BYTES = 65536
PINS = {
    PROFILE
    / "context.jsonld": "c04df7cf3dd63db8a39cb54b90b3a792962ff57984ea20073d6496311d3c7f29",
    PROFILE
    / "shapes.ttl": "07f7f73df2ea2da356f5f72c31e168de09ab677f48a78049897d4852a0523d8a",
    ROOT
    / "worker.py": "1f4cfee46f4920f1062a38b5ef5e5438db8180fed916855fea1e65c250fdfb7b",
    ROOT
    / "uv.lock": "0ccd76a2d3c4549031fa2ebb1c93f1e079e785269d4cce0f92fce1f8122fa7f2",
}


def refusal(reason):
    return {
        "ok": False,
        "findings": [
            {"code": f"adapter.graph.{reason}", "artifact": "offline-graph", "path": ""}
        ],
    }


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def verify(mapped: bytes, source: bytes):
    try:
        assets = {}
        for path, digest in PINS.items():
            content = path.read_bytes()
            if hashlib.sha256(content).hexdigest() != digest:
                return refusal("profile")
            assets[path.name] = content
    except OSError:
        return refusal("profile")

    try:
        if max(len(mapped), len(source)) > MAX_BYTES:
            return refusal("input")
        payload = [
            json.loads(mapped.decode(), object_pairs_hook=unique_keys),
            json.loads(source.decode(), object_pairs_hook=unique_keys),
            json.loads(assets["context.jsonld"]),
            assets["shapes.ttl"].decode(),
        ]
    except (ValueError, RecursionError):
        return refusal("input")

    # Use the verified bytes once. Keep records off the command line and suppress
    # raw library reports and tracebacks, which can contain record values.
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", assets["worker.py"].decode()],
            input=json.dumps(payload).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return refusal("timeout")
    except OSError:
        return refusal("validator")
    if result.returncode == 0:
        if result.stdout == b"ok\n":
            return {"ok": True, "findings": []}
        for reason in ("profile", "expansion", "focus", "constraint"):
            if result.stdout == f"{reason}\n".encode():
                return refusal(reason)
    return refusal("validator")


def read_input(path):
    with Path(path).open("rb") as stream:
        return stream.read(MAX_BYTES + 1)


if __name__ == "__main__":
    try:
        _, mapped, source = sys.argv
        report = verify(read_input(mapped), read_input(source))
    except (OSError, ValueError):
        report = refusal("input")
    print(json.dumps(report))
    sys.exit(0 if report["ok"] else 1)
