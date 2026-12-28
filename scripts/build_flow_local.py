# SPDX-License-Identifier: Apache-2.0
"""Make local macOS Flow tools runnable without Cargo's loader environment."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cargo_runtime_library_path import (
    ResolutionError,
    rendered_diagnostics,
    resolve_aws_lc_fips_artifacts,
)


def prepare(executable: Path, artifacts: Path) -> None:
    loads = subprocess.check_output(["otool", "-L", executable], text=True)
    for line in loads.splitlines()[1:]:
        load = line.strip().partition(" (compatibility version ")[0]
        name = Path(load).name
        if not (name.startswith("libaws_lc_fips_") and name.endswith("_crypto.dylib")):
            continue
        if not (artifacts / name).is_file():
            raise ResolutionError(
                f"missing library for {executable}: {artifacts / name}"
            )

        # Cargo's full path can exceed the Mach-O header padding. Keep a
        # short, separate link for each workspace's exact build output.
        key = hashlib.sha256(str(artifacts).encode()).hexdigest()[:16]
        link = executable.parent / f".flow-fips-{key}"
        if not link.is_symlink():
            link.symlink_to(artifacts, target_is_directory=True)
        if link.readlink() != artifacts:
            raise ResolutionError(f"unexpected local library link: {link}")
        local = f"@loader_path/{link.name}/{name}"
        if load == local:
            continue

        # Never edit Cargo's hard-linked dependency or a running executable.
        with tempfile.TemporaryDirectory(dir=executable.parent) as directory:
            staged = Path(directory) / executable.name
            shutil.copy2(executable, staged)
            subprocess.run(
                ["install_name_tool", "-change", load, local, staged], check=True
            )
            subprocess.run(["codesign", "--force", "--sign", "-", staged], check=True)
            subprocess.run(["codesign", "--verify", "--strict", staged], check=True)
            staged.replace(executable)


def main() -> int:
    build = subprocess.run(
        ["cargo", "build", *sys.argv[1:], "--message-format=json-render-diagnostics"],
        stdout=subprocess.PIPE,
        text=True,
        check=False,
    )
    lines = build.stdout.splitlines()
    if build.returncode:
        sys.stderr.write(rendered_diagnostics(lines))
        return build.returncode
    try:
        artifacts = resolve_aws_lc_fips_artifacts(lines)
        for line in lines:
            message = json.loads(line)
            if (
                message.get("reason") == "compiler-artifact"
                and message["target"]["kind"] == ["bin"]
                and message.get("executable")
            ):
                prepare(Path(message["executable"]), artifacts)
    except (ResolutionError, OSError, subprocess.CalledProcessError) as error:
        print(f"Cannot prepare local Flow tools: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
