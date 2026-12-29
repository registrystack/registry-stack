# SPDX-License-Identifier: Apache-2.0
"""Check each installed permit template without starting a process or registering a permit."""

import argparse
import subprocess
import tempfile
from pathlib import Path

from delivery import check_pdf, digest, ISSUED
from projects import publication_templates, render, write
from services import STACK


def check(bin_dir):
    if not __debug__:
        raise RuntimeError("tests require assertions")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        render(root, bin_dir, publication=True)
        subprocess.run([bin_dir / "registry-document-generation", "check", "--bundle", root / "document-generation",
                        "--deny-warnings"], timeout=60, check=True, capture_output=True)
        request = root / "input.json"
        sample = dict(permit="example-permit-1", capacity=180, conditions="Example condition")
        for name, version, _, _ in publication_templates():
            target = root / (name + ".pdf")
            command = [bin_dir / "registry-document-generation", "compile", "--bundle", root / "document-generation",
                       "--type", name, "--data", request, "--issued-at", ISSUED, "--locale", "en",
                       "--output", target, "--strict", "--timeout", "45"]
            for extra in (dict(contact="private"), dict(capacity=10001), dict(conditions="x"*201)):
                write(request, dict(sample, **extra))
                denied = subprocess.run(command, timeout=60, capture_output=True, check=False)
                assert denied.returncode > 0 and not target.exists()
            write(request, sample)
            subprocess.run(command, timeout=60, check=True, capture_output=True)
            content = target.read_bytes()
            check_pdf(content, sample["permit"], str(sample["capacity"]), sample["conditions"])
            print(name, version, digest(content))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=STACK / "target/debug")
    check(parser.parse_args().bin_dir)
