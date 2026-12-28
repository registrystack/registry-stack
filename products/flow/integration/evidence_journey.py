#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run local Evidence journeys against installed binaries and fresh PostgreSQL databases."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile

import delivery_runs
from evidence_journey import journey, owners, project


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True, help="directory with rstack and the product binaries")
    parser.add_argument("--flow-bin-dir", type=Path, required=True, help="directory with flow and flow-host")
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required=not os.environ.get("FLOW_PG_BIN"))
    parser.add_argument("--case", choices=["check", "wallet", "filing"], default="check")
    parser.add_argument("--owners-only", action="store_true", help="run owner controls without claiming hosted acceptance")
    args = parser.parse_args()
    if args.owners_only and args.case == "filing":
        parser.error("the filing control requires the installed host")
    if not __debug__:
        parser.error("assertions must be enabled")
    args.bin_dir = args.bin_dir.resolve(strict=True)
    args.flow_bin_dir = args.flow_bin_dir.resolve(strict=True)
    args.postgres_bin_dir = args.postgres_bin_dir.resolve(strict=True)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="evidence-flow-") as private, ExitStack() as stack:
        root = Path(private)
        register = stack.enter_context(delivery_runs.owners(args.bin_dir, args.postgres_bin_dir,
                                                            prepare=owners.filing_project))
        revision = project.export_register(root, register, args.flow_bin_dir / "flow")
        if args.case in ("check", "filing"):
            journey.assertions(args, root, stack, register, revision)
        else:
            from evidence_journey import wallet
            wallet.run(args, root, stack, register, revision)
        if args.owners_only:
            print("Owner controls only. Hosted acceptance was not run.")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Suppress all owner bodies, CLI arguments, keys and private data even on assertion failures.
        frame = error.__traceback__
        while frame.tb_next:
            frame = frame.tb_next
        point = Path(frame.tb_frame.f_code.co_filename).name
        detail = str(error) if type(error) is RuntimeError and str(error).startswith("flow check refused") else ""
        print("Evidence journey failed", type(error).__name__, point, frame.tb_lineno, detail, file=sys.stderr)
        sys.exit(1)
