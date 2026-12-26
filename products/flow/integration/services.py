# SPDX-License-Identifier: Apache-2.0
"""Launch only disposable loopback services owned by this test invocation."""

import runpy
from contextlib import contextmanager
from pathlib import Path

STACK = Path(__file__).resolve().parents[3]
PLATFORM = runpy.run_path(str(STACK / "products/platform/scripts/test-rstack-dev.py"))


@contextmanager
def database(root, pg):
    """Reuse the platform's fresh CA, loopback-only cluster and random credentials."""
    cluster, ca, url, _ = PLATFORM["prepare_postgres"](root, pg)
    ctl = (pg / "pg_ctl", "-D", cluster, "-w")
    try:
        PLATFORM["checked"](*ctl, "-l", root / "postgres.log", "start")
        yield {"RSTACK_DEV_DATABASE_URL": url, "RSTACK_DEV_DATABASE_CA": str(ca)}
    finally:
        if (cluster / "postmaster.pid").exists():
            PLATFORM["checked"](*ctl, "-m", "fast", "stop")
