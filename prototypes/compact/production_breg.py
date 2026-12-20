# SPDX-License-Identifier: Apache-2.0
"""Write through the common production executable and resume with native BReg."""

import argparse
import os
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from database import cluster
from production_probe import check_ready, get
from services import breg_fixture, sql


def check_runtime_tls(database, ca):
    encrypted = sql(
        database,
        """SELECT bool_and(ssl.ssl)
           FROM pg_stat_activity AS sessions JOIN pg_stat_ssl AS ssl USING (pid)
           WHERE sessions.usename = 'breg_runtime' AND sessions.datname = 'breg';""",
        ca=ca,
    )
    if encrypted != "t":
        raise RuntimeError("Expected active BReg runtime connections over TLS")


def check_record(app):
    path = f"{app.path}/{app.record_id}"
    row = app.call(path)["data"]
    if (
        row.get("recordId") != app.record_id
        or row.get("revisionId") != app.revision_id
        or row["domainData"]["name"] != "Example contact"
    ):
        raise RuntimeError("Expected the original contact and revision")
    app.call(path, token=app.foreign, status=404)


@contextmanager
def serve(command, app):
    with subprocess.Popen(
        [*command, "--runtime-config", app.config],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as process:
        try:
            deadline = time.monotonic() + 30
            while process.poll() is None and time.monotonic() < deadline:
                try:
                    check_ready(get(app.bind, "/ready", 200))
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise RuntimeError(
                    f"{command[0].name} did not reach production readiness"
                )
            yield
        finally:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                raise
        if process.returncode:
            raise RuntimeError(f"{command[0].name} did not drain successfully")


def probe(binaries, root):
    if os.getenv("REGISTRY_STACK_POSTURE", "production") != "production":
        raise RuntimeError("Unset REGISTRY_STACK_POSTURE or set it to production")
    with tempfile.TemporaryDirectory(dir=root.resolve()) as directory:
        work = Path(directory)
        with cluster(work, verified_tls=True) as (databases, _):
            ca = work / "db/ca.pem"
            app = breg_fixture(work, binaries, databases["breg"], ca=ca)
            with serve([binaries / "registry-service-runtime", "breg"], app):
                app.verify()
                check_runtime_tls(databases["breg"], ca)
            with serve([binaries / "breg"], app):
                check_record(app)
                check_runtime_tls(databases["breg"], ca)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--work-root", type=Path, required=True)
    arguments = parser.parse_args()
    probe(arguments.bin_dir.resolve(), arguments.work_root)
    print(
        "BReg production handoff passed with verified TLS, unchanged record and revision, jurisdiction concealment and clean SIGTERM"
    )
