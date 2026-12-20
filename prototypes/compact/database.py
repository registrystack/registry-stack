# SPDX-License-Identifier: Apache-2.0
"""Local disposable databases. Never accept a caller-supplied database host."""

from contextlib import contextmanager
import os
import secrets
import subprocess
import sys

from common import free_port


@contextmanager
def cluster(root, *, verified_tls=False):
    data = root / "db"
    if data.exists():
        raise ValueError("benchmark database directory must be new")
    password = secrets.token_hex(24)
    port = free_port()
    # Match on-disk durability between variants. Keep PostgreSQL off shared sockets.
    pg_ctl = ["pg_ctl", "-D", data, "-w"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}

    def run(*cmd, **kwargs):
        subprocess.run(
            cmd, check=True, capture_output=True, text=True, timeout=60, **kwargs
        )

    run(
        "initdb",
        # Skip the initial offline flush only. The running server keeps both
        # fsync and synchronous commits enabled, including during seeding.
        "--no-sync",
        "-D",
        data,
        "-U",
        "bench",
        "-A",
        "scram-sha-256",
        "--encoding=UTF8",
        "--locale=C",
        "--pwfile=/dev/stdin",
        input=password + "\n",
        env=env,
    )
    options = f"-h 127.0.0.1 -p {port} -c unix_socket_directories='' -c log_min_error_statement=panic"
    databases = ("breg", "casework", "coordinator", "messaging")
    if verified_tls:
        # The production handoff needs only BReg. No other clients can use
        # the temporary cluster without TLS and a matching SCRAM credential.
        from production_probe import test_tls

        databases = ("breg",)
        test_tls(data, "127.0.0.1")
        options += " -c ssl=on -c ssl_cert_file=test-identity.pem -c ssl_key_file=test-identity.pem"
        (data / "pg_hba.conf").write_text(
            "hostssl all all 127.0.0.1/32 scram-sha-256\n"
        )
        env.update(PGSSLMODE="verify-full", PGSSLROOTCERT=str(data / "ca.pem"))
    pid_file = data / "postmaster.pid"
    try:
        run(
            *pg_ctl,
            "-l",
            root / "postgres.log",
            "-o",
            options,
            "start",
            env=env,
        )
        urls = {}
        for name in databases:
            run(
                "createdb",
                "-h",
                "127.0.0.1",
                "-p",
                str(port),
                "-U",
                "bench",
                name,
                env={**env, "PGPASSWORD": password},
            )
            urls[name] = f"postgresql://bench:{password}@127.0.0.1:{port}/{name}"
        yield urls, int(pid_file.read_text().splitlines()[0])
    finally:
        # pg_ctl can be interrupted after spawning the server but before returning.
        if pid_file.exists():
            original = sys.exception()
            try:
                run(*pg_ctl, "-m", "fast", "stop", env=env)
            except (OSError, subprocess.SubprocessError):
                if original is None:
                    raise
                original.add_note("The disposable PostgreSQL cluster failed to stop")
