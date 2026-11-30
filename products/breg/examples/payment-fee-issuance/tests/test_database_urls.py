import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

EXAMPLE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EXAMPLE))
from database_urls import admin_database_url, parse_admin_url, role_database_url, run_admin_sql


class DatabaseUrlsTest(unittest.TestCase):
    def test_documented_modes_normalize_admin_tls_and_generate_native_role_urls(self):
        for mode in ("require", "verify-ca", "verify-full"):
            for endpoint in ("Db.example.test", "Db.example.test:5544", "[2001:db8::1]", "[2001:db8::1]:5544"):
                with self.subTest(mode=mode, endpoint=endpoint):
                    admin = parse_admin_url(
                        f"POSTGRESQL://admin%40example:synthetic%2Fvalue@{endpoint}/postgr%65s?sslmode={mode}"
                    )
                    explicit_endpoint = endpoint if endpoint.endswith(":5544") else f"{endpoint}:5432"
                    self.assertEqual(
                        admin_database_url(admin, "test/db"),
                        f"postgresql://admin%40example@{explicit_endpoint}/test%2Fdb?sslmode=verify-full",
                    )
                    self.assertEqual(
                        role_database_url(admin, "test/db", "test@role", "test:/?%+"),
                        f"postgresql://test%40role:test%3A%2F%3F%25%2B@{explicit_endpoint}/test%2Fdb",
                    )

    def test_refuses_ambiguous_or_overriding_admin_urls(self):
        prefix = "postgres://admin@db.example.test/postgres"
        for suffix in (
            "", "?sslmode=disable", "?sslmode=verify-full&sslmode=",
            "?sslmode=disable&sslmode=verify-full",
            "?sslmode=verify-full&sslrootcert=other.pem",
            "?sslmode=verify-full&gssencmode=prefer",
            "?sslmode=verify-full&host=other.example.test",
            "?sslmode=verify-full&hostaddr=192.0.2.5",
            "?sslmode=verify-full&port=5545",
            "?sslmode=verify-full&dbname=other",
            "?sslmode=verify-full&service=other",
            "?sslmode=verify-full&%68ost=other.example.test",
            "?sslmode=verify-full#fragment",
        ):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                parse_admin_url(prefix + suffix)

        for endpoint in ("db.example.test,other.example.test", "%2Ftmp", "db.example.test:bad"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                parse_admin_url(f"postgres://admin@{endpoint}/postgres?sslmode=verify-full")


    def test_refuses_malformed_encoded_values(self):
        for value in ("synthetic-canary%", "synthetic-canary%2G", "synthetic-canary%00", "%FF"):
            for locator in (
                f"{value}:password@db.example.test/postgres",
                f"admin:{value}@db.example.test/postgres",
                f"admin@db.example.test/{value}",
            ):
                with self.subTest(locator=locator), self.assertRaises(ValueError):
                    parse_admin_url(f"postgres://{locator}?sslmode=require")

    def test_admin_uses_redacted_bounded_psql(self):
        admin = parse_admin_url("POSTGRES://fixture:synthetic-canary%3A%2F@Db.example.test/postgr%65s?sslmode=require")
        inherited = {
            "PAYMENT_FEE_DATABASE_ADMIN_URL": "synthetic-canary",
            "PGHOSTADDR": "192.0.2.1",
            "PGSERVICE": "other",
            "PGPORT": "5544",
            "PGSSLMODE": "disable",
            "PGSSLROOTCERT": "/fixture/wrong.pem",
            "PGGSSENCMODE": "prefer",
            "PGCONNECT_TIMEOUT": "999",
        }
        for database, failure in (
            (None, subprocess.TimeoutExpired("synthetic-canary", 30)),
            ("target", subprocess.CalledProcessError(1, "synthetic-canary")),
            ("target", OSError("synthetic-canary")),
        ):
            with (
                self.subTest(database=database, failure=type(failure)),
                patch.dict("os.environ", inherited, clear=True),
                patch("database_urls.subprocess.run", side_effect=failure) as run,
            ):
                with self.assertRaisesRegex(SystemExit, "^PostgreSQL administration failed or timed out$"):
                    run_admin_sql(admin, database, "/fixture/ca.pem")
                self.assertEqual(run.call_args.args[0], [
                    "psql", "-X", "-w", "-v", "ON_ERROR_STOP=1", "-q", "-d",
                    f"postgres://fixture@Db.example.test:5432/{database or 'postgres'}?sslmode=verify-full",
                ])
                self.assertEqual(run.call_args.kwargs, {
                    "timeout": 30,
                    "stdout": subprocess.DEVNULL,
                    "stderr": subprocess.DEVNULL,
                    "check": True,
                    "env": {
                        "PGSSLMODE": "disable",
                        "PGSSLROOTCERT": "/fixture/ca.pem",
                        "PGGSSENCMODE": "disable",
                        "PGCONNECT_TIMEOUT": "10",
                        "PGPASSWORD": "synthetic-canary:/",
                    },
                })

    def test_runner_routes_all_five_admin_calls_through_psql_wrapper(self):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            ca = scratch / "ca.pem"
            ca.write_text("synthetic-ca")
            calls = scratch / "calls"
            psql = scratch / "psql"
            psql.write_text(f"#!{sys.executable}\n" + r"""
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

calls = Path(os.environ["FIXTURE_CALLS"])
index = len(calls.read_text().splitlines()) if calls.exists() else 0
assert sys.argv[1:-1] == ["-X", "-w", "-v", "ON_ERROR_STOP=1", "-q", "-d"]
url = urlsplit(sys.argv[-1])
assert url.netloc == "fixture@Db.example.test:5432"
assert url.query == "sslmode=verify-full"
assert "PAYMENT_FEE_DATABASE_ADMIN_URL" not in os.environ
assert os.environ["PGPASSWORD"] == "synthetic-canary:/"
assert "PGHOSTADDR" not in os.environ and "PGSERVICE" not in os.environ
assert Path(os.environ["PGSSLROOTCERT"]).read_text() == "synthetic-ca"
assert Path(os.environ["PGSSLROOTCERT"]).name == "postgres-ca"
statements = ("CREATE ROLE", "CREATE DATABASE", "CREATE EXTENSION", "CREATE DATABASE", "CREATE EXTENSION")
assert sys.stdin.read().startswith(statements[index])
with calls.open("a") as journal:
    journal.write(url.path + "\n")
if index == 4:
    print("synthetic-canary", file=sys.stderr)
    print("synthetic-canary")
    sys.exit(1)
""")
            psql.chmod(0o700)
            for command in ("jq", "openssl", "yq"):
                path = scratch / command
                path.write_text("#!/bin/sh\nprintf '0123456789abcdef\\n'\n")
                path.chmod(0o700)
            env = {
                "PATH": f"{scratch}:{Path(sys.executable).parent}:{os.defpath}",
                "FIXTURE_CALLS": str(calls),
                "PAYMENT_FEE_BREGCTL_BIN": str(scratch / "jq"),
                "PAYMENT_FEE_BREG_BIN": str(scratch / "jq"),
                "PAYMENT_FEE_DATABASE_ADMIN_URL":
                    "POSTGRES://fixture:synthetic-canary%3A%2F@Db.example.test/postgres?sslmode=require",
                "PAYMENT_FEE_POSTGRES_CA_FILE": str(ca),
                "PAYMENT_FEE_ACCEPTANCE_ROOT": str(scratch),
                "PGHOST": "other.example.test",
                "PGPORT": "5544",
                "PGHOSTADDR": "192.0.2.1",
                "PGSERVICE": "other",
                "PGSSLMODE": "disable",
                "PGSSLROOTCERT": str(scratch / "other.pem"),
            }
            invalid = subprocess.run(
                [EXAMPLE / "run-native.sh"],
                env=dict(env, PAYMENT_FEE_DATABASE_ADMIN_URL=env["PAYMENT_FEE_DATABASE_ADMIN_URL"].replace("%3A", "%00")),
                capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(invalid.returncode, 1)
            self.assertEqual(invalid.stdout, "")
            self.assertEqual(invalid.stderr, "Refusing: the administration URL values must not contain NUL\n")
            self.assertFalse(calls.exists())

            result = subprocess.run(
                [EXAMPLE / "run-native.sh"], env=env,
                capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "PostgreSQL administration failed or timed out\n")
            databases = calls.read_text().splitlines()
            self.assertEqual(len(databases), 5)
            self.assertEqual(databases[0:2] + databases[3:4], ["/postgres"] * 3)
            self.assertTrue(databases[2].startswith("/payment_fee_test_"))
            self.assertTrue(databases[4].startswith("/payment_fee_runtime_"))

    def test_cli_refuses_before_emitting_a_url_and_redacts_input(self):
        result = subprocess.run(
            [sys.executable, EXAMPLE / "database_urls.py", "validate"],
            env={
                "PAYMENT_FEE_DATABASE_ADMIN_URL":
                    "postgres://admin:synthetic-canary@db.example.test/postgres?sslmode=verify-full&sslrootcert=other"
            },
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.startswith("Refusing:"))
        self.assertNotIn("synthetic-canary", result.stderr)


if __name__ == "__main__":
    unittest.main()
