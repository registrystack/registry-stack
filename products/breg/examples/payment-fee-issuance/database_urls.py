"""Build libpq admin and native BReg role URLs for the payment example."""

import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from urllib.parse import quote, unquote, urlsplit, urlunsplit


@dataclass(frozen=True)
class AdminConnection:
    scheme: str
    endpoint: str
    database: str
    username: str
    password: str = field(repr=False)


def decode_value(value):
    if re.search(r"%(?![0-9A-Fa-f]{2})", value):
        raise ValueError("the administration URL contains an invalid percent escape")
    try:
        decoded = unquote(value, errors="strict")
        decoded.encode("utf-8")
    except UnicodeError:
        raise ValueError("the administration URL values must be UTF-8") from None
    if "\0" in decoded:
        raise ValueError("the administration URL values must not contain NUL")
    return decoded


def parse_admin_url(value):
    if any(ord(character) <= 32 or ord(character) == 127 for character in value):
        raise ValueError("the administration URL must percent-encode whitespace and controls")
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError:
        raise ValueError("the administration URL has an invalid host or port") from None

    endpoint = url.netloc.rpartition("@")[2]
    host = re.fullmatch(r"([A-Za-z0-9_.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]+)?", endpoint)
    if (
        url.scheme not in {"postgres", "postgresql"}
        or not host
        or url.netloc.count("@") > 1
        or port == 0
        or not url.path.strip("/")
        or "#" in value
    ):
        raise ValueError("the administration URL must name one TCP host and database")
    if url.query not in {"sslmode=require", "sslmode=verify-ca", "sslmode=verify-full"}:
        raise ValueError("the administration URL query must contain only sslmode=require, verify-ca, or verify-full")
    return AdminConnection(
        url.scheme,
        f"{host[1]}:{port if port is not None else 5432}",
        decode_value(url.path[1:]),
        decode_value(url.username or ""),
        decode_value(url.password or ""),
    )


def admin_database_url(admin, database):
    endpoint = admin.endpoint
    if admin.username:
        endpoint = f"{quote(admin.username, safe='')}@{endpoint}"
    path = quote(admin.database if database is None else database, safe="")
    return urlunsplit((admin.scheme, endpoint, f"/{path}", "sslmode=verify-full", ""))


def role_database_url(admin, database, role, password):
    userinfo = f"{quote(role, safe='')}:{quote(password, safe='')}"
    # Native BReg enforces TLS and validates the peer using the configured CA.
    return urlunsplit((admin.scheme, f"{userinfo}@{admin.endpoint}", f"/{quote(database, safe='')}", "", ""))


def run_admin_sql(admin, database, ca_path):
    env = os.environ.copy()
    for key in ("PAYMENT_FEE_DATABASE_ADMIN_URL", "PGSERVICE", "PGHOSTADDR", "PGPORT"):
        env.pop(key, None)
    env.update(PGSSLROOTCERT=ca_path, PGGSSENCMODE="disable", PGCONNECT_TIMEOUT="10")
    # Pass the password only in the child environment. An omitted password
    # retains libpq's normal environment and password-file lookup.
    if admin.password:
        env["PGPASSWORD"] = admin.password
    try:
        subprocess.run(
            ["psql", "-X", "-w", "-v", "ON_ERROR_STOP=1", "-q", "-d", admin_database_url(admin, database)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise SystemExit("PostgreSQL administration failed or timed out") from None


if __name__ == "__main__":
    try:
        source = parse_admin_url(os.environ["PAYMENT_FEE_DATABASE_ADMIN_URL"])
    except ValueError as error:
        raise SystemExit(f"Refusing: {error}") from None
    match sys.argv[1:]:
        case ["validate"]:
            pass
        case ["sql", ca_path]:
            run_admin_sql(source, None, ca_path)
        case ["sql", ca_path, database]:
            run_admin_sql(source, database, ca_path)
        case ["role", database, role]:
            sys.stdout.write(role_database_url(source, database, role, os.environ["PAYMENT_FEE_ROLE_PASSWORD"]))
        case _:
            raise SystemExit("Refusing: invalid database URL helper arguments")
