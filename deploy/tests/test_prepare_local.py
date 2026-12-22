import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare_local import (
    PrepareError, database_password, input_file, postgres_manifest, prepare, role_password_needed, set_role_passwords, unchanged,
)

# Verifiers that PostgreSQL 18.4 stored for synthetic passwords. They cover an
# ASCII password, SASLprep mapping and normalisation, and the raw-password
# fallback for a prohibited character, a mixed-direction string and a password
# that maps to nothing. The cases with a soft hyphen differ between the
# prepared and the raw form, so each one fixes which form PostgreSQL used.
SCRAM_VECTORS = {
    "prohibited after mapping": (
        "­synth",
        "SCRAM-SHA-256$4096:wh/uNBnlEuyI7XHykxxZOw==$Hvjc4Y8Pe0ZBOCuQgs4CVM++D7o/S6uoVfK2GVFarbw="
        ":8qVtao7pzBVe4LhgluCnFShIN9c0geBL2se4eXL7jlU=",
    ),
    "mixed direction after mapping": (
        "­اa",
        "SCRAM-SHA-256$4096:wleYJMQMVAA1CoHTyvJBeA==$+wSSueGd6EWpDAQHoGEPbQNm38qhMzuMcDp64mvFerw="
        ":JcOwQojm4QD6C3ucX0D4xqpPMI+9bUeKp6Yx2ANN/CE=",
    ),
    "mapped to nothing": (
        "­­",
        "SCRAM-SHA-256$4096:33WNQe7FygbCkCZpZthjIA==$Yky+dZfyms5VF+mZf/90T6ySK991S5Jp7E9QCpt/fU4="
        ":El75IdGxXh95L89lbSDGyx4PS4i6DMPnN1HFrdDdbnw=",
    ),
    "right to left after mapping": (
        "ا­ب",
        "SCRAM-SHA-256$4096:wTn7qRgKXIUEXnEPA5VAYA==$zQQSVukptGcagWETvyvYaAqqdcKpwYAUfXimQMr9azU="
        ":77Bily9hg9wymzu+vTLF5r/5yRCwq7wc20st9D3ERIA=",
    ),
    "ascii": (
        "synthetic-runtime-password+42",
        "SCRAM-SHA-256$4096:f2YbV5uDWhx0/hyqa2oYvA==$JwDVwuTMl7Nxp1H9ruffNpPV+72K7Bb1V5gO+ZhtkzQ="
        ":uBKzJ3cOF1UsUDkDDCR2RZ99ABwhbr9L5UGVFEziUhA=",
    ),
    "mapped": (
        "Synth\u00a0\ufb01\u00adtic",
        "SCRAM-SHA-256$4096:7H0ooXypbMMcUjCQzV4oOQ==$Y8si0ofT1YadbpyP9xK6I/5xAFLaUup86jT8SwZVUVY="
        ":871UvuJmHbd6ZrzG6CaHujnI8Rf6D+HW4BcN6sl8wwc=",
    ),
    "prohibited": (
        "synth\ue000tic",
        "SCRAM-SHA-256$4096:B6/RIorrcwCDteg9vHA/WA==$50+hJ7VWOhKwrgtfvYOVOpVuFLJkRgH4gcXWv4qP4mA="
        ":d3FqMaqpcme619cv6g2gYasrRanBVjMGWAaLfNqMgcc=",
    ),
    "bidi": (
        "\u0627a",
        "SCRAM-SHA-256$4096:GHUqPplnJsbszzIY5cU7dg==$o3VrFcLCftzLJC4LPjFnfIYJmXQeHgd8EPJpVeNSCbU="
        ":i3B0htCkXxto7Fp2cMWfieCocqkyn5FKTRut437b2Xo=",
    ),
}


class LocalInputsTest(unittest.TestCase):
    def test_database_credentials_only_name_the_local_role_and_database(self):
        expected = "registry-postgres.directory.svc.cluster.local"
        url = f"postgresql://registry_runtime:safe%2Bexample@{expected}:5432/registry_breg"
        self.assertEqual(database_password(url, "registry_runtime", "directory"), "safe+example")
        for malformed in (
            url.replace(expected, "another-db.example.org"),
            url.replace("registry_runtime", "postgres"),
            url.replace("registry_breg", "another_database"),
            url + "?sslmode=disable",
            url.replace("safe%2Bexample", "encoded%0Anewline"),
        ):
            with self.subTest(malformed=malformed), self.assertRaises(PrepareError):
                database_password(malformed, "registry_runtime", "directory")

    def test_input_replay_requires_the_same_immutable_object_data(self):
        desired = {"kind": "Secret", "type": "Opaque", "immutable": True, "data": {"key": "Yg=="}}
        self.assertTrue(unchanged({**desired, "metadata": {"resourceVersion": "8"}}, desired))
        self.assertFalse(unchanged({**desired, "immutable": False}, desired))
        self.assertFalse(unchanged({**desired, "data": {"key": "YQ=="}}, desired))

    def test_postgres_tls_renewal_changes_only_the_named_secret(self):
        original = postgres_manifest("registry-postgres-tls")
        renewed = postgres_manifest("registry-postgres-tls-v2")
        self.assertEqual(renewed.replace("registry-postgres-tls-v2", "registry-postgres-tls"), original)
        self.assertIn("secretName: registry-postgres-tls-v2", renewed)


class InputFileTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.elsewhere = self.root / "elsewhere"
        self.elsewhere.write_bytes(b"bytes outside the inputs")
        self.elsewhere.chmod(0o600)

    def test_refuses_a_package_subdirectory_before_preparing_resources(self):
        (self.root / "values.json").write_text(json.dumps({
            "breg": {"enabled": True, "serve": True, "package": {
                "existingClaim": "sealed-package", "subPath": "sealed/current",
            }},
        }))
        args = SimpleNamespace(inputs=self.root, postgres_tls_secret="registry-postgres-tls")
        with patch("prepare_local.command_output") as kube, patch("prepare_local.prepare_directory") as storage:
            with self.assertRaisesRegex(PrepareError, r"breg\.package\.subPath.*pre-stage"):
                prepare(args)
            kube.assert_not_called()
            storage.assert_not_called()

    def test_reads_a_nonempty_regular_file(self):
        values = self.root / "values.json"
        values.write_bytes(b"{}")
        self.assertEqual(input_file(values), b"{}")

    def test_refuses_links_special_files_and_empty_files(self):
        link = self.root / "link"
        link.symlink_to(self.elsewhere)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        directory = self.root / "directory"
        directory.mkdir()
        empty = self.root / "empty"
        empty.touch()
        for path in (link, fifo, directory, empty, self.root / "missing"):
            with self.subTest(path=path.name), self.assertRaisesRegex(PrepareError, "nonempty regular file"):
                input_file(path)

    def test_a_link_that_appears_after_the_check_is_not_followed(self):
        link = self.root / "pg-server.key"
        link.symlink_to(self.elsewhere)
        with patch("pathlib.Path.is_symlink", return_value=False), self.assertRaises(PrepareError):
            input_file(link, private=True)

    def test_private_inputs_must_be_readable_only_by_their_owner(self):
        key = self.root / "pg-bootstrap"
        key.write_bytes(b"synthetic")
        key.chmod(0o640)
        with self.assertRaisesRegex(PrepareError, "readable only by its owner"):
            input_file(key, private=True)
        key.chmod(0o600)
        self.assertEqual(input_file(key, private=True), b"synthetic")


SESSION_HOST = "registry-postgres.directory.svc.cluster.local:5432"
POLICY_ROLES = ["registry_runtime__p_0123456789abcdef", "registry_runtime__p_fedcba9876543210"]
POLICY_ROLE_SQL = "".join(
    f"SELECT 'CREATE ROLE {role} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS'\n"
    f"WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') \\gexec\n"
    f"GRANT {role} TO registry_runtime WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;\n"
    for role in POLICY_ROLES
)


class SessionDatabaseTest(unittest.TestCase):
    """--session-secrets adds Session's database and roles. Without it nothing changes."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "inputs"
        self.sessions = Path(temporary.name) / "session-secrets"
        self.write("values.json", json.dumps({"breg": {
            "enabled": True, "serve": True,
            "package": {"existingClaim": "breg-package"}, "audit": {"existingClaim": "breg-audit"},
            "runtimeConfig": {"configMapName": "breg-runtime-v1"},
            "runtimeSecrets": {"secretName": "breg-runtime-v1"}, "migrationSecrets": {"secretName": "breg-migration-v1"},
        }}))
        self.write("runtime.yaml", "synthetic runtime\n")
        self.write("breg-runtime/runtime-database-url",
                   f"postgresql://registry_runtime:breg-runtime-fixture@{SESSION_HOST}/registry_breg")
        self.write("breg-migration/migration-database-url",
                   f"postgresql://registry_migration:breg-migration-fixture@{SESSION_HOST}/registry_breg")
        self.write("pg-server.crt", "synthetic certificate\n")
        self.write("pg-server.key", "synthetic key\n")
        self.write("pg-bootstrap", "synthetic bootstrap")
        self.write("package/SHA256SUMS", "synthetic package\n")
        self.write("policy-roles.json", json.dumps(POLICY_ROLES))
        self.session_urls("session-migration-fixture", "session-runtime-fixture")
        (self.sessions / "sealing-key").write_bytes(bytes(32))
        (self.sessions / "sealing-key").chmod(0o600)
        self.rows = {}

    def write(self, relative, text, root=None):
        path = (root or self.root) / relative
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text(text)
        path.chmod(0o600)

    def session_urls(self, migration, runtime):
        for role, password in (("migration", migration), ("runtime", runtime)):
            self.write(f"{role}-database-url",
                       f"postgresql://session_{role}:{password}@{SESSION_HOST}/session", self.sessions)

    def run_prepare(self, session_secrets=None, for_restore=False):
        """Run prepare against a recording kubectl. Return every psql call as (arguments, stdin).

        What prepare prints is kept in self.printed.
        """
        psql = []

        def command_output(command, label, data=None, timeout=60):
            if "psql" not in command:
                return ""
            arguments = tuple(command[command.index("ON_ERROR_STOP=1") + 1:])
            psql.append((arguments, data))
            query = arguments[-1] if arguments else ""
            return next((row for role, row in self.rows.items() if f"rolname = '{role}'" in query), "t|")

        args = SimpleNamespace(
            inputs=self.root, postgres_tls_secret="registry-postgres-tls", namespace="directory", release="directory",
            node="node-1", kubectl_bin="kubectl", kube_context="default", postgres_size="20Gi", audit_size="2Gi",
            package_size="1Gi", for_restore=for_restore, session_secrets=session_secrets,
        )
        with patch("prepare_local.command_output", side_effect=command_output) as kube, \
                patch("prepare_local.prepare_directory") as storage, patch("prepare_local.stage_package"):
            self.kube, self.storage = kube, storage
            printed = io.StringIO()
            with redirect_stdout(printed):
                prepare(args)
        self.printed = printed.getvalue()
        return psql

    @staticmethod
    def sets_password(arguments):
        return bool(arguments) and arguments[-1].startswith("\\password")

    def password_writes(self, psql):
        return [(arguments[-1], data) for arguments, data in psql if self.sets_password(arguments)]

    def test_without_session_secrets_only_breg_is_prepared(self):
        for for_restore in (False, True):
            with self.subTest(for_restore=for_restore):
                psql = self.run_prepare(for_restore=for_restore)
                self.assertFalse([call for call in psql if "session" in " ".join(call[0]) + (call[1] or "")])
                self.assertEqual([command for command, _ in self.password_writes(psql)],
                                 ["\\password registry_runtime", "\\password registry_migration"])
                self.assertEqual(self.printed, "Prepared the retained local PostgreSQL and BReg inputs.\n")

    def test_session_secrets_add_the_session_database_and_both_roles(self):
        for for_restore in (False, True):
            with self.subTest(for_restore=for_restore):
                psql = self.run_prepare(self.sessions, for_restore)
                scripts = [data for arguments, data in psql if data and not self.sets_password(arguments)]
                breg, session = (
                    (Path(__file__).resolve().parents[1] / "postgres" / name).read_text()
                    for name in ("provision-breg.sql", "provision-session.sql")
                )
                self.assertEqual(scripts, [breg, POLICY_ROLE_SQL, session])
                self.assertEqual(self.password_writes(psql), [
                    ("\\password registry_runtime", "breg-runtime-fixture\nbreg-runtime-fixture\n"),
                    ("\\password registry_migration", "breg-migration-fixture\nbreg-migration-fixture\n"),
                    ("\\password session_migration", "session-migration-fixture\nsession-migration-fixture\n"),
                    ("\\password session_runtime", "session-runtime-fixture\nsession-runtime-fixture\n"),
                ])
                self.assertEqual(self.printed,
                                 "Prepared the retained local PostgreSQL, BReg inputs and Session's database.\n")

    def test_the_policy_roles_of_the_package_exist_before_an_install_or_a_restore(self):
        for for_restore in (False, True):
            with self.subTest(for_restore=for_restore):
                scripts = [data for arguments, data in self.run_prepare(for_restore=for_restore)
                           if data and not self.sets_password(arguments)]
                self.assertEqual(scripts[1:], [POLICY_ROLE_SQL])

    def test_policy_roles_other_than_derived_names_are_refused_before_any_change(self):
        for name, content in (
            ("not JSON", "registry_runtime__p_0123456789abcdef"),
            ("not a list", json.dumps({"roles": POLICY_ROLES})),
            ("not a name", json.dumps([1])),
            ("the migration role", json.dumps(["registry_migration"])),
            ("another runtime role", json.dumps(["other_runtime__p_0123456789abcdef"])),
            ("a second statement", json.dumps(["registry_runtime__p_0123456789abcdef; DROP ROLE x"])),
            ("a trailing newline", json.dumps(["registry_runtime__p_0123456789abcdef\n"])),
            ("missing", None),
        ):
            with self.subTest(name=name):
                self.setUp()
                if content is None:
                    (self.root / "policy-roles.json").unlink()
                else:
                    self.write("policy-roles.json", content)
                with self.assertRaisesRegex(
                        PrepareError, r"policy-roles\.json .*bregctl provision --package .*deploy/README\.md"):
                    self.run_prepare()
                self.kube.assert_not_called()
                self.storage.assert_not_called()

    def test_the_session_url_pair_is_checked_before_any_change(self):
        url = f"postgresql://session_runtime:session-runtime-fixture@{SESSION_HOST}/session"
        for name, change, message in (
            ("missing runtime URL", lambda: (self.sessions / "runtime-database-url").unlink(), "nonempty regular file"),
            ("migration URL names the runtime role", lambda: self.write("migration-database-url", url, self.sessions),
             "role session_migration"),
            ("runtime URL names the BReg database",
             lambda: self.write("runtime-database-url", url.replace("/session", "/registry_breg"), self.sessions),
             "role session_runtime"),
            ("runtime URL on another server",
             lambda: self.write("runtime-database-url", url.replace(SESSION_HOST, "db.example.org"), self.sessions),
             "role session_runtime"),
            ("runtime URL readable by others", lambda: (self.sessions / "runtime-database-url").chmod(0o640),
             "readable only by its owner"),
            ("no directory", lambda: None, "private input directory"),
        ):
            with self.subTest(name=name):
                self.setUp()
                change()
                target = self.sessions if name != "no directory" else self.sessions.parent / "absent"
                with self.assertRaisesRegex(PrepareError, message) as raised:
                    self.run_prepare(target)
                self.assertNotIn("fixture", str(raised.exception))
                self.kube.assert_not_called()
                self.storage.assert_not_called()

    def test_a_repeat_run_sets_no_password_the_session_roles_already_have(self):
        password, verifier = SCRAM_VECTORS["ascii"]
        encoded = password.replace("+", "%2B")
        self.session_urls(encoded, encoded)
        self.rows = {"session_migration": f"f|{verifier}", "session_runtime": f"f|{verifier}"}
        psql = self.run_prepare(self.sessions)
        self.assertEqual([command for command, _ in self.password_writes(psql)],
                         ["\\password registry_runtime", "\\password registry_migration"])

    def test_a_session_role_with_another_password_is_refused_before_any_password_is_set(self):
        self.rows = {"session_runtime": f"f|{SCRAM_VECTORS['ascii'][1]}"}
        with self.assertRaisesRegex(PrepareError, "session_runtime already has a different password") as raised:
            self.run_prepare(self.sessions)
        self.assertNotIn("fixture", str(raised.exception))
        self.assertEqual(self.password_writes([
            (tuple(call.args[0][call.args[0].index("ON_ERROR_STOP=1") + 1:]), call.args[2])
            for call in self.kube.call_args_list if "psql" in call.args[0]
        ]), [])


class RolePasswordTest(unittest.TestCase):
    def test_role_without_a_password_is_set(self):
        self.assertTrue(role_password_needed("t|\n", "registry_runtime", "synthetic"))

    def test_postgresql_verifiers_match_their_passwords(self):
        for name, (password, verifier) in SCRAM_VECTORS.items():
            with self.subTest(name=name):
                self.assertFalse(role_password_needed(f"f|{verifier}\n", "registry_runtime", password))
        mapped = SCRAM_VECTORS["mapped"][1]
        self.assertFalse(role_password_needed(f"f|{mapped}", "registry_runtime", "Synth fitic"))

    def test_a_different_password_is_refused_without_revealing_either_credential(self):
        password, verifier = SCRAM_VECTORS["ascii"]
        with self.assertRaisesRegex(PrepareError, "does not rotate") as raised:
            role_password_needed(f"f|{verifier}", "registry_runtime", "synthetic-rotated-password")
        message = str(raised.exception)
        self.assertIn("registry_runtime", message)
        self.assertNotIn("synthetic-rotated-password", message)
        self.assertNotIn(verifier.split("$")[2], message)

    def test_unknown_role_states_are_refused(self):
        for row in ("", "t|unexpected", "x|"):
            with self.subTest(row=row), self.assertRaisesRegex(PrepareError, "not provisioned"):
                role_password_needed(row, "registry_runtime", "synthetic")
        for verifier in ("md5" + "0" * 32, "plaintext", "SCRAM-SHA-256$0:AA==$AA==:AA=="):
            with self.subTest(verifier=verifier), self.assertRaisesRegex(PrepareError, "SCRAM-SHA-256"):
                role_password_needed(f"f|{verifier}", "registry_runtime", "synthetic")

    def test_every_role_is_checked_before_any_password_is_set(self):
        rows = {"registry_runtime": "t|", "registry_migration": f"f|{SCRAM_VECTORS['ascii'][1]}"}
        calls = []

        def postgres_command(*command, data=None):
            calls.append((command, data))
            return next((row for role, row in rows.items() if f"'{role}'" in command[-1]), "")

        passwords = {"registry_runtime": "runtime-secret", "registry_migration": "rotated-secret"}
        with self.assertRaisesRegex(PrepareError, "registry_migration"):
            set_role_passwords(postgres_command, passwords)
        self.assertFalse([call for call in calls if call[1] is not None])

        passwords["registry_migration"] = SCRAM_VECTORS["ascii"][0]
        calls.clear()
        set_role_passwords(postgres_command, passwords)
        writes = [call for call in calls if call[1] is not None]
        self.assertEqual(writes, [(("-c", "\\password registry_runtime"), "runtime-secret\nruntime-secret\n")])
