"""Run the ThunderID launchers against stand-in secret files and start scripts."""

from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest


EXAMPLE = Path(__file__).resolve().parents[1]
DOCKER = shutil.which("docker")
UBUNTU = "ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8"
# The stand-ins print the names of the exported inputs, never their values.
# An input given as DIRECTORY is a directory; one given as LINK:target links to
# target inside the secrets folder.
DIRECTORY = object()
# The bootstrap stand-in needs both passwords the upstream setup reads, and
# prints every input value it was given before it fails, so a launcher that
# passed on its output would show them.
SETUP_STAND_IN = """#!/usr/bin/env bash
printf 'admin=%s database=%s\\n' "${ADMIN_PASSWORD:-}" "${DB_CONFIG_PASSWORD:-}"
printf 'admin=%s database=%s\\n' "${ADMIN_PASSWORD:-}" "${DB_CONFIG_PASSWORD:-}" >&2
[[ -n "${ADMIN_PASSWORD:-}" && -n "${DB_CONFIG_PASSWORD:-}" ]] || exit 3
"""
STAND_IN = """#!/usr/bin/env bash
printf '%s %s\\n' "$0" "$(env | sed -n 's/^\\([A-Z][A-Z0-9_]*\\)=.*/\\1/p' | sort | tr '\\n' ' ')"
"""


@unittest.skipUnless(DOCKER, "Docker runs the launcher at its fixed secret path")
class ThunderIdLauncher(unittest.TestCase):
    def launch(self, launcher, mode, secrets):
        root = Path(self.enterContext(TemporaryDirectory()))
        (root / "secrets").mkdir()
        for name, value in secrets.items():
            if value is DIRECTORY:
                (root / "secrets" / name).mkdir()
            elif value.startswith("LINK:"):
                (root / "secrets" / name).symlink_to(value.removeprefix("LINK:"))
            else:
                (root / "secrets" / name).write_text(value)
        (root / "work").mkdir()
        for script, body in (("start.sh", STAND_IN), ("setup.sh", SETUP_STAND_IN)):
            (root / "work" / script).write_text(body)
            (root / "work" / script).chmod(0o755)
        return subprocess.run(
            # --quiet keeps a first-time image pull off stderr, which the tests compare exactly.
            [DOCKER, "run", "--quiet", "--rm", "--network", "none", "--workdir", "/work",
             "--volume", f"{root / 'work'}:/work:ro", "--volume", f"{root / 'secrets'}:/run/identity-secrets:ro",
             "--volume", f"{launcher}:/run/reference/thunderid.sh:ro", UBUNTU,
             "bash", "/run/reference/thunderid.sh", mode],
            capture_output=True, text=True, check=False,
        )

    def exported(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        return set(result.stdout.split()[1:])

    def test_the_base_launcher_exports_every_person_and_client_it_is_given(self):
        people = {
            "DB_CONFIG_PASSWORD": "database", "REGISTRAR_CLIENT_SECRET": "client",
            "REGISTRAR_PASSWORD": "one", "THIRD_REGISTRAR_PASSWORD": "three",
        }
        names = self.exported(self.launch(EXAMPLE / "thunderid.sh", "serve", people))
        self.assertLessEqual({*people, "DB_ENTITY_PASSWORD", "DB_RUNTIME_TRANSIENT_PASSWORD",
                              "DB_RUNTIME_PERSISTENT_PASSWORD"}, names)

    def test_the_base_launcher_bootstraps_with_both_setup_modes(self):
        inputs = {"DB_CONFIG_PASSWORD": "database", "ADMIN_PASSWORD": "admin"}
        for mode in ("setup", "setup-casework"):
            with self.subTest(mode=mode):
                result = self.launch(EXAMPLE / "thunderid.sh", mode, inputs)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "ThunderID bootstrap completed.\n")

    def test_a_failed_bootstrap_fails_the_launcher_without_printing_an_input(self):
        result = self.launch(EXAMPLE / "thunderid.sh", "setup", {"DB_CONFIG_PASSWORD": "database-value"})
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr,
                         "ThunderID bootstrap failed with status 3. Check the reviewed bootstrap inputs.\n")
        self.assertNotIn("database-value", result.stdout + result.stderr)

    def test_the_base_launcher_refuses_an_empty_input_a_bad_name_and_no_database_password(self):
        for secrets, message in (
            ({"DB_CONFIG_PASSWORD": "database", "REGISTRAR_PASSWORD": DIRECTORY},
             "ThunderID input REGISTRAR_PASSWORD is not a regular file."),
            ({"DB_CONFIG_PASSWORD": "database", "OTHER_SECRET": "secret", "REGISTRAR_PASSWORD": "LINK:OTHER_SECRET"},
             "ThunderID input REGISTRAR_PASSWORD is not a regular file."),
            ({"DB_CONFIG_PASSWORD": "database", "REGISTRAR_PASSWORD": ""}, "Missing ThunderID input REGISTRAR_PASSWORD."),
            ({"DB_CONFIG_PASSWORD": "database", "lower-case": "x"}, "Unexpected ThunderID input name."),
            ({"REGISTRAR_PASSWORD": "one"}, "Missing ThunderID input DB_CONFIG_PASSWORD."),
        ):
            with self.subTest(message=message):
                result = self.launch(EXAMPLE / "thunderid.sh", "serve", secrets)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stderr.strip(), message)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
