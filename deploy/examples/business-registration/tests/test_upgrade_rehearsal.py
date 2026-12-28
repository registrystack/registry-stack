"""Check the certificate renewal and BReg package steps of the base recipe."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest

RECIPE = Path(__file__).resolve().parents[1]
README = RECIPE / "README.md"
BASH = shutil.which("bash")
YAML = os.environ.get("REFERENCE_YAML_MODULE")
PRODUCTS = ("breg", "casework")


def without_tls_termination(*files):
    """Leave the runtime files as v0.62.0 and earlier read them."""
    for path in files:
        text = path.read_text()
        lines = [line for line in text.splitlines(keepends=True) if not re.match(r"  (tlsTermination|networkExposure): ", line)]
        path.write_text("".join(lines))
        if path.read_text() == text:
            raise AssertionError(f"{path} had no member to remove")


def blocks():
    return re.findall(r"^ *<!-- (?:upgrade|online-backup): (\S+) -->\n *```bash\n(.*?)^ *```$", README.read_text(), re.M | re.S)


def shell(root, commands, **environment):
    cases = "".join(f"{name})\n{textwrap.dedent(body)};;\n" for name, body in blocks())
    script = f'''set -euo pipefail
docker() {{ printf 'docker must not run\\n' >&2; return 1; }}
block() {{
case "$1" in
{cases}
*) printf 'The page has no command block %s.\\n' "$1" >&2; exit 1 ;;
esac
}}
{commands}'''
    return subprocess.run([BASH, "-c", script], cwd=root, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                          env={"PATH": os.environ["PATH"], "HOME": str(root), **{k: str(v) for k, v in environment.items()}}, check=False)


class PageBlocks(unittest.TestCase):
    def test_every_marker_is_unique_and_its_block_is_valid_bash(self):
        names = re.findall(r"^ *<!-- (?:upgrade|online-backup): (\S+) -->$", README.read_text(), re.M)
        self.assertCountEqual(names, ["base-listener", "base-package", "base-same-instance", "certificate-dates",
                                      "renew-certificates", "issuer-dates", "sorting"])
        self.assertEqual(names, [name for name, _ in blocks()])
        for name, body in blocks():
            result = subprocess.run([BASH, "-n"], input=textwrap.dedent(body), capture_output=True, text=True, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ""), name)

    def test_a_missing_block_stops_the_run(self):
        with tempfile.TemporaryDirectory() as scratch:
            result = shell(scratch, "block no-such-block")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("The page has no command block no-such-block.", result.stderr)


SUDO = subprocess.run(["sudo", "-n", "true"], capture_output=True, check=False).returncode == 0 if shutil.which("sudo") else False


@unittest.skipUnless(SUDO and shutil.which("openssl"), "needs openssl and sudo without a password")
class Certificates(unittest.TestCase):
    """The renewal, on files with the owners that step 4 of the installation gives them."""

    copies = ("trust/https-ca.pem", "trust/postgres-ca.pem", "session/secrets/database-ca", "breg/rehearsal/secrets/database-ca",
              *(f"{product}/{part}/secrets/database-ca" for product in PRODUCTS for part in ("admin", "runtime")))
    leaves = {"app-tls/app": "IP:127.0.0.1", "issuer-tls/issuer": "DNS:identity.reference.test", "postgres/server": "DNS:postgres"}

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.config, self.ca = self.root / "input", self.root / "ca"
        self.ca.mkdir(0o700)
        self.authority(self.ca)
        for name in self.copies:
            (self.config / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(self.ca / "reference-ca.pem", self.config / name)
        for leaf, san in self.leaves.items():
            self.issue(self.ca, self.config / leaf, san)
        self.addCleanup(self.sudo, "chown", "-R", f"{os.getuid()}:{os.getgid()}", self.config)
        self.sudo("chown", "-R", "999:999", self.config / "postgres")
        self.sudo("chmod", "-R", "u=rwX,go=", self.config / "postgres")
        env_file = self.root / "reference.env"
        env_file.write_text(f"REFERENCE_CONFIG={self.config}\n")
        self.values = {"REFERENCE_ENV": env_file, "CONFIG": self.config, "REFERENCE_CA": self.ca}

    def sudo(self, *command):
        return subprocess.run(["sudo", "-n", *map(str, command)], check=True, capture_output=True, text=True).stdout

    def openssl(self, *command):
        subprocess.run(["openssl", *map(str, command)], check=True, capture_output=True)

    def authority(self, folder):
        self.openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", "/CN=CA",
                     "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", folder / "reference-ca.key", "-out", folder / "reference-ca.pem")

    def issue(self, ca, leaf, san):
        leaf.parent.mkdir(parents=True, exist_ok=True)
        extensions = self.root / "extensions"
        extensions.write_text(f"subjectAltName={san}\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n")
        self.openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=" + leaf.name,
                     "-keyout", f"{leaf}.key", "-out", self.root / "csr")
        self.openssl("x509", "-req", "-in", self.root / "csr", "-CA", ca / "reference-ca.pem", "-CAkey", ca / "reference-ca.key",
                     "-days", "1", "-extfile", extensions, "-out", f"{leaf}.crt")

    def state(self):
        """The owner, the mode and the checksum of every file, as root sees them."""
        listed = self.sudo("find", self.config, "-type", "f", "-printf", "%P %U:%G:%m\\n")
        sums = self.sudo("find", self.config, "-type", "f", "-exec", "sha256sum", "{}", "+")
        checksums = {line[66:].removeprefix(f"{self.config}/"): line[:64] for line in sums.splitlines()}
        return {name: (owner, checksums[name]) for name, owner in (line.split() for line in listed.splitlines())}

    def renew(self, stub="served() { sudo cat \"$CONFIG/$1\"; }", block="renew-certificates",
              shell_blocks='REFERENCE_CONFIG=$CONFIG; compose=(docker compose --env-file "$REFERENCE_ENV"); block base-same-instance'):
        # `openssl s_client` and the containers are stand-ins. The page's own checks read what `served` gives.
        return shell(self.root, """sudo() { command sudo -n "$@"; }
""" + stub + """
compose_stub() {
  printf 'compose %s\\n' "${*: -2}" >>"$HOME/calls"
  case "$*" in
  *' port edge 8080') echo 127.0.0.1:1 ;;
  *' port edge 9443') echo 127.0.0.1:2 ;;
  *s_client*) served postgres/server.crt ;;
  esac
}
docker() { compose_stub "$@"; }
openssl() {
  case "$*" in
  's_client -connect 127.0.0.1:1 '*) served app-tls/app.crt ;;
  's_client -connect 127.0.0.1:2 '*) served issuer-tls/issuer.crt ;;
  *) command openssl "$@" ;;
  esac
}
sleep() { :; }
""" + shell_blocks + """
block """ + block, **self.values)

    def extensions(self, leaf):
        return self.sudo("openssl", "x509", "-in", self.config / f"{leaf}.crt", "-noout", "-subject",
                         "-ext", "subjectAltName,extendedKeyUsage,basicConstraints")

    def ends_after(self, name, seconds):
        return subprocess.run(["sudo", "-n", "openssl", "x509", "-in", str(self.config / name), "-noout", "-checkend", str(seconds)],
                              capture_output=True, check=False).returncode == 0

    def test_the_renewal_changes_the_dates_and_no_owner_or_key(self):
        before = self.state()
        self.assertEqual(before["postgres/server.crt"][0], "999:999:600")
        extensions = {leaf: self.extensions(leaf) for leaf in self.leaves}
        self.assertEqual(self.renew(block="certificate-dates").stdout.count("Renew now: "), 5)
        for _ in range(2):  # A second run, as after an interruption, works too.
            result = self.renew()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Certificates renewed until notAfter=", result.stdout)
        after = self.state()
        self.assertEqual({name: owner for name, (owner, _) in before.items()}, {name: owner for name, (owner, _) in after.items()})
        changed = {name for name in after if after[name] != before[name]}
        self.assertEqual(changed, {*self.copies, *(leaf + ".crt" for leaf in self.leaves)})
        for name in changed:
            self.assertTrue(self.ends_after(name, 29 * 86400), name)
        self.assertEqual({after[name][1] for name in self.copies}, {after["trust/https-ca.pem"][1]})
        self.assertNotIn("Renew now", self.renew(block="certificate-dates").stdout)
        calls = (self.root / "calls").read_text()
        self.assertLess(calls.index("stop"), calls.index("120 --no-build"))
        self.assertIn("--runtime-config /run/breg/runtime.yaml", calls)
        self.assertEqual({leaf: self.extensions(leaf) for leaf in self.leaves}, extensions)
        self.sudo("cp", self.config / "postgres/server.crt", self.root / "server.crt")
        self.sudo("chmod", "0644", self.root / "server.crt")
        self.openssl("verify", "-purpose", "sslserver", "-verify_hostname", "postgres", "-CAfile", self.config / "trust/postgres-ca.pem",
                     self.root / "server.crt")

    def test_the_renewal_works_after_the_certificates_and_their_authority_ended(self):
        before = self.state()
        subprocess.run([BASH, str(RECIPE / "tests/end-certificates.sh"), str(self.config), str(self.ca)], check=True, capture_output=True)
        self.assertEqual({name: owner for name, (owner, _) in self.state().items()}, {name: owner for name, (owner, _) in before.items()})
        renewed = (*self.copies, *(leaf + ".crt" for leaf in self.leaves))
        for name in renewed:
            self.assertFalse(self.ends_after(name, 0), name)
        self.assertEqual(self.renew(block="certificate-dates").stdout.count("Renew now: "), 5)
        result = self.renew()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Certificates renewed until notAfter=", result.stdout)
        for name in renewed:
            self.assertTrue(self.ends_after(name, 29 * 86400), name)

    def test_the_base_recipe_renews_with_the_same_block(self):
        for product in PRODUCTS[1:]:
            shutil.rmtree(self.config / product)
        (self.config / "casework/audit").mkdir(parents=True)
        env_file = self.values["REFERENCE_ENV"]
        env_file.write_text(f"REFERENCE_CONFIG={self.config}\n")
        shell_blocks = """REFERENCE_CONFIG=$CONFIG; compose=(docker compose --env-file "$REFERENCE_ENV")
block base-same-instance"""
        self.values["REFERENCE_CA"] = self.ca
        before = self.state()
        result = self.renew(shell_blocks=shell_blocks)
        self.assertEqual(result.returncode, 0, result.stderr)
        after = self.state()
        self.assertEqual({name for name in after if after[name] != before[name]},
                         {name for name in after if name in self.copies or name.endswith(".crt")})
        env_file.write_text("REFERENCE_CONFIG=/another\n")
        result = self.renew(shell_blocks=shell_blocks)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("REFERENCE_CONFIG in this shell is not the one in", result.stderr)
        self.assertEqual(self.state(), after)

    def test_a_certificate_of_another_authority_or_a_missing_file_changes_nothing(self):
        other = self.root / "other"
        other.mkdir()
        self.authority(other)
        self.issue(other, self.config / "issuer-tls/issuer", "DNS:identity.reference.test")
        before = self.state()
        self.assertNotEqual(self.renew().returncode, 0)
        self.assertEqual(self.state(), before)
        self.issue(self.ca, self.config / "issuer-tls/issuer", "DNS:identity.reference.test")
        (self.config / "casework/runtime/secrets/database-ca").unlink()
        before = self.state()
        result = self.renew()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Stopped: casework/runtime/secrets/database-ca is not there.", result.stderr)
        self.assertEqual(self.state(), before)
        self.assertFalse((self.root / "calls").exists() and "stop" in (self.root / "calls").read_text())

    def test_a_service_that_still_shows_the_old_certificate_is_a_failure(self):
        shutil.copy(self.config / "issuer-tls/issuer.crt", self.root / "old.crt")
        result = self.renew("""served() { if [[ "$1" == issuer-tls/* ]]; then cat "$HOME/old.crt"; else sudo cat "$CONFIG/$1"; fi; }""")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("issuer does not serve its new certificate", result.stderr)
        self.assertNotIn("Certificates renewed until", result.stdout)


@unittest.skipUnless(YAML, "REFERENCE_YAML_MODULE is not set")
class BasePackage(unittest.TestCase):
    """The package step of the base recipe's upgrade, on an instance that was installed hours ago."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.config = self.root / "input"
        self.preview = self.root / "preview"
        shutil.copytree(RECIPE.parents[2] / "products/platform/examples/service-previews/business-registration", self.preview,
                        ignore=shutil.ignore_patterns("node_modules"))
        (self.preview / "node_modules").mkdir()
        (self.preview / "node_modules/yaml").symlink_to(Path(YAML).parents[1])
        for name in ("postgres", "session/secrets", "thunderid/bootstrap-secrets", "thunderid/secrets", "browser-passwords", "trust"):
            (self.config / name).mkdir(parents=True)
        (self.config / "trust/postgres-ca.pem").write_text("synthetic CA")
        self.node("claim-config.mjs", YAML, self.preview)
        self.node("prepare-inputs.mjs", "breg", self.config, YAML, self.preview / "project")
        self.rehearsal = self.config / "breg/rehearsal"
        self.database = self.root / "test-database"
        self.work = self.root / "work"
        self.work.mkdir()

    def node(self, script, *arguments):
        subprocess.run(["node", str(RECIPE / "tests" / script), *map(str, arguments)], check=True, capture_output=True, text=True)

    def package(self, *before):
        stub = f'node "{RECIPE}/tests/upgrade-build-stub.mjs" "{YAML}"'
        prelude = f"""compose_stub() {{
  if [[ "$1" == run ]]; then shift 3; set -- run "$@"; else set -- compose "$@"; fi
  {stub} "$@"
}}
compose=(compose_stub)"""
        steps = "".join(f"\nblock {name}" for name in (*before, "base-package"))
        return shell(self.root, prelude + steps, RECIPE=RECIPE, PREVIEW=self.preview, REFERENCE_CONFIG=self.config,
                          rehearsal=self.work, STUB_TEST_DATABASE=self.database)

    def test_the_package_is_built_after_the_tokens_of_the_installation_ended(self):
        self.node("expire-schema-test.mjs", self.rehearsal)
        self.database.write_text("used")
        before = {path: path.read_bytes() for path in self.config.rglob("*") if path.is_file() and self.rehearsal not in path.parents}
        result = self.package()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.config / "breg/admin/successor").is_dir())
        self.assertEqual({path: path.read_bytes() for path in before}, before)
        for token in (self.rehearsal / "secrets").glob("token-*"):
            self.assertEqual(token.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(token.read_text(), result.stdout + result.stderr)

    def test_an_older_instance_first_says_where_tls_ends(self):
        runtimes = [self.config / "breg" / name / "runtime.yaml" for name in ("admin", "rehearsal")]
        without_tls_termination(*runtimes)
        self.database.write_text("used")
        self.assertIn("`tlsTermination` is missing", self.package().stderr)
        self.database.write_text("used")
        result = self.package("base-listener")
        self.assertEqual(result.returncode, 0, result.stderr)
        for path in runtimes:
            self.assertEqual(path.read_text().count("tlsTermination: loopback-plaintext"), 1)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_a_leftover_successor_stops_the_step(self):
        (self.config / "breg/admin/successor").mkdir(parents=True)
        self.database.write_text("used")
        result = self.package()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("breg/admin/successor already exists.", result.stderr)
        self.assertEqual(self.database.read_text(), "used")
