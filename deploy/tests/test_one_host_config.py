import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEPLOY))
from one_host_config import ConfigError, override_origins  # noqa: E402

SCRIPT = DEPLOY / "one_host_config.py"
COMPOSE_SESSION = DEPLOY / "examples" / "business-registration" / "session.yaml"
COMPOSE_BREG = DEPLOY / "examples" / "business-registration" / "breg-runtime.yaml"
COMPOSE_IDENTITY = DEPLOY / "examples" / "business-registration" / "identity-deployment.yaml"
COMPANIONS = ["--breg-runtime", str(COMPOSE_BREG), "--identity-deployment", str(COMPOSE_IDENTITY)]
CHART_PATHS = [
    ("  bind: 127.0.0.1:8100", "  bind: 0.0.0.0:8080"),
    ("  tlsTermination: loopback-plaintext", "  tlsTermination: operator-controlled-upstream"),
    ("  networkExposure: private-address", "  networkExposure: container-private"),
    ("    root: /run/breg/secrets", "    root: /etc/breg-secrets"),
    ("  root: /run/breg/package", "  root: /var/lib/breg/package"),
    ("  path: /var/lib/breg/audit.jsonl", "  path: /var/log/breg/audit.jsonl"),
]
UPSTREAMS = [
    "--upstream", "registry=127.0.0.1:8100",
    "--upstream", "pages=127.0.0.1:8200",
]

# A stand-in for the registry-session executable. It records each call and
# writes a gateway that depends on every argument and on the runtime file, so
# a test sees exactly what the generator passed and generated.
FAKE_SESSION = textwrap.dedent("""\
    #!/usr/bin/env python3
    import hashlib, json, os, sys
    args = sys.argv[1:]
    with open(os.environ["FAKE_SESSION_LOG"], "a") as log:
        log.write(json.dumps(args) + "\\n")
    runtime = open(args[1], "rb").read()
    if os.environ.get("FAKE_SESSION_REFUSE") in args:
        print("refused by the fake session", file=sys.stderr)
        sys.exit(1)
    if "check" in args and "json" in args:
        code = os.environ.get("FAKE_SESSION_WARNING", "platform.session-runtime.internal-door-unspecified")
        path = "/gateway/internalDoors/functions" if b"0.0.0.0:8130" in runtime else "/gateway/internalDoors/review"
        diagnostics = []
        if b"0.0.0.0:8130" in runtime or b"0.0.0.0:8131" in runtime:
            diagnostics.append({"severity": "warning", "code": code,
                                "path": os.environ.get("FAKE_SESSION_WARNING_PATH", path)})
        print(json.dumps({"diagnostics": diagnostics}))
    if "--standalone-out" in args:
        out = args[args.index("--standalone-out") + 1]
        rest = [a for a in args[2:] if a != out]
        document = {"args": rest, "runtime": hashlib.sha256(runtime).hexdigest()}
        open(out, "w").write(json.dumps(document, indent=2) + "\\n")
""")


class GeneratorTest(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp(prefix="one-host-config-")).resolve()
        self.session = self.scratch / "registry-session"
        self.session.write_text(FAKE_SESSION)
        self.session.chmod(0o755)
        self.log = self.scratch / "calls.jsonl"
        self.env = {**os.environ, "FAKE_SESSION_LOG": str(self.log)}
        self.env.pop("FAKE_SESSION_REFUSE", None)

    def tearDown(self):
        for path in sorted(self.scratch.rglob("*"), reverse=True):
            path.unlink() if path.is_file() else path.rmdir()
        self.scratch.rmdir()

    def generate(self, *extra, mode="--output", target=None, env=None):
        target = target or self.scratch / "out"
        command = [
            sys.executable, "-I", str(SCRIPT), "--session-bin", str(self.session),
            "--source", str(COMPOSE_SESSION), "--listen", "127.0.0.1:8443", *UPSTREAMS,
            *extra, mode, str(target),
        ]
        return subprocess.run(command, capture_output=True, text=True, env=env or self.env, check=False)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_unchanged_source_is_copied_byte_for_byte_and_checked(self):
        result = self.generate("--tls-certificate", "/run/tls/app.crt", "--tls-key", "/run/tls/app.key")
        self.assertEqual(result.returncode, 0, result.stderr)
        out = self.scratch / "out"
        self.assertEqual((out / "session.yaml").read_bytes(), COMPOSE_SESSION.read_bytes())
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["envoy.json", "session.yaml"])
        runtime = str(out / "session.yaml")
        calls = self.calls()
        self.assertEqual([c[2:4] for c in calls], [["check", "--posture"], ["gateway", "envoy"], ["gateway", "envoy"]])
        self.assertEqual(calls[0][4:], ["production", "--deny-warnings"])
        generate, verify = calls[1], calls[2]
        self.assertEqual(generate[4:6], ["--posture", "production"])
        self.assertEqual(
            generate[generate.index("--listen"):],
            ["--listen", "127.0.0.1:8443", *UPSTREAMS,
             "--tls-certificate", "/run/tls/app.crt", "--tls-key", "/run/tls/app.key"],
        )
        self.assertEqual(verify[4:7], ["--posture", "production", "--verify-assembled"])
        # Every call reads the staged copy, never the source path.
        for call in calls:
            self.assertEqual(call[0], "--runtime-config")
            self.assertNotEqual(call[1], str(COMPOSE_SESSION))
            self.assertNotEqual(call[1], runtime)
        document = json.loads((out / "envoy.json").read_text())
        self.assertNotIn(str(self.scratch), json.dumps(document))

    def test_page_only_source_generates_without_door_warnings(self):
        source = self.scratch / "page-only.yaml"
        recipe = COMPOSE_SESSION.parent / "reviewed-notice" / "session.yaml"
        source.write_text(recipe.read_text().replace("listener:\n", "listener:\n  networkExposure: private-address\n", 1))
        result = self.generate("--source", str(source), "--chart-pages")
        self.assertEqual(result.returncode, 0, result.stderr)
        written = (self.scratch / "out" / "session.yaml").read_text()
        self.assertIn("  networkExposure: container-private", written)
        self.assertNotIn("functionHost:", written)
        self.assertIn("--deny-warnings", self.calls()[0])

    def test_page_only_conversion_refuses_function_source(self):
        result = self.generate("--chart-pages")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("page-only Session source", result.stderr)

    def test_page_only_conversion_refuses_indirect_gateway_members(self):
        source = self.scratch / "indirect.yaml"
        source.write_text(COMPOSE_SESSION.read_text().replace("  functionHost:", '  "functionHost":', 1))
        result = self.generate("--source", str(source), "--chart-pages")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("plain gateway and top-level keys", result.stderr)

    def test_functions_door_addresses_are_translated_for_the_chart(self):
        result = self.generate("--chart-functions-door")
        self.assertEqual(result.returncode, 0, result.stderr)
        written = (self.scratch / "out" / "session.yaml").read_text()
        self.assertIn("  networkExposure: container-private", written)
        self.assertEqual(written, COMPOSE_SESSION.read_text()
                         .replace("networkExposure: private-address", "networkExposure: container-private")
                         .replace("unix:/run/registry/functions/host.sock", "127.0.0.1:8300")
                         .replace("unix:/run/registry/doors/functions/functions.sock", "0.0.0.0:8130"))

    def test_review_door_address_is_translated_for_the_chart(self):
        source = COMPOSE_SESSION.parent / "reviewed-source" / "session.yaml"
        result = self.generate("--source", str(source), "--chart-review-door")
        self.assertEqual(result.returncode, 0, result.stderr)
        written = (self.scratch / "out" / "session.yaml").read_text()
        self.assertIn("  networkExposure: container-private", written)
        self.assertIn("    review: 0.0.0.0:8131", written)
        self.assertNotIn("functions:", written)
        self.assertIn("--format", self.calls()[0])

    def test_the_chart_review_door_does_not_accept_an_unrelated_door_warning(self):
        source = COMPOSE_SESSION.parent / "reviewed-source" / "session.yaml"
        result = self.generate("--source", str(source), "--chart-review-door",
                               env={**self.env, "FAKE_SESSION_WARNING_PATH": "/gateway/internalDoors/functions"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected diagnostic", result.stderr)

    def test_the_chart_functions_door_allows_only_its_own_warning(self):
        result = self.generate("--chart-functions-door",
                               env={**self.env, "FAKE_SESSION_WARNING": "platform.session-runtime.other"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("platform.session-runtime.other", result.stderr)

    def test_overrides_change_only_the_origins(self):
        result = self.generate("--public-origin", "https://apply.example.org",
                               "--issuer-origin", "https://id.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)
        written = (self.scratch / "out" / "session.yaml").read_text().splitlines()
        source = COMPOSE_SESSION.read_text().splitlines()
        changed = [(a, b) for a, b in zip(source, written, strict=True) if a != b]
        self.assertEqual(len(source), len(written))
        self.assertEqual(changed[0], ("publicOrigin: https://127.0.0.1:8443",
                                      "publicOrigin: https://apply.example.org"))
        self.assertEqual(
            [b for _, b in changed[1:]],
            [
                "  id: https://id.example.org",
                "  authorization: https://id.example.org/oauth2/authorize",
                "  endSession: https://id.example.org/oauth2/logout",
                "  token: https://id.example.org/oauth2/token",
                "  revocation: https://id.example.org/oauth2/revoke",
                "  jwks: https://id.example.org/oauth2/jwks",
            ],
        )

    def changed(self, source, name):
        before = source.read_text().splitlines()
        after = (self.scratch / "out" / name).read_text().splitlines()
        self.assertEqual(len(before), len(after), name)
        return [(a, b) for a, b in zip(before, after, strict=True) if a != b]

    def test_breg_runtime_and_identity_take_the_chart_origins(self):
        result = self.generate(*COMPANIONS, "--public-origin", "https://apply.example.org",
                               "--issuer-origin", "https://id.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)
        out = self.scratch / "out"
        self.assertEqual(sorted(p.name for p in out.iterdir()),
                         ["breg-runtime.yaml", "envoy.json", "identity-deployment.yaml", "session.yaml"])
        self.assertCountEqual(self.changed(COMPOSE_BREG, "breg-runtime.yaml"), [
            *CHART_PATHS,
            ("  publicOrigin: https://127.0.0.1:8443/registry/businesses",
             "  publicOrigin: https://apply.example.org/registry/businesses"),
            ("        issuer: https://identity.reference.test:9443", "        issuer: https://id.example.org"),
        ])
        self.assertEqual(self.changed(COMPOSE_IDENTITY, "identity-deployment.yaml"), [
            ("    origin: https://127.0.0.1:8443", "    origin: https://apply.example.org"),
            ("    redirectUris: [https://127.0.0.1:8443/session/callback]",
             "    redirectUris: [https://apply.example.org/session/callback]"),
            ("    postLogoutRedirectUris: [https://127.0.0.1:8443/session/signed-out]",
             "    postLogoutRedirectUris: [https://apply.example.org/session/signed-out]"),
        ])
        for name in ("breg-runtime.yaml", "identity-deployment.yaml"):
            text = (out / name).read_text()
            self.assertNotIn("127.0.0.1:8443", text, name)
            self.assertNotIn("identity.reference.test", text, name)
            self.assertEqual(stat.S_IMODE((out / name).stat().st_mode), 0o644, name)

    def test_without_overrides_breg_takes_only_the_chart_paths(self):
        result = self.generate(*COMPANIONS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertCountEqual(self.changed(COMPOSE_BREG, "breg-runtime.yaml"), CHART_PATHS)
        self.assertEqual((self.scratch / "out" / "identity-deployment.yaml").read_bytes(),
                         COMPOSE_IDENTITY.read_bytes())

    def test_companions_must_name_the_session_origins(self):
        breg = COMPOSE_BREG.read_text()
        identity = COMPOSE_IDENTITY.read_text()
        cases = {
            "breg-public": ("--breg-runtime", breg.replace("https://127.0.0.1:8443/", "https://127.0.0.1:9443/")),
            "breg-issuer": ("--breg-runtime", breg.replace("identity.reference.test", "other.reference.test")),
            "identity-origin": ("--identity-deployment", identity.replace("https://127.0.0.1:8443", "https://127.0.0.2:8443")),
        }
        for name, (flag, text) in cases.items():
            with self.subTest(name=name):
                drifted = self.scratch / f"{name}.yaml"
                drifted.write_text(text)
                result = self.generate(flag, str(drifted), "--public-origin", "https://apply.example.org")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("session.yaml", result.stderr)
                self.assertFalse((self.scratch / "out").exists())

    def test_a_comment_does_not_stand_in_for_a_drifted_member(self):
        breg = COMPOSE_BREG.read_text()
        identity = COMPOSE_IDENTITY.read_text()
        old_issuer = "https://identity.reference.test:9443"
        old_public = "https://127.0.0.1:8443"
        cases = {
            "breg-issuer": ("--breg-runtime", breg.replace(old_issuer, "https://other.reference.test:9443")
                            + f"# issuer was {old_issuer}\n"),
            "breg-public": ("--breg-runtime", breg.replace(old_public + "/", "https://127.0.0.1:9443/")
                            + f"# public origin was {old_public}/registry/businesses\n"),
            "identity-origin": ("--identity-deployment", identity.replace(old_public, "https://127.0.0.2:8443")
                                + f"# origin was {old_public}\n"),
            "identity-one-redirect": ("--identity-deployment", identity.replace(
                old_public + "/session/signed-out", "https://127.0.0.2:8443/session/signed-out")),
        }
        for name, (flag, text) in cases.items():
            for overrides in ((), ("--public-origin", "https://apply.example.org",
                                   "--issuer-origin", "https://id.example.org")):
                with self.subTest(name=name, overrides=bool(overrides)):
                    drifted = self.scratch / f"{name}.yaml"
                    drifted.write_text(text)
                    result = self.generate(flag, str(drifted), *overrides)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("session.yaml", result.stderr)
                    self.assertFalse((self.scratch / "out").exists())

    def test_origins_are_refused_before_any_companion_is_read(self):
        drifted = self.scratch / "drifted.yaml"
        drifted.write_text(COMPOSE_BREG.read_text().replace("identity.reference.test", "other.reference.test"))
        missing = self.scratch / "missing.yaml"
        for flag in ("--public-origin", "--issuer-origin"):
            for origin in ("https://bad\\1", "https://bad\\g<0>.example", "https://Apply.example.org",
                           "https://identity.example.org:65536", "https://identity.example.org:0",
                           "https://identity..example.org", "https://-identity.example.org",
                           "https://tenant.123", "https://tenant.1.2.3", "https://127.000.0.1",
                           "https://tenant.0x1", "https://127.0.0.0x1", "https://tenant.0x"):
                with self.subTest(flag=flag, origin=origin, source="missing"):
                    result = self.generate("--source", str(missing), flag, origin)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(f"{flag} must be", result.stderr)
                for companion in (str(drifted), str(missing)):
                    with self.subTest(flag=flag, origin=origin, companion=companion):
                        result = self.generate("--breg-runtime", companion, "--identity-deployment", companion,
                                               flag, origin)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertIn(f"{flag} must be", result.stderr)
                        self.assertNotIn("Traceback", result.stderr)
                        self.assertFalse((self.scratch / "out").exists())

    def refused(self, flag, text, *names):
        companion = self.scratch / "companion.yaml"
        companion.write_text(text)
        for overrides in ((), ("--public-origin", "https://apply.example.org",
                               "--issuer-origin", "https://id.example.org")):
            with self.subTest(overrides=bool(overrides)):
                result = self.generate(flag, str(companion), *overrides)
                self.assertEqual(result.returncode, 1, result.stderr)
                for name in names:
                    self.assertIn(name, result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertFalse((self.scratch / "out").exists())

    def test_every_issuer_entry_is_checked_whatever_its_id(self):
        breg = COMPOSE_BREG.read_text()
        backup = ("    issuers:\n      backup-issuer:\n        issuer: https://other.reference.test:9443\n"
                  "        audience: urn:example:business-register\n")
        self.refused("--breg-runtime", breg.replace("    issuers:\n", backup),
                     "authentication.oidc.issuers.backup-issuer.issuer", "https://other.reference.test:9443")

    def test_an_issuer_id_with_an_underscore_is_rewritten(self):
        breg = self.scratch / "breg.yaml"
        breg.write_text(COMPOSE_BREG.read_text().replace("      thunderid:\n", "      thunder_id:\n"))
        result = self.generate("--breg-runtime", str(breg), "--issuer-origin", "https://id.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)
        written = (self.scratch / "out" / "breg-runtime.yaml").read_text()
        self.assertIn("      thunder_id:\n        issuer: https://id.example.org\n", written)
        self.assertNotIn("identity.reference.test", written)

    def test_a_path_scoped_issuer_keeps_its_path(self):
        breg = self.scratch / "breg.yaml"
        breg.write_text(COMPOSE_BREG.read_text().replace(
            "issuer: https://identity.reference.test:9443\n", "issuer: https://identity.reference.test:9443/realms/main\n"))
        unchanged = self.generate("--breg-runtime", str(breg), target=self.scratch / "unchanged")
        self.assertEqual(unchanged.returncode, 0, unchanged.stderr)
        result = self.generate("--breg-runtime", str(breg), "--issuer-origin", "https://id.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)
        written = (self.scratch / "out" / "breg-runtime.yaml").read_text()
        self.assertIn("        issuer: https://id.example.org/realms/main\n", written)

    def test_spaces_after_a_colon_are_one_separator(self):
        breg = self.scratch / "breg.yaml"
        breg.write_text(COMPOSE_BREG.read_text().replace(
            "issuer: https://identity.reference.test:9443\n", "issuer:  https://identity.reference.test:9443\n"))
        result = self.generate("--breg-runtime", str(breg), "--issuer-origin", "https://id.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("        issuer:  https://id.example.org\n",
                      (self.scratch / "out" / "breg-runtime.yaml").read_text())

    def test_a_colon_in_an_inline_comment_is_not_a_mapping(self):
        breg = self.scratch / "breg.yaml"
        breg.write_text(COMPOSE_BREG.read_text().replace(
            "audience: urn:example:business-register\n", "audience: urn:example:business-register # bound to: BReg\n"))
        result = self.generate("--breg-runtime", str(breg), "--issuer-origin", "https://id.example.org",
                               target=self.scratch / "commented")
        self.assertEqual(result.returncode, 0, result.stderr)
        written = (self.scratch / "commented" / "breg-runtime.yaml").read_text()
        self.assertIn("        issuer: https://id.example.org\n", written)
        self.assertIn("audience: urn:example:business-register # bound to: BReg\n", written)
        # A line holding an origin still takes no inline comment.
        identity = COMPOSE_IDENTITY.read_text().replace(
            "    origin: https://127.0.0.1:8443\n", "    origin: https://127.0.0.1:8443 # note: loopback\n")
        line = 1 + identity.split("\n").index("    origin: https://127.0.0.1:8443 # note: loopback")
        self.refused("--identity-deployment", identity,
                     f"line {line}, write sessionApps.origin without an inline comment.")

    def test_an_old_origin_closing_a_flow_mapping_elsewhere_is_refused(self):
        identity = self.scratch / "identity.yaml"
        identity.write_text(COMPOSE_IDENTITY.read_text() + "x-note: {seen: https://127.0.0.1:8443}\n")
        result = self.generate("--identity-deployment", str(identity), "--public-origin", "https://apply.example.org")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("x-note", result.stderr)
        self.assertFalse((self.scratch / "out").exists())

    def test_a_scalar_member_as_a_list_or_an_empty_list_is_refused_by_line(self):
        breg = COMPOSE_BREG.read_text()
        identity = COMPOSE_IDENTITY.read_text()
        public = "https://127.0.0.1:8443"
        cases = {
            "public origin list": ("--breg-runtime", breg.replace(
                f"publicOrigin: {public}/registry/businesses", f"publicOrigin: [{public}/registry/businesses]"),
                "listener.publicOrigin"),
            "issuer list": ("--breg-runtime", breg.replace(
                "issuer: https://identity.reference.test:9443", "issuer: [https://identity.reference.test:9443]"),
                "authentication.oidc.issuers.thunderid.issuer"),
            "session origin list": ("--identity-deployment", identity.replace(
                f"origin: {public}\n", f"origin: [{public}]\n"), "sessionApps.origin"),
            "public origin block list": ("--breg-runtime", breg.replace(
                f"  publicOrigin: {public}/registry/businesses\n",
                f"  publicOrigin:\n    - {public}/registry/businesses\n"), "listener.publicOrigin"),
            "issuer block list": ("--breg-runtime", breg.replace(
                "        issuer: https://identity.reference.test:9443\n",
                "        issuer:\n          - https://identity.reference.test:9443\n"),
                "authentication.oidc.issuers.thunderid.issuer"),
            "session origin block list": ("--identity-deployment", identity.replace(
                f"    origin: {public}\n", f"    origin:\n      - {public}\n"), "sessionApps.origin"),
            "tab-only redirects": ("--identity-deployment", identity.replace(
                f"redirectUris: [{public}/session/callback]", "redirectUris: [\t]"), "sessionApps.redirectUris"),
            "redirect scalar": ("--identity-deployment", identity.replace(
                f"redirectUris: [{public}/session/callback]", f"redirectUris: {public}/session/callback"),
                "sessionApps.redirectUris"),
            "nested redirect list": ("--identity-deployment", identity.replace(
                f"    redirectUris: [{public}/session/callback]\n",
                f"    redirectUris:\n      - [{public}/session/callback]\n"), "sessionApps.redirectUris"),
            "empty redirect item": ("--identity-deployment", identity.replace(
                f"    redirectUris: [{public}/session/callback]\n", "    redirectUris:\n      - \n"),
                "sessionApps.redirectUris"),
            "mapping in a flow redirect": ("--identity-deployment", identity.replace(
                f"redirectUris: [{public}/session/callback]", f"redirectUris: [{public}/session/callback: placeholder]"),
                "sessionApps.redirectUris"),
            "mapping in a block redirect": ("--identity-deployment", identity.replace(
                f"    redirectUris: [{public}/session/callback]\n",
                f"    redirectUris:\n      - {public}/session/callback: placeholder\n"), "sessionApps.redirectUris"),
            "empty redirects": ("--identity-deployment", identity.replace(
                f"redirectUris: [{public}/session/callback]", "redirectUris: []"), "sessionApps.redirectUris"),
            "blank redirects": ("--identity-deployment", identity.replace(
                f"postLogoutRedirectUris: [{public}/session/signed-out]", "postLogoutRedirectUris: [ , ]"),
                "sessionApps.postLogoutRedirectUris"),
        }
        for case, (flag, text, path) in cases.items():
            with self.subTest(case=case):
                self.refused(flag, text, path, "line ")

    def test_a_child_under_a_one_value_member_is_refused_by_line(self):
        breg = COMPOSE_BREG.read_text()
        identity = COMPOSE_IDENTITY.read_text()
        second = ("  - id: second-app\n    clientSecretRef: secret:env/SECOND_CLIENT_SECRET\n"
                  "    origin: https://127.0.0.1:8443\n"
                  "    redirectUris: [https://127.0.0.1:8443/session/callback]\n"
                  "    postLogoutRedirectUris: [https://127.0.0.1:8443/session/signed-out]\n")
        # Each member: flag, text, its line, its path.
        members = {
            "session origin": ("--identity-deployment", identity, "    origin: https://127.0.0.1:8443\n",
                               "sessionApps.origin"),
            "public origin": ("--breg-runtime", breg, "  publicOrigin: https://127.0.0.1:8443/registry/businesses\n",
                              "listener.publicOrigin"),
            "issuer": ("--breg-runtime", breg, "        issuer: https://identity.reference.test:9443\n",
                       "authentication.oidc.issuers.thunderid.issuer"),
        }
        for member, (flag, text, line, path) in members.items():
            indent = line[:len(line) - len(line.lstrip(" "))]
            key, value = line.strip().split(": ", 1)
            children = {
                "list of mappings": f"{indent}{key}:\n{indent}  - nested: {value}\n",
                "mapping": f"{indent}{key}:\n{indent}  nested: {value}\n",
                # A good value, then the member again holding another deployment's origin.
                "duplicated with a child": f"{line}{indent}{key}:\n{indent}  nested: https://other.example.org\n",
            }
            for child, written in children.items():
                cases = {"alone": text.replace(line, written)}
                if member == "session origin":
                    cases["beside a good app"] = cases["alone"].replace("users:\n", second + "users:\n")
                for case, changed in cases.items():
                    with self.subTest(member=member, child=child, case=case):
                        number = 1 + next(index for index, row in enumerate(changed.split("\n")) if "nested: " in row)
                        self.refused(flag, changed, f"line {number}, write {path} as one value, not a list.")

    def test_a_file_without_an_origin_member_is_refused(self):
        breg = COMPOSE_BREG.read_text()
        identity = COMPOSE_IDENTITY.read_text()
        cases = {
            "public origin": ("--breg-runtime", breg.replace(
                "  publicOrigin: https://127.0.0.1:8443/registry/businesses\n", ""), "listener.publicOrigin"),
            "session origin": ("--identity-deployment", identity.replace(
                "    origin: https://127.0.0.1:8443\n", ""), "sessionApps.origin"),
            "redirects": ("--identity-deployment", identity.replace(
                "    redirectUris: [https://127.0.0.1:8443/session/callback]\n", ""), "sessionApps.redirectUris"),
            "sign-out redirects": ("--identity-deployment", identity.replace(
                "    postLogoutRedirectUris: [https://127.0.0.1:8443/session/signed-out]\n", ""),
                "sessionApps.postLogoutRedirectUris"),
        }
        for case, (flag, text, path) in cases.items():
            with self.subTest(case=case):
                self.refused(flag, text, path)

    def test_a_session_app_may_start_with_its_origin(self):
        identity = self.scratch / "identity.yaml"
        identity.write_text(COMPOSE_IDENTITY.read_text().replace(
            "  - id: business-registrar\n    clientSecretRef: secret:env/REGISTRAR_CLIENT_SECRET\n"
            "    origin: https://127.0.0.1:8443\n",
            "  - origin: https://127.0.0.1:8443\n    id: business-registrar\n"
            "    clientSecretRef: secret:env/REGISTRAR_CLIENT_SECRET\n"))
        result = self.generate("--identity-deployment", str(identity), "--public-origin", "https://apply.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("  - origin: https://apply.example.org\n    id: business-registrar\n",
                      (self.scratch / "out" / "identity-deployment.yaml").read_text())

    def test_each_session_app_holds_its_origin_and_redirects(self):
        identity = COMPOSE_IDENTITY.read_text()
        second = ("  - id: second-app\n    clientSecretRef: secret:env/SECOND_CLIENT_SECRET\n"
                  "    origin: https://127.0.0.1:8443\n"
                  "    redirectUris: [https://127.0.0.1:8443/session/callback]\n"
                  "    postLogoutRedirectUris: [https://127.0.0.1:8443/session/signed-out]\n")
        cases = {
            "no origin": second.replace("    origin: https://127.0.0.1:8443\n", ""),
            "no redirects": second.replace("    redirectUris: [https://127.0.0.1:8443/session/callback]\n", ""),
            "a scalar app": "  - second-app\n",
        }
        for case, app in cases.items():
            with self.subTest(case=case):
                self.refused("--identity-deployment", identity.replace("users:\n", app + "users:\n"),
                             "line 16", "entry there must hold sessionApps.")
        empty = second.replace(" [https://127.0.0.1:8443/session/signed-out]\n", "\n")
        self.refused("--identity-deployment", identity.replace("users:\n", empty + "users:\n"),
                     "line 20, sessionApps.postLogoutRedirectUris has no value.")

    def test_an_empty_member_or_entry_is_refused_by_its_line(self):
        public = "https://127.0.0.1:8443"
        issuer = "https://identity.reference.test:9443"
        origin = f"    origin: {public}\n"
        redirects = f"    redirectUris: [{public}/session/callback]\n"
        issuer_path = "authentication.oidc.issuers.thunderid.issuer"
        one = "Write it as one value, not a list."
        uris = "Write it as a flat list of at least one URI."
        # Each case: flag, the line to replace, what replaces it, the offending line, the refusal.
        cases = {
            "comment-only origin": ("--identity-deployment", origin, "    origin: # later\n", "    origin: # later",
                                    f"sessionApps.origin has no value. {one}"),
            "empty origin": ("--identity-deployment", origin, "    origin:\n", "    origin:",
                             f"sessionApps.origin has no value. {one}"),
            "comment-only issuer": ("--breg-runtime", f"        issuer: {issuer}\n", "        issuer: # later\n",
                                    "        issuer: # later", f"{issuer_path} has no value. {one}"),
            "issuer with an empty dash": ("--breg-runtime", f"        issuer: {issuer}\n",
                                          "        issuer:\n          - \n", "          - ",
                                          f"write {issuer_path} as one value, not a list."),
            "issuer with a comment-only dash": ("--breg-runtime", f"        issuer: {issuer}\n",
                                                "        issuer:\n          - # later\n", "          - # later",
                                                f"write {issuer_path} as one value, not a list."),
            "empty redirect": ("--identity-deployment", redirects, "    redirectUris:\n", "    redirectUris:",
                               f"sessionApps.redirectUris has no value. {uris}"),
            "comment-only redirect": ("--identity-deployment", redirects, "    redirectUris: # later\n",
                                      "    redirectUris: # later", f"sessionApps.redirectUris has no value. {uris}"),
            **{f"blank entry {entries}": (
                "--identity-deployment", redirects, f"    redirectUris: [{entries}]\n", f"    redirectUris: [{entries}]",
                "remove the empty entry from sessionApps.redirectUris.")
               for entries in (f"{public}/a, ,{public}/b", f"{public}/a, , ", f", {public}/a")},
        }
        for case, (flag, line, written, marker, refusal) in cases.items():
            with self.subTest(case=case):
                source = COMPOSE_BREG if flag == "--breg-runtime" else COMPOSE_IDENTITY
                text = source.read_text().replace(line, written)
                number = 1 + text.split("\n").index(marker)
                self.refused(flag, text, f"companion.yaml: line {number}, {refusal}\n")

    def test_a_value_from_another_deployment_is_refused_by_its_line(self):
        text = COMPOSE_IDENTITY.read_text().replace(
            "    origin: https://127.0.0.1:8443\n", "    origin: https://127.0.0.2:8443\n")
        number = 1 + text.split("\n").index("    origin: https://127.0.0.2:8443")
        self.refused("--identity-deployment", text,
                     f"line {number}, sessionApps.origin is https://127.0.0.2:8443, not https://127.0.0.1:8443, ")

    def test_trailing_spaces_comments_and_a_last_comma_are_accepted(self):
        breg, identity = COMPOSE_BREG.read_text(), COMPOSE_IDENTITY.read_text()
        public = "https://127.0.0.1:8443"
        breg_issuer = "        issuer: https://identity.reference.test:9443"
        clients = "        allowedClients: [business-registrar]"
        # Each case: flag, the line to replace, what replaces it, and what the chart's copy then holds.
        cases = {
            "spaces after the public origin": (
                "--breg-runtime", f"  publicOrigin: {public}/registry/businesses",
                f"  publicOrigin: {public}/registry/businesses  ",
                "  publicOrigin: https://apply.example.org/registry/businesses  "),
            "tab after the issuer": (
                "--breg-runtime", breg_issuer, breg_issuer + "\t", "        issuer: https://id.example.org\t"),
            "spaces after a quoted origin": (
                "--identity-deployment", f"    origin: {public}", f'    origin: "{public}" ',
                '    origin: "https://apply.example.org" '),
            "last comma": (
                "--identity-deployment", f"    redirectUris: [{public}/session/callback]",
                f"    redirectUris: [{public}/session/callback, ]",
                "    redirectUris: [https://apply.example.org/session/callback]"),
            "comment before a redirect list": (
                "--identity-deployment", f"    redirectUris: [{public}/session/callback]",
                f"    redirectUris: # one for each app\n    - {public}/session/callback",
                "    redirectUris: # one for each app\n    - https://apply.example.org/session/callback"),
            "comment after a flow list": ("--breg-runtime", clients, clients + " # one", clients + " # one"),
            "comment after a quoted scalar": (
                "--breg-runtime", clients, clients + "\n        note: \"a: b\" # quoted",
                clients + "\n        note: \"a: b\" # quoted"),
            "comment before a list without indent": (
                "--breg-runtime", clients, "        allowedClients: # one\n        - business-registrar",
                "        allowedClients: # one\n        - business-registrar"),
        }
        for number, (case, (flag, line, written, expected)) in enumerate(cases.items()):
            with self.subTest(case=case):
                source, name = ((breg, "breg-runtime.yaml") if flag == "--breg-runtime"
                                else (identity, "identity-deployment.yaml"))
                self.assertIn(line + "\n", source)
                companion = self.scratch / "companion.yaml"
                companion.write_text(source.replace(line + "\n", written + "\n"))
                target = self.scratch / f"accepted{number}"
                result = self.generate(flag, str(companion), "--public-origin", "https://apply.example.org",
                                       "--issuer-origin", "https://id.example.org", target=target)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("\n" + expected + "\n", (target / name).read_text())

    def test_an_empty_item_under_a_second_apps_member_is_refused(self):
        identity = COMPOSE_IDENTITY.read_text()
        second = ("  - id: second-app\n    clientSecretRef: secret:env/SECOND_CLIENT_SECRET\n"
                  "    origin: https://127.0.0.1:8443\n"
                  "    redirectUris: [https://127.0.0.1:8443/session/callback]\n"
                  "    postLogoutRedirectUris: [https://127.0.0.1:8443/session/signed-out]\n")
        members = {
            "origin": "    origin: https://127.0.0.1:8443\n",
            "redirectUris": "    redirectUris: [https://127.0.0.1:8443/session/callback]\n",
            "postLogoutRedirectUris": "    postLogoutRedirectUris: [https://127.0.0.1:8443/session/signed-out]\n",
        }
        for member, line in members.items():
            for separator in (" ", "\t"):
                with self.subTest(member=member, separator=repr(separator)):
                    app = second.replace(line, f"    {member}:\n      -{separator}\n")
                    text = identity.replace("users:\n", app + "users:\n")
                    dash = 1 + text.split("\n").index(f"      -{separator}")
                    # origin holds one value, so an item there is the wrong shape, not a missing URI.
                    expected = (f"write sessionApps.{member} as one value, not a list." if member == "origin"
                                else f"write a URI after the dash of this sessionApps.{member} item.")
                    self.refused("--identity-deployment", text, f"line {dash}, {expected}")

    def test_a_comment_only_item_is_an_empty_item(self):
        identity = COMPOSE_IDENTITY.read_text()
        for member, uri in (("redirectUris", "https://127.0.0.1:8443/session/callback"),
                            ("postLogoutRedirectUris", "https://127.0.0.1:8443/session/signed-out")):
            for comment in ("- # add another callback", "-\t# add another callback"):
                with self.subTest(member=member, comment=comment):
                    text = identity.replace(f"    {member}: [{uri}]\n",
                                            f"    {member}:\n      - {uri}\n      {comment}\n")
                    dash = 1 + text.split("\n").index(f"      {comment}")
                    self.refused("--identity-deployment", text,
                                 f"line {dash}, write a URI after the dash of this sessionApps.{member} item.")

    def test_a_mapping_item_in_a_redirect_list_is_refused_by_line(self):
        identity = COMPOSE_IDENTITY.read_text()
        for member, line in (
            ("redirectUris", "    redirectUris: [https://127.0.0.1:8443/session/callback]\n"),
            ("postLogoutRedirectUris", "    postLogoutRedirectUris: [https://127.0.0.1:8443/session/signed-out]\n"),
        ):
            with self.subTest(member=member):
                text = identity.replace(line, f"    {member}:\n      - uri: https://127.0.0.1:8443/session/callback\n")
                item = 1 + text.split("\n").index("      - uri: https://127.0.0.1:8443/session/callback")
                self.refused("--identity-deployment", text,
                             f"line {item}, write sessionApps.{member} as a flat list of at least one URI.")

    def test_an_issuer_entry_without_an_issuer_is_refused(self):
        breg = COMPOSE_BREG.read_text()
        second = "    issuers:\n      spare:\n        audience: urn:example:business-register\n"
        self.refused("--breg-runtime", breg.replace("    issuers:\n", second),
                     "authentication.oidc.issuers.spare", "issuer")

    def test_every_session_app_is_checked(self):
        identity = COMPOSE_IDENTITY.read_text()
        other = ("sessionApps:\n  - id: other-app\n    clientSecretRef: secret:env/OTHER_CLIENT_SECRET\n"
                 "    origin: https://127.0.0.2:8443\n    redirectUris: [https://127.0.0.2:8443/session/callback]\n"
                 "    postLogoutRedirectUris: [https://127.0.0.2:8443/session/signed-out]\n")
        self.refused("--identity-deployment", identity.replace("sessionApps:\n", other),
                     "sessionApps.origin", "https://127.0.0.2:8443")

    def test_a_structure_the_tool_cannot_read_is_refused_by_path(self):
        breg = COMPOSE_BREG.read_text()
        identity = COMPOSE_IDENTITY.read_text()
        thunderid = "      thunderid:\n        issuer: https://identity.reference.test:9443\n"
        issuer = "        issuer: https://identity.reference.test:9443\n"
        origin = "    origin: https://127.0.0.1:8443\n"
        clients = "        allowedClients: [business-registrar]\n"
        issuers = "authentication.oidc.issuers"
        # Each case: flag, text, the path the refusal names, a marker on the
        # offending line, and the refusal: plain block YAML, top level or comment.
        cases = {
            "flow mapping": ("--breg-runtime", breg.replace(
                thunderid, "      thunderid: {issuer: https://other.reference.test:9443}\n      spare:\n" + issuer),
                f"{issuers}.thunderid", "thunderid: {", "plain"),
            "alias": ("--breg-runtime", breg.replace("    issuers:\n", "    issuers: &issuers\n"),
                      issuers, "issuers: &issuers", "plain"),
            "continued scalar": ("--breg-runtime", breg.replace(
                issuer, "        issuer:\n          https://identity.reference.test:9443\n"),
                f"{issuers}.thunderid.issuer", "          https://identity", "plain"),
            "inline comment": ("--identity-deployment", identity.replace(
                origin, "    origin: https://127.0.0.1:8443 # loopback\n"), "sessionApps.origin", "# loopback", "comment"),
            "tag": ("--breg-runtime", breg.replace(issuer, "        issuer: !!str https://identity.reference.test:9443\n"),
                    f"{issuers}.thunderid.issuer", "!!str", "plain"),
            "anchored origin": ("--identity-deployment", identity.replace(
                origin, "    origin: &app https://127.0.0.1:8443\n"), "sessionApps.origin", "&app", "plain"),
            "quoted origin key": ("--identity-deployment", identity.replace(
                origin, '    "origin": https://127.0.0.1:8443\n'), "sessionApps", '"origin"', "plain"),
            "tab before a comment": ("--breg-runtime", breg.replace(
                issuer, "        issuer: https://identity.reference.test:9443/realms/main\t# realm\n"),
                f"{issuers}.thunderid.issuer", "\t# realm", "comment"),
            "second document": ("--breg-runtime", breg + "---\nauthentication: {}\n", "", "---", "top"),
            "quoted key": ("--breg-runtime", breg.replace("      thunderid:\n", '      "thunderid":\n'),
                           issuers, '"thunderid"', "plain"),
            "redirect alias": ("--identity-deployment", identity.replace(
                "    redirectUris: [https://127.0.0.1:8443/session/callback]\n",
                "    redirectUris:\n      - *callback\n"), "sessionApps.redirectUris", "*callback", "plain"),
            "spaced flow mapping app": ("--identity-deployment", identity.replace(
                "sessionApps:\n", "sessionApps:\n  -  {id: other-app, origin: \"https://other.example.org\", "
                "redirectUris: [https://other.example.org/session/callback]}\n"), "sessionApps", "-  {id", "plain"),
            "spaced flow mapping origin": ("--identity-deployment", identity.replace(
                origin, "    origin:  {url: https://127.0.0.2:8443}\n"), "sessionApps.origin", "origin:  {", "plain"),
            "spaced alias in an issuer": ("--breg-runtime", breg.replace(clients, "        allowedClients:  *clients\n"),
                                          f"{issuers}.thunderid.allowedClients", "*clients", "plain"),
            "tab after a colon": ("--breg-runtime", breg.replace(
                clients, "        allowedClients: \t{client: business-registrar}\n"),
                f"{issuers}.thunderid.allowedClients", "\t{client", "plain"),
            "tab after a dash": ("--identity-deployment", identity.replace(
                "sessionApps:\n", "sessionApps:\n  - \t*other-app\n"), "sessionApps", "- \t*other", "plain"),
            "tab as the dash separator": ("--identity-deployment", identity.replace(
                "sessionApps:\n", "sessionApps:\n  -\t{id: other-app, origin: https://other.example.org}\n"),
                "sessionApps", "-\t{id", "plain"),
            "redirect flow mapping": ("--identity-deployment", identity.replace(
                "    postLogoutRedirectUris: [https://127.0.0.1:8443/session/signed-out]\n",
                "    postLogoutRedirectUris: [{uri: https://127.0.0.2:8443/session/signed-out}]\n"),
                "sessionApps.postLogoutRedirectUris", "[{uri", "plain"),
        }
        for case, (flag, text, path, marker, kind) in cases.items():
            with self.subTest(case=case):
                line = 1 + next(i for i, row in enumerate(text.split("\n")) if marker in row)
                expected = {
                    "plain": f"line {line}, under {path}, is not plain block YAML",
                    "top": f"line {line}, under the top level, is not plain block YAML",
                    "comment": f"line {line}, write {path} without an inline comment.",
                }[kind]
                self.refused(flag, text, expected)

    def test_a_wrapped_value_outside_the_origin_members_is_left_alone(self):
        breg = self.scratch / "breg.yaml"
        breg.write_text(COMPOSE_BREG.read_text() + "x-note: one line\n  wrapped onto the next\n")
        result = self.generate("--breg-runtime", str(breg), "--public-origin", "https://apply.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_each_member_takes_its_own_origin_once(self):
        # The new public origin is the old issuer origin and the reverse.
        result = self.generate(*COMPANIONS, "--public-origin", "https://identity.reference.test:9443",
                               "--issuer-origin", "https://127.0.0.1:8443")
        self.assertEqual(result.returncode, 0, result.stderr)
        breg = dict(self.changed(COMPOSE_BREG, "breg-runtime.yaml"))
        self.assertEqual(breg["  publicOrigin: https://127.0.0.1:8443/registry/businesses"],
                         "  publicOrigin: https://identity.reference.test:9443/registry/businesses")
        self.assertEqual(breg["        issuer: https://identity.reference.test:9443"],
                         "        issuer: https://127.0.0.1:8443")
        identity = (self.scratch / "out" / "identity-deployment.yaml").read_text()
        self.assertIn("    origin: https://identity.reference.test:9443\n", identity)
        self.assertIn("[https://identity.reference.test:9443/session/callback]", identity)

    def test_an_origin_outside_the_owned_members_is_refused_when_rewritten(self):
        breg = self.scratch / "breg.yaml"
        breg.write_text(COMPOSE_BREG.read_text() + "x-note: https://127.0.0.1:8443/elsewhere\n")
        result = self.generate("--breg-runtime", str(breg), "--public-origin", "https://apply.example.org")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("x-note", result.stderr)
        self.assertFalse((self.scratch / "out").exists())
        # A comment is not configuration, and is left as written.
        breg.write_text(COMPOSE_BREG.read_text() + "# https://127.0.0.1:8443 serves the Compose host\n")
        result = self.generate("--breg-runtime", str(breg), "--public-origin", "https://apply.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_tab_after_a_list_dash_is_a_separator(self):
        for separator in ("\t", " \t"):
            with self.subTest(separator=repr(separator)):
                identity = self.scratch / "identity.yaml"
                identity.write_text(COMPOSE_IDENTITY.read_text().replace(
                    "    redirectUris: [https://127.0.0.1:8443/session/callback]\n",
                    f"    redirectUris:\n      -{separator}https://127.0.0.1:8443/session/callback\n"))
                target = self.scratch / f"out{len(separator)}"
                result = self.generate("--identity-deployment", str(identity), "--public-origin",
                                       "https://apply.example.org", target=target)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"      -{separator}https://apply.example.org/session/callback\n",
                              (target / "identity-deployment.yaml").read_text())

    def test_block_lists_are_read_and_rewritten(self):
        identity = self.scratch / "identity.yaml"
        identity.write_text(COMPOSE_IDENTITY.read_text()
                            .replace("    redirectUris: [https://127.0.0.1:8443/session/callback]\n",
                                     "    redirectUris:\n      - https://127.0.0.1:8443/session/callback\n")
                            .replace("    postLogoutRedirectUris: [https://127.0.0.1:8443/session/signed-out]\n",
                                     "    postLogoutRedirectUris:\n      - \"https://127.0.0.1:8443/session/signed-out\"\n"))
        result = self.generate("--identity-deployment", str(identity), "--public-origin", "https://apply.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)
        written = (self.scratch / "out" / "identity-deployment.yaml").read_text()
        self.assertIn("      - https://apply.example.org/session/callback\n", written)
        self.assertIn("      - \"https://apply.example.org/session/signed-out\"\n", written)
        self.assertNotIn("127.0.0.1:8443", written)

    def test_a_uri_holding_a_comma_needs_a_block_list(self):
        uri = "https://127.0.0.1:8443/session/callback?x=a,b"
        flow = COMPOSE_IDENTITY.read_text().replace(
            "    redirectUris: [https://127.0.0.1:8443/session/callback]\n", f'    redirectUris: ["{uri}"]\n')
        self.refused("--identity-deployment", flow, "line ", "sessionApps.redirectUris")
        identity = self.scratch / "identity.yaml"
        identity.write_text(flow.replace(f'    redirectUris: ["{uri}"]\n', f'    redirectUris:\n      - "{uri}"\n'))
        result = self.generate("--identity-deployment", str(identity), "--public-origin", "https://apply.example.org")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('      - "https://apply.example.org/session/callback?x=a,b"\n',
                      (self.scratch / "out" / "identity-deployment.yaml").read_text())

    def test_an_empty_chart_path_takes_a_spaced_value(self):
        breg = self.scratch / "breg.yaml"
        for empty in ("    root:\n", "    root: # set for the chart\n"):
            with self.subTest(empty=empty):
                breg.write_text(COMPOSE_BREG.read_text().replace("    root: /run/breg/secrets\n", empty))
                target = self.scratch / f"out{len(empty)}"
                result = self.generate("--breg-runtime", str(breg), target=target)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("    root: /etc/breg-secrets\n", (target / "breg-runtime.yaml").read_text())

    def test_a_listener_without_its_placement_is_refused(self):
        breg = self.scratch / "breg.yaml"
        for member, line in (("tlsTermination", "  tlsTermination: loopback-plaintext\n"),
                             ("networkExposure", "  networkExposure: private-address\n")):
            with self.subTest(member=member):
                source = COMPOSE_BREG.read_text()
                self.assertIn(line, source)
                breg.write_text(source.replace(line, ""))
                result = self.generate("--breg-runtime", str(breg))
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(f"must set listener.{member}", result.stderr)
                self.assertFalse((self.scratch / "out").exists())

    def test_a_chart_path_member_with_children_is_refused(self):
        breg = self.scratch / "breg.yaml"
        for children in ("      nested: bad\n", "      - /run/breg/secrets\n"):
            with self.subTest(children=children):
                breg.write_text(COMPOSE_BREG.read_text().replace(
                    "    root: /run/breg/secrets\n", "    root:\n" + children))
                result = self.generate("--breg-runtime", str(breg))
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("secretProviders.file.root", result.stderr)
                self.assertFalse((self.scratch / "out").exists())

    def test_check_names_a_stale_companion(self):
        self.assertEqual(self.generate(*COMPANIONS).returncode, 0)
        self.assertEqual(self.generate(*COMPANIONS, mode="--check").returncode, 0)
        (self.scratch / "out" / "breg-runtime.yaml").write_text("stale\n")
        result = self.generate(*COMPANIONS, mode="--check")
        self.assertEqual(result.returncode, 1)
        self.assertIn("breg-runtime.yaml", result.stderr)

    def test_identity_receipt_reaches_the_check(self):
        receipt = self.scratch / "identity-receipt.json"
        receipt.write_text("{}")
        result = self.generate("--identity-receipt", str(receipt))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls()[0][-2:], ["--identity-receipt", str(receipt)])

    def test_check_accepts_current_files_and_names_stale_ones(self):
        self.assertEqual(self.generate().returncode, 0)
        self.log.unlink()
        result = self.generate(mode="--check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("current", result.stdout)
        result = self.generate("--public-origin", "https://apply.example.org", mode="--check")
        self.assertEqual(result.returncode, 1)
        self.assertIn("session.yaml", result.stderr)
        self.assertIn("envoy.json", result.stderr)
        (self.scratch / "out" / "extra").write_text("x")
        result = self.generate(mode="--check")
        self.assertEqual(result.returncode, 1)
        self.assertIn("extra", result.stderr)

    def test_refusals_write_nothing(self):
        for refused in ("check", "--standalone-out", "--verify-assembled"):
            with self.subTest(refused=refused):
                env = {**self.env, "FAKE_SESSION_REFUSE": refused}
                result = self.generate(env=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("refused by the fake session", result.stderr)
                self.assertFalse((self.scratch / "out").exists())

    def test_output_must_be_new(self):
        (self.scratch / "out").mkdir()
        result = self.generate()
        self.assertEqual(result.returncode, 2)
        self.assertIn("exists", result.stderr)
        self.assertFalse(self.log.exists())

    def test_output_files_are_readable_configuration(self):
        self.assertEqual(self.generate().returncode, 0)
        for name in ("session.yaml", "envoy.json"):
            mode = stat.S_IMODE((self.scratch / "out" / name).stat().st_mode)
            self.assertEqual(mode, 0o644, name)


class OverrideTest(unittest.TestCase):
    SOURCE = COMPOSE_SESSION.read_text()

    def test_no_override_returns_the_source(self):
        self.assertEqual(override_origins(self.SOURCE, None, None), self.SOURCE)

    def test_origins_must_be_bare_https_origins(self):
        for origin in ("http://apply.example.org", "https://apply.example.org/", "https://apply.example.org/x",
                       "https://Apply.example.org", "apply.example.org", "https://apply.example.org?x",
                       "https://apply.example.org:65536", "https://apply.example.org:0", "https://apply.example.org:",
                       "https://.example.org", "https://apply.example.org.", "https://apply-.example.org",
                       "https://" + "a" * 64 + ".example.org"):
            with self.subTest(origin=origin):
                with self.assertRaises(ConfigError):
                    override_origins(self.SOURCE, origin, None)
                with self.assertRaises(ConfigError):
                    override_origins(self.SOURCE, None, origin)

    def test_origins_with_a_default_or_leading_zero_port_are_refused_by_flag(self):
        for port, refusal in (("0443", "Write its port without a leading zero."),
                              ("08443", "Write its port without a leading zero."),
                              ("443", "Remove :443, because https uses it by default.")):
            origin = f"https://apply.example.org:{port}"
            for flag, origins in (("--public-origin", (origin, None)), ("--issuer-origin", (None, origin))):
                with self.subTest(flag=flag, port=port):
                    with self.assertRaises(ConfigError) as refused:
                        override_origins(self.SOURCE, *origins)
                    self.assertEqual(str(refused.exception), f"{flag} is {origin}. {refusal}")
        with self.assertRaisesRegex(ConfigError, "--public-origin must be a lower-case https origin"):
            override_origins(self.SOURCE, "http://apply.example.org:80", None)

    def test_source_needs_one_public_origin_and_issuer_block(self):
        with self.assertRaises(ConfigError):
            override_origins(self.SOURCE.replace("publicOrigin:", "origin:"), "https://a.example", None)
        with self.assertRaises(ConfigError):
            override_origins(self.SOURCE.replace("\nissuer:", "\nissuers:"), None, "https://a.example")

    def test_issuer_override_leaves_other_blocks(self):
        source = self.SOURCE + "x-note: https://identity.reference.test:9443/kept\n"
        written = override_origins(source, None, "https://id.example.org")
        self.assertTrue(written.endswith("x-note: https://identity.reference.test:9443/kept\n"))


@unittest.skipUnless(os.environ.get("REGISTRY_SESSION_BIN"), "set REGISTRY_SESSION_BIN to run the real CLI")
class RealSessionTest(unittest.TestCase):
    """With the matching Session CLI, the Compose source generates and verifies."""

    def test_chart_doors_generate_verified_gateways(self):
        review = COMPOSE_SESSION.parent / "reviewed-source" / "session.yaml"
        for name, source, upstreams in (
            ("functions", COMPOSE_SESSION, UPSTREAMS),
            ("review", review, (*UPSTREAMS, "--upstream", "review-tasks=127.0.0.1:8500",
                                "--upstream", "admin-pages=127.0.0.1:8501",
                                "--upstream", "operator-pages=127.0.0.1:8502",
                                "--upstream", "review-admin=127.0.0.1:8503")),
        ):
            with self.subTest(door=name), tempfile.TemporaryDirectory() as scratch:
                out = Path(scratch).resolve() / "out"
                command = [
                    sys.executable, "-I", str(SCRIPT), "--session-bin", os.environ["REGISTRY_SESSION_BIN"],
                    "--source", str(source), f"--chart-{name}-door", "--listen", "127.0.0.1:8443", *upstreams,
                    "--tls-certificate", "/run/tls/app.crt", "--tls-key", "/run/tls/app.key",
                ]
                result = subprocess.run(command + ["--output", str(out)], capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                result = subprocess.run(command + ["--check", str(out)], capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_page_only_source_generates_a_verified_gateway(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / "session.yaml"
            text = COMPOSE_SESSION.read_text()
            before, after = text.split("  functionHost:\n", 1)
            text = before + "modules:\n" + after.split("modules:\n", 1)[1]
            before, after = text.split("functions:\n", 1)
            text = before + "pages:\n" + after.split("pages:\n", 1)[1]
            text = text.replace("signIns:\n  registrar:", """  - prefix: /account/
    signIn: registrar
    upstream:
      cluster: account-pages
      prefixRewrite: /
signIns:
  registrar:""")
            source.write_text(text.replace("passCheckListener: 127.0.0.1:8124\n", "")
                              .replace("    passCheckPort: 8124\n", ""))
            command = [
                sys.executable, "-I", str(SCRIPT), "--session-bin", os.environ["REGISTRY_SESSION_BIN"],
                "--source", str(source), "--chart-pages", "--listen", "127.0.0.1:8443", *UPSTREAMS,
                "--upstream", "account-pages=127.0.0.1:8201",
            ]
            for mode in ("--output", "--check"):
                result = subprocess.run([*command, mode, str(root / "out")], capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_compose_source_generates_a_verified_gateway(self):
        with tempfile.TemporaryDirectory() as scratch:
            out = Path(scratch).resolve() / "out"
            command = [
                sys.executable, "-I", str(SCRIPT), "--session-bin", os.environ["REGISTRY_SESSION_BIN"],
                "--source", str(COMPOSE_SESSION), "--listen", "127.0.0.1:8443", *UPSTREAMS,
                "--tls-certificate", "/run/tls/app.crt", "--tls-key", "/run/tls/app.key",
            ]
            result = subprocess.run(command + ["--output", str(out)], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = subprocess.run(command + ["--check", str(out)], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            named = subprocess.run(
                [sys.executable, "-I", str(SCRIPT), "--session-bin", os.environ["REGISTRY_SESSION_BIN"],
                 "--source", str(COMPOSE_SESSION), "--public-origin", "https://apply.example.org",
                 "--listen", "127.0.0.1:8443", *UPSTREAMS, "--output", str(out) + "-named"],
                capture_output=True, text=True,
                check=False,
            )
            self.assertEqual(named.returncode, 0, named.stderr)


if __name__ == "__main__":
    unittest.main()
