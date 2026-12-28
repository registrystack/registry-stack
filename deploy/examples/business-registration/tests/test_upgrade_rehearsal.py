"""Check, without containers, what tests/rehearse-upgrade.sh relies on: the
command blocks of the page, the comparison of the state, and the download."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import upgrade_state  # noqa: E402

RECIPE = Path(__file__).resolve().parents[1]
README = RECIPE / "reviewed-notice/README.md"
BASH = shutil.which("bash")
YAML = os.environ.get("REFERENCE_YAML_MODULE")
DIGEST = "sha256:" + "a" * 64
PRODUCTS = ("breg", "casework", "coordinator", "messaging")


def without_tls_termination(*files):
    """Leave the runtime files as v0.62.0 and earlier read them."""
    for path in files:
        text = path.read_text()
        lines = [line for line in text.splitlines(keepends=True) if not re.match(r"  (tlsTermination|networkExposure): ", line)]
        path.write_text("".join(lines))
        if path.read_text() == text:
            raise AssertionError(f"{path} had no member to remove")


def run_blocks(root, names, prelude="", **environment):
    """Run blocks of the page as the rehearsal does, with its page_block."""
    script = f'''set -euo pipefail
refuse() {{ printf '%s\\n' "$1" >&2; exit 1; }}
docker() {{ printf 'docker must not run\\n' >&2; return 1; }}
recipe={RECIPE}
source "$recipe/tests/reviewed-notice-steps.sh"
{prelude}
for name in {" ".join(names)}; do run_page "$name"; done
declare -p REPO WORK RECIPE REFERENCE_ARTIFACTS BREG_PACKAGE_DIGEST 2>/dev/null || true
'''
    return subprocess.run([BASH, "-c", script], cwd=root, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                          env={"PATH": os.environ["PATH"], "HOME": str(root), **{k: str(v) for k, v in environment.items()}}, check=False)


class PageBlocks(unittest.TestCase):
    def test_every_marker_is_unique_and_its_block_is_valid_bash(self):
        text = README.read_text() + (RECIPE / "README.md").read_text()
        names = re.findall(r"^ *<!-- (?:upgrade|online-backup|operations): (\S+) -->$", text, re.M)
        self.assertGreater(len(names), 20)
        self.assertEqual(len(names), len(set(names)))
        for name in names:
            script = (f'refuse() {{ exit 1; }}; recipe={RECIPE}; source "$recipe/tests/reviewed-notice-steps.sh"; '
                      f'set -o pipefail; page_block {name} | {BASH} -n')
            result = subprocess.run([BASH, "-c", script], capture_output=True, text=True, check=False)
            self.assertEqual((result.returncode, result.stderr), (0, ""), name)

    def test_a_missing_block_stops_the_run(self):
        with tempfile.TemporaryDirectory() as scratch:
            result = run_blocks(scratch, ["no-such-block"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("The page has no command block no-such-block.", result.stderr)

    def operate(self, scratch, arguments, token="synthetic-token", code=0, relay="relay-1", **environment):
        """Run `operate` with a docker that logs its calls and runs the second container's script here."""
        for name in ("calls", "stdin"):
            Path(scratch, name).write_text("")
        docker = Path(scratch, "docker")
        docker.write_text(f"""#!{BASH}
printf '%s\n' "$*" >>{scratch}/calls
case "$*" in
*' ps --quiet backend-relay') printf '%s\n' '{relay}' ;;
*' config --format json')
  printf '%s' '{{"services":{{"intake":{{"image":"node@sha256:1"}},"coordinator-admin":{{"image":"ubuntu@sha256:2"}}}}}}' ;;
*operations-token.mjs) [[ -n '{token}' ]] && printf '%s' '{token}' ;;
*' bash -c '*) cat >{scratch}/stdin; [[ -s {scratch}/stdin ]] || exit 1; exit {code} ;;
esac
""")
        docker.chmod(0o700)
        script = (f'refuse() {{ exit 9; }}; recipe={RECIPE}; source "$recipe/tests/reviewed-notice-steps.sh"; '
                  'compose=(docker compose --project-name notice); operate "$@"')
        result = subprocess.run([BASH, "-c", script, "bash", *arguments], capture_output=True, text=True, env={
            "PATH": f"{scratch}:{os.environ['PATH']}", "REPO": "/running", "REFERENCE_ARTIFACTS": "/tools",
            "REFERENCE_CONFIG": "/config", "REFERENCE_UID": "1000", "REFERENCE_GID": "1000", **environment}, check=False)
        return result, Path(scratch, "calls").read_text(), Path(scratch, "stdin").read_text()

    def test_the_operations_tool_hands_over_its_token_and_the_exit_code(self):
        with tempfile.TemporaryDirectory() as scratch:
            for code in (0, 3):
                result, calls, received = self.operate(scratch, ["retry-same", "--operator-reference", "a person's note"],
                                                       code=code)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (code, "", ""))
                self.assertEqual(received, "synthetic-token")
                self.assertNotIn("synthetic-token", calls)
                # The two containers of the pipe start at the same time.
                first, second = sorted((call for call in calls.splitlines() if call.startswith("run ")),
                                       key=lambda call: "/tools/" in call)
                for call in (first, second):
                    self.assertIn("--log-driver none --network container:relay-1 --read-only", call)
                self.assertIn("--volume /config/operations/key.json:/run/intake/key.json:ro", first)
                self.assertIn("node@sha256:1 node ", first)
                self.assertIn("--volume /tools/coordinatorctl:/opt/native/coordinatorctl:ro ubuntu@sha256:2 ", second)
                self.assertNotIn("/config", second)
                self.assertIn("retry-same --operator-reference a person's note", calls)

    def test_the_operations_tool_signs_in_with_the_newer_checkout_during_an_upgrade(self):
        with tempfile.TemporaryDirectory() as scratch:
            for checkout, environment in (("/running", {}), ("/newer", {"NEW_REPO": "/newer"})):
                _, calls, _ = self.operate(scratch, ["doctor"], **environment)
                for name in ("intake.mjs", "operations-token.mjs"):
                    self.assertIn(f"--volume {checkout}/deploy/examples/business-registration/reviewed-notice/{name}:", calls)
                self.assertIn("--volume /tools/coordinatorctl:", calls)

    def test_the_operations_tool_fails_without_an_instance_or_a_token(self):
        with tempfile.TemporaryDirectory() as scratch:
            result, calls, _ = self.operate(scratch, ["doctor"], relay="")
            self.assertEqual((result.returncode, result.stderr), (1, "The instance does not run.\n"))
            self.assertNotIn("run --rm", calls)
            result, _, _ = self.operate(scratch, ["doctor"], token="")
            self.assertEqual(result.returncode, 1)

    def test_the_rehearsal_names_only_blocks_that_exist(self):
        text = README.read_text() + (RECIPE / "README.md").read_text()
        script = (RECIPE / "tests/rehearse-upgrade.sh").read_text()
        used = set(re.findall(r"run_page ([a-z-]+)", script))
        self.assertLessEqual({"build", "coordinator-check", "breg-check", "stop", "switch", "packages", "plan", "apply",
                              "apply-as-a-person", "activate", "stage", "serve", "retire", "stopped-restore",
                              "put-back"}, used)
        # An unchanged service needs no new PostgreSQL role.
        self.assertNotIn("roles", used)
        for name in used:
            self.assertRegex(text, rf"<!-- (?:upgrade|online-backup): {name} -->")

    def test_the_report_is_written_for_each_coordinator_layout_and_answer_of_breg(self):
        # The run writes its report last, so this jq has to accept the filter before the long run starts.
        script = (RECIPE / "tests/rehearse-upgrade.sh").read_text()
        report = re.search(r"^jq -n --arg tag .*?^  \}' >\"\$proof\"$", script, re.M | re.S).group(0)
        for layout, coordinator, answer, service, more in (
                ("same-layout", "continued", "yes", "applied without a person", 0),
                ("new-layout", "drained", "yes", "applied without a person", 1),
                ("new-layout", "drained", "no", "applied by a person", 2)):
            with tempfile.TemporaryDirectory() as scratch:
                for name in ("images-before", "images-after", "probes-after", "breg-package", "coordinator-package"):
                    Path(scratch, f"{name}.json").write_text('{"packageDigest": "sha256:0"}')
                prelude = (f'set -euo pipefail; evidence={scratch}; NEW_WORK={scratch}; proof={scratch}/report.json; '
                           "digests() { printf '{}'; }; upgrade_tag=v0.1.0; old_commit=a; new_commit=b; "
                           "programs_commit=; new_changes=[]; new_version=0.2.0; old_image=c; new_image=d; "
                           "old_programs=e; new_programs=f; breg_digest=g; coordinator_digest=h; backup_kind=stopped; "
                           f"downtime=1; coordinator_layout={layout}; declare -A breg_says=([second]={answer})\n")
                result = subprocess.run([BASH, "-c", prelude + report], capture_output=True, text=True, check=False)
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                written = json.loads(Path(scratch, "report.json").read_text())
            self.assertEqual(written["coordinator"], coordinator)
            self.assertEqual(written["unchangedService"], service)
            self.assertEqual(len(written["doesNotShow"]), 8 + more)
            without = [text for text in written["shows"] if "without a person." in text]
            self.assertEqual(len(without), int(answer == "yes"))


class RehearsalChecks(unittest.TestCase):
    """What the rehearsal reads from bregctl, with its own functions and no container."""

    def check(self, commands, prelude=""):
        script = (RECIPE / "tests/rehearse-upgrade.sh").read_text()
        functions = "\n".join(re.search(rf"^{name}\(\) \{{\n.*?^\}}$", script, re.M | re.S).group(0)
                              for name in ("breg_answer", "check_breg_answer", "same_breg_answer", "apply_page", "reference_recorded"))
        functions += "\n" + re.search(r"^unattended_from=.*$", script, re.M).group(0) + "\ndeclare -A breg_says"
        with tempfile.TemporaryDirectory() as scratch:
            return shell(scratch, f"{functions}\nREFERENCE_CONFIG={scratch} NEW_WORK={scratch} WORK={scratch}\n{prelude}\n{commands}")

    @staticmethod
    def plan(answer, code=""):
        reason = f"  breg.unattended.{code} (packageDigest): changed\\n" if code else ""
        return f"""printf '  role mode           split\\n  applies unattended  {answer}\\n{reason}' >"$WORK/plan\""""

    def test_the_run_follows_the_answer_of_the_plan(self):
        changed, engine = "package-file-changed", "engine-schema-change"
        for upgrade, tag, answer, code, passes in (
                ("first", "v0.62.0", "no", changed, True), ("first", "v0.63.0", "no", changed, True),
                ("first", "v0.63.0", "yes", "", False), ("first", "v0.63.0", "no", engine, False),
                ("second", "v0.62.0", "yes", "", True), ("second", "v0.62.0", "no", engine, True),
                ("second", "v0.63.0", "yes", "", True), ("second", "v0.63.0", "no", engine, False),
                ("second", "v0.100.0", "no", engine, False), ("second", "v0.63.0", "perhaps", "", False)):
            with self.subTest(upgrade=upgrade, tag=tag, answer=answer, code=code):
                result = self.check(f'breg_says[{upgrade}]=$(breg_answer "$WORK/plan"); check_breg_answer {upgrade} "$WORK/plan"',
                                    f"set -euo pipefail; upgrade_tag={tag}\n{self.plan(answer, code)}")
                self.assertEqual(result.returncode == 0, passes, result.stderr)
                asked = passes and upgrade == "second" and answer == "no"
                self.assertEqual("asks for a person for the unchanged service" in result.stdout, asked)

    def test_another_answer_after_the_stop_is_an_error(self):
        for before, now, passes in (("yes", "yes", True), ("no", "no", True), ("yes", "no", False), ("no", "yes", False)):
            with self.subTest(before=before, now=now):
                result = self.check(f'breg_says[second]={before}; same_breg_answer second "$WORK/plan"', self.plan(now))
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_both_rehearsals_name_the_same_first_release(self):
        script = (RECIPE / "tests/rehearse-upgrade.sh").read_text()
        release = (RECIPE.parents[2] / "release/scripts/rehearse-upgrade.py").read_text()
        numbers = re.search(r"^BREG_UNTOUCHED_PACKAGE_FIRST_PREDECESSOR = \((\d+), (\d+), (\d+)\)$", release, re.M).groups()
        self.assertIn(f"\nunattended_from=v{'.'.join(numbers)}\n", script)

    def test_the_journal_holds_the_hash_of_the_reference(self):
        entry = {"operationId": "breg.activation", "outcome": "applied", "packageDigest": DIGEST, "operatorReference": "hash:1"}
        for change, phase, passes in (({}, "response", True), ({"operatorReference": None}, "response", False),
                                      ({"packageDigest": "sha256:0"}, "response", False), ({"outcome": "refused"}, "response", False),
                                      ({}, "request", False), ({"operatorReference": "OPS-1042"}, "response", False)):
            with self.subTest(change=change, phase=phase):
                journal = json.dumps({"phase": phase, "record": {**entry, **change}})
                result = self.check("OPERATOR_REFERENCE=OPS-1042; reference_recorded", f"""mkdir -p "$WORK/breg/audit"
printf '%s\\n' '{journal}' >"$WORK/breg/audit/audit.bregctl.jsonl"
printf '%s' '{json.dumps({"packageDigest": DIGEST})}' >"$WORK/breg-package.json\"""")
                self.assertEqual(result.returncode == 0, passes, result.stderr)

    def test_the_refusal_of_another_product_is_no_refusal_of_breg(self):
        refusal = "this package does not apply unattended, and nothing was changed"
        prelude = """evidence=$WORK OPERATOR_REFERENCE=OPS-1042
printf '%s' '{"packageDigest": "PACKAGE"}' >"$WORK/breg-package.json"
run=(product)
product() { [[ "$1" != "$refuses" ]] || { printf '%s\\n' "$1: MESSAGE" >&2; return 1; }; }""".replace("PACKAGE", DIGEST).replace("MESSAGE", refusal)
        for refuses, others in (("breg-admin", ""), ("casework-admin", "The page stopped for another reason"), ("none", "The page went on")):
            with self.subTest(refuses=refuses):
                result = self.check(f"refuses={refuses}; must_fail 'breg-admin: {refusal}' \"$WORK/log\" apply_page", prelude)
                self.assertEqual(result.returncode == 0, not others, result.stderr)
                self.assertIn(others, result.stderr)


class ApplyStep(unittest.TestCase):
    """The two blocks that apply the BReg package, with a `run` that logs its arguments."""

    def apply(self, block, **environment):
        with tempfile.TemporaryDirectory() as scratch:
            Path(scratch, "breg-package.json").write_text(json.dumps({"packageDigest": DIGEST}))
            prelude = f"run=(log_call); log_call() {{ printf '%s\\n' \"$*\" >>{scratch}/calls; }}"
            result = run_blocks(scratch, [block], prelude, WORK=scratch, **environment)
            calls = Path(scratch, "calls")
            return result, calls.read_text().splitlines() if calls.exists() else []

    def test_both_blocks_name_the_package_and_the_ticket(self):
        for block, option, others in (("apply", " --unattended", 3), ("apply-as-a-person", "", 0)):
            with self.subTest(block=block):
                result, calls = self.apply(block, OPERATOR_REFERENCE="OPS-1042")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(calls), others + 1)
                self.assertEqual(calls[-1], f"breg-admin apply{option} --posture production --runtime-config /run/breg/runtime.yaml "
                                 f"--package /run/breg/successor --expected-digest {DIGEST} --operator-reference OPS-1042")

    def test_without_a_ticket_breg_is_not_called(self):
        for block in ("apply", "apply-as-a-person"):
            with self.subTest(block=block):
                result, calls = self.apply(block)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("OPERATOR_REFERENCE: Set it to the number of your ticket", result.stderr)
                self.assertFalse([call for call in calls if call.startswith("breg-admin")])


@unittest.skipUnless(YAML, "REFERENCE_YAML_MODULE names the yaml package")
class FileSteps(unittest.TestCase):
    """Steps 4 to 7 of the page change files only, apart from plan and apply."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.config = self.root / "input"
        self.new_work = self.root / "new-work"
        for product in PRODUCTS:
            admin = self.config / product / "admin"
            (admin / "package").mkdir(parents=True)
            (admin / "package/name").write_text("old")
            (admin / "runtime.yaml").write_text("listener:\n  bind: 127.0.0.1:8100\nnamespace: coordinator_review\ndeployment:\n  workflows:\n"
                                                "    reviewed-notice:\n      package:\n        expectedDigest: old\n")
            (admin / "secrets").mkdir()
            for secret in ("runtime-database-url", "database-ca", "audit-key", "cursor-key", "review-completion-key",
                           "application-reader-jwk", "review-producer-jwk", "notices-jwk", "state-key-1", "admission-key",
                           "migration-database-url", "admin-database-url"):
                (admin / "secrets" / secret).write_text(secret)
            runtime = self.config / product / "runtime"
            (runtime / "package").mkdir(parents=True)
            (runtime / "runtime.yaml").write_text("old")
        (self.config / "compact/workspace").mkdir(parents=True)
        for product in ("casework", "coordinator", "messaging"):
            (self.new_work / f"{product}-package").mkdir(parents=True)
            (self.new_work / f"{product}-package/name").write_text("new")
        (self.new_work / "rehearsal/build/package").mkdir(parents=True)
        (self.new_work / "rehearsal/build/package/name").write_text("new")
        for project in ("breg", "casework", "messaging", "reviewed-notice"):
            (self.new_work / "projects" / project).mkdir(parents=True)
        (self.new_work / "projects/service.yaml").write_text("")
        for product in ("breg", "coordinator"):
            (self.new_work / f"{product}-package.json").write_text(json.dumps({"packageDigest": DIGEST}))
        self.env_file = self.root / "reference.env"
        self.env_file.write_text(f"PROJECT=notice\nREPO={RECIPE.parents[2]}\nWORK=/old/work\nREFERENCE_CA=/ca\n"
                                 f"REFERENCE_CONFIG={self.config}\nREFERENCE_ARTIFACTS=/old\nREFERENCE_SESSION_DIGEST=old\n"
                                 "REFERENCE_UID=1\nREFERENCE_GID=2\nREFERENCE_COMPACT_IMAGE=old\n")
        self.values = {
            "NEW_REPO": RECIPE.parents[2], "NEW_ARTIFACTS": "/new", "NEW_SESSION_DIGEST": "new", "NEW_WORK": self.new_work,
            "NEW_COMPACT_IMAGE": DIGEST, "NEW_COORDINATOR_NAMESPACE": "", "YAML_MODULE": YAML,
            "REFERENCE_ENV": self.env_file,
        }
        # The page sets the values from the file, before and after the switch.
        self.switch = ["same-instance", "shell", "switch", "shell"]
        self.prelude = f"run_page() {{ local block; block=$(page_block \"$1\") || exit 1; eval \"$block\"; YAML_MODULE='{YAML}'; }}"

    def name(self, path):
        return (self.config / path / "name").read_text()

    def test_the_files_follow_the_steps(self):
        result = run_blocks(self.root, [*self.switch, "packages"], self.prelude, **{**self.values, "NEW_COORDINATOR_NAMESPACE": "other"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.env_file.read_text(), f"PROJECT=notice\nREPO={RECIPE.parents[2]}\nWORK={self.new_work}\n"
                         f"REFERENCE_CA=/ca\nREFERENCE_CONFIG={self.config}\nREFERENCE_ARTIFACTS=/new\nREFERENCE_SESSION_DIGEST=new\n"
                         f"REFERENCE_UID=1\nREFERENCE_GID=2\nREFERENCE_COMPACT_IMAGE={DIGEST}\n")
        self.assertIn("REFERENCE_ARTIFACTS=/old\n", Path(f"{self.env_file}.before-upgrade").read_text())
        self.assertIn('REFERENCE_ARTIFACTS="/new"', result.stdout)
        self.assertIn(f'WORK="{self.new_work}"', result.stdout)
        for product in ("casework", "coordinator", "messaging"):
            self.assertEqual(self.name(f"{product}/admin/package"), "new")
            self.assertEqual(len(list((self.config / product / "admin").glob("package-*"))), 1)
        # bregctl compares the successor with the active package, so that one stays until the activation.
        self.assertEqual((self.name("breg/admin/package"), self.name("breg/admin/successor")), ("old", "new"))
        runtime = (self.config / "coordinator/admin/runtime.yaml").read_text()
        self.assertIn("namespace: other", runtime)
        self.assertIn(DIGEST, runtime)
        self.assertIn("  tlsTermination: loopback-plaintext\n", (self.config / "breg/admin/runtime.yaml").read_text())
        for product in ("casework", "coordinator", "messaging"):
            self.assertNotIn("tlsTermination", (self.config / product / "admin/runtime.yaml").read_text())

        # The way back must find the values of the old release, so a second switch changes nothing.
        result = run_blocks(self.root, ["same-instance", "shell", "switch"], self.prelude, **self.values)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already names the new release", result.stderr)
        self.assertIn("REFERENCE_ARTIFACTS=/old\n", Path(f"{self.env_file}.before-upgrade").read_text())

        result = run_blocks(self.root, ["shell", "activate", "stage"], self.prelude, **self.values)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.name("breg/admin/package"), "new")
        self.assertFalse((self.config / "breg/admin/successor").exists())
        for product in PRODUCTS:
            self.assertEqual(self.name(f"{product}/runtime/package"), "new")
            served = {path.name for path in (self.config / product / "runtime/secrets").iterdir()}
            self.assertFalse(served & {"migration-database-url", "admin-database-url"})
        (aside,) = self.new_work.glob("serving-*")
        self.assertEqual({path.name for path in aside.iterdir()}, {*PRODUCTS, "workspace"})
        self.assertTrue((self.config / "compact/workspace/reviewed-notice-service/service.yaml").is_file())

    def test_the_same_namespace_stays_when_none_is_chosen(self):
        result = run_blocks(self.root, [*self.switch, "packages"], self.prelude, **self.values)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("namespace: coordinator_review\n", (self.config / "coordinator/admin/runtime.yaml").read_text())

    def test_a_leftover_successor_stops_the_step_before_it_changes_anything(self):
        (self.config / "breg/admin/successor").mkdir()
        result = run_blocks(self.root, [*self.switch, "packages"], self.prelude, **self.values)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Nothing changed: breg/admin/successor already exists.", result.stderr)
        self.assertEqual({self.name(f"{product}/admin/package") for product in PRODUCTS}, {"old"})
        self.assertNotIn("tlsTermination", (self.config / "breg/admin/runtime.yaml").read_text())


def shell(root, commands, **environment):
    """Run commands with the helpers of the rehearsal. Each `block NAME` runs one block of the page."""
    script = f"""refuse() {{ printf '%s\\n' "$1" >&2; exit 1; }}
recipe={RECIPE}
source "$recipe/tests/reviewed-notice-steps.sh"
block() {{ run_page "$1"; }}
{commands}"""
    return subprocess.run([BASH, "-c", script], cwd=root, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                          env={"PATH": os.environ["PATH"], "HOME": str(root), **{k: str(v) for k, v in environment.items()}}, check=False)


class Values(unittest.TestCase):
    """REFERENCE_ENV alone gives a new shell its values."""

    zeros = "sha256:" + "0" * 64

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.env_file = self.root / "reference.env"
        self.values = {"PROJECT": "notice", "REPO": "/repo", "WORK": self.root / "work", "REFERENCE_CA": "/ca",
                       "REFERENCE_CONFIG": "/config", "REFERENCE_ARTIFACTS": "/programs", "REFERENCE_SESSION_DIGEST": DIGEST,
                       "REFERENCE_UID": "1234", "REFERENCE_GID": "1235", "REFERENCE_COMPACT_IMAGE": "image"}
        self.write()

    def write(self, *without, **changed):
        self.env_file.write_text("".join(f"{name}={value}\n" for name, value in {**self.values, **changed}.items()
                                         if name not in without))

    def run_shell(self, commands, **environment):
        return shell(self.root, commands, REFERENCE_ENV=self.env_file, **environment)

    def files(self, **changed):
        self.write(**changed)
        result = self.run_shell("""block shell; printf '%s\\n' "${compose[@]}" "run: ${run[*]}" """)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        lines = result.stdout.splitlines()
        self.assertEqual(lines[-1], f"run: {' '.join(lines[:-1])} run -T --rm")
        self.assertEqual(lines[:6], ["docker", "compose", "--project-name", "notice", "--env-file", str(self.env_file)])
        prefix = "/repo/deploy/examples/business-registration/"
        return [line.removeprefix(prefix) for line in lines[7:-1:2]]

    def test_the_arrays_follow_the_file(self):
        native = ["compose.yaml", "casework/compose.yaml", "reviewed-notice/compose.yaml"]
        self.assertEqual(self.files(), [*native, "reviewed-notice/compose.compact.yaml"])
        self.assertEqual(self.files(REFERENCE_COMPACT_IMAGE=""), native)
        self.assertEqual(self.files(REFERENCE_SESSION_DIGEST=self.zeros),
                         ["compose.yaml", "compose.local.yaml", *native[1:], "reviewed-notice/compose.compact.yaml"])
        (self.root / "work").mkdir()
        (self.root / "work/images.json").write_text("{}")
        self.assertEqual(self.files()[-1], str(self.root / "work/images.json"))

    def test_an_exported_value_does_not_win_over_the_file(self):
        before = self.env_file.read_text()
        result = self.run_shell("block shell; block same-instance; same_instance && env",
                                REFERENCE_SESSION_DIGEST="forgotten", REFERENCE_UID="0", COMPOSE_PROFILES="setup")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        for name in ("REFERENCE_SESSION_DIGEST", "REFERENCE_UID", "COMPOSE_PROFILES"):
            self.assertNotIn(name + "=", result.stdout)
        self.assertEqual(self.env_file.read_text(), before)

    @unittest.skipUnless(shutil.which("docker"), "Docker Compose is needed to render the reference")
    def test_the_hold_after_a_restore_is_in_every_shell(self):
        served = ["--posture", "production", "/run/compact/reviewed-notice-service/service.yaml",
                  "--workspace-root", "/run/compact"]
        for product in PRODUCTS:
            served += ["--runtime", product, f"/run/{product}/runtime.yaml"]
        self.values.update(REPO=RECIPE.parents[2], REFERENCE_COMPACT_IMAGE=DIGEST, REGISTRY_FUNCTIONS_BUNDLE="/unused",
                           REGISTRY_FUNCTIONS_BUNDLE_SHA256="unused")
        self.write()
        # Compose renders for real. A start only notes the command that it would run.
        stub = """command_now() { command docker "${compose[@]:1}" config --format json | jq -c .services.compact.command; }
docker() { case " $* " in *" config "*) command docker "$@" ;; *" up "*) command_now ;; esac; }
"""

        def run(commands, **environment):
            result = self.run_shell(stub + commands, **environment)
            return result.returncode, [json.loads(line) for line in result.stdout.splitlines()], result.stderr

        # Without the line, the command is the one of every ordinary start.
        self.assertEqual(run("block shell; command_now"), (0, [served], ""))
        lines = self.env_file.read_text().splitlines()
        # The array of this shell is older than the line, and still starts held.
        for block, hold in (("hold-all", "all"), ("hold-messaging", "messaging")):
            with self.subTest(block=block):
                held = [*served, "--restore-hold", hold]
                self.assertEqual(run(f"block shell; block {block}"), (0, [held], ""))
                self.assertEqual(self.env_file.read_text().splitlines(), [*lines, f"REFERENCE_RESTORE_HOLD={hold}"])
                for stale in ("", "casework"):
                    self.assertEqual(run("block shell; command_now", REFERENCE_RESTORE_HOLD=stale), (0, [held], ""))
        # An empty value is no way around the hold: the program refuses the option without a product.
        self.write(REFERENCE_RESTORE_HOLD="")
        self.assertEqual(run("block shell; command_now"), (0, [[*served, "--restore-hold"]], ""))
        self.assertEqual(run("block shell; block release"), (0, [served], ""))
        self.assertEqual(self.env_file.read_text().splitlines(), lines)
        # Separate containers, an exported other value and a recipe that does not know the line cannot hold.
        overlay = (RECIPE / "reviewed-notice/compose.compact.yaml").read_text()
        without = "".join(line for line in overlay.splitlines(True) if "${REFERENCE_RESTORE_HOLD+" not in line)
        self.assertNotEqual(overlay, without)
        (self.root / "older.yaml").write_text(without)
        for change in ('compose=("${native[@]}")', "export REFERENCE_RESTORE_HOLD=messaging",
                       f'compose=("${{native[@]}}" --file {self.root}/older.yaml)'):
            with self.subTest(change=change):
                code, started, message = run(f"block shell; {change}; block hold-all")
                self.assertEqual((code != 0, started), (True, []))
                self.assertIn("Nothing changed or started: this shell would not hold all.", message)
                self.assertEqual(self.env_file.read_text().splitlines(), lines)
        # While the line stands, nothing starts without the hold, and the end of the hold is not believed too early.
        self.write(REFERENCE_RESTORE_HOLD="messaging")
        for block, message in (("separate", "separate containers cannot hold anything back"), ("hold-ended", "A product is still held")):
            with self.subTest(block=block):
                result = self.run_shell(f'docker() {{ case " $* " in *" ps "*) echo id ;; *) echo "[]" ;; esac; }}; block shell; block {block}')
                self.assertEqual((result.returncode != 0, result.stdout), (True, "REFERENCE_RESTORE_HOLD=messaging\n"))
                self.assertIn(message, result.stderr)
        code, started, message = run("block shell; export REFERENCE_RESTORE_HOLD=messaging; block release")
        self.assertEqual((code != 0, started), (True, []))
        self.assertIn("Nothing started: this shell still holds.", message)
        # The file can be right while the process still runs with its old command.
        for command, ended in ((served, True), ([*served, "--restore-hold", "messaging"], False)):
            with self.subTest(command=command[-1]):
                result = self.run_shell(f"docker() {{ case \" $* \" in *\" ps \"*) echo id ;; *) echo '{json.dumps(command)}' ;; esac; }}; "
                                        "block shell; block hold-ended")
                self.assertEqual((result.returncode == 0, result.stdout), (ended, "The hold has ended.\n" if ended else ""))

    @unittest.skipUnless(shutil.which("docker"), "Docker Compose is needed to render the reference")
    def test_the_array_that_the_restore_drill_describes_renders(self):
        """Read the array as a person does: the installation, then the first run, then the sentence of the drill."""
        text = README.read_text()

        def block(heading, start):
            section = re.split(r"\n#{2,3} ", text.split(f" {heading}\n", 1)[1], maxsplit=1)[0]
            return next(code for code in re.findall(r"```bash\n(.*?)```", section, re.S) if start in code)

        install = block("Run a persistent instance", "\ncompose=(")
        overlay = "\n".join(line for line in block("First run", "compose+=(").splitlines() if "REFERENCE_ENV" not in line)
        drill = text.split("Then build the `compose` array as in\n[First run](#first-run)", 1)[1].split("\n\n", 1)[0]
        self.values.update(REPO=RECIPE.parents[2], REFERENCE_COMPACT_IMAGE=DIGEST, REGISTRY_FUNCTIONS_BUNDLE="/unused",
                           REGISTRY_FUNCTIONS_BUNDLE_SHA256="unused")
        self.write()
        Path(self.values["WORK"]).mkdir(exist_ok=True)
        Path(self.values["WORK"], "images.json").write_text(json.dumps({"services": {"compact": {"image": "of-the-backup"}}}))
        added = " ".join(re.findall(r"`(--file [^`]+)`", drill))
        self.assertIn("images.json", added)
        result = self.run_shell(f"""for name in PROJECT WORK; do printf -v "$name" '%s' "$(sed -n "s|^$name=||p" "$REFERENCE_ENV")"; done
RECIPE={RECIPE}
compose=({install.split(chr(10) + "compose=(", 1)[1].split(")" + chr(10), 1)[0]})
{overlay}
compose+=({added})
"${{compose[@]}}" config --format json | jq -c '[.services.compact.image, (.services | has("breg"))]'""")
        self.assertEqual((result.stderr, result.stdout), ("", '["of-the-backup",false]\n'))

    def test_an_older_instance_gets_its_missing_lines_once(self):
        names = ("PROJECT", "REPO", "WORK", "REFERENCE_CA")
        self.write(*names)
        result = self.run_shell("block shell")
        self.assertNotEqual(result.returncode, 0)
        for name in names:
            self.assertIn(f"has no line for {name}.", result.stderr)
        given = {name: self.values[name] for name in names}
        self.assertNotEqual(self.run_shell("block env-lines", **{**given, "WORK": ""}).returncode, 0)
        for _ in range(2):
            self.assertEqual(self.run_shell("block env-lines", **given).returncode, 0)
        self.assertEqual(sorted(self.env_file.read_text().splitlines()),
                         sorted(f"{name}={value}" for name, value in self.values.items()))

    def test_no_backup_and_no_renewal_with_the_values_of_another_instance(self):
        ready = """sudo() { printf 'sudo ran\\n' >&2; }; docker() { printf 'docker ran\\n' >&2; }; backup=$HOME/backup BACKUPS=$HOME
block shell; block same-instance
"""
        cases = {"PROJECT=other": "the compose array is not for the project other"}
        for name in self.values:
            if name != "PROJECT":
                cases[f"{name}=stale"] = f"{name} in this shell is not the one in"
        for block in ("stopped-backup", "backup", "renew-certificates"):
            for change, message in cases.items():
                with self.subTest(block=block, change=change):
                    result = self.run_shell(f"{ready}{change}; block {block}")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
                    self.assertNotIn(" ran", result.stderr)
        # The other way round: the array is from another instance than the shell.
        result = self.run_shell(ready + "compose=(docker compose --project-name other); block stopped-backup")
        self.assertIn("the compose array is not for the project notice", result.stderr)

    def test_the_way_back_takes_the_kept_file_with_the_new_project(self):
        self.write(REPO="/new")
        self.write_kept = Path(f"{self.env_file}.before-upgrade")
        self.write_kept.write_text(self.env_file.read_text().replace("REPO=/new", "REPO=/old"))
        self.assertNotEqual(self.run_shell("block previous").returncode, 0)
        result = self.run_shell('block previous; block shell; echo "$PROJECT $REPO"', NEW_PROJECT="notice-2")
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "notice-2 /old\n", ""))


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
        env_file.write_text(f"PROJECT=notice\nREPO=/repo\nWORK={self.root}\nREFERENCE_CA={self.ca}\nREFERENCE_CONFIG={self.config}\n"
                            f"REFERENCE_ARTIFACTS=/programs\nREFERENCE_SESSION_DIGEST={DIGEST}\nREFERENCE_UID=1\nREFERENCE_GID=2\n")
        self.values = {"REFERENCE_ENV": env_file, "CONFIG": self.config}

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
              shell_blocks="block shell; block same-instance"):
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
        (self.config / "messaging/runtime/secrets/database-ca").unlink()
        before = self.state()
        result = self.renew()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Stopped: messaging/runtime/secrets/database-ca is not there.", result.stderr)
        self.assertEqual(self.state(), before)
        self.assertFalse((self.root / "calls").exists() and "stop" in (self.root / "calls").read_text())

    def test_a_service_that_still_shows_the_old_certificate_is_a_failure(self):
        shutil.copy(self.config / "issuer-tls/issuer.crt", self.root / "old.crt")
        result = self.renew("""served() { if [[ "$1" == issuer-tls/* ]]; then cat "$HOME/old.crt"; else sudo cat "$CONFIG/$1"; fi; }""")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("issuer does not serve its new certificate", result.stderr)
        self.assertNotIn("Certificates renewed until", result.stdout)


@unittest.skipUnless(shutil.which("gpg"), "needs gpg")
class SendBackup(unittest.TestCase):
    def test_the_two_parts_arrive_encrypted_at_two_places(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for part in ("data", "keys"):
                (root / "notice-1" / part).mkdir(parents=True)
                (root / "notice-1" / part / "file").write_text(f"clear {part}")
            for folder in ("private", "server", "one", "two"):
                (root / folder).mkdir(mode=0o700)
            gpg = ["gpg", "--homedir", str(root / "private"), "--batch", "--quiet"]
            self.addCleanup(subprocess.run, ["gpgconf", "--homedir", str(root / "server"), "--kill", "all"], capture_output=True)
            subprocess.run([*gpg, "--passphrase", "", "--quick-gen-key", "backup@example.invalid", "future-default"], check=True, capture_output=True)
            (root / "backup.pub").write_bytes(subprocess.run([*gpg, "--export"], check=True, capture_output=True).stdout)
            stub = """sudo() { "$@"; }; ssh() { (cd "$HOME/$1" && bash -c "$2"); }
"""
            result = shell(root, stub + "block send", GNUPGHOME=root / "server", backup=root / "notice-1", DATA_HOST="one",
                           KEYS_HOST="two", BACKUP_KEY=root / "backup.pub")
            self.assertEqual(result.returncode, 0, result.stderr)
            for host, part in (("one", "data"), ("two", "keys")):
                (sent,) = (root / host).iterdir()
                self.assertEqual((sent.name, sent.stat().st_mode & 0o777), (f"notice-1-{part}.tar.gpg", 0o600))
                self.assertNotIn(f"clear {part}".encode(), sent.read_bytes())
                clear = subprocess.run([*gpg, "--decrypt", str(sent)], check=True, capture_output=True).stdout
                self.assertIn(f"clear {part}".encode(), clear)
                self.assertEqual(shell(root, "block check-sent", GNUPGHOME=root / "private", file=sent).returncode, 0)
                sent.write_bytes(sent.read_bytes()[:-40])
                self.assertNotEqual(shell(root, "block check-sent", GNUPGHOME=root / "private", file=sent).returncode, 0)
            subprocess.run(["gpgconf", "--homedir", str(root / "private"), "--kill", "all"], capture_output=True, check=False)


@unittest.skipUnless(YAML, "REFERENCE_YAML_MODULE names the yaml package")
class BuildStep(unittest.TestCase):
    """The build step on an instance that was installed hours ago."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.config = self.root / "input"
        self.service = RECIPE.parents[2] / "products/coordinator/examples/reviewed-notice-service"
        (self.config / "trust").mkdir(parents=True)
        (self.config / "trust/postgres-ca.pem").write_text("synthetic CA")
        self.node("reviewed-notice/prepare-inputs.mjs", self.config, YAML, self.service)
        # The operator changed each project before the installation.
        workspace = self.config / "compact/workspace"
        shutil.copytree(self.service, workspace / "reviewed-notice-service")
        shutil.copytree(self.service.parent / "reviewed-notice", workspace / "reviewed-notice")
        self.sources = {"service.yaml": "reviewed-notice-service/service.yaml", "breg/registry.yaml": "reviewed-notice-service/breg/registry.yaml",
                        "casework/casework.yaml": "reviewed-notice-service/casework/casework.yaml",
                        "messaging/messaging.yaml": "reviewed-notice-service/messaging/messaging.yaml",
                        "reviewed-notice/workflow.yaml": "reviewed-notice/workflow.yaml"}
        for path in self.sources.values():
            with (workspace / path).open("a") as source:
                source.write("# Changed here.\n")
        self.rehearsal = self.config / "breg/rehearsal"
        self.node("tests/expire-schema-test.mjs", self.rehearsal)
        self.database = self.root / "test-database"
        self.database.write_text("used")

    def node(self, script, *arguments):
        return subprocess.run(["node", str(RECIPE / script), *map(str, arguments)], check=True, capture_output=True, text=True)

    def build(self, *names):
        stub = f'node "{RECIPE}/tests/upgrade-build-stub.mjs" "{YAML}"'
        return run_blocks(self.root, names or ["schema-test", "build"], f"compose=({stub} compose)\nrun=({stub} run)\ntool() {{ {stub} tool \"$@\"; }}", **{
            "NEW_REPO": RECIPE.parents[2], "NEW_ARTIFACTS": "/new", "NEW_WORK": self.root / "new-work",
            "YAML_MODULE": YAML, "REFERENCE_CONFIG": self.config, "REFERENCE_ARTIFACTS": "/old",
            "STUB_TEST_DATABASE": self.database})

    def files(self, *without):
        return {str(path.relative_to(self.config)): path.read_bytes() for path in self.config.rglob("*")
                if path.is_file() and not any(path.is_relative_to(self.config / name) for name in without)}

    def test_the_schema_test_needs_the_drop_of_the_used_database(self):
        result = self.build("build")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("The schema-test database is not clean.", result.stderr)

    def test_the_schema_test_gets_tokens_that_still_live(self):
        before = self.files("breg/rehearsal")
        old = {path.name: path.read_text() for path in (self.rehearsal / "secrets").iterdir()}
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.files("breg/rehearsal"), before)
        new = {path.name: path.read_text() for path in (self.rehearsal / "secrets").iterdir()}
        changed = {name for name in new if new[name] != old.get(name)}
        self.assertEqual(changed, {name for name in new if name.startswith("token-") or name == "oidc-jwks"})
        for name in changed:
            self.assertEqual((self.rehearsal / "secrets" / name).stat().st_mode & 0o777, 0o600)
            self.assertNotIn(new[name], result.stdout + result.stderr)

    def test_the_new_tools_read_copies_that_say_where_tls_ends(self):
        runtimes = [self.config / "breg" / name / "runtime.yaml" for name in ("admin", "rehearsal")]
        without_tls_termination(*runtimes)
        before = [path.read_bytes() for path in runtimes]
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([path.read_bytes() for path in runtimes], before, "The running release still reads these files.")
        for source, name in zip(runtimes, ("breg-runtime.yaml", "breg-rehearsal-runtime.yaml"), strict=True):
            copy = self.root / "new-work" / name
            self.assertEqual(copy.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.listener(copy), {**self.listener(source), "tlsTermination": "loopback-plaintext"})

    def listener(self, path):
        script = "import{readFileSync as r}from'node:fs';const{parse}=await import(process.argv[1]);console.log(JSON.stringify(parse(r(process.argv[2],'utf8')).listener))"
        return json.loads(subprocess.run(["node", "--input-type=module", "-e", script, YAML, str(path)], check=True, capture_output=True, text=True).stdout)

    def test_the_packages_are_built_from_the_projects_of_the_running_instance(self):
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        for copy, source in self.sources.items():
            self.assertEqual((self.root / "new-work/projects" / copy).read_text(),
                             (self.config / "compact/workspace" / source).read_text(), copy)
        page = README.read_text()
        for name in ("build", "stage"):
            block = page.split(f"<!-- upgrade: {name} -->")[1].split("```bash\n")[1].split("```")[0]
            self.assertNotIn("$SERVICE", block)
            self.assertNotIn("products/coordinator/examples", block)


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
        return run_blocks(self.root, [*before, "base-package"], prelude, RECIPE=RECIPE, PREVIEW=self.preview, REFERENCE_CONFIG=self.config,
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


class State(unittest.TestCase):
    before = {"rows": {"applications: public.a": 2}, "audit": {"breg/audit.jsonl": 3, "breg/audit.bregctl.jsonl": 0}}

    def after(self, rows, audit):
        return {"rows": rows, "audit": audit}

    def test_nothing_lost(self):
        same = self.after({"applications: public.a": 2, "applications: public.b": 0}, {"breg/audit.jsonl": 3})
        self.assertEqual(upgrade_state.losses(self.before, same, False), [])

    def test_a_lost_row_table_and_journal_are_named(self):
        self.assertIn("dropped from 2 to 1",
                      upgrade_state.losses(self.before, self.after({"applications: public.a": 1}, {"breg/audit.jsonl": 3}), False)[0])
        found = upgrade_state.losses(self.before, self.after({}, {}), False)
        self.assertEqual(len(found), 2)
        self.assertIn("disappeared", found[0])
        self.assertIn("breg/audit.jsonl", found[1])

    def test_a_serving_product_must_continue_its_journal(self):
        same = self.after(self.before["rows"], {"breg/audit.jsonl": 3})
        self.assertEqual(len(upgrade_state.losses(self.before, same, True)), 1)
        grown = self.after(self.before["rows"], {"breg/audit.jsonl": 4})
        self.assertEqual(upgrade_state.losses(self.before, grown, True), [])

    def test_only_the_wait_of_an_ended_case_may_go(self):
        waits = "review_coordinator: review.completion_waits"
        before = {"rows": {waits: 2, "review_coordinator: review.runs": 2}, "audit": {}}
        one_less = self.after({waits: 1, "review_coordinator: review.runs": 2}, {})
        self.assertEqual(len(upgrade_state.losses(before, one_less, False)), 1)
        self.assertEqual(upgrade_state.losses(before, one_less, False, ended_waits=1), [])
        for rows in ({waits: 0, "review_coordinator: review.runs": 2}, {waits: 1, "review_coordinator: review.runs": 1},
                     {"review_coordinator: review.runs": 2}):
            self.assertEqual(len(upgrade_state.losses(before, self.after(rows, {}), False, ended_waits=1)), 1)

    def test_record_counts_each_database_and_journal(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for product in PRODUCTS:
                (root / product / "audit").mkdir(parents=True)
                (root / product / "audit/audit.jsonl").write_text('{"eventId":"2"}\n')
            (root / "breg/audit/audit.jsonl.1").write_text('{"eventId":"1"}\n')
            psql = root / "compose"
            psql.write_text('#!/bin/sh\ncat >/dev/null\necho "public.a 4"\n')
            psql.chmod(0o755)
            state = upgrade_state.record(root, [str(psql)])
            self.assertEqual(state["rows"], {f"{database}: public.a": 4 for database in upgrade_state.DATABASES})
            self.assertEqual(state["audit"]["breg/audit.jsonl"], 2)
            (root / "messaging/audit/audit.jsonl").unlink()
            with self.assertRaisesRegex(SystemExit, "messaging has no audit journal"):
                upgrade_state.record(root, [str(psql)])

    def test_the_plan_of_the_new_coordinator_gives_the_mode(self):
        source = (RECIPE.parents[2] / "crates/registry-coordinator/src/deployment.rs").read_text()
        refusal = re.search(r'UNSUPPORTED_LAYOUT: &str =\s*"([^"]+)"', source).group(1)
        self.assertEqual(upgrade_state.coordinator_mode(0, "a plan"), "same-layout")
        self.assertEqual(upgrade_state.coordinator_mode(1, "error: " + refusal), "new-layout")
        with self.assertRaisesRegex(SystemExit, "another reason"):
            upgrade_state.coordinator_mode(1, "connection refused")
        self.assertIn(f"`{upgrade_state.NEW_LAYOUT}`", README.read_text())


class OldRelease(unittest.TestCase):
    """The rehearsal installs the old release from a clone of its tag."""

    def rehearse(self, new_version):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            repo, old, new, temporary = root / "repo", root / "old", root / "new", root / "tmp"
            tests = repo / "deploy/examples/business-registration/tests"
            for folder in (tests, old, new, temporary):
                folder.mkdir(parents=True)
            shutil.copy(RECIPE / "tests/rehearse-upgrade.sh", tests)
            (tests.parent / "pg_hba.conf").write_text("local all all peer\n")
            (tests / "run-reviewed-notice.sh").write_text("""umask 077
recipe=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cleanup() {
  local status=$?
  trap - EXIT
  printf 'teardown after %s reads %s\\n' "$status" "$(<"$recipe/pg_hba.conf")"
  exit "$status"
}
trap cleanup EXIT
stat -c 'mode %a' "$recipe/pg_hba.conf"
(exit 7)
phase 'drive the journey'
""")
            for name in ("bregctl", "caseworkctl", "coordinatorctl", "messagingctl", "registry-session", "rstack"):
                for programs, version in ((old, "0.1.0"), (new, new_version)):
                    (programs / name).write_text(f"#!/bin/sh\necho 'bregctl {version}'\n")
                    (programs / name).chmod(0o755)
            git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                   "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"]
            for command in (["init", "--quiet"], ["add", "."], ["commit", "--quiet", "-m", "old"], ["tag", "v0.1.0"]):
                subprocess.run([*git, *command], check=True, capture_output=True)
            result = subprocess.run(
                [BASH, str(tests / "rehearse-upgrade.sh"), "v0.1.0", str(old), "old-image", str(new), DIGEST,
                 str(root / "yaml.js"), str(root / "report.json")],
                capture_output=True, text=True, stdin=subprocess.DEVNULL, umask=0o022,
                env={"PATH": os.environ["PATH"], "HOME": scratch, "TMPDIR": str(temporary)}, check=False)
            return result, os.listdir(temporary)

    def test_containers_can_read_the_clone_and_it_stays_until_the_teardown(self):
        result, left = self.rehearse("0.2.0-dev")
        self.assertEqual(result.stdout, "mode 644\nteardown after 7 reads local all all peer\n", result.stderr)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(left, [])

    def test_programs_of_the_same_version_are_no_upgrade(self):
        for version in ("0.1.0", "0.1.0-dev"):
            with self.subTest(version=version):
                result, left = self.rehearse(version)
                self.assertEqual((result.returncode, result.stdout, left), (1, "", []))
                self.assertIn("Both packages would come from version 0.1.0", result.stderr)
                self.assertIn("Build the programs from a source with a newer version.", result.stderr)


if __name__ == "__main__":
    unittest.main()
