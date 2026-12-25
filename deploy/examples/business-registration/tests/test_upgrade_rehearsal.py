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
                          env={"PATH": os.environ["PATH"], "HOME": str(root), **{k: str(v) for k, v in environment.items()}})


class PageBlocks(unittest.TestCase):
    def test_every_marker_is_unique_and_its_block_is_valid_bash(self):
        text = README.read_text() + (RECIPE / "README.md").read_text()
        names = re.findall(r"^ *<!-- (?:upgrade|online-backup): (\S+) -->$", text, re.M)
        self.assertGreater(len(names), 20)
        self.assertEqual(len(names), len(set(names)))
        for name in names:
            script = (f'refuse() {{ exit 1; }}; recipe={RECIPE}; source "$recipe/tests/reviewed-notice-steps.sh"; '
                      f'set -o pipefail; page_block {name} | {BASH} -n')
            result = subprocess.run([BASH, "-c", script], capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stderr), (0, ""), name)

    def test_a_missing_block_stops_the_run(self):
        with tempfile.TemporaryDirectory() as scratch:
            result = run_blocks(scratch, ["no-such-block"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("The page has no command block no-such-block.", result.stderr)

    def test_the_rehearsal_names_only_blocks_that_exist(self):
        text = README.read_text() + (RECIPE / "README.md").read_text()
        script = (RECIPE / "tests/rehearse-upgrade.sh").read_text()
        used = set(re.findall(r"run_page ([a-z-]+)", script))
        self.assertTrue({"build", "coordinator-check", "roles", "stop", "switch", "packages", "plan", "apply",
                         "activate", "stage", "serve", "retire", "stopped-restore", "put-back"} <= used)
        for name in used:
            self.assertRegex(text, rf"<!-- (?:upgrade|online-backup): {name} -->")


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
            (admin / "runtime.yaml").write_text("namespace: coordinator_review\ndeployment:\n  workflows:\n"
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
        for project in ("casework", "reviewed-notice"):
            (self.new_work / "projects" / project).mkdir(parents=True)
        for product in ("breg", "coordinator"):
            (self.new_work / f"{product}-package.json").write_text(json.dumps({"packageDigest": DIGEST}))
        self.env_file = self.root / "reference.env"
        self.env_file.write_text("REFERENCE_CONFIG=kept\nREFERENCE_ARTIFACTS=/old\nREFERENCE_SESSION_DIGEST=old\n"
                                 "REFERENCE_COMPACT_IMAGE=old\n")
        self.values = {
            "NEW_REPO": RECIPE.parents[2], "NEW_ARTIFACTS": "/new", "NEW_SESSION_DIGEST": "new", "NEW_WORK": self.new_work,
            "NEW_COMPACT_IMAGE": DIGEST, "NEW_COORDINATOR_NAMESPACE": "", "YAML_MODULE": YAML,
            "REFERENCE_CONFIG": self.config, "REFERENCE_ENV": self.env_file, "REFERENCE_ARTIFACTS": "/old",
        }

    def name(self, path):
        return (self.config / path / "name").read_text()

    def test_the_files_follow_the_steps(self):
        result = run_blocks(self.root, ["switch", "packages"], **{**self.values, "NEW_COORDINATOR_NAMESPACE": "other"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.env_file.read_text(), "REFERENCE_CONFIG=kept\nREFERENCE_ARTIFACTS=/new\n"
                         f"REFERENCE_SESSION_DIGEST=new\nREFERENCE_COMPACT_IMAGE={DIGEST}\n")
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

        result = run_blocks(self.root, ["switch", "activate", "stage"], **self.values)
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
        result = run_blocks(self.root, ["switch", "packages"], **self.values)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("namespace: coordinator_review\n", (self.config / "coordinator/admin/runtime.yaml").read_text())

    def test_a_leftover_successor_stops_the_step_before_it_changes_anything(self):
        (self.config / "breg/admin/successor").mkdir()
        result = run_blocks(self.root, ["switch", "packages"], **self.values)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Nothing changed: breg/admin/successor already exists.", result.stderr)
        self.assertEqual({self.name(f"{product}/admin/package") for product in PRODUCTS}, {"old"})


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
                env={"PATH": os.environ["PATH"], "HOME": scratch, "TMPDIR": str(temporary)})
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
