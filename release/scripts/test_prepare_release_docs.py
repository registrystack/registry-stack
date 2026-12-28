from __future__ import annotations

import importlib.util
import io
from contextlib import redirect_stdout
import json
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest import TestCase, main, mock


SPEC = importlib.util.spec_from_file_location(
    "prepare_release_docs", Path(__file__).with_name("prepare_release_docs.py")
)
prep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prep)
REAL_RUN = subprocess.run
CONTAINER_SCRIPT = Path(__file__).with_name("prepare-release-docs-container.sh")


class PreparationTest(TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "release source"
        self.repo.mkdir()
        prep.git(self.repo, "init", "-b", "main")
        prep.git(self.repo, "config", "user.name", "Test")
        prep.git(self.repo, "config", "user.email", "test@example.invalid")
        (self.repo / "Cargo.toml").write_text('[workspace.package]\nversion = "0.29.0"\n')
        path = self.repo / "release/manifests/registry-stack-beta-41.yaml"
        path.parent.mkdir(parents=True)
        path.write_text('stack: {version: 0.29.0, release: beta-41}\nartifacts: {registry-docs: 0.29.0}\n')
        path = self.repo / "release/notes/v0.29.0.md"
        path.parent.mkdir(parents=True)
        path.write_text("# Release notes\n")
        for name in prep.DOCS_INPUTS:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("historical: preserved\n")
        (self.repo / "docs/site/src/data/cli-reference.yaml").write_text("status: current\n")
        self.commit()
        prep.git(self.repo, "remote", "add", "origin", "https://github.com/registrystack/registry-stack.git")
        prep.git(self.repo, "update-ref", "refs/remotes/origin/main", "HEAD")

    def commit(self):
        prep.git(self.repo, "add", ".")
        prep.git(self.repo, "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-m", "Fixture")

    def fake_docker(self, args, **kwargs):
        if args[0] != "docker":
            return REAL_RUN(args, **kwargs)
        mounts = [args[i + 1] for i, arg in enumerate(args) if arg == "--mount"]
        source = Path(mounts[0].split("src=", 1)[1].split(",dst=", 1)[0])
        artifacts = Path(mounts[1].split("src=", 1)[1].split(",dst=", 1)[0])
        path = source / prep.DOCS_INPUTS[0]
        if "candidate:" not in path.read_text():
            path.write_text(path.read_text() + "candidate: v0.29.0\n")
        (artifacts / "documentation.patch").write_text(
            REAL_RUN(["git", "-C", str(source), "diff", "HEAD"], check=True, capture_output=True, text=True).stdout
        )
        (artifacts / "v0.29.0.tar.gz").write_bytes(b"fixture archive")
        return subprocess.CompletedProcess(args, 0)

    def prepare(self, **kwargs):
        return prep.prepare_docs(self.repo, "0.29.0", "beta-41", "2026-09-10", **kwargs)

    def test_preview_builds_from_exact_source_without_changing_branch(self):
        prep.git(self.repo, "update-ref", "-d", "refs/remotes/origin/main")
        head = prep.git(self.repo, "rev-parse", "HEAD")
        output = self.root / "review output"
        with mock.patch.object(prep.subprocess, "run", side_effect=self.fake_docker):
            report = self.prepare(output_dir=output)
        self.assertEqual(report["status"], "ready")
        self.assertFalse(report["applied"])
        self.assertIn("candidate: v0.29.0", Path(report["patch"]).read_text())
        self.assertEqual(prep.git(self.repo, "rev-parse", "HEAD"), head)
        self.assertEqual(prep.git(self.repo, "status", "--porcelain"), "")
        self.assertEqual(json.loads((output / "report.json").read_text())["source_sha"], head)

    def assert_patch_refused(self, patch, error):
        def swap_patch(args, **kwargs):
            result = self.fake_docker(args, **kwargs)
            if args[0] == "docker":
                artifacts = args[args.index("--workdir") - 1].split("src=", 1)[1].split(",dst=", 1)[0]
                (Path(artifacts) / "documentation.patch").write_text(patch)
            return result

        before = {
            path: path.read_bytes() for path in self.root.rglob("*")
            if path.is_file() and ".git" not in path.parts
        }
        for apply in (False, True):
            output = Path(tempfile.mkdtemp()) / "review"
            self.addCleanup(shutil.rmtree, output.parent)
            with self.subTest(apply=apply), mock.patch.object(prep.subprocess, "run", side_effect=swap_patch):
                with self.assertRaises(prep.PreparationError):
                    self.prepare(output_dir=output, apply=apply)
                report = json.loads((output / "report.json").read_text())
                self.assertEqual((report["status"], report["applied"]), ("failed", False))
                self.assertIn(error, report["error"])
        self.assertEqual(prep.git(self.repo, "status", "--porcelain"), "")
        after = {
            path: path.read_bytes() for path in self.root.rglob("*")
            if path.is_file() and ".git" not in path.parts
        }
        self.assertEqual(after, before)

    def patch_after(self, *commands):
        """The patch of a docs edit plus these git or shell commands in a scratch clone."""
        clone = Path(tempfile.mkdtemp(dir=self.root.parent)) / "scratch"
        self.addCleanup(shutil.rmtree, clone.parent)
        prep.git(self.repo, "clone", str(self.repo), str(clone))
        docs = clone / prep.DOCS_INPUTS[0]
        docs.write_text(docs.read_text() + "candidate: v0.29.0\n")
        for command in commands:
            REAL_RUN(command, cwd=clone, shell=True, check=True, capture_output=True)
        prep.git(clone, "add", "--all")
        # A binary patch ends with a blank line, which prep.git strips.
        return prep.git(clone, "diff", "--cached", "--binary", "-M", "HEAD") + "\n\n"

    def test_patch_outside_the_documentation_inputs_is_refused(self):
        docs = prep.DOCS_INPUTS[1]
        outside = "changes a file outside the documentation inputs"
        for name, command in {
            "edit": "echo changed >> Cargo.toml",
            "new file": "echo new > docs/site/src/data/new.yaml",
            "deletion": "rm Cargo.toml",
            "executable": "chmod +x Cargo.toml",
            "symlink": "ln -s Cargo.toml link",
            "renamed input": f"git mv {docs} docs/site/src/data/moved.yaml",
            "input replaced by another file": f"git rm -q {docs} && git mv Cargo.toml {docs}",
        }.items():
            with self.subTest(name):
                self.assert_patch_refused(self.patch_after(command), outside)

    def test_patch_that_does_more_than_edit_a_documentation_input_is_refused(self):
        docs = prep.DOCS_INPUTS[1]
        for name, command in {
            "deletion": f"rm {docs}",
            "executable": f"chmod +x {docs}",
            "symlink": f"ln -sf ../../../../Cargo.toml {docs}",
            "binary content": f"printf 'a\\0b' > {docs}",
        }.items():
            with self.subTest(name):
                self.assert_patch_refused(self.patch_after(command), "does more than edit the text")

    def test_patch_that_leaves_the_checkout_is_refused(self):
        for path in ("../escaped.txt", "docs/../../escaped.txt", str(self.root / "escaped.txt")):
            with self.subTest(path):
                self.assert_patch_refused(
                    f"diff --git a/{path} b/{path}\nnew file mode 100644\n"
                    f"--- /dev/null\n+++ b/{path}\n@@ -0,0 +1 @@\n+escaped\n",
                    "'apply', '--cached'",
                )

    def test_apply_leaves_out_a_file_outside_the_documentation_inputs(self):
        patch = self.root / "mixed.patch"
        patch.write_text(self.patch_after("echo changed >> Cargo.toml"))
        prep.apply_patch(self.repo, prep.git(self.repo, "rev-parse", "HEAD"), patch)
        self.assertEqual(
            prep.git(self.repo, "diff", "--name-only"), prep.DOCS_INPUTS[0]
        )

    def test_container_installs_only_documentation_tools(self):
        script = CONTAINER_SCRIPT.read_text(encoding="utf-8").replace("\\\n", " ")
        install = next(
            line for line in script.splitlines() if line.startswith("apt-get install ")
        )
        packages = set(shlex.split(install)) - {"apt-get", "install", "-y", "-qq"}

        self.assertEqual(
            packages,
            {"ca-certificates", "curl", "git", "jq", "python3", "python3-yaml", "xz-utils", "yq"},
        )

    def test_container_installs_no_rust_toolchain(self):
        commands = [
            line for line in CONTAINER_SCRIPT.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        ]

        for line in commands:
            with self.subTest(line=line):
                self.assertNotRegex(line, r"\b(rustup|cargo|rustc)\b")

    def test_container_routes_existing_locks_through_guarded_snapshot_write(self):
        script = CONTAINER_SCRIPT.read_text(encoding="utf-8")

        self.assertIn(
            'npm run archive:snapshot -- "${DOCS_DOCSET}" '
            '--output "/output/${DOCS_DOCSET}.tar.gz" --write-lock',
            script,
        )
        self.assertNotIn('lock_mode=', script)
        self.assertIn(
            'npm run archive:snapshot -- "${DOCS_DOCSET}" --verify-lock',
            script,
        )

    def test_apply_preserves_untracked_work_and_rerun_is_noop(self):
        user_file = self.repo / "user-notes.txt"
        user_file.write_text("keep me")
        with mock.patch.object(prep.subprocess, "run", side_effect=self.fake_docker):
            self.assertTrue(self.prepare(output_dir=self.root / "first", apply=True)["applied"])
        self.assertEqual(user_file.read_text(), "keep me")
        prep.git(self.repo, "add", prep.DOCS_INPUTS[0])
        prep.git(self.repo, "-c", "commit.gpgsign=false", "commit", "-m", "Prepare docs")
        with mock.patch.object(prep.subprocess, "run", side_effect=self.fake_docker):
            report = self.prepare(output_dir=self.root / "second", apply=True)
        self.assertEqual(Path(report["patch"]).read_bytes(), b"")
        self.assertEqual(user_file.read_text(), "keep me")
        for name in prep.DOCS_INPUTS:
            self.assertIn("historical: preserved", (self.repo / name).read_text())

    def test_failed_build_keeps_source_unchanged_and_reports_recovery(self):
        def fail(args, **kwargs):
            if args[0] == "docker":
                raise subprocess.CalledProcessError(1, args)
            return REAL_RUN(args, **kwargs)
        output = self.root / "failure"
        with mock.patch.object(prep.subprocess, "run", side_effect=fail):
            with self.assertRaisesRegex(prep.PreparationError, "No generated patch was applied"):
                self.prepare(output_dir=output, apply=True)
        self.assertEqual(prep.git(self.repo, "status", "--porcelain"), "")
        self.assertEqual(json.loads((output / "report.json").read_text())["status"], "failed")

    def test_concurrent_input_edit_prevents_apply(self):
        def mutate(args, **kwargs):
            result = self.fake_docker(args, **kwargs)
            if args[0] == "docker":
                (self.repo / prep.DOCS_INPUTS[1]).write_text("concurrent: keep\n")
            return result
        with mock.patch.object(prep.subprocess, "run", side_effect=mutate):
            with self.assertRaises(prep.PreparationError):
                self.prepare(output_dir=self.root / "concurrent", apply=True)
        self.assertEqual((self.repo / prep.DOCS_INPUTS[1]).read_text(), "concurrent: keep\n")
        self.assertNotIn("candidate:", (self.repo / prep.DOCS_INPUTS[0]).read_text())

    def test_concurrent_source_edit_outside_patch_prevents_apply(self):
        def mutate(args, **kwargs):
            result = self.fake_docker(args, **kwargs)
            if args[0] == "docker":
                (self.repo / "Cargo.toml").write_text("# concurrent source edit\n")
            return result
        output = self.root / "concurrent-source"
        with mock.patch.object(prep.subprocess, "run", side_effect=mutate):
            with self.assertRaises(prep.PreparationError):
                self.prepare(output_dir=output, apply=True)
        self.assertEqual((self.repo / "Cargo.toml").read_text(), "# concurrent source edit\n")
        self.assertNotIn("candidate:", (self.repo / prep.DOCS_INPUTS[0]).read_text())
        report = json.loads((output / "report.json").read_text())
        self.assertFalse(report["applied"])
        self.assertIn("tracked source inputs changed", report["error"])

    def test_uncommitted_inputs_and_wrong_identity_fail_before_build(self):
        with self.assertRaisesRegex(prep.PreparationError, "tracked input"):
            prep.validate_inputs(self.repo, "0.30.0", "beta-41", "2026-09-10")
        (self.repo / prep.DOCS_INPUTS[0]).write_text("work: in progress\n")
        with self.assertRaisesRegex(prep.PreparationError, "commit"):
            self.prepare(output_dir=self.root / "not-created")
        self.assertFalse((self.root / "not-created").exists())

    def test_staged_edit_with_restored_worktree_still_prevents_apply(self):
        head = prep.git(self.repo, "rev-parse", "HEAD")
        path = self.repo / "Cargo.toml"
        original = path.read_text()
        path.write_text("staged: keep\n")
        prep.git(self.repo, "add", "Cargo.toml")
        path.write_text(original)
        patch = self.root / "empty.patch"
        patch.write_text("")
        with self.assertRaisesRegex(prep.PreparationError, "inputs changed"):
            prep.apply_patch(self.repo, head, patch)
        self.assertEqual(prep.git(self.repo, "show", ":Cargo.toml"), "staged: keep")
        self.assertEqual(path.read_text(), original)

    def test_untracked_manifest_is_rejected_before_clone(self):
        name = "release/manifests/registry-stack-beta-41.yaml"
        prep.git(self.repo, "rm", "--cached", name)
        prep.git(self.repo, "-c", "commit.gpgsign=false", "commit", "-m", "Untrack manifest")
        with self.assertRaises(subprocess.CalledProcessError):
            self.prepare(output_dir=self.root / "not-created")
        self.assertFalse((self.root / "not-created").exists())

    def test_malformed_artifact_maps_report_validation_error_before_build(self):
        manifest = self.repo / "release/manifests/registry-stack-beta-41.yaml"
        for value in ("null", "[]", "invalid"):
            with self.subTest(artifacts=value):
                manifest.write_text(
                    "stack: {version: 0.29.0, release: beta-41}\n"
                    f"artifacts: {value}\n"
                )
                self.commit()
                output = self.root / "not-created"
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    result = prep.run(self.repo, "0.29.0", "beta-41", "2026-09-10", output, False)
                self.assertEqual(result, 1)
                self.assertIn("error: release manifest must contain an artifacts object", stdout.getvalue())
                self.assertFalse(output.exists())
                self.assertEqual(prep.git(self.repo, "status", "--porcelain"), "")

    def test_matching_candidate_tag_is_accepted(self):
        prep.git(self.repo, "tag", "v0.29.0")
        with mock.patch.object(prep.subprocess, "run", side_effect=self.fake_docker):
            self.assertEqual(self.prepare(output_dir=self.root / "matching")["status"], "ready")

    def make_stale_candidate_tag(self):
        prep.git(self.repo, "tag", "v0.29.0")
        (self.repo / "docs/site/src/data/cli-reference.yaml").write_text("review: updated\n")
        self.commit()

    def test_conflicting_candidate_tag_fails_before_docker(self):
        self.make_stale_candidate_tag()
        output = self.root / "stale-tag"
        with mock.patch.object(prep.subprocess, "run", wraps=REAL_RUN) as run:
            with self.assertRaises(prep.PreparationError):
                self.prepare(output_dir=output, apply=True)
        self.assertFalse(any(call.args[0][0] == "docker" for call in run.call_args_list))
        self.assertIn("conflicts with the prepared source", json.loads((output / "report.json").read_text())["error"])
        self.assertEqual(prep.git(self.repo, "status", "--porcelain"), "")

    def test_frozen_archive_can_use_earlier_published_tag(self):
        self.make_stale_candidate_tag()
        (self.repo / prep.DOCS_INPUTS[2]).write_text("archives: {v0.29.0: {bundle_sha256: frozen}}\n")
        self.commit()
        with mock.patch.object(prep.subprocess, "run", side_effect=self.fake_docker):
            self.assertEqual(self.prepare(output_dir=self.root / "frozen")["status"], "ready")

    def test_explicit_source_ref_is_unaffected_by_candidate_tag(self):
        self.make_stale_candidate_tag()
        source_sha = prep.git(self.repo, "rev-parse", "HEAD")
        manifest = self.repo / "release/manifests/registry-stack-beta-41.yaml"
        manifest.write_text(manifest.read_text().replace("release: beta-41}", f"release: beta-41, source_ref: {source_sha}}}"))
        self.commit()
        with mock.patch.object(prep.subprocess, "run", side_effect=self.fake_docker):
            self.assertEqual(self.prepare(output_dir=self.root / "explicit-ref")["status"], "ready")

    def test_existing_output_is_never_overwritten(self):
        output = self.root / "existing"
        output.mkdir()
        (output / "report.json").write_text("previous evidence")
        with self.assertRaises(FileExistsError):
            self.prepare(output_dir=output)
        self.assertEqual((output / "report.json").read_text(), "previous evidence")


if __name__ == "__main__":
    main()
