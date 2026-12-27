#!/usr/bin/env python3
"""Exercise CI event routing against real, isolated Git histories."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

from ci_changes import RSTACK_DEV_HOST_PACKAGES, RUST_TEST_PARTS, Workspace, classify
from ci_event_routing import select_event, selection_outputs


ROOT = Path(__file__).resolve().parents[2]


class EventRoutingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.metadata = subprocess.run(
            ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
            cwd=ROOT, check=True, capture_output=True, text=True,
        ).stdout
        cls.workspace = Workspace(json.loads(cls.metadata))

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.repo = Path(self.temporary.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "ci-test@example.invalid")
        self.git("config", "user.name", "CI routing test")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.commit("README.md")
        self.git("update-ref", "refs/remotes/origin/main", self.base)

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.repo, check=True, capture_output=True, text=True,
        ).stdout.strip()

    def commit(self, path: str, text: str = "fixture\n") -> str:
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        self.git("add", "--", path)
        self.git("commit", "-qm", "Add fixture")
        return self.git("rev-parse", "HEAD")

    def merge_topic(self) -> str:
        self.git("merge", "--no-ff", "-qm", "Test pull request", "topic")
        return self.git("rev-parse", "HEAD")

    def change_events(self, path: str, text: str = "fixture\n") -> dict[str, tuple[dict, str]]:
        base = self.git("rev-parse", "HEAD")
        self.git("switch", "-qc", "topic")
        head = self.commit(path, text)
        self.git("switch", "-q", "main")
        tested = self.merge_topic()
        return {
            "pull_request": ({"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}, tested),
            "merge_group": ({"merge_group": {"base_sha": base, "head_sha": head}}, head),
            "push": ({"before": base}, head),
        }

    def test_multi_commit_push_keeps_every_owner(self) -> None:
        paths = ("crates/registry-breg/src/lib.rs", "crates/registry-evidence/src/lib.rs")
        self.commit(paths[0])
        head = self.commit(paths[1])
        selection = select_event(self.repo, "push", {"before": self.base}, head)
        self.assertFalse(selection.full_sweep)
        self.assertEqual(set(selection.paths), set(paths))
        selected = classify(self.workspace, selection.paths)
        self.assertTrue(selected["breg_contracts"])
        self.assertTrue(selected["evidence_contracts"])
        self.assertEqual(selection.archive_base_ref, self.base)

    def test_merge_group_diff_uses_supplied_base_and_combined_head(self) -> None:
        paths = ("crates/registry-breg/src/lib.rs", "crates/registry-discovery/src/lib.rs")
        self.git("checkout", "-qb", "candidate")
        self.commit(paths[0])
        self.git("checkout", "-q", "main")
        self.commit(paths[1])
        self.git("merge", "--no-ff", "-qm", "Queue candidates", "candidate")
        head = self.git("rev-parse", "HEAD")
        selection = select_event(
            self.repo, "merge_group", {"merge_group": {"base_sha": self.base, "head_sha": head}},
            self.base,  # Event payload, not a stale fallback SHA, owns this head.
        )
        self.assertFalse(selection.full_sweep)
        self.assertEqual(set(selection.paths), set(paths))
        selected = classify(self.workspace, selection.paths)
        self.assertTrue(selected["breg_contracts"])
        self.assertTrue(selected["discovery_contracts"])

    def test_rename_and_delete_include_old_owners(self) -> None:
        old = "crates/registry-breg/src/moved.rs"
        deleted = "crates/registry-evidence/src/deleted.rs"
        self.commit(old)
        base = self.commit(deleted)
        destination = "crates/registry-discovery/src/moved.rs"
        (self.repo / destination).parent.mkdir(parents=True)
        self.git("mv", old, destination)
        self.git("rm", deleted)
        self.git("commit", "-qm", "Move and remove fixtures")
        selection = select_event(self.repo, "push", {"before": base}, self.git("rev-parse", "HEAD"))
        self.assertEqual(set(selection.paths), {old, deleted, destination})

    def test_missing_or_zero_base_and_missing_head_request_full_sweep(self) -> None:
        for base, head in (("0" * 40, self.base), ("f" * 40, self.base), (self.base, "f" * 40)):
            with self.subTest(base=base, head=head):
                selection = select_event(self.repo, "push", {"before": base}, head)
                self.assertTrue(selection.full_sweep)
                self.assertTrue(selection.archive_comparison_required)
                self.assertEqual(selection.archive_base_ref, self.base if base == self.base else "")
                outputs = classify(self.workspace, selection.paths, full_sweep=selection.full_sweep)
                self.assertTrue(outputs["docs_archives"])
                self.assertTrue(outputs["release_linux_node_clients"])

    def test_empty_diff_selects_no_product_work(self) -> None:
        selection = select_event(self.repo, "push", {"before": self.base}, self.base)
        self.assertFalse(selection.full_sweep)
        self.assertEqual(selection.paths, ())
        self.assertFalse(classify(self.workspace, selection.paths)["rust"])

    def test_divergent_valid_endpoints_use_net_changes(self) -> None:
        self.git("checkout", "-qb", "other")
        old = self.commit("crates/registry-breg/src/lib.rs")
        self.git("checkout", "-q", "main")
        head = self.commit("crates/registry-evidence/src/lib.rs")
        selection = select_event(self.repo, "push", {"before": old}, head)
        self.assertFalse(selection.full_sweep)
        self.assertEqual(len(selection.paths), 2)

    def test_stale_pr_uses_only_changes_in_the_tested_merge(self) -> None:
        self.git("switch", "-qc", "topic")
        path = "docs/site/src/content/docs/index.mdx"
        head = self.commit(path)
        self.git("switch", "-q", "main")
        self.commit("Cargo.lock")
        base = self.commit("Cargo.toml")
        tested = self.merge_topic()
        event = {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}
        selection = select_event(self.repo, "pull_request", event, tested)
        self.assertFalse(selection.full_sweep)
        self.assertEqual(selection.paths, (path,))
        self.assertIsNone(selection.lock_texts)
        self.assertEqual(selection.archive_base_ref, base)
        self.assertTrue(selection.archive_comparison_required)
        outputs = selection_outputs(self.workspace, selection)
        self.assertTrue(outputs["docs"])
        self.assertFalse(outputs["rust"])
        published = self.run_entrypoint("pull_request", event, tested)
        self.assertEqual(published["archive_base_ref"], base)
        self.assertEqual(published["archive_comparison_required"], "true")
        self.assertEqual(published["docs"], "true")
        self.assertEqual(published["rust"], "false")

    def test_pr_uses_merged_lock_bytes_and_both_sides_of_a_rename(self) -> None:
        old = "crates/registry-breg/src/moved.rs"
        new = "crates/registry-discovery/src/moved.rs"
        self.commit(old)
        lock = "first\nunchanged\nlast\n"
        self.commit("Cargo.lock", lock)
        self.git("switch", "-qc", "topic")
        (self.repo / new).parent.mkdir(parents=True)
        self.git("mv", old, new)
        head = self.commit("Cargo.lock", lock.replace("last", "topic"))
        self.git("switch", "-q", "main")
        base_lock = lock.replace("first", "main")
        base = self.commit("Cargo.lock", base_lock)
        tested = self.merge_topic()
        event = {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}
        selection = select_event(self.repo, "pull_request", event, tested)
        self.assertEqual(set(selection.paths), {old, new, "Cargo.lock"})
        self.assertEqual(selection.lock_texts, (base_lock, "main\nunchanged\ntopic\n"))

    def test_unverified_pr_merge_requires_full_sweep_and_event_baseline(self) -> None:
        self.git("switch", "-qc", "topic")
        head = self.commit("docs/site/src/content/docs/index.mdx")
        self.git("switch", "-q", "main")
        base = self.commit("Cargo.toml")
        tested = self.merge_topic()
        other = self.git("commit-tree", "HEAD^{tree}", "-p", base, "-p", head, "-m", "Other merge")
        for first, second, sha in (
            (base, head, "f" * 40),
            (base, head, ""),
            (base, head, head),
            (base, head, other),
            (self.base, head, tested),
            (base, self.base, tested),
            (head, base, tested),
            (base, "", tested),
            ("", head, tested),
        ):
            with self.subTest(base=first, head=second, tested=sha):
                event = {"pull_request": {
                    "base": {"sha": first} if first else {},
                    "head": {"sha": second} if second else {},
                }}
                selection = select_event(self.repo, "pull_request", event, sha)
                self.assertTrue(selection.full_sweep)
                self.assertTrue(selection.archive_comparison_required)
                self.assertEqual(selection.archive_base_ref, first)
                self.assertTrue(selection_outputs(self.workspace, selection)["docs_archives"])
        missing = self.run_entrypoint("pull_request", {"pull_request": {
            "base": {"sha": base}, "head": None,
        }}, tested)
        self.assertEqual(missing["full_sweep"], "true")
        self.assertEqual(missing["archive_base_ref"], base)

    def test_only_pull_requests_defer_broad_assurance(self) -> None:
        path = "crates/registry-platform-crypto/src/lib.rs"
        for event_name, (event, head) in self.change_events(path).items():
            with self.subTest(event=event_name):
                selection = select_event(self.repo, event_name, event, head)
                self.assertEqual(selection.pull_request, event_name == "pull_request")
                outputs = selection_outputs(self.workspace, selection)
                self.assertEqual(selection.main_push, event_name == "push")
                self.assertTrue(outputs["platform"])
                # Fuzz waits for the merge queue; coverage runs on main only.
                self.assertEqual(
                    outputs["platform_assurance"], event_name != "pull_request"
                )
                self.assertEqual(outputs["platform_coverage"], event_name == "push")

    def test_evidence_fuzz_follows_the_platform_assurance_tier(self) -> None:
        path = "crates/registry-evidence-verifier/src/lib.rs"
        for event_name, (event, head) in self.change_events(path).items():
            with self.subTest(event=event_name):
                selection = select_event(self.repo, event_name, event, head)
                outputs = selection_outputs(self.workspace, selection)
                self.assertTrue(outputs["evidence_contracts"])
                # Evidence fuzz waits for the merge queue, like platform fuzz.
                self.assertEqual(
                    outputs["evidence_assurance"], event_name != "pull_request"
                )

    def test_evidence_postgres_runs_on_every_event(self) -> None:
        # The status ledger and OID4VCI store suites are short, so they stay
        # outside the heavy tier and run on pull requests too.
        path = "crates/registry-evidence/src/lib.rs"
        for event_name, (event, head) in self.change_events(path).items():
            with self.subTest(event=event_name):
                selection = select_event(self.repo, event_name, event, head)
                outputs = selection_outputs(self.workspace, selection)
                self.assertTrue(outputs["evidence_postgres"])

    def test_nightly_security_edit_selects_evidence_fuzz_in_the_assurance_tier(
        self,
    ) -> None:
        # The nightly sweep runs the Evidence fuzz roster, so an edit to it
        # proves the Evidence fuzz smoke in the merge queue like platform fuzz.
        path = ".github/workflows/nightly-security.yml"
        for event_name, (event, head) in self.change_events(path).items():
            with self.subTest(event=event_name):
                selection = select_event(self.repo, event_name, event, head)
                outputs = selection_outputs(self.workspace, selection)
                self.assertEqual(
                    outputs["platform_assurance"], event_name != "pull_request"
                )
                self.assertEqual(
                    outputs["evidence_assurance"], event_name != "pull_request"
                )

    def test_ci_full_label_opts_a_pull_request_into_the_heavy_tier(self) -> None:
        event, tested = self.change_events("crates/registry-casework/src/lib.rs")["pull_request"]
        for labels, expected in (
            ([], False),
            ([{"name": "dependencies"}], False),
            ([{"name": "ci:full"}], True),
        ):
            with self.subTest(labels=labels):
                event["pull_request"]["labels"] = labels
                selection = select_event(self.repo, "pull_request", event, tested)
                self.assertEqual(selection.ci_full, expected)
                outputs = selection_outputs(self.workspace, selection)
                self.assertEqual(outputs["casework_postgres"], expected)
                self.assertTrue(outputs["rust"])

    def test_lock_only_event_routes_through_locked_consumers(self) -> None:
        lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
        self.commit("Cargo.lock", lock)
        bumped = lock.replace(
            'name = "pdf-writer"\nversion = "0.15.0"\n',
            'name = "pdf-writer"\nversion = "0.15.1"\n', 1,
        )
        self.assertNotEqual(bumped, lock)
        # registry-render hosts `rstack dev`, so its change also runs the
        # registry-rstack dev_run harness.
        self.assertIn("registry-render", RSTACK_DEV_HOST_PACKAGES)
        expected = sorted(
            self.workspace.affected_packages({"registry-render"}) | {"registry-rstack"}
        )
        for event_name, (event, head) in self.change_events("Cargo.lock", bumped).items():
            with self.subTest(event=event_name):
                selection = select_event(self.repo, event_name, event, head)
                self.assertEqual(selection.paths, ("Cargo.lock",))
                self.assertEqual(selection.lock_texts, (lock, bumped))
                outputs = selection_outputs(self.workspace, selection)
                self.assertEqual(outputs["rust_packages"], expected)
                self.assertFalse(outputs["release_linux_node_clients"] and event_name == "pull_request")

    def test_lock_absent_at_one_endpoint_selects_every_rust_package(self) -> None:
        lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
        head = self.commit("Cargo.lock", lock)
        selection = select_event(self.repo, "push", {"before": self.base}, head)
        self.assertEqual(selection.lock_texts, (None, lock))
        outputs = selection_outputs(self.workspace, selection)
        self.assertEqual(outputs["rust_packages"], sorted(self.workspace.package_names))

    def test_schedule_has_no_historical_comparison_and_selects_every_gate(self) -> None:
        selection = select_event(self.repo, "schedule", {}, self.base)
        self.assertTrue(selection.full_sweep)
        self.assertFalse(selection.archive_comparison_required)
        self.assertEqual(selection.archive_base_ref, "")
        outputs = classify(self.workspace, (), full_sweep=True)
        self.assertTrue(all(value for value in outputs.values() if isinstance(value, bool)))
        shards = [name for row in outputs["rust_matrix"]["include"] for name in row["shards"]]
        self.assertCountEqual(RUST_TEST_PARTS, shards)

    def test_manual_defaults_full_and_can_explicitly_select_branch_diff(self) -> None:
        head = self.commit("crates/registry-breg/src/lib.rs")
        for inputs in ({}, {"full": True}, {"full": "true"}):
            selection = select_event(self.repo, "workflow_dispatch", {"inputs": inputs}, head)
            self.assertTrue(selection.full_sweep)
            self.assertEqual(selection.archive_base_ref, self.base)
        for value in (False, "false"):
            selection = select_event(self.repo, "workflow_dispatch", {"inputs": {"full": value}}, head)
            self.assertFalse(selection.full_sweep)
            self.assertEqual(selection.paths, ("crates/registry-breg/src/lib.rs",))

    def queue_run(self, base: str, head: str, **changes: object) -> dict[str, object]:
        """One merge queue run as the Actions API reports it."""
        return {
            "id": 7,
            "path": ".github/workflows/ci.yml",
            "event": "merge_group",
            "head_sha": head,
            "head_branch": f"gh-readonly-queue/main/pr-12-{base}",
            "status": "completed",
            "conclusion": "success",
            **changes,
        }

    def test_a_push_the_merge_queue_tested_keeps_only_push_work(self) -> None:
        path = "crates/registry-platform-crypto/src/lib.rs"
        event, head = self.change_events(path)["push"]
        runs = [self.queue_run(event["before"], head)]
        selection = select_event(self.repo, "push", event, head, queue_runs=runs)
        self.assertEqual(selection.queue_run, 7)
        self.assertEqual(selection.paths, (path,))
        outputs = selection_outputs(self.workspace, selection)
        # The archive baseline is a rule for the archive job, not a selection.
        self.assertTrue(outputs.pop("archive_comparison_required"))
        selected = {name for name, value in outputs.items() if value is True}
        self.assertEqual(selected, {"platform_coverage"})
        self.assertEqual(outputs["rust_matrix"], {"include": []})
        self.assertEqual(outputs["rust_packages"], [])

        # The queue selects everything the push leaves out.
        full = selection_outputs(
            self.workspace, select_event(self.repo, "push", event, head)
        )
        queued = selection_outputs(self.workspace, select_event(
            self.repo, "merge_group",
            {"merge_group": {"base_sha": event["before"], "head_sha": head}}, head,
        ))
        self.assertEqual(
            {name for name in full if full[name] != queued[name]}, {"platform_coverage"}
        )

    def test_a_push_without_an_equal_queue_run_runs_in_full(self) -> None:
        event, head = self.change_events("crates/registry-breg/src/lib.rs")["push"]
        base = event["before"]
        ordinary = selection_outputs(
            self.workspace, select_event(self.repo, "push", event, head)
        )
        self.assertTrue(ordinary["breg_contracts"])
        other = "f" * 40
        refused = {
            "no run": [],
            "failed": [self.queue_run(base, head, conclusion="failure")],
            "cancelled": [self.queue_run(base, head, conclusion="cancelled")],
            "unfinished": [self.queue_run(base, head, status="in_progress", conclusion=None)],
            "another commit": [self.queue_run(base, other)],
            # Entries merged together: the last run covers only its own change.
            "another base": [self.queue_run(other, head)],
            "another event": [self.queue_run(base, head, event="pull_request")],
            "another workflow": [
                self.queue_run(base, head, path=".github/workflows/render-golden.yml")
            ],
            "another branch": [
                self.queue_run(base, head, head_branch=f"feature/pr-12-{base}")
            ],
            "another target": [
                self.queue_run(
                    base, head, head_branch=f"gh-readonly-queue/release/1.0/pr-12-{base}"
                )
            ],
            "malformed": [None, {"id": 7}, self.queue_run(base, head, id="7")],
        }
        for reason, runs in refused.items():
            with self.subTest(reason=reason):
                selection = select_event(self.repo, "push", event, head, queue_runs=runs)
                self.assertIsNone(selection.queue_run)
                self.assertEqual(selection_outputs(self.workspace, selection), ordinary)

    def test_only_a_comparable_push_reuses_a_queue_run(self) -> None:
        events = self.change_events("crates/registry-breg/src/lib.rs")
        event, head = events["push"]
        runs = [self.queue_run(event["before"], head)]
        for name in ("pull_request", "merge_group"):
            with self.subTest(event=name):
                selection = select_event(self.repo, name, *events[name], queue_runs=runs)
                self.assertIsNone(selection.queue_run)
        self.assertIsNone(select_event(self.repo, "schedule", {}, head, queue_runs=runs).queue_run)
        # A push whose base is unknown cannot be compared, so it stays complete.
        for before in ("", "0" * 40):
            with self.subTest(before=before):
                selection = select_event(
                    self.repo, "push", {"before": before}, head,
                    queue_runs=[self.queue_run(before, head)],
                )
                self.assertTrue(selection.full_sweep)
                self.assertIsNone(selection.queue_run)

    def test_queue_run_answer_that_cannot_be_read_selects_the_ordinary_run(self) -> None:
        event, head = self.change_events("crates/registry-breg/src/lib.rs")["push"]
        answer = self.repo / "queue-runs.json"
        body = json.dumps({"workflow_runs": [self.queue_run(event["before"], head)]})
        for text, expected in (
            (None, None), ("", None), ("not json", None), ("[]", None),
            ('{"workflow_runs": 1}', None), (body, "7"),
        ):
            with self.subTest(text=text):
                answer.unlink(missing_ok=True)
                if text is not None:
                    answer.write_text(text, encoding="utf-8")
                (self.repo / "output").unlink(missing_ok=True)
                values = self.run_entrypoint("push", event, head, "--queue-runs", str(answer))
                self.assertEqual(values.get("queue_run"), expected or "")
                self.assertEqual(values["breg_contracts"], "false" if expected else "true")

    def test_workflow_asks_for_the_queue_run_of_a_push(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        changes = workflow.split("\n  changes:\n", 1)[1].split("\n  repository-checks:\n", 1)[0]
        self.assertIn("    permissions:\n      actions: read\n      contents: read\n", changes)
        step = changes.split("      - name: Find the merge queue run of this push\n", 1)[1]
        step = step.split("\n      - name:", 1)[0]
        self.assertIn("        if: github.event_name == 'push'\n", step)
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        self.assertIn('--queue-runs "${RUNNER_TEMP}/merge-queue-runs.json"', changes)

        gh = self.repo / "gh"
        for body, status in (('{"workflow_runs": []}', 0), ("rate limited", 1)):
            with self.subTest(status=status):
                gh.write_text(
                    f"#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ARG_LOG\"\nprintf '%s' '{body}'\nexit {status}\n"
                )
                gh.chmod(0o755)
                log = self.repo / "args"
                subprocess.run(
                    ["bash", "-e", "-c", script], cwd=self.repo, check=True,
                    capture_output=True, text=True,
                    env={**os.environ, "PATH": f"{self.repo}{os.pathsep}{os.environ['PATH']}",
                         "ARG_LOG": str(log), "RUNNER_TEMP": str(self.repo),
                         "GITHUB_REPOSITORY": "owner/name", "GITHUB_SHA": "a" * 40},
                )
                self.assertIn(
                    "repos/owner/name/actions/workflows/ci.yml/runs"
                    f"?event=merge_group&head_sha={'a' * 40}&per_page=100",
                    log.read_text().splitlines(),
                )
                answer = self.repo / "merge-queue-runs.json"
                self.assertEqual(answer.exists(), status == 0)

    def run_entrypoint(self, name: str, event: dict, sha: str, *options: str) -> dict[str, str]:
        event_path = self.repo / "event.json"
        event_path.write_text(json.dumps(event), encoding="utf-8")
        metadata_path = self.repo / "metadata.json"
        metadata_path.write_text(self.metadata, encoding="utf-8")
        output = self.repo / "output"
        subprocess.run([
            "python3", str(ROOT / ".github/scripts/ci_event_routing.py"),
            "--metadata", str(metadata_path), "--github-output", str(output),
            *options,
        ], cwd=self.repo, env={**os.environ, "GITHUB_EVENT_NAME": name,
                              "GITHUB_EVENT_PATH": str(event_path), "GITHUB_SHA": sha},
           check=True, capture_output=True, text=True)
        return dict(line.split("=", 1) for line in output.read_text().splitlines())

    def test_actual_entrypoint_publishes_selection_and_archive_policy(self) -> None:
        values = self.run_entrypoint("schedule", {}, self.base)
        self.assertEqual(values["archive_comparison_required"], "false")
        self.assertEqual(values["docs_archives"], "true")
        self.assertEqual(values["release_linux_node_clients"], "true")

    def test_full_sweep_cli_and_workflow_triggers(self) -> None:
        metadata_path = self.repo / "metadata.json"
        metadata_path.write_text(self.metadata, encoding="utf-8")
        output = self.repo / "full-output"
        subprocess.run([
            "python3", str(ROOT / ".github/scripts/ci_changes.py"), "--full-sweep",
            "--metadata", str(metadata_path), "--github-output", str(output),
        ], cwd=self.repo, check=True, capture_output=True, text=True)
        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
        self.assertEqual(values["docs_archives"], "true")
        self.assertEqual(values["release_linux_node_clients"], "true")
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn('    - cron: "37 22 * * *"', workflow)
        self.assertIn("        type: boolean\n        default: true", workflow)
        self.assertIn("run: python3 .github/scripts/test_ci_event_routing.py", workflow)
        # Periodic/manual execution must not broaden the trusted upload surface.
        guard = "if: github.event_name == 'push' && github.ref == 'refs/heads/main'"
        self.assertEqual(workflow.count(guard), 2)
        for name in ("Changed paths", "Rust workspace", "Release tooling", "Release source proof", "Docs"):
            self.assertIn(f"    name: {name}\n", workflow)

    def test_archive_workflow_executes_comparison_policy(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        step = workflow.split("      - name: Validate archive lock and compare event baseline\n", 1)[1]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1].split("\n      - name:", 1)[0])
        # Record npm arguments; test the actual owning shell without installing docs.
        npm = self.repo / "npm"
        npm.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$ARG_LOG"\n')
        npm.chmod(0o755)
        log = self.repo / "args"
        for required, base, success, args in (
            ("true", self.base, True, ["run", "check:archive-lock", "--", "--base-ref", self.base]),
            ("false", "", True, ["run", "check:archive-lock"]),
            ("true", "", False, []),
            ("", "", False, []),
        ):
            with self.subTest(required=required, base=base):
                log.unlink(missing_ok=True)
                result = subprocess.run(["bash", "-c", script], cwd=self.repo,
                    env={**os.environ, "PATH": f"{self.repo}{os.pathsep}{os.environ['PATH']}",
                         "ARG_LOG": str(log), "ARCHIVE_COMPARISON_REQUIRED": required,
                         "ARCHIVE_LOCK_BASE_REF": base}, capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, success)
                self.assertEqual(log.read_text().splitlines() if log.exists() else [], args)


if __name__ == "__main__":
    unittest.main()
