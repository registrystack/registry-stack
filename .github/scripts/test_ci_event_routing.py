#!/usr/bin/env python3
"""Exercise CI event routing against real, isolated Git histories."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
from typing import Any
import unittest
from unittest import mock
import zipfile

from ci_changes import (
    BREG_CONTRACTS_LANES, BREG_ENGINE_LANE, BREG_REVIEW_LANES, RSTACK_DEV_HOST_PACKAGES,
    RUST_TEST_PARTS, Workspace, classify,
)
from ci_event_routing import route, select_event, selection_outputs, write_record
from ci_evidence import (
    MAX_AGE, TIME_FORMAT, EvidenceError, collect, collect_queue_runs, proofs, queue_chain,
)
from ci_workflow import Workflow


ROOT = Path(__file__).resolve().parents[2]
BREG = "crates/registry-breg/src/lib.rs"
DOCS = "docs/site/src/content/docs/index.mdx"
RENDER = "crates/registry-document-generation/src/lib.rs"
CI_YML = ".github/workflows/ci.yml"
WORKFLOW_TEXT = (ROOT / CI_YML).read_text(encoding="utf-8")
WORKFLOW = Workflow(WORKFLOW_TEXT)
REPOSITORY = "owner/name"


class RoutingRepository(unittest.TestCase):
    """A temporary Git repository, and the routing entry point run inside it."""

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
        self.commit("README.md")
        self.base = self.commit(CI_YML, WORKFLOW_TEXT)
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


class EventRoutingTest(RoutingRepository):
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
        # registry-document-generation hosts `rstack dev`, so its change also runs the
        # registry-rstack dev_run harness.
        self.assertIn("registry-document-generation", RSTACK_DEV_HOST_PACKAGES)
        expected = sorted(
            self.workspace.affected_packages({"registry-document-generation"}) | {"registry-rstack"}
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

    def test_manifest_only_event_routes_through_dependency_consumers(self) -> None:
        manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.commit("Cargo.toml", manifest)
        entry = 'pdf-writer = { version = "0.15.0" }'
        edited = manifest.replace(entry, 'pdf-writer = { version = "0.15.0", features = ["std"] }')
        self.assertNotEqual(manifest, edited)
        for event_name, (event, head) in self.change_events("Cargo.toml", edited).items():
            with self.subTest(event=event_name):
                selection = select_event(self.repo, event_name, event, head)
                self.assertEqual(selection.manifest_texts, (manifest, edited))
                outputs = selection_outputs(self.workspace, selection)
                self.assertIn("registry-document-generation", outputs["rust_packages"])
                self.assertNotIn("registry-breg", outputs["rust_packages"])
                self.assertTrue(outputs["rust_policy"])
                self.assertTrue(outputs["platform_hygiene"])
                self.assertFalse(outputs["breg_contracts"])
        # A queue run that tested the push proves the routed work as well.
        event, head = {"before": self.git("rev-parse", "main")}, self.git("rev-parse", "topic")
        outputs = selection_outputs(self.workspace, select_event(
            self.repo, "push", event, head, queue_runs=[self.queue_run(event["before"], head)]
        ))
        self.assertFalse(outputs["rust"])

    def test_manifest_changes_that_cannot_be_routed_select_every_rust_package(self) -> None:
        manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        absent = self.base
        base = self.commit("Cargo.toml", manifest)
        profile = self.commit("Cargo.toml", manifest + "\n[profile.dev.package.hex]\nopt-level = 1\n")
        broken = self.commit("Cargo.toml", "[workspace")
        for reason, before, head in (
            ("absent", absent, base), ("profile", base, profile), ("unreadable", base, broken),
        ):
            with self.subTest(reason=reason):
                outputs = selection_outputs(
                    self.workspace, select_event(self.repo, "push", {"before": before}, head)
                )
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
        self.assertEqual([link.run_id for link in selection.queue_links], [7])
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
            # Entries merged together: the last run covers only its own change,
            # and nothing here covers the entries before it.
            "another base": [self.queue_run(other, head)],
            "another event": [self.queue_run(base, head, event="pull_request")],
            "another workflow": [
                self.queue_run(base, head, path=".github/workflows/document-generation-golden.yml")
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
                self.assertEqual((), selection.queue_links)
                self.assertEqual(selection_outputs(self.workspace, selection), ordinary)

    def test_a_push_of_merged_together_entries_follows_every_queue_run(self) -> None:
        base = self.base
        breg = self.commit("crates/registry-breg/src/lib.rs", "one\n")
        render = self.commit("crates/registry-document-generation/src/lib.rs", "two\n")
        head = self.commit("docs/site/src/content/docs/index.mdx", "three\n")
        event = {"before": base}
        runs = [
            self.queue_run(render, head, id=9),
            self.queue_run(breg, render, id=8),
            self.queue_run(base, breg, id=7),
        ]
        ordinary = selection_outputs(
            self.workspace, select_event(self.repo, "push", event, head)
        )
        self.assertTrue(ordinary["breg_contracts"] and ordinary["document_generation_tutorial"])
        outputs, supplied = route(
            self.workspace, select_event(self.repo, "push", event, head, queue_runs=runs)
        )
        self.assertEqual({7, 8, 9}, set(supplied))
        # The configuration checks compare the whole push with its base, and no
        # single entry did that.
        self.assertEqual(
            {"archive_comparison_required", "config_conformance"},
            {name for name, value in outputs.items() if value is True},
        )
        self.assertEqual([], outputs["rust_packages"])
        # Every entry needs its own successful run.
        for reason, chain in {
            "first missing": runs[:2],
            "middle missing": [runs[0], runs[2]],
            "last missing": runs[1:],
            "middle failed": [runs[0], {**runs[1], "conclusion": "failure"}, runs[2]],
            "middle cancelled": [runs[0], {**runs[1], "conclusion": "cancelled"}, runs[2]],
            "middle of another base": [runs[0], self.queue_run("f" * 40, render), runs[2]],
            "loop": [self.queue_run(head, head)],
        }.items():
            with self.subTest(reason=reason):
                selection = select_event(self.repo, "push", event, head, queue_runs=chain)
                self.assertEqual((), selection.queue_links)
                self.assertEqual(ordinary, selection_outputs(self.workspace, selection))

    def test_a_later_entry_answers_again_for_the_work_it_selects(self) -> None:
        # The first run tested the engine before the second entry changed it
        # again. The second run selects it too, so the push still skips it.
        base = self.base
        first = self.commit("crates/registry-breg/src/lib.rs", "one\n")
        head = self.commit("crates/registry-breg/src/lib.rs", "two\n")
        runs = [self.queue_run(first, head, id=8), self.queue_run(base, first, id=7)]
        _, supplied = route(self.workspace, select_event(
            self.repo, "push", {"before": base}, head, queue_runs=runs
        ))
        self.assertEqual({8}, set(supplied))
        # The release checks compare the whole push with its base. Neither run
        # did that when both entries touch them.
        base = head
        first = self.commit("release/scripts/one.py", "one\n")
        head = self.commit("release/scripts/two.py", "two\n")
        runs = [self.queue_run(first, head, id=8), self.queue_run(base, first, id=7)]
        outputs = selection_outputs(self.workspace, select_event(
            self.repo, "push", {"before": base}, head, queue_runs=runs
        ))
        self.assertTrue(outputs["release_tool"])

    def test_the_collector_follows_the_entries_within_a_bound(self) -> None:
        shas = [f"{number:040x}" for number in range(1, 15)]
        asked = []

        def api(path: str) -> bytes:
            sha = path.split("head_sha=", 1)[1].split("&", 1)[0]
            asked.append(sha)
            position = shas.index(sha)
            return json.dumps({
                "workflow_runs": [self.queue_run(shas[position + 1], sha, id=position + 1)]
            }).encode()

        runs = collect_queue_runs("owner/name", shas[3], shas[0], api=api)
        self.assertEqual(shas[:3], asked)
        self.assertEqual(3, len(queue_chain(runs, shas[3], shas[0])))
        asked.clear()
        runs = collect_queue_runs("owner/name", "f" * 40, shas[0], api=api)
        self.assertEqual(shas[:10], asked)
        self.assertEqual([], queue_chain(runs, "f" * 40, shas[0]))

    def test_only_a_comparable_push_reuses_a_queue_run(self) -> None:
        events = self.change_events("crates/registry-breg/src/lib.rs")
        event, head = events["push"]
        runs = [self.queue_run(event["before"], head)]
        for name in ("pull_request", "merge_group"):
            with self.subTest(event=name):
                selection = select_event(self.repo, name, *events[name], queue_runs=runs)
                self.assertEqual((), selection.queue_links)
        self.assertEqual(
            (), select_event(self.repo, "schedule", {}, head, queue_runs=runs).queue_links
        )
        # A push whose base is unknown cannot be compared, so it stays complete.
        for before in ("", "0" * 40):
            with self.subTest(before=before):
                selection = select_event(
                    self.repo, "push", {"before": before}, head,
                    queue_runs=[self.queue_run(before, head)],
                )
                self.assertTrue(selection.full_sweep)
                self.assertEqual((), selection.queue_links)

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
                self.assertEqual(values["evidence_runs"], expected or "")
                self.assertEqual(values["breg_contracts"], "false" if expected else "true")

    def test_workflow_asks_for_the_queue_run_of_a_push(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        changes = workflow.split("\n  changes:\n", 1)[1].split("\n  repository-checks:\n", 1)[0]
        self.assertIn("    permissions:\n      actions: read\n      contents: read\n", changes)
        step = changes.split("      - name: Find the merge queue runs of this push\n", 1)[1]
        step = step.split("\n      - name:", 1)[0]
        self.assertIn("        if: github.event_name == 'push'\n", step)
        script = textwrap.dedent(step.split("        run: |\n", 1)[1]).replace(
            ".github/scripts/", f"{ROOT}/.github/scripts/"
        )
        self.assertIn('--queue-runs "${RUNNER_TEMP}/merge-queue-runs.json"', changes)

        event, head = self.change_events("crates/registry-breg/src/lib.rs")["push"]
        (self.repo / "event.json").write_text(json.dumps(event), encoding="utf-8")
        gh = self.repo / "gh"
        listed = json.dumps({"workflow_runs": [self.queue_run(event["before"], head)]})
        for body, status in ((listed, 0), ("rate limited", 1), ("not json", 0)):
            with self.subTest(body=body, status=status):
                gh.write_text(
                    f"#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ARG_LOG\"\nprintf '%s' '{body}'\nexit {status}\n"
                )
                gh.chmod(0o755)
                log = self.repo / "args"
                result = subprocess.run(
                    ["bash", "-e", "-c", script], cwd=self.repo, check=True,
                    capture_output=True, text=True,
                    env={**os.environ, "PATH": f"{self.repo}{os.pathsep}{os.environ['PATH']}",
                         "ARG_LOG": str(log), "RUNNER_TEMP": str(self.repo),
                         "GITHUB_EVENT_NAME": "push", "GITHUB_SHA": head,
                         "GITHUB_EVENT_PATH": str(self.repo / "event.json"),
                         "GITHUB_REPOSITORY": "owner/name"},
                )
                self.assertIn(
                    "repos/owner/name/actions/workflows/ci.yml/runs"
                    f"?event=merge_group&head_sha={head}&per_page=100",
                    log.read_text().splitlines(),
                )
                answer = self.repo / "merge-queue-runs.json"
                self.assertEqual(answer.exists(), body == listed)
                self.assertEqual("::warning::" in result.stdout, body != listed)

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
                         "ARCHIVE_LOCK_BASE_REF": base}, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode == 0, success)
                self.assertEqual(log.read_text().splitlines() if log.exists() else [], args)


def edit_job(name: str, text: str = WORKFLOW_TEXT) -> str:
    """Change the time limit of one job."""
    head, separator, rest = text.partition(f"\n  {name}:\n")
    if not separator:
        raise AssertionError(f"no job {name}")
    return head + separator + rest.replace("    timeout-minutes: ", "    timeout-minutes: 1", 1)


class ReusedRunTest(RoutingRepository):
    """Later runs of a change leave out what an earlier run of it proved.

    GitHub is a directory of prepared answers. The repository has an origin
    with the pull request's head, as the runner's checkout does.
    """

    def setUp(self) -> None:
        super().setUp()
        self.base = self.commit("Cargo.lock", (ROOT / "Cargo.lock").read_text(encoding="utf-8"))
        self.origin = self.repo / ".origin.git"
        subprocess.run(["git", "init", "-q", "--bare", str(self.origin)], check=True)
        self.git("remote", "add", "origin", str(self.origin))
        self.runs: list[dict[str, Any]] = []
        # Each run starts at this moment, until a test moves it.
        self.clock = datetime(2026, 12, 1, tzinfo=timezone.utc)
        clock = mock.patch("ci_evidence.now", lambda: self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        self.records: dict[int, Any] = {}
        self.artifacts: dict[int, dict[str, Any]] = {}
        self.jobs: dict[int, list[tuple[str, str]]] = {}

    # --- A pull request, its runs and the merge queue ------------------------

    def push_topic(self, files: dict[str, str]) -> str:
        """Add one push to the pull request."""
        exists = self.git("branch", "--list", "topic")
        self.git("switch", "-q", *(["topic"] if exists else ["-c", "topic", self.base]))
        for path, text in files.items():
            head = self.commit(path, text)
        self.git("push", "-q", "-f", "origin", "topic:refs/pull/12/head")
        self.git("switch", "-q", "main")
        return head

    def merge(self, head: str) -> str:
        tree = self.git("merge-tree", "--write-tree", self.base, head)
        return self.git("commit-tree", tree, "-p", self.base, "-p", head, "-m", "Test merge")

    def pull_request(self, head: str, *labels: str) -> dict[str, Any]:
        return {"pull_request": {
            "number": 12,
            "base": {"sha": self.base},
            "head": {"sha": head, "ref": "topic", "repo": {"id": 5}},
            "labels": [{"name": label} for label in labels],
        }}

    def api(self, path: str) -> bytes:
        if "/actions/workflows/ci.yml/runs?" in path:
            query = dict(part.split("=", 1) for part in path.split("?", 1)[1].split("&"))
            matching = [
                run for run in self.runs
                if run["event"] == query["event"]
                and query.get("head_sha", run["head_sha"]) == run["head_sha"]
                and query.get("branch", run["head_branch"]) == run["head_branch"]
            ]
            return json.dumps({"workflow_runs": matching}).encode()
        if "/jobs?" in path:
            run_id = int(path.split("/runs/", 1)[1].split("/", 1)[0])
            page = int(path.rsplit("&page=", 1)[1])
            jobs = [{"name": name, "conclusion": end} for name, end in self.jobs[run_id]]
            return json.dumps({
                "total_count": len(jobs), "jobs": jobs[100 * (page - 1):100 * page],
            }).encode()
        if "/artifacts?" in path:
            run_id = int(path.split("/runs/", 1)[1].split("/", 1)[0])
            artifact = self.artifacts.get(run_id)
            return json.dumps({"artifacts": [artifact] if artifact else []}).encode()
        run_id = int(path.split("/artifacts/", 1)[1].split("/", 1)[0]) - 1000
        content = io.BytesIO()
        with zipfile.ZipFile(content, "w") as archive:
            record = self.records[run_id]
            archive.writestr(
                "ci-selection.json", record if isinstance(record, str) else json.dumps(record)
            )
        return content.getvalue()

    def run_event(
        self, name: str, event: dict[str, Any], sha: str, run_id: int = 99,
    ) -> tuple[dict[str, Any], dict[int, frozenset[str]]]:
        """Route one event as the workflow does, and keep its record."""
        self.git("checkout", "-q", sha)
        try:
            evidence = json.loads(json.dumps(
                collect(self.repo, REPOSITORY, name, event, run_id, api=self.api)
            ))
        except EvidenceError:
            evidence = None
        selection = select_event(self.repo, name, event, sha, evidence=evidence)
        outputs, supplied = route(self.workspace, selection)
        record = self.repo / "record.json"
        record.unlink(missing_ok=True)
        write_record(record, self.repo, selection, event, outputs, supplied, run_id)
        self.record = json.loads(record.read_text()) if record.exists() else None
        self.git("switch", "-q", "main")
        return outputs, supplied

    def review(
        self, head: str, run_id: int, *labels: str, conclusion: str = "success",
    ) -> tuple[dict[str, Any], dict[int, frozenset[str]]]:
        """Run one pull request run, and publish it to the prepared GitHub."""
        result = self.run_event(
            "pull_request", self.pull_request(head, *labels), self.merge(head), run_id
        )
        self.runs.append({
            "id": run_id, "path": CI_YML, "event": "pull_request", "head_sha": head,
            "head_branch": "topic", "head_repository": {"id": 5}, "status": "completed",
            "conclusion": conclusion, "created_at": self.clock.strftime(TIME_FORMAT),
        })
        if self.record is not None:
            self.records[run_id] = self.record
            self.artifacts[run_id] = {
                "id": 1000 + run_id, "name": "ci-selection", "expired": False,
                "size_in_bytes": 500, "workflow_run": {"id": run_id},
            }
        return result

    def queue(self, head: str) -> tuple[dict[str, Any], dict[int, frozenset[str]]]:
        """Run the merge queue, which squashes the change onto main."""
        tree = self.git("merge-tree", "--write-tree", self.base, head)
        commit = self.git("commit-tree", tree, "-p", self.base, "-m", "Squashed change")
        event = {"merge_group": {
            "base_sha": self.base, "head_sha": commit,
            "head_ref": f"refs/heads/gh-readonly-queue/main/pr-12-{self.base}",
        }}
        return self.run_event("merge_group", event, commit)

    def advance_main(self, path: str, text: str = "main\n") -> None:
        self.base = self.commit(path, text)

    def units(self, outputs: dict[str, Any], event: str = "merge_group") -> frozenset[str]:
        return WORKFLOW.units(outputs, event)

    # --- The merge queue -----------------------------------------------------

    def test_the_queue_repeats_nothing_the_labelled_review_ran(self) -> None:
        head = self.push_topic({BREG: "change\n"})
        reviewed, _ = self.review(head, 1, "ci:full")
        queued, supplied = self.queue(head)
        self.assertEqual(self.units(reviewed), supplied[1])
        self.assertEqual(frozenset(), self.units(queued))
        for name in ("rust", "rust_policy", "breg_contracts", "breg_postgres_18", "ci_binaries"):
            self.assertFalse(queued[name], name)
        self.assertEqual({"include": []}, queued["rust_matrix"])
        # The queue's own record names nothing it did not run.
        self.assertEqual([], self.record["executes"])
        self.assertEqual(sorted(supplied[1]), sorted(self.record["inherits"]))

    def test_the_queue_adds_the_heavy_tier_to_an_ordinary_review(self) -> None:
        head = self.push_topic({BREG: "change\n"})
        reviewed, _ = self.review(head, 1)
        self.assertEqual(list(BREG_REVIEW_LANES), reviewed["breg_contracts_lanes"])
        queued, supplied = self.queue(head)
        self.assertEqual({1}, set(supplied))
        self.assertFalse(queued["rust"])
        self.assertFalse(queued["breg_postgres_18"])
        self.assertTrue(queued["casework_postgres"])
        self.assertEqual(
            [lane for lane in BREG_CONTRACTS_LANES if lane not in BREG_REVIEW_LANES],
            queued["breg_contracts_lanes"],
        )
        # Two runs at the exact head add up: the label started the second one.
        labelled, _ = self.review(head, 2, "ci:full")
        self.assertFalse(labelled["rust"])
        self.assertTrue(labelled["casework_postgres"])
        queued, supplied = self.queue(head)
        self.assertEqual({1, 2}, set(supplied))
        self.assertEqual(frozenset(), self.units(queued))

    def test_a_queue_that_moved_reruns_what_the_difference_selects(self) -> None:
        head = self.push_topic({BREG: "change\n", RENDER: "change\n", DOCS: "change\n"})
        self.review(head, 1, "ci:full")
        self.advance_main("crates/registry-document-generation/src/other.rs")
        queued, supplied = self.queue(head)
        self.assertIn("registry-document-generation", queued["rust_packages"])
        self.assertNotIn("registry-breg", queued["rust_packages"])
        self.assertTrue(queued["document_generation_tutorial"])
        self.assertTrue(queued["rust_policy"])
        self.assertFalse(queued["breg_contracts"])
        self.assertFalse(queued["docs"])
        self.assertIn("docs", supplied[1])
        # What main changed alone is not the queue's work.
        self.advance_main("crates/registry-discovery/src/lib.rs")
        queued, _ = self.queue(head)
        self.assertNotIn("registry-discovery", queued["rust_packages"])

    def test_a_base_that_moved_reruns_the_comparisons_with_it(self) -> None:
        manifest = "release/manifests/example.yaml"
        head = self.push_topic({
            manifest: "one\n", "release/scripts/example.py": "one\n", DOCS: "change\n",
        })
        self.review(head, 1)
        self.assertFalse(self.queue(head)[0]["release_tool"])
        # Main gains the same bytes, so the tested trees stay equal. The
        # release checks compare the manifests with the base, and docs do not.
        self.advance_main(manifest, "one\n")
        queued, supplied = self.queue(head)
        self.assertTrue(queued["release_tool"])
        self.assertFalse(queued["docs"])
        self.assertIn("docs", supplied[1])

    def test_the_queue_never_trusts_what_the_review_inherited(self) -> None:
        first = self.push_topic({BREG: "change\n"})
        self.review(first, 1, "ci:full")
        second = self.push_topic({DOCS: "change\n"})
        reviewed, supplied = self.review(second, 2, "ci:full")
        self.assertFalse(reviewed["rust"])
        self.assertIn("rust-tests[registry-breg]", supplied[1])
        self.assertIn("rust-tests[registry-breg]", self.records[2]["inherits"])
        queued, supplied = self.queue(second)
        self.assertEqual({2}, set(supplied))
        self.assertIn("registry-breg", queued["rust_packages"])
        self.assertEqual(list(BREG_CONTRACTS_LANES), queued["breg_contracts_lanes"])
        self.assertFalse(queued["docs"])

    def test_passing_work_on_does_not_renew_it(self) -> None:
        start = self.clock
        tests = "rust-tests[registry-breg]"
        self.review(self.push_topic({BREG: "change\n"}), 1)
        self.clock = start + timedelta(days=4)
        self.review(self.push_topic({DOCS: "one\n"}), 2)
        # The second run did the docs itself, and names when the first one ran.
        self.assertEqual(start.strftime(TIME_FORMAT), self.records[2]["inherits"][tests])
        self.assertIn("docs", self.records[2]["executes"])
        self.clock = start + MAX_AGE
        kept, supplied = self.run_event(*self.next_review({RENDER: "one\n"}))
        self.assertIn(tests, supplied[2])
        self.assertEqual(start.strftime(TIME_FORMAT), self.record["inherits"][tests])
        self.clock += timedelta(seconds=1)
        repeated, supplied = self.run_event(*self.next_review({RENDER: "two\n"}))
        self.assertIn("registry-breg", repeated["rust_packages"])
        self.assertTrue(repeated["breg_contracts"])
        # Its own work is three days old, so it still stands.
        self.assertEqual({"docs"}, set(supplied[2]) & {"docs", tests})
        self.assertFalse(repeated["docs"])

    def next_review(self, files: dict[str, str]) -> tuple[str, dict[str, Any], str]:
        head = self.push_topic(files)
        return "pull_request", self.pull_request(head), self.merge(head)

    def test_the_record_expires_with_the_work_it_names(self) -> None:
        [days] = re.findall(
            r"name: ci-selection\n(?: {10}.*\n)*? {10}retention-days: (\d+)\n", WORKFLOW_TEXT
        )
        self.assertEqual(MAX_AGE, timedelta(days=int(days)))

    def test_evidence_that_does_not_match_is_refused(self) -> None:
        head = self.push_topic({BREG: "change\n"})
        self.review(head, 1, "ci:full")
        run, record, artifact = self.runs[0], self.records[1], self.artifacts[1]
        self.runs, self.records, self.artifacts = [], {}, {}
        ordinary, _ = self.queue(head)
        self.assertTrue(ordinary["rust"])
        other = "f" * 40
        refused = {
            "failed": ({"conclusion": "failure"}, {}, {}),
            "cancelled": ({"conclusion": "cancelled"}, {}, {}),
            "unfinished": ({"status": "in_progress", "conclusion": None}, {}, {}),
            "another workflow": ({"path": ".github/workflows/dco.yml"}, {}, {}),
            "another event": ({"event": "push"}, {}, {}),
            "another commit": ({"head_sha": other}, {}, {}),
            "text run ID": ({"id": "1"}, {}, {}),
            "expired": ({}, {}, {"expired": True}),
            "another artifact": ({}, {}, {"name": "ci-binaries"}),
            "artifact of another run": ({}, {}, {"workflow_run": {"id": 2}}),
            "too large": ({}, {}, {"size_in_bytes": 1 << 30}),
            "unknown schema": ({}, {"schema": "registry-stack-ci-selection/v1"}, {}),
            "no start": ({"created_at": None}, {}, {}),
            "malformed start": ({"created_at": "yesterday"}, {}, {}),
            "too old": ({"created_at": "2026-01-01T00:00:00Z"}, {}, {}),
            "record of another run": ({}, {"run_id": 2}, {}),
            "record of another pull request": ({}, {"pull_request": 13}, {}),
            "record of the queue": ({}, {"event": "merge_group"}, {}),
            "record of another head": ({}, {"head": self.base}, {}),
            "forged tree": ({}, {"tree": self.git("rev-parse", f"{self.base}^{{tree}}")}, {}),
            "unknown base": ({}, {"base": other}, {}),
            "no base": ({}, {"base": None}, {}),
            "option as base": ({}, {"base": "--help"}, {}),
            "no work": ({}, {"executes": None}, {}),
            "malformed work": ({}, {"executes": [1]}, {}),
            "malformed inheritance": ({}, {"inherits": "all"}, {}),
            "inheritance without times": ({}, {"inherits": ["docs"]}, {}),
            "inheritance without a time": ({}, {"inherits": {"docs": None}}, {}),
            "inheritance from the future": ({}, {"inherits": {"docs": "2099-01-01T00:00:00Z"}}, {}),
            "renamed work": ({}, {"executes": ["old-name", "old-name[lane]"]}, {}),
        }
        for reason, (run_change, record_change, artifact_change) in refused.items():
            with self.subTest(reason=reason):
                self.runs = [{**run, **run_change}]
                self.records = {1: {**record, **record_change}}
                self.artifacts = {1: {**artifact, **artifact_change}}
                outputs, supplied = self.queue(head)
                self.assertEqual({}, supplied)
                self.assertEqual(ordinary, outputs)
        self.runs, self.artifacts = [run], {1: artifact}
        for text in ("", "not json", "[]", "null", "{}"):
            with self.subTest(record=text):
                self.records = {1: text}
                self.assertEqual((ordinary, {}), self.queue(head))
        self.artifacts = {}
        self.assertEqual((ordinary, {}), self.queue(head))
        # The untouched evidence still works.
        self.records, self.artifacts = {1: record}, {1: artifact}
        self.assertTrue(self.queue(head)[1])

    def test_a_retargeted_pull_request_starts_again(self) -> None:
        main = self.base
        self.git("switch", "-qc", "release", main)
        self.base = self.commit("NOTES.md", "release branch\n")
        self.git("switch", "-q", "main")
        self.git("branch", "-q", "topic", main)
        head = self.push_topic({BREG: "change\n"})
        self.review(head, 1, "ci:full")
        self.base = main
        self.assertEqual({}, self.queue(head)[1])
        self.assertEqual({}, self.review(head, 2)[1])

    def test_a_queue_branch_must_name_the_pull_request_and_its_base(self) -> None:
        head = self.push_topic({BREG: "change\n"})
        self.review(head, 1, "ci:full")
        group = {"base_sha": self.base, "head_sha": head}
        for ref in (
            f"refs/heads/gh-readonly-queue/main/pr-12-{'f' * 40}",
            f"refs/heads/gh-readonly-queue/release/1.0/pr-12-{self.base}",
            f"refs/heads/feature/pr-12-{self.base}",
            "",
        ):
            with self.subTest(ref=ref), self.assertRaises(EvidenceError):
                collect(self.repo, REPOSITORY, "merge_group", {"merge_group": {
                    **group, "head_ref": ref,
                }}, 99, api=self.api)
        for name in ("push", "schedule", "workflow_dispatch"):
            with self.subTest(event=name), self.assertRaises(EvidenceError):
                collect(self.repo, REPOSITORY, name, {}, 99, api=self.api)

    # --- Pull request runs ---------------------------------------------------

    def test_a_push_repeats_only_what_it_changes(self) -> None:
        first = self.push_topic({BREG: "change\n"})
        self.review(first, 1)
        second = self.push_topic({DOCS: "change\n"})
        outputs, supplied = self.review(second, 2)
        self.assertTrue(outputs["docs"])
        self.assertFalse(outputs["rust"])
        self.assertFalse(outputs["breg_contracts"])
        self.assertEqual({1}, set(supplied))
        # The third push reads the second run, which carries the first one.
        third = self.push_topic({RENDER: "change\n"})
        outputs, supplied = self.review(third, 3)
        self.assertEqual({2}, set(supplied))
        self.assertIn("rust-tests[registry-breg]", supplied[2])
        self.assertIn("docs", supplied[2])
        self.assertIn("registry-document-generation", outputs["rust_packages"])
        self.assertNotIn("registry-breg", outputs["rust_packages"])
        # A push that changes the same product again tests it again.
        fourth = self.push_topic({BREG: "again\n"})
        outputs, _ = self.review(fourth, 4)
        self.assertIn("registry-breg", outputs["rust_packages"])
        self.assertTrue(outputs["breg_contracts"])
        self.assertFalse(outputs["docs"])

    def test_a_manifest_edit_repeats_only_the_consumers_of_its_dependency(self) -> None:
        manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.base = self.commit("Cargo.toml", manifest)
        self.review(self.push_topic({BREG: "change\n"}), 1)
        entry = 'pdf-writer = { version = "0.15.0" }'
        edited = manifest.replace(entry, 'pdf-writer = { version = "0.15.0", features = ["std"] }')
        outputs, supplied = self.review(self.push_topic({"Cargo.toml": edited}), 2)
        self.assertIn("rust-tests[registry-breg]", supplied[1])
        self.assertNotIn("registry-breg", outputs["rust_packages"])
        self.assertIn("registry-document-generation", outputs["rust_packages"])
        self.assertTrue(outputs["rust_policy"])
        lints = edited + "\n[profile.dev.package.hex]\nopt-level = 1\n"
        self.assertEqual({}, self.review(self.push_topic({"Cargo.toml": lints}), 3)[1])

    def test_a_forced_push_compares_the_trees_not_the_commits(self) -> None:
        first = self.push_topic({BREG: "change\n", DOCS: "change\n"})
        self.review(first, 1)
        self.git("branch", "-qD", "topic")
        second = self.push_topic({BREG: "change\n"})
        self.assertNotEqual(first, second)
        outputs, supplied = self.review(second, 2)
        self.assertFalse(outputs["rust"])
        self.assertIn("rust-tests[registry-breg]", supplied[1])

    def failed_run(self, *failures: tuple[str, str], conclusion: str = "failure") -> str:
        """Run one review whose named jobs did not pass."""
        head = self.push_topic({BREG: "change\n", DOCS: "change\n"})
        self.review(head, 1, conclusion=conclusion)
        self.jobs[1] = [
            ("Changed paths", "success"),
            ("Rust policy", "success"),
            ("Rust format and clippy", "success"),
            ("Clippy with all features", "success"),
            ("Rust tests (breg)", "success"),
            ("Rust tests (evidence)", "success"),
            ("Docs checks", "success"),
            *((f"Base Registry Engine product contracts ({lane})", "success")
              for lane in BREG_REVIEW_LANES),
            ("Casework PostgreSQL transactions (${{ matrix.part }})", "skipped"),
        ]
        failed = dict(failures)
        self.jobs[1] = [(name, failed.get(name, end)) for name, end in self.jobs[1]]
        self.assertLessEqual(failed.keys(), dict(self.jobs[1]).keys())
        return head

    def test_a_failed_review_repeats_only_the_jobs_that_did_not_pass(self) -> None:
        self.failed_run(("Docs checks", "failure"))
        second = self.push_topic({RENDER: "change\n"})
        outputs, supplied = self.review(second, 2)
        self.assertEqual({1}, set(supplied))
        self.assertTrue(outputs["docs"])
        self.assertFalse(outputs["breg_contracts"])
        self.assertIn("registry-document-generation", outputs["rust_packages"])
        self.assertNotIn("registry-breg", outputs["rust_packages"])
        # GitHub listed no result for this job, so it runs.
        self.assertTrue(outputs["breg_postgres_18"])
        # A change of what passed runs it again, as after a successful run.
        third = self.push_topic({BREG: "again\n"})
        self.assertTrue(self.review(third, 3)[0]["breg_contracts"])

    def test_a_matrix_counts_only_when_every_part_passed(self) -> None:
        lane = f"Base Registry Engine product contracts ({BREG_REVIEW_LANES[-1]})"
        for conclusion in ("failure", "cancelled", "skipped", "timed_out", "None"):
            with self.subTest(conclusion=conclusion):
                self.runs.clear()
                head = self.failed_run((lane, conclusion), ("Rust tests (breg)", conclusion))
                outputs, _ = self.run_event("pull_request", self.pull_request(head), self.merge(head))
                self.assertEqual(list(BREG_REVIEW_LANES), outputs["breg_contracts_lanes"])
                self.assertIn("registry-breg", outputs["rust_packages"])
                self.assertFalse(outputs["docs"])
                self.git("branch", "-qD", "topic")

    def test_a_job_that_left_work_to_the_rust_tests_needs_them_to_pass(self) -> None:
        # The engine's lanes skip the targets that the Rust tests run.
        self.assertTrue(WORKFLOW.jobs["breg-contracts"].asks)
        head = self.failed_run(("Rust tests (evidence)", "failure"))
        outputs, _ = self.run_event("pull_request", self.pull_request(head), self.merge(head))
        self.assertIn("registry-breg", outputs["rust_packages"])
        self.assertEqual(list(BREG_REVIEW_LANES), outputs["breg_contracts_lanes"])
        self.assertFalse(outputs["docs"])

    def test_a_failed_run_keeps_what_it_inherited(self) -> None:
        self.review(self.push_topic({BREG: "change\n"}), 1)
        self.review(self.push_topic({DOCS: "change\n"}), 2, conclusion="failure")
        self.jobs[2] = [("Changed paths", "success"), ("Docs checks", "failure")]
        outputs, supplied = self.review(self.push_topic({RENDER: "change\n"}), 3)
        self.assertIn("rust-tests[registry-breg]", supplied[2])
        self.assertTrue(outputs["docs"])

    def test_a_failed_or_cancelled_run_never_reaches_the_merge_queue(self) -> None:
        head = self.failed_run(("Docs checks", "failure"))
        ordinary, supplied = self.queue(head)
        self.assertEqual({}, supplied)
        self.assertTrue(ordinary["breg_contracts"])
        # Not even when the collected answer claims it.
        evidence = {
            "event": "merge_group", "pull_request": 12, "head": head,
            "runs": [{
                "run_id": 1, "head": head, "record": self.records[1],
                "conclusion": "failure", "jobs": self.jobs[1],
                "created_at": self.runs[0]["created_at"],
            }],
            "collected_at": self.clock.strftime(TIME_FORMAT),
        }
        self.assertEqual([], proofs(self.repo, evidence, "merge_group", self.base))
        evidence["event"] = "pull_request"
        self.assertEqual(1, len(proofs(self.repo, evidence, "pull_request", self.base)))
        for conclusion in ("cancelled", "timed_out", "startup_failure", None):
            with self.subTest(conclusion=conclusion):
                self.runs[0]["conclusion"] = conclusion
                self.assertEqual({}, self.run_event(
                    "pull_request", self.pull_request(head), self.merge(head)
                )[1])

    def test_a_failed_run_with_unreadable_jobs_gives_no_evidence(self) -> None:
        head = self.failed_run()
        many = [("Docs checks", "success")] * 301
        for jobs in (many, [], [("Another name", "success")]):
            with self.subTest(jobs=len(jobs)):
                self.jobs[1] = jobs
                _, supplied = self.run_event(
                    "pull_request", self.pull_request(head), self.merge(head)
                )
                self.assertEqual({}, supplied)
        # Two pages are read together.
        self.jobs[1] = [("Secret scan", "success")] * 150 + [("Docs checks", "success")]
        _, supplied = self.run_event("pull_request", self.pull_request(head), self.merge(head))
        self.assertEqual({1: frozenset({"docs"})}, supplied)

    def test_only_runs_of_the_same_pull_request_count(self) -> None:
        head = self.push_topic({BREG: "change\n"})
        self.review(head, 1)
        for change in (
            {"head_repository": {"id": 6}}, {"head_repository": None}, {"head_branch": "other"},
        ):
            with self.subTest(change=change):
                runs, self.runs = self.runs, [{**self.runs[0], **change}]
                self.assertEqual({}, self.run_event(
                    "pull_request", self.pull_request(head), self.merge(head)
                )[1])
                self.runs = runs
        # A repeated attempt does not read its own record.
        self.assertEqual({}, self.run_event(
            "pull_request", self.pull_request(head), self.merge(head), 1
        )[1])

    def test_a_changed_router_or_shared_input_starts_again(self) -> None:
        for number, path in enumerate((
            ".github/scripts/ci_changes.py", ".github/scripts/ci_event_routing.py",
            ".github/scripts/ci_workflow.py", ".github/scripts/ci_evidence.py",
            ".github/scripts/run_cargo_packages.py", "rust-toolchain.toml",
        )):
            with self.subTest(path=path):
                head = self.push_topic({DOCS: f"{number}\n"})
                self.review(head, 2 * number + 1)
                head = self.push_topic({path: f"{number}\n"})
                outputs, supplied = self.review(head, 2 * number + 2)
                self.assertEqual({}, supplied)
                self.assertEqual(sorted(self.workspace.package_names), outputs["rust_packages"])
                self.git("branch", "-qD", "topic")
                self.runs.clear()

    # --- Edits of ci.yml -----------------------------------------------------

    def test_a_ci_edit_runs_the_changed_jobs_on_every_event(self) -> None:
        head = self.push_topic({CI_YML: edit_job("casework-postgres")})
        outputs, _ = self.review(head, 1)
        selected = {name for name, value in outputs.items() if value is True}
        self.assertEqual(
            {"casework_postgres", "release_tool", "archive_comparison_required"}, selected
        )
        queued, supplied = self.queue(head)
        self.assertIn("casework-postgres", supplied[1])
        self.assertEqual(frozenset(), self.units(queued))
        push = select_event(self.repo, "push", {"before": self.base}, head)
        self.assertTrue(selection_outputs(self.workspace, push)["casework_postgres"])
        self.assertFalse(selection_outputs(self.workspace, push)["rust"])

    def test_a_ci_edit_keeps_what_the_other_paths_select(self) -> None:
        head = self.push_topic({CI_YML: edit_job("casework-postgres"), RENDER: "change\n"})
        outputs, _ = self.review(head, 1)
        self.assertIn("registry-document-generation", outputs["rust_packages"])
        self.assertTrue(outputs["document_generation_tutorial"])
        self.assertTrue(outputs["casework_postgres"])
        self.assertFalse(outputs["booking_postgres"])
        # A later edit of another job repeats that job only.
        text = edit_job("booking-postgres", edit_job("casework-postgres"))
        outputs, supplied = self.review(self.push_topic({CI_YML: text}), 2)
        self.assertTrue(outputs["booking_postgres"])
        self.assertFalse(outputs["casework_postgres"])
        self.assertFalse(outputs["rust"])
        self.assertIn("casework-postgres", supplied[1])
        # So does a change of the code it tests, which review alone defers.
        head = self.push_topic({"crates/registry-casework/src/lib.rs": "change\n"})
        self.assertTrue(self.review(head, 3)[0]["casework_postgres"])

    def test_a_change_beside_the_engine_runs_its_tests_again(self) -> None:
        casework = "crates/registry-casework/src/lib.rs"
        outputs, _ = self.review(self.push_topic({casework: "change\n"}), 1)
        self.assertNotIn("registry-breg", outputs["rust_packages"])
        self.assertIn(BREG_ENGINE_LANE, outputs["breg_contracts_lanes"])
        # With the engine in the same pull request, its Rust job has this work.
        outputs, _ = self.review(self.push_topic({BREG: "change\n"}), 2)
        self.assertIn("registry-breg", outputs["rust_packages"])
        self.assertNotIn(BREG_ENGINE_LANE, outputs["breg_contracts_lanes"])
        outputs, _ = self.review(self.push_topic({casework: "again\n"}), 3)
        self.assertIn("registry-breg", outputs["rust_packages"])

    def test_a_ci_edit_of_the_breg_lanes_runs_each_of_them(self) -> None:
        outputs, _ = self.review(self.push_topic({CI_YML: edit_job("breg-contracts")}), 1)
        self.assertNotIn("registry-breg", outputs["rust_packages"])
        self.assertEqual(
            [*BREG_CONTRACTS_LANES, BREG_ENGINE_LANE], outputs["breg_contracts_lanes"]
        )

    def test_a_ci_edit_runs_the_tests_that_check_its_shape(self) -> None:
        for number, (job, expected) in enumerate((
            ("breg-postgres-18", {"breg_contracts", "breg_postgres_18"}),
            ("docs", {"breg_contracts", "docs"}),
            ("evidence-anchors", {"docs"}),
            ("secrets", set()),
        )):
            with self.subTest(job=job):
                self.runs.clear()
                outputs, _ = self.review(self.push_topic({CI_YML: edit_job(job)}), number + 1)
                selected = {name for name, value in outputs.items() if value is True}
                self.assertEqual(
                    expected | {"release_tool", "archive_comparison_required"}, selected
                )
                if "breg_contracts" in expected:
                    self.assertEqual(["contracts"], outputs["breg_contracts_lanes"])

    def test_a_ci_edit_that_cannot_be_attributed_keeps_the_complete_matrix(self) -> None:
        head = self.push_topic({DOCS: "change\n"})
        self.review(head, 1)
        complete = classify(self.workspace, (CI_YML, DOCS), pull_request=True)
        for reason, text in {
            "routing job": edit_job("changes"),
            "aggregate": edit_job("ci-result"),
            "variables": WORKFLOW_TEXT.replace('CARGO_INCREMENTAL: "0"', 'CARGO_INCREMENTAL: "1"', 1),
            "unreadable": "not a workflow\n",
            "unknown condition": WORKFLOW_TEXT.replace(
                "    if: needs.changes.outputs.docs == 'true'\n", "    if: github.actor != 'x'\n", 1
            ),
        }.items():
            with self.subTest(reason=reason):
                self.assertNotEqual(WORKFLOW_TEXT, text)
                outputs, supplied = self.review(self.push_topic({CI_YML: text}), 2)
                self.assertEqual({}, supplied)
                for name in ("archive_base_ref", "archive_comparison_required"):
                    del outputs[name]
                self.assertEqual(complete, outputs)
                del self.runs[1:]

    # --- Other events --------------------------------------------------------

    def test_other_events_ignore_the_evidence_and_publish_none(self) -> None:
        head = self.push_topic({BREG: "change\n"})
        self.review(head, 1, "ci:full")
        evidence = {
            "event": "merge_group", "pull_request": 12, "head": head,
            "runs": [{
                "run_id": 1, "head": head, "record": self.records[1], "conclusion": "success",
                "created_at": self.runs[0]["created_at"],
            }],
            "collected_at": self.clock.strftime(TIME_FORMAT),
        }
        for name, event in (
            ("push", {"before": self.base}),
            ("schedule", {}),
            ("workflow_dispatch", {"inputs": {"full": True}}),
            ("workflow_dispatch", {"inputs": {"full": False}}),
            ("pull_request", self.pull_request(head)),
        ):
            with self.subTest(event=name, inputs=event.get("inputs")):
                sha = self.merge(head) if name == "pull_request" else head
                self.git("checkout", "-q", sha)
                selection = select_event(self.repo, name, event, sha, evidence=evidence)
                self.assertEqual((), selection.proven_runs)
                record = self.repo / "record.json"
                record.unlink(missing_ok=True)
                outputs, supplied = route(self.workspace, selection)
                write_record(record, self.repo, selection, event, outputs, supplied, 7)
                self.assertEqual(name == "pull_request", record.exists())
        # A merge that cannot be verified runs every gate, and proves nothing.
        event = self.pull_request(head)
        outputs, supplied = self.run_event("pull_request", event, head)
        self.assertTrue(outputs["full_sweep"])
        self.assertEqual({}, supplied)
        self.assertIsNone(self.record)

    # --- The workflow --------------------------------------------------------

    def test_the_workflow_steps_carry_the_evidence(self) -> None:
        # The steps below read the real clock.
        self.clock = datetime.now(timezone.utc)
        changes = WORKFLOW.jobs["changes"].text
        self.assertIn("    permissions:\n      actions: read\n      contents: read\n    outputs:\n", changes)
        find = changes.split("      - name: Find the earlier runs of this change\n", 1)[1]
        find = find.split("\n      - name:", 1)[0]
        only = "        if: github.event_name == 'pull_request' || github.event_name == 'merge_group'\n"
        self.assertIn(only, find)
        self.assertIn('--evidence "${RUNNER_TEMP}/ci-evidence.json"', changes)
        self.assertIn('--record "${RUNNER_TEMP}/ci-selection.json"', changes)
        upload = changes.split("      - name: Record what this run tests\n", 1)[1]
        upload = upload.split("\n      - name:", 1)[0]
        self.assertIn(only, upload)
        self.assertIn("          name: ci-selection\n", upload)
        self.assertIn("          path: ${{ runner.temp }}/ci-selection.json\n", upload)
        self.assertIn("          overwrite: true\n", upload)
        # A repeated attempt that kept the first attempt's record would claim
        # work it did not do.
        self.assertIn("        continue-on-error: ${{ github.run_attempt == 1 }}\n", upload)

        head = self.push_topic({BREG: "change\n"})
        self.review(head, 1, "ci:full")
        tree = self.git("merge-tree", "--write-tree", self.base, head)
        commit = self.git("commit-tree", tree, "-p", self.base, "-m", "Squashed change")
        event = {"merge_group": {
            "base_sha": self.base, "head_sha": commit,
            "head_ref": f"refs/heads/gh-readonly-queue/main/pr-12-{self.base}",
        }}
        # The collecting step reads GitHub through `gh api` and the real script.
        answers = self.repo / "answers"
        answers.mkdir()
        queries = {
            f"repos/{REPOSITORY}/actions/workflows/ci.yml/runs?event=pull_request&head_sha={head}"
            "&status=success&per_page=100": "runs",
            f"repos/{REPOSITORY}/actions/runs/1/artifacts?name=ci-selection&per_page=2": "artifacts",
            f"repos/{REPOSITORY}/actions/artifacts/1001/zip": "zip",
        }
        cases = "".join(
            f"  '{query}') cat '{answers / name}' ;;\n" for query, name in queries.items()
        )
        for query, name in queries.items():
            (answers / name).write_bytes(self.api(query))
        gh = self.repo / "gh"
        script = textwrap.dedent(find.split("        run: |\n", 1)[1]).replace(
            ".github/scripts/", f"{ROOT}/.github/scripts/"
        )
        (self.repo / "event.json").write_text(json.dumps(event), encoding="utf-8")
        environment = {
            **os.environ, "PATH": f"{self.repo}{os.pathsep}{os.environ['PATH']}",
            "RUNNER_TEMP": str(self.repo), "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_EVENT_NAME": "merge_group", "GITHUB_RUN_ID": "99",
            "GITHUB_EVENT_PATH": str(self.repo / "event.json"),
        }
        collected = self.repo / "ci-evidence.json"
        for works in (False, True):
            with self.subTest(works=works):
                gh.write_text(
                    f'#!/bin/sh\n[ "$1" = api ] || exit 2\ncase "$2" in\n{cases}  *) exit 1 ;;\nesac\n'
                    if works else "#!/bin/sh\nexit 1\n"
                )
                gh.chmod(0o755)
                result = subprocess.run(
                    ["bash", "-e", "-c", script], cwd=self.repo, check=True,
                    capture_output=True, text=True, env=environment,
                )
                self.assertEqual(works, collected.exists(), result.stderr)
                self.assertEqual(works, "::warning::" not in result.stdout)
                self.git("checkout", "-q", commit)
                (self.repo / "output").unlink(missing_ok=True)
                record = self.repo / "ci-selection.json"
                values = self.run_entrypoint(
                    "merge_group", event, commit, "--evidence", str(collected),
                    "--record", str(record),
                )
                self.git("switch", "-q", "main")
                self.assertEqual("1" if works else "", values["evidence_runs"])
                self.assertEqual("false" if works else "true", values["breg_contracts"])
                self.assertEqual(works, "breg-contracts (" in values["left_out"])
                self.assertEqual(works, json.loads(record.read_text())["executes"] == [])


if __name__ == "__main__":
    unittest.main()
