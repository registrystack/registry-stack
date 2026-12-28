#!/usr/bin/env python3
"""Hold the workflow reader equal to ci.yml, and prove it never loses work."""

from __future__ import annotations

import itertools
import json
from pathlib import Path
import re
import subprocess
import unittest

import yaml

from ci_changes import (
    BREG_CONTRACTS_LANES, BREG_LIBRARY_LANE, BREG_REVIEW_LANES, Workspace, classify,
)
from ci_event_routing import BREG_SHAPE_JOBS, BREG_SHAPE_LANE, DOCS_SHAPE_JOBS, complete_outputs
from ci_workflow import (
    CONTEXT_OUTPUTS, Workflow, WorkflowError, changed_jobs, remaining_outputs, select_jobs,
)


ROOT = Path(__file__).resolve().parents[2]
TEXT = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
JOBS = yaml.safe_load(TEXT)["jobs"]
WORKFLOW = Workflow(TEXT)


def edit(job: str, text: str = TEXT) -> str:
    """Change one job without changing what selects it."""
    changed, count = re.subn(
        rf"(\n  {job}:\n(?:    .*\n|\n)*?    timeout-minutes: )", r"\g<1>1", text, count=1
    )
    if count != 1:
        raise AssertionError(f"{job} has no timeout to edit")
    return changed


class WorkflowReaderTest(unittest.TestCase):
    def test_the_split_matches_a_yaml_parse(self) -> None:
        self.assertEqual(list(JOBS), list(WORKFLOW.jobs))
        for name, job in WORKFLOW.jobs.items():
            with self.subTest(job=name):
                needs = JOBS[name].get("needs", [])
                self.assertEqual([needs] if isinstance(needs, str) else needs, list(job.needs))
                self.assertEqual(JOBS[name]["name"], job.title)
                self.assertEqual("if" in JOBS[name], job.condition is not None)
                body = yaml.safe_load(f"  {name}:\n{job.text}\n")
                self.assertEqual({name: JOBS[name]}, body)

    def test_the_verdicts_require_every_boolean_output(self) -> None:
        """A name on one side only fails, or escapes, both verdicts of a whole run."""
        flags = yaml.safe_load(TEXT)["env"]["CI_ROUTING_FLAGS"].split()
        structured = {"archive_base_ref", "breg_contracts_lanes", "rust_matrix", "rust_packages"}
        self.assertEqual(sorted(set(JOBS["changes"]["outputs"]) - structured), sorted(flags))

    def test_every_output_a_job_reads_is_known(self) -> None:
        """A second output on a job is a coupling that reuse has to respect."""
        coupled = {}
        for name, job in JOBS.items():
            model = WORKFLOW.jobs[name]
            if name == "changes" or model.aggregate:
                continue
            read = set(re.findall(r"needs\.changes\.outputs\.(\w+)", json.dumps(job)))
            known = model.selects | model.defers | model.adds | model.reads
            self.assertEqual(read, known | ({"rust_packages"} if model.asks else set()), name)
            if len(read) > 1:
                coupled[name] = read
        baseline = {"archive_base_ref", "archive_comparison_required"}
        # Review a new entry: say which output selects the job, which only adds
        # steps (`output == 'true'` in a step), and which names work that
        # another job of the same run does. ci_workflow.py reruns a job when any
        # output it reads is affected, and treats a new job as not proven.
        self.assertEqual(
            {
                "acceptance-journeys": {"acceptance_journeys", "scheduling_managed_journey"},
                "breg-contracts": {"breg_contracts", "breg_contracts_lanes", "rust_packages"},
                "casework-postgres": {"casework_postgres", "rust_packages"},
                "config-schemas": {"config_conformance"} | baseline,
                "docs-archives": {"docs_archives"} | baseline,
                "documents-contracts": {
                    "documents_contracts", "documents_postgres", "standalone_contracts",
                },
                "journey-binaries": {"acceptance_journeys", "journey_binaries"},
                "messaging-postgres": {"messaging_contracts", "messaging_postgres"},
                "platform-quality": {"rust", "rust_packages"},
                "release-tool": {"release_tool"} | baseline,
                "rust-policy": {"release_tool", "rust_policy"},
                "rust-quality": {"rust", "rust_packages"},
                "rust-tests": {"rust", "rust_matrix"},
                "scheduling-postgres": {"scheduling_contracts", "scheduling_postgres"},
                "typescript-clients": {"service_previews", "typescript_clients"},
            },
            coupled,
        )

    def test_unknown_constructs_are_refused(self) -> None:
        selector = "    if: needs.changes.outputs.docs == 'true'\n"
        self.assertEqual(1, TEXT.count(selector))
        for reason, text in {
            "no workflow": "",
            "function": TEXT.replace(selector, "    if: contains(needs.changes.outputs.docs, 'true')\n"),
            "value": TEXT.replace(selector, "    if: needs.changes.outputs.docs == 'yes'\n"),
            "bare output": TEXT.replace(selector, "    if: needs.changes.outputs.docs\n"),
            "negated output": TEXT.replace(selector, "    if: ${{ !(needs.changes.outputs.docs == 'true') }}\n"),
            "no condition": TEXT.replace(selector, ""),
            "all outputs": TEXT.replace(selector, selector + "    env:\n      ALL: ${{ toJSON(needs.changes.outputs) }}\n"),
            "all needs": TEXT.replace(selector, selector + "    env:\n      ALL: ${{ toJSON(needs) }}\n"),
            "anchor": TEXT.replace(selector, selector + "    env: &shared\n      A: b\n"),
            "second jobs key": TEXT + "\njobs:\n",
            "later key": TEXT + "\ndefaults:\n  run: {}\n",
            "tab": TEXT + "\n\t\n  x\n",
        }.items():
            with self.subTest(reason=reason):
                self.assertNotEqual(TEXT, text)
                with self.assertRaises(WorkflowError):
                    Workflow(text)
        with self.assertRaises(WorkflowError):
            Workflow(TEXT.replace(selector, "    if: github.actor == 'someone'\n")).runs(
                "docs", {}, "pull_request"
            )

    def test_changed_jobs_are_attributed_or_refused(self) -> None:
        for name in ("docs", "rust-tests", "casework-postgres", "secrets", "ci-binaries"):
            with self.subTest(job=name):
                self.assertEqual([name], changed_jobs(WORKFLOW, Workflow(edit(name))))
        added = TEXT.replace("\n  docs:\n", (
            "\n  extra:\n    needs: changes\n    if: needs.changes.outputs.docs == 'true'\n"
            "    runs-on: ubuntu-24.04\n\n  docs:\n"
        ))
        self.assertEqual(["extra"], changed_jobs(WORKFLOW, Workflow(added)))
        comment = TEXT.replace("\n  docs:\n", "\n  # Between two jobs.\n  docs:\n")
        self.assertEqual([], changed_jobs(WORKFLOW, Workflow(comment)))
        for reason, old, new in (
            ("variables", '  CARGO_INCREMENTAL: "0"\n', '  CARGO_INCREMENTAL: "1"\n'),
            ("permissions", "\npermissions:\n  contents: read\n", "\npermissions:\n  contents: write\n"),
            ("trigger", '    - cron: "37 22 * * *"\n', '    - cron: "38 22 * * *"\n'),
            ("routing flags", "    full_sweep\n    rust\n", "    full_sweep\n    rust\n    other\n"),
        ):
            with self.subTest(reason=reason):
                self.assertIn(old, TEXT)
                with self.assertRaises(WorkflowError):
                    changed_jobs(WORKFLOW, Workflow(TEXT.replace(old, new, 1)))
        for name in (
            "changes", "rust-result", "ci-result", "docs-required", "release-tool-required",
            "release-source-proof-required",
        ):
            with self.subTest(job=name), self.assertRaises(WorkflowError):
                changed_jobs(WORKFLOW, Workflow(edit(name)))
        with self.assertRaises(WorkflowError):
            changed_jobs(Workflow(added), WORKFLOW)

    def test_every_other_test_that_reads_the_workflow_is_registered(self) -> None:
        """A routed edit has to run the product tests that check the workflow."""
        readers = subprocess.run(
            ["git", "grep", "-lE", r"\bci\.yml['\"]", "--", "crates", "products", "docs/site/scripts",
             "deploy", "clients", "scripts", "prototypes", "tools"],
            cwd=ROOT, check=True, capture_output=True, text=True,
        ).stdout.split()
        self.assertEqual(
            {
                # BREG_SHAPE_JOBS and the breg-contracts job itself.
                "products/breg/scripts/test_generated_gates.py",
                "products/breg/scripts/test_postgres_runner.py",
                "products/breg/scripts/validate_product.py",
                # DOCS_SHAPE_JOBS.
                "docs/site/scripts/check-evidence-anchors.test.mjs",
                # Names the workflow in a message.
                "crates/registry-rstack/tests/dev_run.rs",
                # Reads only the job that runs it.
                "deploy/examples/business-registration/tests/test_function_host_network.py",
                # Repository checks run every time.
                "products/evidence/scripts/test_run_fuzz_smoke.py",
                "products/platform/scripts/test_run_fuzz_smoke.py",
            },
            set(readers),
        )
        runner = (ROOT / "products/breg/scripts/test_postgres_runner.py").read_text()
        read = set(re.findall(r'\["jobs"\]\["([\w-]+)"\]', runner))
        self.assertEqual(read - {"breg-contracts"}, BREG_SHAPE_JOBS)
        self.assertIn(BREG_SHAPE_LANE, BREG_REVIEW_LANES)
        self.assertLessEqual(DOCS_SHAPE_JOBS, JOBS.keys())


def library_owners(outputs: dict) -> list[str]:
    """Name what runs the library tests of registry-breg in one selection."""
    owners = []
    if outputs["breg_contracts"] and BREG_LIBRARY_LANE in outputs["breg_contracts_lanes"]:
        owners.append("lane")
    for row in outputs["rust_matrix"]["include"]:
        for run in row["runs"]:
            if "registry-breg" in run["packages"] and "lib" not in run["skip"]:
                owners.append("rust job")
    return owners


class SelectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workspace = Workspace(json.loads(subprocess.run(
            ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
            cwd=ROOT, check=True, capture_output=True, text=True,
        ).stdout))
        cls.complete = complete_outputs(cls.workspace)

    def test_a_changed_job_runs_in_review_with_everything_it_covers(self) -> None:
        # GitHub never runs these on a pull request, whatever is selected.
        event_only = {"compile-cache", "platform-coverage-upload", "typescript-live"}
        nothing = classify(self.workspace, (), pull_request=True)
        for job in WORKFLOW.routed():
            with self.subTest(job=job.name):
                outputs = select_jobs(WORKFLOW, nothing, [job.name], "pull_request", self.complete)
                if job.name in event_only:
                    self.assertEqual(nothing, outputs)
                    continue
                self.assertTrue(WORKFLOW.runs(job.name, outputs, "pull_request"))
                self.assertEqual(job.items(self.complete), job.items(outputs))
                for flag in job.adds:
                    self.assertTrue(outputs[flag])
                self.assertFalse(outputs["full_sweep"])
        # The builder is proven by the jobs that use its binaries.
        outputs = select_jobs(WORKFLOW, nothing, ["ci-binaries"], "pull_request", self.complete)
        for name in ("deployment", "service-previews", "reference-host-smoke", "chart-cluster"):
            self.assertTrue(WORKFLOW.runs(name, outputs, "pull_request"))
        # One consumer brings the builder and no other consumer.
        outputs = select_jobs(WORKFLOW, nothing, ["deployment"], "pull_request", self.complete)
        self.assertEqual(
            {"ci_binaries", "deployment"}, {name for name, value in outputs.items() if value is True}
        )
        outputs = select_jobs(WORKFLOW, nothing, ["breg-contracts"], "pull_request", self.complete)
        self.assertEqual(list(BREG_CONTRACTS_LANES), outputs["breg_contracts_lanes"])
        self.assertFalse(outputs["breg_postgres_18"])

    def selections(self) -> dict[str, dict]:
        paths = {
            "nothing": (),
            "docs": ("docs/site/src/content/docs/index.mdx",),
            "breg": ("crates/registry-breg/src/lib.rs",),
            "documents": ("crates/registry-documents/src/lib.rs",),
            "document entry point": ("products/documents/scripts/check-contracts.sh",),
            "scheduling entry point": ("products/scheduling/scripts/check-checkpoint.sh",),
            "test reader": (".github/scripts/cited_tests.py",),
            "previews": ("products/platform/scripts/test-service-previews.mjs",),
            "clients": ("clients/typescript/tests/runtime.test.ts",),
            "journeys": ("products/platform/journeys/lib.sh",),
            "release": ("release/scripts/registry-release",),
            "provisioning": ("crates/registry-platform-provision/src/lib.rs",),
            "archives": ("docs/site/scripts/archive-lock.mjs",),
            "everything": ("Cargo.toml",),
        }
        return {
            f"{name}, {tier}": classify(self.workspace, changed, pull_request=review)
            for name, changed in paths.items()
            for tier, review in (("review", True), ("queue", False))
        }

    def test_reuse_never_leaves_out_unproven_work(self) -> None:
        selections = self.selections()
        for (label, selected), (before, earlier) in itertools.product(selections.items(), repeat=2):
            wanted = WORKFLOW.units(selected, "merge_group")
            done = WORKFLOW.units(earlier, "merge_group")
            for change in ("nothing", "breg", "documents", "test reader", "previews"):
                changed = selections[f"{change}, queue"]
                proven = done - WORKFLOW.affected_units(done, changed)
                with self.subTest(selected=label, earlier=before, change=change):
                    outputs = remaining_outputs(WORKFLOW, selected, proven, "merge_group")
                    runs = WORKFLOW.units(outputs, "merge_group")
                    lost = wanted - runs - proven
                    self.assertEqual(
                        set(), {unit for unit in lost if not unit.startswith("ci-binaries")}
                    )
                    self.assertLessEqual(runs, wanted)
                    # The builder runs exactly when a consumer downloads from it.
                    self.assertEqual(outputs["ci_binaries"], any(
                        "ci-binaries" in job.needs and WORKFLOW.runs(job.name, outputs, "merge_group")
                        for job in WORKFLOW.routed()
                    ))
                    packages = {
                        name for row in outputs["rust_matrix"]["include"] for name in row["packages"]
                    }
                    self.assertEqual(set(outputs["rust_packages"]), packages)
                    self.assertEqual(outputs["rust"], bool(packages))
                    if "registry-breg" in packages:
                        self.assertEqual(1, len(library_owners(outputs)))

    def test_a_job_and_its_dependency_may_share_a_selector(self) -> None:
        # Main uploads coverage with the output that measures it. Reuse on main
        # must not bring both back when neither is selected.
        selected = classify(self.workspace, ("crates/registry-breg/src/lib.rs",), main_push=True)
        self.assertFalse(selected["platform_coverage"])
        outputs = remaining_outputs(
            WORKFLOW, selected, WORKFLOW.units(selected, "push") - {"config-schemas"}, "push"
        )
        self.assertEqual(
            {"config-conformance", "config-schemas"}, WORKFLOW.units(outputs, "push")
        )

    def test_the_queue_adds_only_the_heavy_tier_to_a_reviewed_tree(self) -> None:
        paths = ("crates/registry-breg/src/lib.rs",)
        reviewed = classify(self.workspace, paths, pull_request=True)
        queued = classify(self.workspace, paths)
        done = WORKFLOW.units(reviewed, "pull_request")
        outputs = remaining_outputs(WORKFLOW, queued, done, "merge_group")
        self.assertFalse(outputs["rust"])
        self.assertFalse(outputs["rust_policy"])
        self.assertFalse(outputs["breg_postgres_18"])
        self.assertTrue(outputs["breg_contracts"])
        self.assertEqual(
            [lane for lane in BREG_CONTRACTS_LANES if lane not in BREG_REVIEW_LANES],
            outputs["breg_contracts_lanes"],
        )
        self.assertTrue(outputs["casework_postgres"])
        self.assertTrue(outputs["breg_tutorial"])
        done = WORKFLOW.units(queued, "merge_group")
        outputs = remaining_outputs(WORKFLOW, queued, done, "merge_group")
        self.assertEqual(frozenset(), WORKFLOW.units(outputs, "merge_group"))
        self.assertEqual([], outputs["breg_contracts_lanes"])

    def test_the_engine_library_tests_follow_the_remaining_lanes(self) -> None:
        # The Rust job of registry-breg skips the library only while the lane
        # that owns it starts in the same run.
        selected = classify(self.workspace, ("crates/registry-breg/src/lib.rs",))
        self.assertEqual(["lane"], library_owners(selected))
        done = WORKFLOW.units(selected, "merge_group")
        lane = f"breg-contracts[{BREG_LIBRARY_LANE}]"
        rust = {"rust-tests[registry-breg]", "rust-quality[registry-breg]"}
        lanes = {unit for unit in done if unit.startswith("breg-contracts[")}
        self.assertLessEqual({lane, *rust}, done)
        for reason, proven, owners in (
            ("lane kept, Rust run needed", done - {lane} - rust, ["lane"]),
            ("lane kept, Rust run proven", done - {lane}, ["lane"]),
            ("lane proven, Rust run needed", done - rust, ["rust job"]),
            ("lane proven beside another, Rust run needed",
             done - rust - (lanes - {lane}), ["rust job"]),
            ("both proven", done, []),
        ):
            with self.subTest(reason=reason):
                outputs = remaining_outputs(WORKFLOW, selected, proven, "merge_group")
                self.assertEqual(owners, library_owners(outputs))
                self.assertEqual(not rust <= proven, "registry-breg" in outputs["rust_packages"])
        # An edit of the Rust job starts no lane of the engine.
        nothing = classify(self.workspace, (), pull_request=True)
        outputs = select_jobs(WORKFLOW, nothing, ["rust-tests"], "pull_request", self.complete)
        self.assertEqual(["rust job"], library_owners(outputs))

    def test_a_later_change_brings_back_what_it_selects(self) -> None:
        selected = classify(self.workspace, (
            "crates/registry-breg/src/lib.rs", "docs/site/src/content/docs/index.mdx",
            "crates/registry-render/src/lib.rs",
        ))
        done = WORKFLOW.units(selected, "merge_group")
        changed = classify(self.workspace, ("crates/registry-render/src/lib.rs",))
        affected = WORKFLOW.affected_units(done, changed)
        outputs = remaining_outputs(WORKFLOW, selected, done - affected, "merge_group")
        self.assertIn("registry-render", outputs["rust_packages"])
        self.assertNotIn("registry-breg", outputs["rust_packages"])
        self.assertTrue(outputs["rust_policy"])
        self.assertFalse(outputs["breg_contracts"])
        self.assertFalse(outputs["docs"])

    def test_steps_that_another_output_adds_need_their_own_proof(self) -> None:
        selected = classify(self.workspace, ("clients/typescript/preview/server.mjs",))
        self.assertTrue(selected["service_previews"])
        done = {"typescript-clients", "service-previews"}
        outputs = remaining_outputs(WORKFLOW, selected, done, "merge_group")
        self.assertTrue(outputs["typescript_clients"])
        self.assertTrue(outputs["service_previews"])

    def test_names_this_workflow_does_not_know_prove_nothing(self) -> None:
        selected = classify(self.workspace, ("crates/registry-breg/src/lib.rs",))
        for unit in (
            "renamed-job", "rust-tests", "breg-contracts", "breg-contracts[postgres:1/9]",
            "changes", "ci-result", "docs+unknown", "", "[",
        ):
            with self.subTest(unit=unit):
                self.assertEqual({unit}, WORKFLOW.affected_units({unit}, self.complete))
                self.assertEqual(
                    WORKFLOW.units(selected, "merge_group"),
                    WORKFLOW.units(
                        remaining_outputs(WORKFLOW, selected, {unit}, "merge_group"), "merge_group"
                    ),
                )

    def test_a_job_that_defers_to_another_is_covered_by_the_same_run(self) -> None:
        # The Document Store database job checks the contracts too, so their own
        # job is skipped beside it. Both count as done.
        outputs = classify(self.workspace, ("crates/registry-documents/src/lib.rs",))
        self.assertFalse(WORKFLOW.runs("documents-contracts", outputs, "merge_group"))
        self.assertIn("documents-contracts", WORKFLOW.units(outputs, "merge_group"))
        # Without the database job the contracts job does the work itself.
        done = WORKFLOW.units(outputs, "merge_group") - {"documents-contracts"}
        remaining = remaining_outputs(WORKFLOW, outputs, done, "merge_group")
        self.assertFalse(remaining["documents_postgres"])
        self.assertTrue(WORKFLOW.runs("documents-contracts", remaining, "merge_group"))

    def test_every_boolean_output_that_selects_work_is_controlled(self) -> None:
        controlled = {
            output for job in WORKFLOW.routed() for output in job.selects | job.adds | job.reads
        }
        booleans = {name for name, value in self.complete.items() if isinstance(value, bool)}
        self.assertEqual(set(), booleans - controlled - CONTEXT_OUTPUTS)


if __name__ == "__main__":
    unittest.main()
