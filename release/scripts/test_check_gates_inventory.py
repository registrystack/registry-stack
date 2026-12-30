#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import shlex
import subprocess
import tomllib
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "release" / "scripts" / "check-gates-inventory.py"
SETUP_GO_ACTION = "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5"


def extract_top_level_block(workflow: str, name: str) -> str:
    lines = workflow.splitlines()
    start = lines.index(f"{name}:")
    end = next(
        (
            index
            for index in range(start + 1, len(lines))
            if lines[index] and not lines[index].startswith(" ")
        ),
        len(lines),
    )
    return "\n".join(lines[start:end]).rstrip()


def load_module():
    spec = importlib.util.spec_from_file_location("check_gates_inventory", SCRIPT)
    if spec is None or spec.loader is None:
        raise ImportError(f"could not load module spec from {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GateInventoryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.classifier = (ROOT / ".github" / "scripts" / "ci_changes.py").read_text(
            encoding="utf-8"
        )
        self.platform_fuzz_runner = (
            ROOT / "products" / "platform" / "scripts" / "run-fuzz-smoke.sh"
        ).read_text(encoding="utf-8")
        self.casework_checkpoint_runner = (
            ROOT / "products" / "casework" / "scripts" / "check-checkpoint.sh"
        ).read_text(encoding="utf-8")
        self.casework_schema_runner = (
            ROOT / "products" / "casework" / "scripts" / "check-schemas.sh"
        ).read_text(encoding="utf-8")
        self.booking_checkpoint_runner = (
            ROOT / "products" / "booking" / "scripts" / "check-checkpoint.sh"
        ).read_text(encoding="utf-8")
        self.notifications_checkpoint_runner = (
            ROOT / "products" / "notifications" / "scripts" / "check-checkpoint.sh"
        ).read_text(encoding="utf-8")
        self.documents_checkpoint_runner = (
            ROOT / "products" / "documents" / "scripts" / "check-checkpoint.sh"
        ).read_text(encoding="utf-8")
        self.nightly_security = (
            ROOT / ".github" / "workflows" / "nightly-security.yml"
        ).read_text(encoding="utf-8")
        self.gitleaks_config = (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
        parsed_gitleaks = tomllib.loads(self.gitleaks_config)
        self.gitleaks_paths = {
            path
            for allowlist in parsed_gitleaks["allowlists"]
            for path in allowlist.get("paths", [])
        }

    def test_real_ci_workflow_declares_inventory(self) -> None:
        self.assertEqual([], self.module.missing_gates(self.workflow))

    def test_real_release_security_workflows_preserve_policy(self) -> None:
        policy_texts = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )
        self.assertEqual(
            [],
            self.module.workflow_policy_violations(
                policy_texts,
                required=self.module.REQUIRED_RELEASE_SECURITY_GATES,
                ordered=self.module.ORDERED_RELEASE_SECURITY_GATES,
                forbidden=self.module.FORBIDDEN_RELEASE_SECURITY_GATES,
            ),
        )

    def test_candidate_image_onboarding_allowance_is_pinned(self) -> None:
        policy_texts = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )
        candidate_path = ".github/workflows/release-candidate.yml"
        policy_texts[candidate_path] = policy_texts[candidate_path].replace(
            "            --allow-missing-baseline\n",
            "",
        )
        self.assertIn(
            "Candidate image onboarding bootstrap boundary",
            self.module.workflow_policy_violations(
                policy_texts,
                required=self.module.REQUIRED_RELEASE_SECURITY_GATES,
            ),
        )

    def test_rehearsal_image_onboarding_allowance_is_advisory_only(self) -> None:
        policy_texts = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )
        rehearsal_path = ".github/workflows/release-rehearsal.yml"
        policy_texts[rehearsal_path] = policy_texts[rehearsal_path].replace(
            "            true) onboarding+=(--allow-missing-baseline) ;;\n",
            "            true) ;;\n",
            1,
        )
        self.assertIn(
            "Advisory-only rehearsal image onboarding bootstrap boundary",
            self.module.workflow_policy_violations(
                policy_texts,
                required=self.module.REQUIRED_RELEASE_SECURITY_GATES,
            ),
        )
        self.assertEqual(
            [],
            self.module.security_workflow_classification_violations(
                self.module.RELEASE_SECURITY_POLICY_PATHS,
                self.module.classifier_security_workflow_gates(),
            ),
        )
        self.assertEqual(
            [],
            self.module.nightly_security_sweep_violations(
                policy_texts[".github/workflows/nightly-security.yml"]
            ),
        )
        self.assertEqual(
            [],
            self.module.candidate_build_isolation_violations(
                policy_texts[".github/workflows/release-candidate.yml"]
            ),
        )
        self.assertEqual(
            [],
            self.module.candidate_attestation_isolation_violations(
                policy_texts[".github/workflows/release-candidate.yml"]
            ),
        )
        self.assertEqual(
            [],
            self.module.artifact_retention_violations(
                policy_texts[".github/workflows/release-candidate.yml"]
            ),
        )
        self.assertEqual(
            [],
            self.module.promotion_rebuild_violations(
                policy_texts[".github/workflows/release.yml"]
            ),
        )
        self.assertEqual(
            [],
            self.module.promotion_first_write_barrier_violations(
                policy_texts[".github/workflows/release.yml"]
            ),
        )
        self.assertEqual(
            [],
            self.module.release_draft_mutation_barrier_violations(
                policy_texts[".github/workflows/release.yml"]
            ),
        )

    def test_security_workflow_classifier_inventory_cannot_drift(self) -> None:
        required = self.module.REQUIRED_SECURITY_WORKFLOW_SELECTIONS
        for workflow in sorted(required):
            with self.subTest(missing_classifier_workflow=workflow):
                mutated = dict(required)
                mutated.pop(workflow)
                self.assertEqual(
                    ["Security workflow policy classification inventory"],
                    self.module.security_workflow_classification_violations(
                        self.module.RELEASE_SECURITY_POLICY_PATHS,
                        mutated,
                    ),
                )
            with self.subTest(missing_policy_workflow=workflow):
                policy_paths = tuple(
                    path
                    for path in self.module.RELEASE_SECURITY_POLICY_PATHS
                    if path != workflow
                )
                self.assertEqual(
                    ["Security workflow policy classification inventory"],
                    self.module.security_workflow_classification_violations(
                        policy_paths,
                        required,
                    ),
                )

    def test_nightly_security_sweep_covers_every_declared_fuzz_target(self) -> None:
        fuzz_manifests = {
            "platform-fuzz": ROOT / "products" / "platform" / "fuzz" / "Cargo.toml",
            "manifest-fuzz": ROOT / "products" / "manifest" / "fuzz" / "Cargo.toml",
        }
        for job_id, manifest in fuzz_manifests.items():
            with self.subTest(job_id=job_id):
                parsed = tomllib.loads(manifest.read_text(encoding="utf-8"))
                declared_targets = tuple(entry["name"] for entry in parsed["bin"])
                self.assertEqual(
                    self.module.REQUIRED_NIGHTLY_FUZZ_TARGETS[job_id],
                    declared_targets,
                )
        self.assertEqual(
            [],
            self.module.nightly_security_sweep_violations(self.nightly_security),
        )

    def test_nightly_security_sweep_cannot_be_path_suppressed_or_partial(self) -> None:
        gate = ["Nightly security sweep completeness"]
        mutations = {
            "changed-path job": self.nightly_security.replace(
                "jobs:\n",
                "jobs:\n"
                "  changes:\n"
                "    name: Changed security surfaces\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps: []\n\n",
                1,
            ),
            "conditional assurance": self.nightly_security.replace(
                "  assurance:\n",
                "  assurance:\n    if: needs.changes.outputs.run == 'true'\n",
                1,
            ),
            "dependent platform fuzz": self.nightly_security.replace(
                "  platform-fuzz:\n",
                "  platform-fuzz:\n    needs: changes\n",
                1,
            ),
            "cached sweep state": self.nightly_security.replace(
                "jobs:\n",
                "jobs:\n  # .nightly-security-state/last-success-sha\n",
                1,
            ),
        }
        for job_targets in self.module.REQUIRED_NIGHTLY_FUZZ_TARGETS.values():
            for target in job_targets:
                mutations[f"missing fuzz target {target}"] = (
                    self.nightly_security.replace(target, f"removed_{target}", 1)
                )
        for mutation, workflow in mutations.items():
            with self.subTest(mutation=mutation):
                self.assertEqual(
                    gate,
                    self.module.nightly_security_sweep_violations(workflow),
                )
        self.assertEqual(
            gate,
            self.module.nightly_security_sweep_violations(None),
        )

    def test_real_codeql_config_ignores_only_the_pinned_test_paths(self) -> None:
        config = (ROOT / ".github" / "codeql" / "codeql-config.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual([], self.module.codeql_config_violations(config))

    def test_codeql_config_cannot_widen_or_lose_an_exclusion(self) -> None:
        gate = ["CodeQL ignores only test-only paths"]
        config = (ROOT / ".github" / "codeql" / "codeql-config.yml").read_text(
            encoding="utf-8"
        )
        mutations = {
            "added production path": config + '  - "crates/registry-breg/src/**"\n',
            "removed entry": config.replace(
                "  - crates/registry-casework/src/task_grants/native_resource.rs\n", "", 1
            ),
            "query filter": config + "query-filters:\n  - exclude:\n      id: rust/x\n",
            "path allowlist": config + "paths:\n  - docs\n",
        }
        for mutation, text in mutations.items():
            with self.subTest(mutation=mutation):
                self.assertEqual(gate, self.module.codeql_config_violations(text))
        self.assertEqual(gate, self.module.codeql_config_violations(None))
        self.assertEqual(
            [],
            self.module.codeql_config_violations(
                config.replace("# Keep test-only", "# Reworded: keep test-only", 1)
            ),
        )

    def test_each_release_security_marker_is_fail_closed(self) -> None:
        policy_texts = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )
        for gate, path, snippets in self.module.REQUIRED_RELEASE_SECURITY_GATES:
            for index, snippet in enumerate(snippets):
                with self.subTest(gate=gate, snippet=snippet):
                    mutated = dict(policy_texts)
                    mutated[path] = mutated[path].replace(
                        snippet,
                        f"removed-security-marker-{index}",
                    )
                    self.assertIn(
                        gate,
                        self.module.workflow_policy_violations(
                            mutated,
                            required=self.module.REQUIRED_RELEASE_SECURITY_GATES,
                        ),
                    )

    def test_each_forbidden_release_security_marker_is_rejected(self) -> None:
        policy_texts = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )
        for gate, path, snippets in self.module.FORBIDDEN_RELEASE_SECURITY_GATES:
            for snippet in snippets:
                with self.subTest(gate=gate, snippet=snippet):
                    mutated = dict(policy_texts)
                    mutated[path] += f"\n{snippet}\n"
                    self.assertIn(
                        gate,
                        self.module.workflow_policy_violations(
                            mutated,
                            forbidden=self.module.FORBIDDEN_RELEASE_SECURITY_GATES,
                        ),
                    )

    def test_ci_concurrency_is_pr_scoped_and_only_cancels_pull_requests(self) -> None:
        self.assertEqual(
            "\n".join(
                (
                    "concurrency:",
                    "  group: ci-${{ github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number) || format('run-{0}', github.run_id) }}",
                    "  cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
                )
            ),
            extract_top_level_block(self.workflow, "concurrency"),
        )

    def test_ci_classifier_and_its_tests_are_wired(self) -> None:
        self.assertIn(
            "python3 .github/scripts/ci_event_routing.py",
            self.workflow,
        )
        workflow = yaml.safe_load(self.workflow)
        steps = workflow["jobs"]["repository-checks"]["steps"]
        selected = [step for step in steps if self.is_classifier_test(step)]
        self.assertEqual(len(selected), 1)
        self.assertTrue(self.classifier_tests_are_required(workflow))
        step = selected[0]
        for field, suppresses_failure in (
            ("if", "false"), ("continue-on-error", True), ("working-directory", "products/manifest"),
        ):
            with self.subTest(field=field):
                step[field] = suppresses_failure
                self.assertFalse(self.classifier_tests_are_required(workflow))
                del step[field]
        steps.remove(step)
        workflow["jobs"]["unrelated"] = {"steps": [step]}
        self.assertFalse(self.classifier_tests_are_required(workflow))

    @staticmethod
    def is_classifier_test(step: dict) -> bool:
        command = step.get("run", "").replace("\\\n", "").strip()
        return "\n" not in command and shlex.split(command) == [
            "uv", "run", "--no-project", "--with", "PyYAML==6.0.2",
            "python", ".github/scripts/test_ci_changes.py",
        ]

    def classifier_tests_are_required(self, workflow: dict) -> bool:
        repository_checks = workflow["jobs"]["repository-checks"]
        defaults = workflow.get("defaults", {}).get("run", {}) | repository_checks.get("defaults", {}).get("run", {})
        return (
            repository_checks.get("continue-on-error", False) is False
            and repository_checks.get("if", "success()") in ("success()", "${{ success() }}")
            and any(
            self.is_classifier_test(step)
            and step.get("if", "success()") in ("success()", "${{ success() }}")
            and step.get("continue-on-error", False) is False
            and Path(step.get("working-directory", defaults.get("working-directory", "."))) == Path(".")
            for step in repository_checks["steps"]
            )
        )

    def test_workflow_policy_requires_every_marker_in_the_named_workflow(self) -> None:
        required = (
            ("candidate trigger", "candidate.yml", ("repository_dispatch:", "trusted")),
        )
        self.assertEqual(
            [],
            self.module.workflow_policy_violations(
                {"candidate.yml": "repository_dispatch:\ntrusted"},
                required=required,
            ),
        )
        self.assertEqual(
            ["candidate trigger"],
            self.module.workflow_policy_violations(
                {"other.yml": "repository_dispatch:\ntrusted"},
                required=required,
            ),
        )
        self.assertEqual(
            ["candidate trigger"],
            self.module.workflow_policy_violations(
                {"candidate.yml": "repository_dispatch:"},
                required=required,
            ),
        )

    def test_workflow_policy_requires_the_whole_barrier_before_publication(
        self,
    ) -> None:
        ordered = (
            ("verification barrier", "release.yml", "verify candidate", "publish"),
        )
        self.assertEqual(
            [],
            self.module.workflow_policy_violations(
                {"release.yml": "verify candidate\npublish"},
                ordered=ordered,
            ),
        )
        self.assertEqual(
            ["verification barrier"],
            self.module.workflow_policy_violations(
                {"release.yml": "verify candidate\npublish\nverify candidate"},
                ordered=ordered,
            ),
        )
        self.assertEqual(
            ["verification barrier"],
            self.module.workflow_policy_violations(
                {"release.yml": "publish\nverify candidate"},
                ordered=ordered,
            ),
        )

    def test_workflow_policy_rejects_forbidden_markers_fail_closed(self) -> None:
        forbidden = (("no ref writes", "release.yml", ("git push", "git update-ref")),)
        self.assertEqual(
            [],
            self.module.workflow_policy_violations(
                {"release.yml": "gh release create"},
                forbidden=forbidden,
            ),
        )
        self.assertEqual(
            ["no ref writes"],
            self.module.workflow_policy_violations(
                {"release.yml": "git push origin tag"},
                forbidden=forbidden,
            ),
        )
        self.assertEqual(
            ["no ref writes"],
            self.module.workflow_policy_violations(
                {},
                forbidden=forbidden,
            ),
        )

    def test_candidate_build_isolation_rejects_duplicate_or_reused_builds(self) -> None:
        workflow = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )[".github/workflows/release-candidate.yml"]
        build_b = self.module.yaml_job_block(workflow, "build-b")
        self.assertIsNone(build_b)
        duplicate = workflow.replace(
            "  build-platforms:",
            "  build-b:\n"
            "    name: Duplicate canonical build\n"
            "    needs: validate\n"
            "\n"
            "  build-platforms:",
        )
        reused = workflow.replace(
            "      - name: Build canonical Linux binary shard",
            "      - name: Unsafe reuse\n"
            "        uses: actions/download-artifact@fake\n"
            "\n"
            "      - name: Build canonical Linux binary shard",
            1,
        )
        for mutated in (duplicate, reused):
            self.assertEqual(
                ["Candidate build job isolation"],
                self.module.candidate_build_isolation_violations(mutated),
            )

    def test_only_protected_main_push_coverage_can_receive_oidc_permission(
        self,
    ) -> None:
        self.assertEqual(
            [],
            self.module.platform_coverage_oidc_isolation_violations(self.workflow),
        )
        protected_push = (
            "if: github.event_name == 'push' && github.ref == 'refs/heads/main'"
        )
        upload_if = (
            f"{protected_push} && needs.changes.outputs.platform_coverage == 'true'"
        )
        mutations = (
            (
                "    steps:\n      - name: Checkout",
                "    permissions:\n      contents: read\n      id-token: write\n"
                "    steps:\n      - name: Checkout",
            ),
            (
                upload_if,
                "if: needs.changes.outputs.platform == 'true'",
            ),
            (
                upload_if,
                "if: github.event_name != 'pull_request' && needs.changes.outputs.platform == 'true'",
            ),
            (
                upload_if,
                "if: github.ref == 'refs/heads/main' && needs.changes.outputs.platform == 'true'",
            ),
            (
                upload_if,
                "if: github.event_name == 'push' && needs.changes.outputs.platform == 'true'",
            ),
            (
                protected_push,
                "if: github.event_name != 'pull_request'",
            ),
            (
                protected_push,
                "if: github.ref == 'refs/heads/main'",
            ),
            (
                protected_push,
                "if: github.event_name == 'push'",
            ),
            (
                "      - name: Download platform coverage",
                "      - name: Execute repository code\n        run: cargo test\n\n"
                "      - name: Download platform coverage",
            ),
            (
                "    steps:\n      - name: Download platform coverage",
                "    steps:\n"
                "      - uses: ./.github/actions/untrusted\n"
                "      - name: Download platform coverage",
            ),
            (
                "permissions:\n  contents: read",
                "permissions: write-all",
            ),
            (
                "      id-token: write\n    steps:",
                "      id-token: write\n      issues: write\n    steps:",
            ),
            # Coverage publishes from main and the nightly sweep; the upload
            # must not hold the merge verdict.
            (
                "      - platform-quality\n      - platform-hygiene\n",
                "      - platform-quality\n      - platform-coverage-upload\n"
                "      - platform-hygiene\n",
            ),
        )
        for before, after in mutations:
            with self.subTest(before=before):
                mutated = self.workflow.replace(before, after, 1)
                self.assertEqual(
                    ["Platform coverage OIDC permission isolation"],
                    self.module.platform_coverage_oidc_isolation_violations(mutated),
                )

    def test_candidate_verification_cannot_gain_oidc_or_attestation_writes(
        self,
    ) -> None:
        workflow = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )[".github/workflows/release-candidate.yml"]
        for marker in ("      id-token: write\n", "      attestations: write\n"):
            with self.subTest(marker=marker.strip()):
                mutated = workflow.replace(
                    "      packages: write\n",
                    f"      packages: write\n{marker}",
                    1,
                )
                self.assertEqual(
                    ["Candidate verification and attestation permission isolation"],
                    self.module.candidate_attestation_isolation_violations(mutated),
                )

    def test_candidate_attestation_must_consume_prior_verified_bundle(self) -> None:
        workflow = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )[".github/workflows/release-candidate.yml"]
        for marker in (
            "name: Upload one candidate manifest and bundle",
            "name: Download compact candidate",
            "name: Reverify all bytes before requesting OIDC",
        ):
            with self.subTest(marker=marker):
                mutated = workflow.replace(marker, "removed-attestation-barrier")
                self.assertEqual(
                    ["Candidate verification and attestation permission isolation"],
                    self.module.candidate_attestation_isolation_violations(mutated),
                )

    def test_candidate_attestation_requires_protected_ci(self) -> None:
        workflow = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )[".github/workflows/release-candidate.yml"]
        attest = self.module.yaml_job_block(workflow, "attest")
        self.assertIsNotNone(attest)
        assert attest is not None
        dependency = "      - protected-ci\n"
        self.assertIn(dependency, attest)
        mutated = workflow.replace(attest, attest.replace(dependency, "", 1), 1)
        self.assertEqual(
            ["Candidate verification and attestation permission isolation"],
            self.module.candidate_attestation_isolation_violations(mutated),
        )

    def test_candidate_artifact_contains_only_manifest_and_bundle(self) -> None:
        workflow = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )[".github/workflows/release-candidate.yml"]
        assemble = self.module.yaml_job_block(workflow, "assemble")
        self.assertIsNotNone(assemble)
        assert assemble is not None
        upload = next(
            block
            for block in self.module.yaml_step_blocks(assemble)
            if "name: Upload one candidate manifest and bundle" in block
        )
        self.assertIn("candidate/release-candidate-manifest.json", upload)
        self.assertIn(
            "candidate/${{ needs.validate.outputs.prefix }}-${{ needs.validate.outputs.asset_tag }}-candidate.tar.gz",
            upload,
        )
        self.assertNotIn("candidate-receipt", upload)

    def test_candidate_artifacts_use_scoped_retention(self) -> None:
        workflow = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )[".github/workflows/release-candidate.yml"]
        mutated = workflow.replace("retention-days: 8", "retention-days: 7", 1)
        self.assertEqual(
            ["Candidate artifact retention"],
            self.module.artifact_retention_violations(mutated),
        )
        mutated = workflow.replace("retention-days: 2", "retention-days: 8", 1)
        self.assertEqual(
            ["Candidate artifact retention"],
            self.module.artifact_retention_violations(mutated),
        )

    def test_promotion_rejects_any_product_rebuild_invocation(self) -> None:
        workflow = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )[".github/workflows/release.yml"]
        for command in (
            "release/scripts/build-release-binaries.sh 0.14.0",
            "release/scripts/build-release-image.sh registry-notary",
        ):
            with self.subTest(command=command):
                mutated = f"{workflow}\n      - name: Rebuild\n        run: {command}\n"
                self.assertEqual(
                    ["Promotion consumes candidate bytes without rebuilding"],
                    self.module.promotion_rebuild_violations(mutated),
                )

    def test_promotion_requires_both_checks_regardless_of_job_order(self) -> None:
        path = ".github/workflows/release.yml"
        workflow = (ROOT / path).read_text(encoding="utf-8")
        promote = self.module.yaml_job_block(workflow, "promote-images")
        check = self.module.yaml_job_block(workflow, "check-previous-rstack")
        self.assertIsNotNone(promote)
        self.assertIsNotNone(check)
        reordered = workflow.replace(promote, "").replace(check, f"{check}\n{promote}")
        ordered = tuple(row for row in self.module.ORDERED_RELEASE_SECURITY_GATES if row[1] == path)
        barrier = self.module.promotion_first_write_barrier_violations
        with self.subTest(order="promotion after rstack"):
            self.assertEqual([], self.module.workflow_policy_violations({path: reordered}, ordered=ordered))
            self.assertEqual([], barrier(reordered))
        for dependency, gate in (
            ("finalize-assets", "Checksum signing before image promotion"),
            ("check-previous-rstack", "Rstack check before image promotion"),
        ):
            with self.subTest(dependency=dependency):
                # The same names occur in other jobs and cannot satisfy this job's needs.
                changed = promote.replace(f"      - {dependency}\n", "")
                self.assertEqual([gate], barrier(workflow.replace(promote, changed)))

    def test_promotion_rechecks_every_destination_before_first_write(self) -> None:
        workflow = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )[".github/workflows/release.yml"]
        publish = self.module.yaml_job_block(workflow, "promote-images")
        self.assertIsNotNone(publish)
        for marker in (
            "name: Reconcile exact staged draft before first public image write",
            "name: Reconcile exact image digests",
            "reconcile-image-tag",
            '--expected-digest "${digest}"',
            'if [[ "${state}" == absent ]]; then',
            'test "${state}" = present',
            'test "$(crane digest "${final_ref}")" = "${digest}"',
        ):
            with self.subTest(marker=marker):
                mutated_publish = publish.replace(marker, "removed-prewrite-proof", 1)
                mutated = workflow.replace(publish, mutated_publish)
                self.assertEqual(
                    ["Promotion first-write destination barrier"],
                    self.module.promotion_first_write_barrier_violations(mutated),
                )

    def test_final_release_mutations_reject_an_early_publication_race(
        self,
    ) -> None:
        workflow = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )[".github/workflows/release.yml"]
        for marker in (
            "name: Clean retryable final additions and reverify exact staged assets",
            "contract/final-upload-release.json",
            "name: Upload the checksum closure and its provenance",
            "name: Classify exact bound draft or published release",
            "name: Recheck complete signed release and exact public images",
            "name: Publish immutable release",
        ):
            with self.subTest(marker=marker):
                mutated = workflow.replace(marker, "removed-draft-barrier", 1)
                self.assertEqual(
                    ["Final release mutations require the bound draft"],
                    self.module.release_draft_mutation_barrier_violations(mutated),
                )
        for step_name in (
            "Clean retryable final additions and reverify exact staged assets",
            "Upload the checksum closure and its provenance",
            "Classify exact bound draft or published release",
            "Recheck complete signed release and exact public images",
            "Publish immutable release",
        ):
            with self.subTest(early_publication=step_name):
                step = next(
                    block
                    for block in self.module.yaml_step_blocks(workflow)
                    if f"name: {step_name}" in block
                )
                mutated_step = step.replace(
                    ".draft == true",
                    ".draft == false",
                    1,
                )
                mutated = workflow.replace(step, mutated_step, 1)
                self.assertEqual(
                    ["Final release mutations require the bound draft"],
                    self.module.release_draft_mutation_barrier_violations(mutated),
                )

    def test_real_repository_has_no_tracked_nested_workflows(self) -> None:
        self.assertEqual(
            [],
            self.module.nested_workflow_paths(self.module.tracked_paths(ROOT)),
        )

    def test_every_release_unit_test_is_wired_into_root_ci(self) -> None:
        self.assertEqual(
            [],
            self.module.unwired_release_unit_tests(
                self.workflow,
                self.module.release_unit_test_paths(ROOT),
            ),
        )

    def test_unwired_release_unit_test_is_reported(self) -> None:
        self.assertEqual(
            ["release/scripts/test_new_release_gate.py"],
            self.module.unwired_release_unit_tests(
                self.workflow,
                [
                    "release/scripts/test_registry_release.py",
                    "release/scripts/test_new_release_gate.py",
                ],
            ),
        )

    def test_root_workflows_are_allowed(self) -> None:
        self.assertEqual(
            [],
            self.module.nested_workflow_paths(
                [
                    ".github/workflows/ci.yml",
                    ".github/workflows/release.yml",
                ]
            ),
        )

    def test_nested_workflow_is_reported(self) -> None:
        self.assertEqual(
            ["products/example/.github/workflows/ci.yml"],
            self.module.nested_workflow_paths(
                [
                    ".github/workflows/ci.yml",
                    "products/example/.github/workflows/ci.yml",
                ]
            ),
        )



    def test_missing_breg_product_gates_are_reported(self) -> None:
        for snippet, replacement, gate in (
            (
                "breg-contracts:",
                "breg-disabled:",
                "Base Registry Engine product contract gate",
            ),
            (
                "run: uv run --no-project --with PyYAML==6.0.2 products/breg/scripts/check-contracts.sh",
                "run: true # Base Registry Engine contracts disabled",
                "Base Registry Engine contract consistency",
            ),
            (
                "run: products/breg/scripts/check-client-contract.sh",
                "run: true # BReg client contracts disabled",
                "BReg client contract consistency",
            ),
            (
                "\n          products/breg/scripts/test-postgres-tls.sh\n",
                "\n          BREG_TEST_TLS_SETUP_ONLY=1 products/breg/scripts/test-postgres-tls.sh\n",
                "Base Registry Engine PostgreSQL TLS proof",
            ),
            (
                "run: python3 .github/scripts/check_breg_gated_tests.py",
                "run: true # Base Registry Engine gated test selection disabled",
                "Base Registry Engine gated test selection",
            ),
            (
                "run: python3 .github/scripts/test_check_breg_gated_tests.py",
                "run: true # Base Registry Engine gated test selection tests disabled",
                "Base Registry Engine gated test selection tests",
            ),
            (
                "run: products/breg/scripts/check-mcp-gateway-boundary.sh",
                "run: true # citizen gateway boundary disabled",
                "Enforce the citizen gateway's delegated-agent boundary",
            ),
            (
                "run: products/breg/scripts/check-service-dependencies.sh",
                "run: true # citizen service dependencies disabled",
                "Keep the citizen gateway and review page off the registry runtime",
            ),
            (
                "run: products/breg/scripts/test-postgres.sh",
                "run: true # Base Registry Engine PostgreSQL disabled",
                "Base Registry Engine PostgreSQL journeys",
            ),
            (
                "run: products/breg/scripts/test-adopter-workflow.sh",
                "run: true # Base Registry Engine adopter workflow disabled",
                "Base Registry Engine adopter workflow",
            ),
            (
                "run: products/breg/scripts/test-backup-restore.sh",
                "run: true # Base Registry Engine backup and restore disabled",
                "Base Registry Engine logical backup and restore",
            ),
            (
                "postgis/postgis@sha256:01a6a70e41e6c4467c8f55f6063555ed72db2d6662cd0d571040d42eadaeb6f6",
                "postgis/postgis",
                "Base Registry Engine PostgreSQL 17 / PostGIS 3.5 image pin",
            ),
        ):
            with self.subTest(gate=gate):
                text = self.workflow.replace(snippet, replacement)
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_casework_workflow_gates_are_reported(self) -> None:
        for snippet, replacement, gate in (
            (
                "casework_postgres: ${{ steps.filter.outputs.casework_postgres }}",
                "casework_postgres: 'false'",
                "Casework PostgreSQL path filter",
            ),
            (
                "casework-postgres:\n    name: Casework PostgreSQL transactions",
                "casework-postgres:\n    name: Casework disabled",
                "Casework PostgreSQL gate",
            ),
            (
                "docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675",
                "docker.io/library/postgres:17.11",
                "Casework PostgreSQL 17 image pin",
            ),
            (
                "run: products/casework/scripts/check-checkpoint.sh",
                "run: true # Casework checkpoint wrapper disabled",
                "Casework product checkpoint wrapper",
            ),
            (
                "run: products/casework/scripts/test-backup-restore.sh",
                "run: true # Casework backup and restore disabled",
                "Casework logical backup and restore",
            ),
            (
                "run: python3 products/casework/scripts/report-file-journey.py",
                "run: true # Casework report file journey disabled",
                "Casework report file journey",
            ),
            (
                "if: contains(matrix.shards, 'casework')\n        run: products/casework/scripts/check-schemas.sh",
                "if: contains(matrix.shards, 'casework')\n        run: true # Casework schema drift disabled",
                "Casework generated schema drift check",
            ),
            (
                "cargo test --locked -p registry-casework --features postgres-test \\\n"
                "            --test review_acceptance_postgres \\\n"
                "            --test review_migration_postgres \\\n"
                "            --test review_directory_postgres \\\n"
                "            --test review_postgres \\\n"
                "            --test review_files_postgres \\\n"
                "            --test review_http \\\n"
                "            --test review_payment_fixture_postgres \\\n"
                "            --test breg_review_journey \\\n"
                "            --test breg_task_context_access_log",
                "true # Casework review transaction aggregate disabled",
                "Casework current review transaction aggregate",
            ),
            (
                "cargo test --locked -p registry-casework --features postgres-test --lib task_grants::",
                "true # Casework task-grant library suite disabled",
                "Casework current task-grant library suite",
            ),
            (
                "the_rewritten_evidence_deployment_loads_through_the_evidence_loader",
                "rewritten_evidence_loader_disabled",
                "Casework Evidence deployment loader selection",
            ),
            (
                "grep -q 'test result: ok\\. 1 passed' \"${RUNNER_TEMP}/casework-evidence-fixture.log\"",
                "true # Casework Evidence loader assertion disabled",
                "Casework Evidence deployment loader result assertion",
            ),
            (
                "operator_tests::apply_reports_a_schema_newer_than_this_binary_with_its_own_refusal",
                "operator_tests::schema_newer_refusal_disabled",
                "Casework operator schema-newer refusal",
            ),
            (
                "operator_tests::blocked_reviews_are_planned_accepted_and_cancelled_by_an_operator",
                "operator_tests::blocked_reviews_disabled",
                "Casework operator accepting and cancelling blocked reviews",
            ),
            (
                "grep -q 'test result: ok\\. 2 passed' \"${RUNNER_TEMP}/caseworkctl-apply.log\"",
                "true # Casework operator assertion disabled",
                "Casework operator refusal result assertion",
            ),
            (
                "registry-breg-client-py registry-casework-client-py",
                "registry-breg-client-py",
                "Casework Python client binding coverage",
            ),
            (
                "approved_casework_tasks_reach_evidence_breg_and_booking_through_stock_thunderid",
                "approved_casework_tasks",
                "Casework task approval through Evidence, BReg, and Booking",
            ),
            (
                "grep -q 'test result: ok\\. 1 passed' \"${RUNNER_TEMP}/casework-task-approval.log\"",
                "true # Casework task approval assertion disabled",
                "Casework task approval result assertion",
            ),
        ):
            with self.subTest(gate=gate):
                # Replace every occurrence: the PostgreSQL 17 digest is pinned
                # by both casework-postgres and casework-tutorial, and the gate
                # is missing only when no pin survives.
                text = self.workflow.replace(snippet, replacement)
                self.assertIn(gate, self.module.missing_gates(text))

    def test_casework_review_aggregate_requires_unfiltered_access_log_target(self) -> None:
        journey = "--test breg_review_journey"
        access_log = "--test breg_task_context_access_log"
        pair = f"{journey} \\\n            {access_log}"
        self.assertEqual(self.workflow.count(pair), 1)
        for replacement in (journey, f"{journey} # {access_log}", f"{pair} -- --ignored"):
            with self.subTest(replacement=replacement):
                text = self.workflow.replace(pair, replacement)
                self.assertIn(
                    "Casework current review transaction aggregate",
                    self.module.missing_gates(text),
                )

    def test_missing_casework_checkpoint_wrapper_steps_are_reported(self) -> None:
        for snippet, replacement, gate in (
            (
                "python3 products/casework/scripts/check_dependency_direction.py",
                "true # Casework dependency guard disabled",
                "Casework dependency-direction guard",
            ),
            (
                "python3 -m unittest discover -s products/casework/scripts -p 'test_*.py'",
                "true # Casework product script tests disabled",
                "Casework product script tests",
            ),
            (
                '"$caseworkctl_bin" --format json test "$project"',
                "true # Casework authoring journey disabled",
                "Casework offline authoring journeys",
            ),
        ):
            with self.subTest(gate=gate):
                runner = self.casework_checkpoint_runner.replace(snippet, replacement, 1)
                self.assertIn(
                    gate,
                    self.module.missing_gates(
                        self.workflow.replace(snippet, replacement),
                        casework_checkpoint_runner_text=runner,
                    ),
                )

    def test_selected_casework_guard_covers_a_disabled_checkpoint_guard(self) -> None:
        snippet = "python3 products/casework/scripts/check_dependency_direction.py"
        self.assertIn(snippet, self.workflow)
        runner = self.casework_checkpoint_runner.replace(snippet, "true # disabled", 1)
        self.assertNotIn(
            "Casework dependency-direction guard",
            self.module.missing_gates(self.workflow, casework_checkpoint_runner_text=runner),
        )

    def test_mcp_guards_cannot_be_removed_from_ci(self) -> None:
        for label, snippet in (
            ("MCP dependency boundary", "python3 products/platform/scripts/check-mcp-dependencies.py"),
            ("MCP configuration schema drift", "run: cargo test --locked -p registry-mcp --features schema --lib schema::tests"),
        ):
            with self.subTest(gate=label):
                self.assertIn(label, self.module.missing_gates(self.workflow.replace(snippet, "true # disabled")))

    def test_session_dependency_guards_cannot_be_removed_from_ci(self) -> None:
        for label, snippet in (
            (
                "Session dependency boundary",
                "run: python3 products/platform/scripts/check-session-dependencies.py",
            ),
            (
                "Session dependency boundary tests",
                "run: python3 -m unittest products/platform/scripts/test_check_session_dependencies.py",
            ),
        ):
            with self.subTest(gate=label):
                self.assertIn(snippet, self.workflow)
                self.assertIn(label, self.module.missing_gates(self.workflow.replace(snippet, "run: true # disabled")))

    def test_missing_casework_schema_runner_step_is_reported(self) -> None:
        runner = self.casework_schema_runner.replace(
            "python3 products/casework/scripts/generate_openapi.py --check",
            "true # Casework OpenAPI drift check disabled",
            1,
        )
        self.assertIn(
            "Casework HTTP contract drift check",
            self.module.missing_gates(
                self.workflow,
                casework_schema_runner_text=runner,
            ),
        )

    def test_missing_booking_workflow_gates_are_reported(self) -> None:
        for snippet, replacement, gate in (
            (
                "booking_contracts: ${{ steps.filter.outputs.booking_contracts }}",
                "booking_contracts: 'false'",
                "Booking contract path filter",
            ),
            (
                "booking-contracts:\n    name: Booking product contracts",
                "booking-contracts:\n    name: Booking disabled",
                "Booking contract gate",
            ),
            (
                "run: uv run --no-project --with PyYAML==6.0.2 products/booking/scripts/check-contracts.sh",
                "run: true # Booking contract reproduction disabled",
                "Booking contract reproduction",
            ),
            (
                "run: products/booking/scripts/check-schemas.sh",
                "run: true # Booking schema drift disabled",
                "Booking generated schema drift check",
            ),
            (
                "booking_postgres: ${{ steps.filter.outputs.booking_postgres }}",
                "booking_postgres: 'false'",
                "Booking PostgreSQL path filter",
            ),
            (
                "booking-postgres:\n    name: Booking PostgreSQL transactions",
                "booking-postgres:\n    name: Booking disabled",
                "Booking PostgreSQL gate",
            ),
            (
                "image: docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675\n"
                "        env:\n"
                "          POSTGRES_DB: booking",
                "image: docker.io/library/postgres:17.11\n        env:\n          POSTGRES_DB: booking",
                "Booking PostgreSQL 17 image pin",
            ),
            (
                "run: uv run --no-project --with PyYAML==6.0.2 products/booking/scripts/check-checkpoint.sh",
                "run: true # Booking checkpoint wrapper disabled",
                "Booking product checkpoint wrapper",
            ),
            (
                "cargo test --locked -p registry-booking --features postgres-test --test postgres_commitments",
                "true # Booking commitment ledger disabled",
                "Booking commitment ledger suite",
            ),
            (
                "cargo test --locked -p registry-bookingctl --features postgres-test --test records_apply_postgres",
                "true # Booking record application disabled",
                "Booking authoring record application suite",
            ),
            (
                "cargo test --locked -p registry-bookingctl --features postgres-test --test intents_postgres",
                "true # Booking delivery intent reads disabled",
                "Booking delivery intent suite",
            ),
            (
                "cargo test --locked -p registry-bookingctl --features postgres-test --test activation_postgres",
                "true # Booking package activation disabled",
                "Booking package activation suite",
            ),
            (
                "registry-notifications-client-py registry-booking-client-py",
                "registry-notifications-client-py",
                "Booking Python client binding coverage",
            ),
            (
                "registry-notifications-client-node registry-booking-client-node",
                "registry-notifications-client-node",
                "Booking Node client binding coverage",
            ),
            (
                "registry-booking-client-py registry-document-generation-client-py",
                "registry-booking-client-py",
                "Document Generation Python client binding coverage",
            ),
            (
                "registry-booking-client-node registry-document-generation-client-node",
                "registry-booking-client-node",
                "Document Generation Node client binding coverage",
            ),
            (
                "registry-document-generation-client-node registry-documents-client-node",
                "registry-document-generation-client-node",
                "Document Store Node client binding coverage",
            ),
        ):
            with self.subTest(gate=gate):
                text = self.workflow.replace(snippet, replacement, 1)
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_booking_checkpoint_wrapper_steps_are_reported(self) -> None:
        for snippet, replacement, gate in (
            (
                "python3 products/booking/scripts/generate_openapi.py --check",
                "true # Booking OpenAPI drift check disabled",
                "Booking HTTP contract drift check",
            ),
            (
                "python3 products/booking/scripts/check_dependency_direction.py",
                "true # Booking dependency guard disabled",
                "Booking dependency-direction guard",
            ),
            (
                "python3 products/booking/scripts/check_database_test_isolation.py",
                "true # Booking database test isolation guard disabled",
                "Booking database test isolation guard",
            ),
            (
                "python3 -m unittest discover -s products/booking/scripts -p 'test_*.py'",
                "true # Booking product script tests disabled",
                "Booking product script tests",
            ),
            (
                '"$bookingctl_bin" test "$work/$template"',
                "true # Booking authoring journey disabled",
                "Booking offline authoring journeys",
            ),
        ):
            with self.subTest(gate=gate):
                runner = self.booking_checkpoint_runner.replace(
                    snippet, replacement, 1
                )
                self.assertIn(
                    gate,
                    self.module.missing_gates(
                        self.workflow,
                        booking_checkpoint_runner_text=runner,
                    ),
                )

    def test_missing_notifications_workflow_gates_are_reported(self) -> None:
        for snippet, gate in (
            (
                "notifications_contracts: ${{ steps.filter.outputs.notifications_contracts }}",
                "Notifications contract path filter",
            ),
            (
                "notifications-contracts:\n    name: Notifications product contracts",
                "Notifications contract gate",
            ),
            (
                "run: uv run --no-project --with PyYAML==6.0.2 products/notifications/scripts/check-contracts.sh",
                "Notifications contract reproduction",
            ),
            (
                "notifications_postgres: ${{ steps.filter.outputs.notifications_postgres }}",
                "Notifications PostgreSQL path filter",
            ),
            (
                "notifications-postgres:\n    name: Notifications PostgreSQL runtime",
                "Notifications PostgreSQL gate",
            ),
            (
                "run: uv run --no-project --with PyYAML==6.0.2 products/notifications/scripts/check-checkpoint.sh",
                "Notifications product checkpoint wrapper",
            ),
            (
                "cargo test --locked -p registry-notifications --features postgres-test --test postgres_migrate",
                "Notifications runtime PostgreSQL suite",
            ),
            (
                "registry-casework-client-py registry-notifications-client-py",
                "Notifications Python client binding coverage",
            ),
        ):
            with self.subTest(gate=gate):
                text = self.workflow.replace(snippet, "true # disabled", 1)
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_evidence_postgres_workflow_gates_are_reported(self) -> None:
        for snippet, gate in (
            (
                "evidence_postgres: ${{ steps.filter.outputs.evidence_postgres }}",
                "Evidence PostgreSQL path filter",
            ),
            (
                "evidence-postgres:\n    name: Evidence PostgreSQL status ledger and store",
                "Evidence PostgreSQL gate",
            ),
            (
                "          POSTGRES_DB: evidence",
                "Evidence PostgreSQL 17 image pin",
            ),
            (
                "cargo test --locked -p registry-evidence --features postgres-test --lib --test cli --test status_ledger --test status_transitions --test status_privacy --test status_publication --test status_operator --test status_reconciliation",
                "Evidence credential status PostgreSQL suites",
            ),
            (
                "cargo test --locked -p registry-evidence-oid4vci --features postgres-test --test store_contract",
                "Evidence OID4VCI store PostgreSQL suite",
            ),
        ):
            with self.subTest(gate=gate):
                text = self.workflow.replace(snippet, "true # disabled", 1)
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_documents_workflow_gates_are_reported(self) -> None:
        for snippet, gate in (
            (
                "documents_contracts: ${{ steps.filter.outputs.documents_contracts }}",
                "Document Store contract path filter",
            ),
            (
                "documents-contracts:\n    name: Document Store product contracts",
                "Document Store contract gate",
            ),
            (
                "run: uv run --no-project --with PyYAML==6.0.2 products/documents/scripts/check-contracts.sh",
                "Document Store contract reproduction",
            ),
            (
                "documents_postgres: ${{ steps.filter.outputs.documents_postgres }}",
                "Document Store PostgreSQL path filter",
            ),
            (
                "documents-postgres:\n    name: Document Store PostgreSQL runtime",
                "Document Store PostgreSQL gate",
            ),
            (
                "          POSTGRES_DB: documents",
                "Document Store PostgreSQL 17 image pin",
            ),
            (
                "run: uv run --no-project --with PyYAML==6.0.2 products/documents/scripts/check-checkpoint.sh",
                "Document Store product checkpoint wrapper",
            ),
            (
                "cargo test --locked -p registry-documents --features postgres-test --test postgres_startup --test postgres_operator --test postgres_operator_reads --test postgres_operator_actions --test postgres_documents --test postgres_signed_in_reader --test postgres_s3",
                "Document Store runtime PostgreSQL suites",
            ),
            (
                "cargo test --locked -p registry-documentsctl --features postgres-test --test postgres_cli",
                "Document Store operator PostgreSQL suite",
            ),
            (
                "cargo test --locked -p registry-documents --features postgres-test --test postgres_journey",
                "Document Store golden journey PostgreSQL suite",
            ),
            (
                "cargo test --locked -p registry-documents --features postgres-test --test postgres_hooks",
                "Document Store hooks PostgreSQL suite",
            ),
            (
                "cargo test --locked -p registry-documents --features postgres-test --test postgres_content_verifier --test postgres_metrics --test refusal_golden --test refusal_key_source --test staff_scope_guard",
                "Document Store verifier, metrics and refusal PostgreSQL suites",
            ),
        ):
            with self.subTest(gate=gate):
                text = self.workflow.replace(snippet, "true # disabled", 1)
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_documents_checkpoint_wrapper_steps_are_reported(self) -> None:
        for snippet, gate in (
            (
                "python3 products/documents/scripts/check_dependency_direction.py",
                "Document Store dependency-direction guard",
            ),
            (
                "python3 products/documents/scripts/check_database_test_isolation.py",
                "Document Store database test isolation guard",
            ),
            (
                "python3 -m unittest discover -s products/documents/scripts -p 'test_*.py'",
                "Document Store product script tests",
            ),
            (
                "python3 products/documents/scripts/validate_contracts.py",
                "Document Store security contract validation",
            ),
            (
                "cargo test --locked --quiet -p registry-documents --features schema",
                "Document Store generated document drift check",
            ),
            (
                "expect_refusal unknown-key --runtime-config /listener/port config.unknown-key",
                "Document Store configuration refusal journeys",
            ),
        ):
            with self.subTest(gate=gate):
                runner = self.documents_checkpoint_runner.replace(
                    snippet, "true # disabled", 1
                )
                self.assertIn(
                    gate,
                    self.module.missing_gates(
                        self.workflow,
                        documents_checkpoint_runner_text=runner,
                    ),
                )

    def test_missing_notifications_checkpoint_wrapper_steps_are_reported(self) -> None:
        for snippet, gate in (
            (
                "python3 products/notifications/scripts/check_dependency_direction.py",
                "Notifications dependency-direction guard",
            ),
            (
                "python3 products/notifications/scripts/check_database_test_isolation.py",
                "Notifications database test isolation guard",
            ),
            (
                "python3 -m unittest discover -s products/notifications/scripts -p 'test_*.py'",
                "Notifications product script tests",
            ),
            (
                "python3 products/notifications/scripts/validate_contracts.py",
                "Notifications security contract validation",
            ),
            (
                "cargo test --locked --quiet -p registry-notifications --features schema",
                "Notifications generated document drift check",
            ),
            (
                'expect_refusal unknown-key /listener/port config.unknown-key',
                "Notifications configuration refusal journeys",
            ),
        ):
            with self.subTest(gate=gate):
                runner = self.notifications_checkpoint_runner.replace(
                    snippet, "true # disabled", 1
                )
                self.assertIn(
                    gate,
                    self.module.missing_gates(
                        self.workflow,
                        notifications_checkpoint_runner_text=runner,
                    ),
                )

    def test_linux_node_release_proof_is_two_runner_read_only_and_aggregated(
        self,
    ) -> None:
        document = yaml.safe_load(self.workflow)
        job = document["jobs"]["release-linux-node-clients"]
        self.assertEqual(
            "needs.changes.outputs.release_linux_node_clients == 'true'",
            job["if"],
        )
        self.assertEqual({"contents": "read"}, job["permissions"])
        self.assertEqual("1.95.0", job["env"]["RUSTUP_TOOLCHAIN"])
        self.assertEqual(
            {
                (
                    "ubuntu-24.04",
                    "x86_64-unknown-linux-gnu",
                    "linux-x64-gnu",
                ),
                (
                    "ubuntu-24.04-arm",
                    "aarch64-unknown-linux-gnu",
                    "linux-arm64-gnu",
                ),
            },
            {
                (entry["runner"], entry["target"], entry["napi_platform"])
                for entry in job["strategy"]["matrix"]["include"]
            },
        )
        setup_node = next(
            step for step in job["steps"] if step.get("name") == "Setup Node"
        )
        self.assertEqual("24.21.0", setup_node["with"]["node-version"])
        setup_go = next(
            step
            for step in job["steps"]
            if step.get("name") == "Install Go for the AWS-LC-FIPS source build"
        )
        self.assertEqual(setup_go["uses"], SETUP_GO_ACTION)
        self.assertEqual(
            {"go-version": "1.27.2", "cache": False}, setup_go["with"]
        )
        install = next(
            step["run"]
            for step in job["steps"]
            if step.get("name") == "Install pinned Linux client build tools"
        )
        self.assertIn("rustup toolchain install 1.95.0 --profile minimal", install)
        self.assertIn("--require-hashes --only-binary=:all:", install)
        self.assertIn("release/requirements/maturin-1.9.6.txt", install)
        proof = next(
            step["run"]
            for step in job["steps"]
            if step.get("name") == "Prove production Linux Node client recipe"
        )
        self.assertIn("for client in discovery evidence", proof)
        # The source facade loads every binding from its platform package.
        # Both the build loop and the copy loop must include every binding.
        self.assertEqual(
            proof.count(
                "for client in discovery evidence breg casework notifications booking document-generation documents; do"
            ),
            2,
        )
        self.assertIn("release/scripts/build-linux-node-client", proof)
        self.assertIn('--target "${{ matrix.target }}"', proof)
        self.assertIn('--napi-platform "${{ matrix.napi_platform }}"', proof)
        self.assertIn('--zig-python "${RUNNER_TEMP}/maturin/bin/python"', proof)
        self.assertIn("smoke-${client}-client-package.js", proof)
        self.assertIn(
            '(cd "${smoke}" && node "smoke-${client}-client-package.js")', proof
        )
        platform_link = (
            '"${client_dir}/node_modules/@registrystack/'
            'client-node-${{ matrix.napi_platform }}"'
        )
        self.assertIn(platform_link, proof)
        self.assertLess(
            proof.index(platform_link),
            proof.index("node smoke-registry-client-package.js"),
        )
        self.assertIn("node smoke-registry-client-package.mjs", proof)
        self.assertLess(
            proof.index("node smoke-registry-client-package.js"),
            proof.index("node smoke-registry-client-package.mjs"),
        )
        self.assertNotIn(
            '"${smoke}/node_modules/@registrystack/client-node-${{ matrix.napi_platform }}"',
            proof,
        )
        self.assertNotIn("napi build", proof)
        self.assertNotIn("npm pack", proof)
        self.assertNotIn("docker run", proof)
        self.assertFalse(any("upload-artifact@" in str(step) for step in job["steps"]))
        self.assertNotIn("contents: write", str(job))
        python_proof = next(
            step["run"]
            for step in job["steps"]
            if step.get("name") == "Prove production Linux Python client recipe"
        )
        self.assertIn("release/scripts/build-linux-python-client", python_proof)
        self.assertIn('--client evidence', python_proof)
        self.assertIn('--target "${{ matrix.target }}"', python_proof)
        self.assertIn('--compatibility manylinux_2_17', python_proof)
        self.assertIn('--profile ci', python_proof)
        self.assertIn('expected exactly one audited Evidence wheel', python_proof)
        for forbidden in ("npm publish", "gh release", "docker push"):
            self.assertNotIn(forbidden, str(job))
        self.assertIn(
            "release-linux-node-clients",
            document["jobs"]["ci-result"]["needs"],
        )

    def test_missing_linux_node_release_proof_gates_are_reported(self) -> None:
        mutations = (
            (
                "release_linux_node_clients: ${{ steps.filter.outputs.release_linux_node_clients }}",
                "release_linux_node_clients: false",
                "Release Linux Node client path filter",
            ),
            (
                "release-linux-node-clients:\n    name: Release Linux native clients",
                "release-linux-node-clients:\n    name: Disabled Linux Node clients",
                "Release Linux Node client proof job",
            ),
            (
                "release/scripts/build-linux-node-client \\",
                "release/scripts/disabled-linux-node-client \\",
                "Release Linux Node client helper invocation",
            ),
            (
                # The Evidence tutorial job installs maturin from the same
                # pinned requirements file, so this mutation names the step
                # that owns the Linux Node client copy and drops only that
                # one.
                "      - name: Install pinned Linux client build tools\n"
                "        shell: bash\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                "          rustup toolchain install 1.95.0 --profile minimal\n"
                '          python3 -m venv "${RUNNER_TEMP}/maturin"\n'
                '          "${RUNNER_TEMP}/maturin/bin/pip" install --quiet \\\n'
                "            --require-hashes --only-binary=:all: \\\n"
                '            --requirement "${GITHUB_WORKSPACE}/release/requirements/maturin-1.9.6.txt"',
                "      - name: Install pinned Linux client build tools\n"
                "        shell: bash\n"
                "        run: |\n"
                "          set -euo pipefail\n"
                "          rustup toolchain install 1.95.0 --profile minimal\n"
                '          python3 -m venv "${RUNNER_TEMP}/maturin"\n'
                '          "${RUNNER_TEMP}/maturin/bin/pip" install --quiet maturin',
                "Release Linux Node client pinned tools",
            ),
            (
                "      - release-linux-node-clients",
                "      - disabled-linux-node-clients",
                "Release Linux Node client CI aggregate",
            ),
            (
                '(cd "${smoke}" && node smoke-registry-client-package.mjs)',
                '(cd "${smoke}" && true)',
                "Unified Node client ESM entry point smoke",
            ),
        )
        for snippet, replacement, gate in mutations:
            with self.subTest(gate=gate):
                text = self.workflow.replace(snippet, replacement)
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_debian13_image_contract_is_reported(self) -> None:
        text = self.workflow.replace(
            "run: python3 release/scripts/check-debian13-images.py",
            "run: true",
        )
        self.assertIn("Debian 13 image contract", self.module.missing_gates(text))

    def test_missing_glibc_floor_gate_tests_is_reported(self) -> None:
        text = self.workflow.replace(
            "run: python3 -m unittest release/scripts/test_glibc_floor.py",
            "run: true",
        )
        self.assertIn("GNU libc floor gate tests", self.module.missing_gates(text))

    def test_missing_compact_launcher_gates_are_reported(self) -> None:
        # The release tooling job runs only the production subset, which must
        # not stand in for the whole suite.
        changed = self.workflow.replace("discover -s prototypes/compact\n", "true\n")
        self.assertIn("Compact launcher unit suite", self.module.missing_gates(changed))

    def test_missing_shared_process_host_gates_are_reported(self) -> None:
        for command, gate in (
            ('export REFERENCE_SERVICE_RUNTIME_IMAGE="$image"', "Casework common image journey"),
            ("--bin registry-compact -p registry-compact", "Shared process host build"),
            ('bash "$recipe/tests/run-reviewed-source.sh"', "Reviewed-source journey"),
        ):
            with self.subTest(command=command):
                self.assertIn(gate, self.module.missing_gates(self.workflow.replace(command, "")))

    def test_missing_pull_request_concurrency_group_is_reported(self) -> None:
        text = self.workflow.replace(
            "format('pr-{0}', github.event.pull_request.number)",
            "format('ref-{0}', github.ref)",
        )
        self.assertIn("Pull request concurrency group", self.module.missing_gates(text))

    def test_missing_pull_request_only_cancellation_is_reported(self) -> None:
        text = self.workflow.replace(
            "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
            "cancel-in-progress: true",
        )
        self.assertIn(
            "Pull request concurrency cancellation", self.module.missing_gates(text)
        )

    def test_missing_release_planning_command_tests_are_reported(self) -> None:
        text = self.workflow.replace(
            "run: uv run --no-project --with PyYAML==6.0.2 python3 -m unittest release/scripts/test_registry_release_plans.py",
            "run: true",
        )
        self.assertIn("Release planning command tests", self.module.missing_gates(text))

    def test_missing_release_candidate_tests_are_reported(self) -> None:
        text = self.workflow.replace(
            "run: python3 -m unittest release/scripts/test_release_candidate.py",
            "run: true",
        )
        self.assertIn(
            "Release candidate manifest and promotion verifier tests",
            self.module.missing_gates(text),
        )

    def test_missing_release_image_oci_label_checks_are_reported(self) -> None:
        tests = (
            (
                "release/scripts/test_check_release_image_oci_labels.py",
                "Release image OCI label checker tests",
            ),
            (
                "release/scripts/smoke-release-image-oci-labels.sh",
                "Release image OCI label smoke",
            ),
        )
        for path, gate in tests:
            with self.subTest(path=path):
                text = self.workflow.replace(path, "release/scripts/disabled-gate")
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_container_runtime_preflight_tests_are_reported(self) -> None:
        text = self.workflow.replace(
            "run: python3 -m unittest docker/test_runtime_preflight.py",
            "run: true",
        )
        self.assertIn(
            "Container runtime preflight tests",
            self.module.missing_gates(text),
        )

    def test_missing_new_release_security_tests_are_reported(self) -> None:
        tests = (
            (
                "release/scripts/test_check_release_storage.py",
                "Release storage preflight tests",
            ),
            (
                "release/scripts/test_cleanup_release_candidates.py",
                "Release candidate cleanup tests",
            ),
            (
                "release/scripts/test_release_repeatability_workflow.py",
                "Release repeatability workflow tests",
            ),
            (
                "release/scripts/test_release_rehearsal.py",
                "Release rehearsal workflow tests",
            ),
            (
                "release/scripts/test_build_linux_node_client.py",
                "Linux Node client release build helper tests",
            ),
            (
                "release/scripts/test_build_linux_python_client.py",
                "Linux Python client release build helper tests",
            ),
            (
                "release/scripts/test_zig_glibc_compiler.py",
                "Zig glibc compiler wrapper tests",
            ),
            (
                "release/scripts/test_merge_release_binary_shards.py",
                "Canonical release binary shard merge tests",
            ),
            (
                "release/scripts/test_verify_public_release.py",
                "Public release verifier tests",
            ),
            (
                "release/scripts/test_assemble_registry_client_wheel.py",
                "Unified Python wheel assembly tests",
            ),
        )
        for path, gate in tests:
            with self.subTest(path=path):
                text = self.workflow.replace(path, path.replace("test_", "skip_"))
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_actionlint_gate_is_reported(self) -> None:
        text = self.workflow.replace(
            '"${RUNNER_TEMP}/bin/actionlint"',
            '"${RUNNER_TEMP}/bin/actionlint-disabled"',
        )
        self.assertIn("actionlint workflow lint", self.module.missing_gates(text))

    def test_missing_actionlint_pin_or_checksum_is_reported(self) -> None:
        for snippet, replacement, gate in (
            (
                'ACTIONLINT_VERSION: "1.7.12"',
                'ACTIONLINT_VERSION: "latest"',
                "actionlint version pin",
            ),
            (
                'ACTIONLINT_LINUX_X64_SHA256: "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"',
                'ACTIONLINT_LINUX_X64_SHA256: "unverified"',
                "actionlint archive checksum",
            ),
        ):
            with self.subTest(gate=gate):
                text = self.workflow.replace(snippet, replacement)
                self.assertIn(gate, self.module.missing_gates(text))

    def test_structural_rust_gates_allow_equivalent_workflow_edits(self) -> None:
        compact = """jobs:
  rust-quality:
    steps:
      - run: cargo fmt --check
      - run: python3 .github/scripts/run_cargo_packages.py clippy
  rust-tests:
    steps:
      - name: Build the rstack dev hosts
        run: cargo build --locked --bins
      - run: python3 .github/scripts/run_cargo_packages.py test
"""
        equivalent = """jobs:
  rust-quality:
    steps:
      - name: Verify formatting
        run: >-
          cargo fmt
          '--check'
      - run: >-
          python3 .github/scripts/run_cargo_packages.py
          'clippy'
  rust-tests:
    steps:
      - run: cargo build --locked --bins
      - run: >-
          python3 .github/scripts/run_cargo_packages.py
          'test'
"""
        self.assertEqual(self.module.missing_gates(compact), self.module.missing_gates(equivalent))

    def test_missing_platform_coverage_threshold_is_reported(self) -> None:
        text = self.workflow.replace("--fail-under-lines 80", "--summary-only")
        self.assertIn("Platform coverage threshold", self.module.missing_gates(text))

    def test_missing_platform_assurance_path_filter_is_reported(self) -> None:
        text = self.workflow.replace(
            "platform_assurance: ${{ steps.filter.outputs.platform_assurance }}",
            "platform_assurance: ${{ steps.filter.outputs.platform }}",
        )
        self.assertIn(
            "Platform assurance path filter", self.module.missing_gates(text)
        )

    def test_missing_secret_scan_redaction_is_reported(self) -> None:
        text = self.workflow.replace("--redact", "--verbose")
        self.assertIn("Gitleaks redaction", self.module.missing_gates(text))

    def test_root_secret_scan_names_all_synthetic_evidence_jwt_fixtures(self) -> None:
        for fixture_path in (
            r"^products/evidence/fuzz/corpus/verifier_holder_proof/holder_proof\.jwt$",
            r"^products/evidence/fuzz/corpus/verifier_holder_proof/valid-holder-proof-jwt$",
        ):
            with self.subTest(fixture_path=fixture_path):
                self.assertIn(fixture_path, self.gitleaks_paths)

    def test_root_secret_scan_does_not_keep_pre_monorepo_fuzz_paths(self) -> None:
        self.assertFalse(any(path.startswith("^fuzz/") for path in self.gitleaks_paths))

    def test_root_secret_scan_excludes_only_named_generated_ignored_trees(self) -> None:
        generated_trees = (
            (
                r"^docs/site/\.repo-docs-cache/",
                "docs/site/.repo-docs-cache/generated.txt",
            ),
        )
        for allowlist_path, generated_probe in generated_trees:
            with self.subTest(generated_probe=generated_probe):
                self.assertIn(allowlist_path, self.gitleaks_paths)
                ignored = subprocess.run(
                    ["git", "check-ignore", "--quiet", generated_probe],
                    cwd=ROOT,
                    check=False,
                )
                self.assertEqual(0, ignored.returncode)

    def test_missing_platform_fuzz_bound_is_reported(self) -> None:
        runner = self.platform_fuzz_runner.replace("-max_total_time=60", "-runs=0")
        self.assertIn(
            "Platform fuzz bounded runtime",
            self.module.missing_gates(
                self.workflow,
                platform_fuzz_runner_text=runner,
            ),
        )

    def test_missing_yaml_reader_boundary_gates_are_reported(self) -> None:
        for snippet, gate in (
            (
                "run: products/platform/scripts/check-yaml-reader-boundary.sh",
                "YAML reader boundary",
            ),
            (
                "run: python3 -m unittest products/platform/scripts/test_check_yaml_reader_boundary.py",
                "YAML reader boundary tests",
            ),
            (
                "run: cargo build --locked -p registry-rstack",
                "rstack launcher built alone for the check corpus",
            ),
            (
                "run: python3 products/platform/scripts/check-rstack-dependencies.py",
                "rstack dependency boundary",
            ),
            (
                "run: python3 -m unittest products/platform/scripts/test_check_rstack_dependencies.py",
                "rstack dependency boundary tests",
            ),
        ):
            with self.subTest(gate=gate):
                text = self.workflow.replace(snippet, "run: true # YAML reader boundary disabled")
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_config_conformance_gate_is_reported(self) -> None:
        text = self.workflow.replace(
            "run: products/platform/scripts/check-config-conformance.py --check-generated",
            "run: products/platform/scripts/check-config-conformance.py",
        )
        self.assertIn(
            "Runtime configuration conformance gate",
            self.module.missing_gates(text),
        )

    def test_missing_config_conformance_corpus_is_reported(self) -> None:
        text = self.workflow.replace(
            "run: products/platform/scripts/run-config-conformance.sh --strict --bin-dir target/debug",
            "run: products/platform/scripts/run-config-conformance.sh --bin-dir target/debug",
        )
        self.assertIn(
            "Configuration conformance corpus",
            self.module.missing_gates(text),
        )

    def test_missing_config_conventions_rule_coverage_is_reported(self) -> None:
        text = self.workflow.replace(
            '"${lint[@]}" --rule-coverage',
            "true # Configuration conventions rule coverage disabled",
        )
        self.assertIn(
            "Configuration conventions rule coverage",
            self.module.missing_gates(text),
        )

    def test_missing_config_conformance_corpus_runner_tests_are_reported(self) -> None:
        text = self.workflow.replace(
            "run: uv run --no-project --with jsonschema==4.25.1 --with PyYAML==6.0.2 python -m unittest products/platform/scripts/test_run_config_conformance.py",
            "run: true # Configuration conformance corpus runner tests disabled",
        )
        self.assertIn(
            "Configuration conformance corpus runner tests",
            self.module.missing_gates(text),
        )

    def test_missing_confirmation_schema_drift_check_is_reported(self) -> None:
        text = self.workflow.replace(
            "run: cargo test --locked -p registry-confirmation --features schema --lib schema::tests",
            "run: true",
        )
        self.assertNotEqual(text, self.workflow)
        self.assertIn(
            "Registry Confirmation runtime schema drift",
            self.module.missing_gates(text),
        )

    def test_missing_platform_fuzz_runner_is_reported(self) -> None:
        text = self.workflow.replace(
            "run: products/platform/scripts/run-fuzz-smoke.sh",
            "run: true # Platform fuzz runner disabled",
        )
        self.assertIn("Platform fuzz runner", self.module.missing_gates(text))

    def test_missing_platform_fuzz_runner_tests_are_reported(self) -> None:
        text = self.workflow.replace(
            "run: uv run --no-project --with PyYAML==6.0.2 python -m unittest products/platform/scripts/test_run_fuzz_smoke.py",
            "run: true # Platform fuzz runner tests disabled",
        )
        self.assertIn("Platform fuzz runner tests", self.module.missing_gates(text))

    def test_missing_production_shaped_docs_build_check_is_reported(self) -> None:
        text = self.workflow.replace(
            "run: npm run check:production",
            "run: npm run verify",
        )
        self.assertIn(
            "Production-shaped docs build check",
            self.module.missing_gates(text),
        )

    def test_missing_breg_tutorial_gates_are_reported(self) -> None:
        for snippet, replacement, gate in (
            (
                'node docs/site/scripts/run-tutorial.mjs --gate breg --shard "$BREG_TUTORIAL_SHARD"\n',
                "true # Base Registry Engine tutorial replay disabled",
                "Base Registry Engine tutorial replay",
            ),
            (
                "run: npm run check:tutorial:breg:dry-run",
                "run: true # Base Registry Engine tutorial dry run disabled",
                "Base Registry Engine tutorial command drift",
            ),
        ):
            with self.subTest(gate=gate):
                text = self.workflow.replace(snippet, replacement, 1)
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_breg_tutorial_path_filter_is_reported(self) -> None:
        classifier = self.classifier.replace(
            '"docs/site/scripts/run-tutorial.mjs",',
            '"docs/site/scripts/unrouted-tutorial-runner.mjs",',
        )
        self.assertIn(
            "Base Registry Engine tutorial path filter",
            self.module.missing_gates(self.workflow, classifier),
        )

    def test_missing_casework_tutorial_gates_are_reported(self) -> None:
        text = self.workflow.replace(
            "run: products/casework/scripts/check-review-journeys.sh",
            "run: true # Registry Casework developer journey disabled",
            1,
        )
        self.assertIn(
            "Registry Casework developer journey",
            self.module.missing_gates(text),
        )

    def test_missing_casework_tutorial_path_filter_is_reported(self) -> None:
        classifier = self.classifier.replace(
            '"docs/site/src/content/docs/tutorials/first-casework.mdx",',
            '"docs/site/src/content/docs/tutorials/unrouted-casework.mdx",',
        )
        self.assertIn(
            "Registry Casework tutorial path filter",
            self.module.missing_gates(self.workflow, classifier),
        )

    def test_missing_notifications_tutorial_gates_are_reported(self) -> None:
        for snippet, replacement, gate in (
            (
                "bash docs/site/scripts/check-notifications-tutorial.sh",
                "true # Registry Notifications tutorial replay disabled",
                "Registry Notifications tutorial replay",
            ),
            (
                "run: npm run check:tutorial:notifications:dry-run",
                "run: true # Registry Notifications tutorial dry run disabled",
                "Registry Notifications tutorial command drift",
            ),
        ):
            with self.subTest(gate=gate):
                text = self.workflow.replace(snippet, replacement, 1)
                self.assertIn(gate, self.module.missing_gates(text))

    def test_missing_notifications_tutorial_path_filter_is_reported(self) -> None:
        classifier = self.classifier.replace(
            '"docs/site/scripts/check-notifications-tutorial.sh",',
            '"docs/site/scripts/unrouted-notifications-tutorial.sh",',
        )
        self.assertIn(
            "Registry Notifications tutorial path filter",
            self.module.missing_gates(self.workflow, classifier),
        )

    def test_missing_released_docset_selector_gate_is_reported(self) -> None:
        policy_texts = self.module.policy_file_texts(
            ROOT,
            self.module.RELEASE_SECURITY_POLICY_PATHS,
        )
        docs_pages_path = ".github/workflows/docs-pages.yml"
        policy_texts[docs_pages_path] = policy_texts[docs_pages_path].replace(
            "          uv run --no-project --with PyYAML==6.0.2 python3 release/scripts/registry-release validate-docsets \\\n"
            '            --published-releases "${PUBLISHED_RELEASES}"\n',
            "          true # released docset selector gate disabled\n",
            1,
        )
        self.assertIn(
            "Released docset selector gated on the published release",
            self.module.workflow_policy_violations(
                policy_texts,
                required=self.module.REQUIRED_RELEASE_SECURITY_GATES,
            ),
        )

    def test_missing_release_docset_validation_is_reported(self) -> None:
        text = self.workflow.replace(
            "uv run --no-project --with PyYAML==6.0.2 python3 release/scripts/registry-release validate-docsets",
            "release/scripts/registry-release skip-docsets",
        )
        self.assertIn("Release docset validation", self.module.missing_gates(text))

    def test_release_manifest_validation_uses_only_the_maintained_manifest(
        self,
    ) -> None:
        command = "uv run --no-project --with PyYAML==6.0.2 python3 release/scripts/registry-release validate-current-ci"
        self.assertIn(command, self.workflow)
        self.assertNotIn(
            "for manifest in release/manifests/registry-stack-*.yaml",
            self.workflow,
        )

        text = self.workflow.replace(command, "release/scripts/registry-release skip")
        self.assertIn("Release manifest validation", self.module.missing_gates(text))

    def test_missing_stable_error_registry_path_filter_is_reported(self) -> None:
        classifier = self.classifier.replace(
            '"docs/site/src/content/docs/reference/errors.mdx",',
            '"docs/site/src/content/docs/reference/removed-errors.mdx",',
        )
        self.assertIn(
            "Stable error registry path filter",
            self.module.missing_gates(self.workflow, classifier),
        )



if __name__ == "__main__":
    unittest.main()
