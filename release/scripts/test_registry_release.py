#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest import SkipTest, TestCase, main, mock

import yaml


ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "release/scripts/registry-release"
IMAGE_DIGEST = "sha256:" + "a" * 64
IMAGE_DIGEST_REF = f"ghcr.io/registrystack/relay@{IMAGE_DIGEST}"


def load_debian13_image_check():
    path = ROOT / "release/scripts/check-debian13-images.py"
    spec = importlib.util.spec_from_file_location("check_debian13_images", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"could not load module spec from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module




def load_registry_release():
    module_name = "registry_release_module"
    loader = SourceFileLoader(module_name, str(TOOL))
    spec = importlib.util.spec_from_loader(module_name, loader)
    if spec is None:
        raise ImportError(f"could not load module spec from {TOOL}")
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(TOOL.parent))
    try:
        loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


def load_release_roster():
    """Return the shared roster module the release scripts import."""
    sys.path.insert(0, str(TOOL.parent))
    try:
        import release_roster
    finally:
        sys.path.pop(0)
    return release_roster


# breg-mcp and breg-review have not joined a release
# (release_roster.BREG_SERVICES_FIRST_RELEASE is None). The inclusion tests
# patch a hypothetical first release so their path stays covered without any
# production knob.
HYPOTHETICAL_BREG_SERVICES_FIRST_RELEASE = (0, 37, 0)


def candidate_verification_plan(registry_release):
    version = "0.31.1"
    release_id = "beta-44"
    tag = f"v{version}"
    source_sha = "a" * 40
    repository = "registrystack/registry-stack"
    manifest_sha256 = "b" * 64
    binding = registry_release.release_candidate.render_tag_binding(
        77,
        2,
        manifest_sha256,
    )
    return {
        "schema_version": registry_release.CANDIDATE_VERIFICATION_PLAN_SCHEMA,
        "operation": "verify-candidate",
        "status": "ready",
        "repository": repository,
        "release": {
            "version": version,
            "release_id": release_id,
            "tag": tag,
            "source_sha": source_sha,
        },
        "candidate": {
            "run_id": 77,
            "run_attempt": 2,
            "workflow_revision": "c" * 40,
            "manifest_sha256": manifest_sha256,
            "docs_sha256": "d" * 64,
        },
        "checks": [{"name": "source", "status": "passed", "detail": "exact"}],
        "tag_command": (
            f"git tag -a {tag} {source_sha} -m "
            f"{registry_release.shlex.quote(binding.rstrip())}"
        ),
        "release_command": (
            "gh workflow run release.yml --repo registrystack/registry-stack "
            f"--ref main -f tag={tag}"
        ),
    }


IDENTIFIER_PUBLISHER_PIN_READ = [
    "gh",
    "api",
    (
        "repos/registrystack/registrystack-id/contents/src/upstream/source.json"
        "?ref=refs/heads/main"
    ),
    "--header",
    "Accept: application/vnd.github.raw+json",
]


def identifier_catalog_source(root: Path) -> tuple[Path, str, str]:
    """Create a repository whose one commit carries an identifier catalog.

    Returns the repository, that commit, and the catalog's SHA-256.
    """
    repo = root / "source"
    catalog = repo / "products/identifiers/generated/catalog.v1.json"
    catalog.parent.mkdir(parents=True)
    catalog_bytes = b'{"entries": []}\n'
    catalog.write_bytes(catalog_bytes)
    init_repo(repo)
    git(repo, "add", "products")
    git(repo, "commit", "-m", "add identifier catalog")
    return repo, git(repo, "rev-parse", "HEAD"), hashlib.sha256(catalog_bytes).hexdigest()


def identifier_publisher_pin(commit: str, catalog_sha256: str) -> str:
    return json.dumps(
        {
            "version": 1,
            "repository": "https://github.com/registrystack/registry-stack",
            "commit": commit,
            "catalog_path": "products/identifiers/generated/catalog.v1.json",
            "catalog_sha256": catalog_sha256,
        }
    )


class RegistryReleaseTest(TestCase):
    def test_candidate_source_requires_conventional_subject_and_parsed_dco(
        self,
    ) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True)
            subprocess.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=repo,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Test Author"],
                cwd=repo,
                check=True,
            )
            subprocess.run(
                [
                    "git",
                    "commit",
                    "--allow-empty",
                    "--signoff",
                    "-m",
                    "fix(release): validate candidate source",
                ],
                cwd=repo,
                check=True,
            )
            valid = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True
            ).strip()
            result = registry_release.validate_candidate_source_commit(repo, valid)
            self.assertEqual(valid, result["source_sha"])
            self.assertEqual("Test Author <test@example.invalid>", result["signoff"])

            subprocess.run(
                [
                    "git",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "commit",
                    "--allow-empty",
                    "-m",
                    "release: malformed DCO",
                    "-m",
                    "Prepare the release.\\n\\nSigned-off-by: "
                    + "Test Author <test@example.invalid>",
                ],
                cwd=repo,
                check=True,
            )
            malformed = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True
            ).strip()
            with self.assertRaisesRegex(
                registry_release.ReleasePlanError,
                "parseable Signed-off-by trailer",
            ):
                registry_release.validate_candidate_source_commit(repo, malformed)

            subprocess.run(
                [
                    "git",
                    "commit",
                    "--allow-empty",
                    "--signoff",
                    "-m",
                    "nonconventional subject",
                ],
                cwd=repo,
                check=True,
            )
            nonconventional = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True
            ).strip()
            with self.assertRaisesRegex(
                registry_release.ReleasePlanError,
                "conventional-commit form",
            ):
                registry_release.validate_candidate_source_commit(repo, nonconventional)

            subprocess.run(
                [
                    "git",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "commit",
                    "--allow-empty",
                    "-m",
                    "release: mismatched DCO",
                    "-m",
                    "Signed-off-by: Other Author <other@example.invalid>",
                ],
                cwd=repo,
                check=True,
            )
            mismatched = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True
            ).strip()
            with self.assertRaisesRegex(
                registry_release.ReleasePlanError,
                "matching its author",
            ):
                registry_release.validate_candidate_source_commit(repo, mismatched)

    def test_candidate_request_rejects_invalid_source_before_dispatch(self) -> None:
        registry_release = load_registry_release()
        source = "a" * 40
        context = {"repo": ROOT, "selected": {"data": {"stack": {}}}}
        with (
            mock.patch.object(
                registry_release,
                "prepare_release_context",
                return_value=context,
            ),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value=source,
            ),
            mock.patch.object(
                registry_release,
                "resolve_commit",
                return_value=source,
            ),
            mock.patch.object(
                registry_release,
                "validate_candidate_source_commit",
                side_effect=registry_release.ReleasePlanError("invalid DCO"),
            ),
            mock.patch.object(registry_release, "run_checked") as dispatch,
            mock.patch.object(registry_release, "wait_for_dispatched_run") as lookup,
            redirect_stderr(io.StringIO()) as errors,
        ):
            result = registry_release.request_release_candidate(
                ROOT,
                "0.31.1",
                "beta-44",
                source,
                "origin/main",
                "registrystack/registry-stack",
                print_request=False,
            )

        self.assertEqual(1, result)
        dispatch.assert_not_called()
        lookup.assert_not_called()
        self.assertIn("invalid DCO", errors.getvalue())

    def test_candidate_request_rejects_component_collision_before_dispatch(self) -> None:
        registry_release = load_registry_release()
        source = "a" * 40
        with (
            mock.patch.object(
                registry_release,
                "prepare_release_context",
                side_effect=registry_release.ReleasePlanError(
                    "independent Discovery release tag discovery/v0.44.0 already exists"
                ),
            ) as prepare,
            mock.patch.object(registry_release, "refresh_protected_main") as refresh,
            mock.patch.object(registry_release, "run_checked") as dispatch,
            redirect_stderr(io.StringIO()) as errors,
        ):
            result = registry_release.request_release_candidate(
                ROOT,
                "0.44.0",
                "beta-57",
                source,
                "origin/main",
                "registrystack/registry-stack",
                print_request=False,
            )

        self.assertEqual(1, result)
        prepare.assert_called_once_with(ROOT, "0.44.0", "beta-57")
        refresh.assert_not_called()
        dispatch.assert_not_called()
        self.assertIn("discovery/v0.44.0", errors.getvalue())

    def test_candidate_request_requires_current_source_workflow_revision(
        self,
    ) -> None:
        registry_release = load_registry_release()
        source = "a" * 40
        context = {
            "repo": ROOT,
            "selected": {"data": {"stack": {}}},
        }
        with (
            mock.patch.object(
                registry_release,
                "prepare_release_context",
                return_value=context,
            ),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value=source,
            ),
            mock.patch.object(
                registry_release,
                "resolve_commit",
                return_value=source,
            ),
            mock.patch.object(
                registry_release,
                "validate_candidate_source_commit",
            ),
            mock.patch.object(registry_release, "run_checked") as dispatch,
            mock.patch.object(
                registry_release,
                "wait_for_dispatched_run",
                return_value={
                    "id": 42,
                    "html_url": "https://github.com/registrystack/registry-stack/actions/runs/42",
                },
            ),
            redirect_stdout(io.StringIO()) as output,
        ):
            accepted = registry_release.request_release_candidate(
                ROOT,
                "1.2.3",
                "beta-20",
                source,
                "origin/main",
                "registrystack/registry-stack",
                print_request=False,
            )

        self.assertEqual(0, accepted)
        dispatch.assert_called_once()
        self.assertIn("run 42", output.getvalue())
        request = dispatch.call_args.args[0]
        self.assertTrue(
            any(part.startswith("client_payload[request_id]=") for part in request)
        )
        self.assertNotIn("coordinator_reference_host", " ".join(request))

        stale_source = "b" * 40

        def resolve(_repo: Path, revision: str, _description: str) -> str:
            return stale_source if revision == stale_source else source

        with (
            mock.patch.object(
                registry_release,
                "prepare_release_context",
                return_value=context,
            ),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value=source,
            ),
            mock.patch.object(
                registry_release,
                "resolve_commit",
                side_effect=resolve,
            ),
            mock.patch.object(registry_release, "run_checked") as no_dispatch,
            mock.patch.object(
                registry_release,
                "wait_for_dispatched_run",
            ) as no_run_lookup,
        ):
            rejected = registry_release.request_release_candidate(
                ROOT,
                "1.2.3",
                "beta-20",
                stale_source,
                "origin/main",
                "registrystack/registry-stack",
                print_request=False,
            )

        self.assertEqual(1, rejected)
        no_dispatch.assert_not_called()
        no_run_lookup.assert_not_called()

    def test_retired_reference_host_option_is_refused_before_dispatch(self) -> None:
        registry_release = load_registry_release()
        with (
            mock.patch.object(registry_release, "run_checked") as dispatch,
            redirect_stderr(io.StringIO()) as errors,
            self.assertRaises(SystemExit),
        ):
            with mock.patch.object(sys, "argv", ["registry-release", "request-candidate", "--version", "0.63.0",
                                   "--release-id", "beta-example", "--source-sha", "a" * 40,
                                   "--coordinator-reference-host"]):
                registry_release.main()
        self.assertIn("unrecognized arguments: --coordinator-reference-host", errors.getvalue())
        dispatch.assert_not_called()

    def test_candidate_run_lookup_uses_unique_display_title(self) -> None:
        registry_release = load_registry_release()
        source = "a" * 40
        expected = {
            "id": 123,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/123",
            "event": "repository_dispatch",
            "head_sha": source,
            "display_title": "Release candidate beta-20 v1.2.3 (request)",
        }
        with mock.patch.object(
            registry_release,
            "workflow_runs",
            return_value=[
                {
                    **expected,
                    "id": 122,
                    "display_title": "Release candidate beta-19 v1.2.2 (other)",
                },
                expected,
            ],
        ):
            observed = registry_release.wait_for_dispatched_run(
                "registrystack/registry-stack",
                source_sha=source,
                display_title=expected["display_title"],
                request_id="request",
            )

        self.assertEqual(expected, observed)

    def test_candidate_request_aborts_if_main_advances_while_waiting_for_ci(
        self,
    ) -> None:
        registry_release = load_registry_release()
        source = "a" * 40
        advanced = "b" * 40
        context = {
            "repo": ROOT,
            "selected": {"data": {"stack": {}}},
        }

        def resolve(_repo: Path, revision: str, _description: str) -> str:
            if revision == "origin/main" and refresh.call_count > 1:
                return advanced
            return source

        with (
            mock.patch.object(
                registry_release,
                "prepare_release_context",
                return_value=context,
            ),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                side_effect=[source, advanced],
            ) as refresh,
            mock.patch.object(
                registry_release,
                "resolve_commit",
                side_effect=resolve,
            ),
            mock.patch.object(
                registry_release,
                "validate_candidate_source_commit",
            ),
            mock.patch.object(
                registry_release,
                "wait_for_exact_protected_ci",
                return_value={
                    "id": 77,
                    "html_url": "https://github.com/registrystack/registry-stack/actions/runs/77",
                },
            ),
            mock.patch.object(registry_release, "run_checked") as no_dispatch,
            mock.patch.object(
                registry_release,
                "wait_for_dispatched_run",
            ) as no_run_lookup,
            redirect_stderr(io.StringIO()) as errors,
        ):
            result = registry_release.request_release_candidate(
                ROOT,
                "1.2.3",
                "beta-20",
                source,
                "origin/main",
                "registrystack/registry-stack",
                print_request=False,
                wait_for_ci=True,
            )

        self.assertEqual(1, result)
        self.assertEqual(2, refresh.call_count)
        no_dispatch.assert_not_called()
        no_run_lookup.assert_not_called()
        self.assertIn("protected default branch advanced", errors.getvalue())

    def test_wait_for_ci_watches_only_the_exact_source_run(self) -> None:
        registry_release = load_registry_release()
        source = "a" * 40
        active = {
            "id": 77,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/77",
            "event": "push",
            "head_branch": "main",
            "head_sha": source,
            "status": "in_progress",
            "conclusion": None,
        }
        passed = {**active, "status": "completed", "conclusion": "success"}
        with (
            mock.patch.object(
                registry_release,
                "workflow_runs",
                side_effect=[[active], [passed]],
            ),
            mock.patch.object(registry_release, "watch_workflow_run") as watch,
        ):
            observed = registry_release.wait_for_exact_protected_ci(
                "registrystack/registry-stack",
                source,
            )

        self.assertEqual(passed, observed)
        watch.assert_called_once_with(
            "registrystack/registry-stack",
            77,
            "protected-main CI",
            verbose=False,
        )

    def test_compact_wait_finds_approval_while_run_is_in_progress(self) -> None:
        registry_release = load_registry_release()
        url = "https://github.com/registrystack/registry-stack/actions/runs/77"
        queued = {"id": 77, "html_url": url, "status": "queued", "conclusion": None}
        in_progress = {**queued, "status": "in_progress"}
        passed = {**queued, "status": "completed", "conclusion": "success"}
        with (
            mock.patch.object(
                registry_release,
                "workflow_run",
                side_effect=[queued, queued, in_progress, passed],
            ),
            mock.patch.object(
                registry_release,
                "pending_deployments",
                side_effect=[[], [], [{"environment": {"name": "npm"}}]],
            ),
            mock.patch.object(registry_release.time, "sleep"),
            redirect_stdout(io.StringIO()) as output,
        ):
            registry_release.watch_workflow_run(
                "registrystack/registry-stack",
                77,
                "release",
            )

        text = output.getvalue()
        self.assertEqual(1, text.count("release run 77: queued"))
        self.assertEqual(1, text.count(url))
        self.assertIn("release run 77: in_progress", text)
        self.assertIn("pending protected-environment approval for npm", text)
        self.assertIn("authorized reviewer", text)
        self.assertIn("pending_deployments", text)
        self.assertIn("release run 77: completed/success", text)

    def test_verbose_wait_uses_raw_gh_watcher(self) -> None:
        registry_release = load_registry_release()
        with (
            mock.patch.object(
                registry_release.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0),
            ) as run,
            mock.patch.object(registry_release, "workflow_run") as compact,
        ):
            registry_release.watch_workflow_run(
                "registrystack/registry-stack",
                77,
                "release",
                verbose=True,
            )

        compact.assert_not_called()
        self.assertEqual(
            [
                "gh",
                "run",
                "watch",
                "77",
                "--repo",
                "registrystack/registry-stack",
                "--exit-status",
            ],
            run.call_args.args[0],
        )

    def test_distribution_artifact_versions_preserve_original_unit_identity(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selections = root / "release/distributions"
            selections.mkdir(parents=True)
            (selections / "v0.45.0.json").write_text(json.dumps({
                "schema_version": "registry-stack.distribution-selection.v1",
                "stack_version": "0.45.0",
                "components": [{"unit": "discovery", "version": "0.44.2", "policy": "exact"}],
            }))
            self.assertEqual(tool.component_artifact_versions(root, "0.45.0"),
                             {"discovery": "0.44.2", "discoveryctl": "0.44.2"})
            self.assertEqual(tool.component_artifact_versions(root, "0.44.0"), {})

    def test_workspace_validation_checks_independent_discovery_identity(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text(
                '[workspace.package]\nversion = "0.44.0"\n[workspace.dependencies]\n'
                'registry-discovery = { path = "crates/registry-discovery", version = "1.2.3" }\n'
            )
            product = root / "crates/registry-discovery/Cargo.toml"
            product.parent.mkdir(parents=True)
            product.write_text('[package]\nversion = "1.2.3"\n')
            (root / "Cargo.lock").write_text(
                '[[package]]\nname = "registry-discovery"\nversion = "1.2.3"\n'
            )
            tool.validate_workspace_versions(root, "0.44.0")
            product.write_text('[package]\nversion = "1.2.4"\n')
            with self.assertRaisesRegex(tool.ReleasePlanError, "version"):
                tool.validate_workspace_versions(root, "0.44.0")

    def test_stack_requires_distribution_selection_after_discovery_diverges(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("registry-discovery", "registry-discoveryctl"):
                path = root / "crates" / name / "Cargo.toml"
                path.parent.mkdir(parents=True)
                path.write_text('[package]\nversion = "1.2.3"\n')
            with self.assertRaisesRegex(tool.ReleasePlanError, "distribution selection"):
                tool.validate_stack_component_selection(root, "0.44.0")
            with mock.patch.object(tool, "component_artifact_versions", return_value={
                "discovery": "1.2.2", "discoveryctl": "1.2.2",
            }):
                tool.validate_stack_component_selection(root, "0.44.0")
            with (
                mock.patch.object(tool, "local_tag_target", return_value=None),
                mock.patch.object(tool, "remote_candidate_tag", return_value=None),
            ):
                tool.validate_stack_component_selection(root, "1.2.3")

    def test_stack_requires_selection_for_matching_local_discovery_release(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("registry-discovery", "registry-discoveryctl"):
                path = root / "crates" / name / "Cargo.toml"
                path.parent.mkdir(parents=True)
                path.write_text('[package]\nversion = "0.44.0"\n')
            with (
                mock.patch.object(
                    tool, "local_tag_target", return_value="a" * 40
                ) as local,
                mock.patch.object(tool, "remote_candidate_tag") as remote,
                self.assertRaisesRegex(
                    tool.ReleasePlanError, "discovery/v0.44.0.*distribution selection"
                ),
            ):
                tool.validate_stack_component_selection(root, "0.44.0")
            local.assert_called_once_with(root, "discovery/v0.44.0")
            remote.assert_not_called()

    def test_stack_requires_selection_for_matching_origin_discovery_release(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("registry-discovery", "registry-discoveryctl"):
                path = root / "crates" / name / "Cargo.toml"
                path.parent.mkdir(parents=True)
                path.write_text('[package]\nversion = "0.44.0"\n')
            with (
                mock.patch.object(tool, "local_tag_target", return_value=None),
                mock.patch.object(
                    tool,
                    "remote_candidate_tag",
                    return_value={
                        "refs/tags/discovery/v0.44.0": "a" * 40,
                        "refs/tags/discovery/v0.44.0^{}": "b" * 40,
                    },
                ) as remote,
                self.assertRaisesRegex(
                    tool.ReleasePlanError, "discovery/v0.44.0.*distribution selection"
                ),
            ):
                tool.validate_stack_component_selection(root, "0.44.0")
            remote.assert_called_once_with(root, "discovery/v0.44.0")

    def test_stack_component_tag_lookup_failure_is_not_treated_as_absence(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("registry-discovery", "registry-discoveryctl"):
                path = root / "crates" / name / "Cargo.toml"
                path.parent.mkdir(parents=True)
                path.write_text('[package]\nversion = "0.44.0"\n')
            with (
                mock.patch.object(tool, "local_tag_target", return_value=None),
                mock.patch.object(
                    tool,
                    "remote_candidate_tag",
                    side_effect=tool.ReleasePlanError("origin tag lookup failed"),
                ),
                self.assertRaisesRegex(tool.ReleasePlanError, "lookup failed"),
            ):
                tool.validate_stack_component_selection(root, "0.44.0")

    def test_matching_discovery_release_is_allowed_when_explicitly_selected(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("registry-discovery", "registry-discoveryctl"):
                path = root / "crates" / name / "Cargo.toml"
                path.parent.mkdir(parents=True)
                path.write_text('[package]\nversion = "0.44.0"\n')
            with (
                mock.patch.object(
                    tool,
                    "component_artifact_versions",
                    return_value={
                        "discovery": "0.44.0",
                        "discoveryctl": "0.44.0",
                    },
                ),
                mock.patch.object(tool, "local_tag_target") as local,
                mock.patch.object(tool, "remote_candidate_tag") as remote,
            ):
                tool.validate_stack_component_selection(root, "0.44.0")
            local.assert_not_called()
            remote.assert_not_called()

    def write_sdk_compatibility(self, root: Path, baseline: str, line: str) -> None:
        path = root / "crates/registry-stack-client/compatibility.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"namespaces": {"discovery": {
            "testedServerBaseline": baseline,
            "compatibleServerPatchLine": line,
        }}}))

    def test_sdk_compatibility_refuses_selected_discovery_outside_declared_line(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_sdk_compatibility(root, "0.44.0", "0.44.x")
            selections = root / "release/distributions"
            selections.mkdir(parents=True)
            (selections / "v0.44.0.json").write_text(json.dumps({
                "schema_version": "registry-stack.distribution-selection.v1",
                "stack_version": "0.44.0",
                "components": [{"unit": "discovery", "version": "0.43.9", "policy": "exact"}],
            }))
            with self.assertRaisesRegex(
                tool.ReleasePlanError, r"0\.43\.9.*compatibility\.json.*compatibility_metadata\.rs"
            ):
                tool.validate_discovery_sdk_compatibility(root, "0.44.0")
            (selections / "v0.44.0.json").write_text(json.dumps({
                "schema_version": "registry-stack.distribution-selection.v1",
                "stack_version": "0.44.0",
                "components": [{"unit": "discovery", "version": "0.45.0", "policy": "exact"}],
            }))
            with self.assertRaisesRegex(tool.ReleasePlanError, "0.45.0.*0.44.x"):
                tool.validate_discovery_sdk_compatibility(root, "0.44.0")

    def test_sdk_compatibility_refuses_stack_discovery_outside_declared_line(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_sdk_compatibility(root, "0.44.0", "0.44.x")
            with self.assertRaisesRegex(
                tool.ReleasePlanError, r"0\.45\.0.*compatibility\.json.*compatibility_metadata\.rs"
            ):
                tool.validate_discovery_sdk_compatibility(root, "0.45.0")

    def test_sdk_compatibility_refuses_a_malformed_declaration(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for baseline, line in (("0.44.0", "0.44"), ("0.44", "0.44.x"), ("0.44.0", 44)):
                with self.subTest(baseline=baseline, line=line):
                    self.write_sdk_compatibility(root, baseline, line)
                    with self.assertRaisesRegex(
                        tool.ReleasePlanError, r"MAJOR\.MINOR\.x.*compatibility_metadata\.rs"
                    ):
                        tool.validate_discovery_sdk_compatibility(root, "0.44.0")

    def test_sdk_compatibility_allows_versions_inside_declared_line(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_sdk_compatibility(root, "0.44.0", "0.44.x")
            tool.validate_discovery_sdk_compatibility(root, "0.44.0")
            tool.validate_discovery_sdk_compatibility(root, "0.44.7")
            selections = root / "release/distributions"
            selections.mkdir(parents=True)
            (selections / "v0.45.0.json").write_text(json.dumps({
                "schema_version": "registry-stack.distribution-selection.v1",
                "stack_version": "0.45.0",
                "components": [{"unit": "discovery", "version": "0.44.2", "policy": "exact"}],
            }))
            tool.validate_discovery_sdk_compatibility(root, "0.45.0")

    def test_legacy_train_release_does_not_require_discovery_selection(self) -> None:
        tool = load_registry_release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("registry-discovery", "registry-discoveryctl"):
                path = root / "crates" / name / "Cargo.toml"
                path.parent.mkdir(parents=True)
                path.write_text('[package]\nversion = "0.43.0"\n')
            with (
                mock.patch.object(tool, "local_tag_target", return_value=None) as local,
                mock.patch.object(
                    tool, "remote_candidate_tag", return_value=None
                ) as remote,
            ):
                tool.validate_stack_component_selection(root, "0.43.0")
            local.assert_called_once_with(root, "discovery/v0.43.0")
            remote.assert_called_once_with(root, "discovery/v0.43.0")

    def test_discovery_plan_uses_independent_version_and_no_docs(self) -> None:
        tool = load_registry_release()
        plan = candidate_verification_plan(tool)
        plan["schema_version"] = "registry-release.candidate-verification.v4"
        old_tag = plan["release"]["tag"]
        plan["release"].update(unit="discovery", version="1.2.3", tag="discovery/v1.2.3")
        plan["candidate"]["docs_sha256"] = None
        for key in ("tag_command", "release_command"):
            plan[key] = plan[key].replace(old_tag, "discovery/v1.2.3")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            path.write_text(json.dumps(plan))
            self.assertEqual(tool.load_candidate_verification_plan(path), plan)
            plan["release"]["tag"] = "v1.2.3"
            path.write_text(json.dumps(plan))
            with self.assertRaisesRegex(tool.ReleasePlanError, "tag does not match"):
                tool.load_candidate_verification_plan(path)
        self.assertIsNone(tool.candidate_docs_sha256({"release": {"unit": "discovery"}}, "1.2.3"))

    def test_candidate_plan_rejects_inconsistent_operator_commands(self) -> None:
        registry_release = load_registry_release()
        plan = candidate_verification_plan(registry_release)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidate-plan.json"
            path.write_text(json.dumps(plan), encoding="utf-8")
            loaded = registry_release.load_candidate_verification_plan(path)
            self.assertEqual(plan, loaded)

            plan["tag_command"] = "git tag -f v0.31.1"
            path.write_text(json.dumps(plan), encoding="utf-8")
            with self.assertRaisesRegex(
                registry_release.ReleasePlanError,
                "tag command is inconsistent",
            ):
                registry_release.load_candidate_verification_plan(path)

    def test_candidate_plan_is_reverified_against_exact_candidate(self) -> None:
        registry_release = load_registry_release()
        plan = candidate_verification_plan(registry_release)
        binding = registry_release.release_candidate.render_tag_binding(
            77,
            2,
            "b" * 64,
        )
        manifest = {
            "workflow": {"revision": "c" * 40, "run_attempt": 2},
            "docs": {"sha256": "d" * 64},
        }
        with (
            mock.patch.object(
                registry_release,
                "verify_candidate_run",
                return_value=(manifest, binding),
            ) as verify_candidate,
            mock.patch.object(
                registry_release,
                "resolve_commit",
                return_value="c" * 40,
            ),
            mock.patch.object(
                registry_release,
                "validate_candidate_ancestry",
            ) as validate_ancestry,
            mock.patch.object(
                registry_release,
                "validate_candidate_source_commit",
            ) as validate_source,
        ):
            observed, observed_binding = (
                registry_release.verify_candidate_verification_plan(
                    ROOT,
                    plan,
                    protected_main_sha="e" * 40,
                )
            )

        self.assertEqual(manifest, observed)
        self.assertEqual(binding, observed_binding)
        verify_candidate.assert_called_once_with(
            ROOT,
            repository="registrystack/registry-stack",
            candidate_run=77,
            version="0.31.1",
            release_id="beta-44",
            source_sha="a" * 40,
        )
        validate_ancestry.assert_called_once()
        validate_source.assert_called_once_with(ROOT, "a" * 40)

    def test_candidate_tag_creation_is_exact_and_resumable(self) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            remote = root / "remote.git"
            repo = root / "repo"
            subprocess.run(["git", "init", "--bare", remote], check=True)
            subprocess.run(["git", "init", "-b", "main", repo], check=True)
            subprocess.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=repo,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Test Author"],
                cwd=repo,
                check=True,
            )
            subprocess.run(
                [
                    "git",
                    "commit",
                    "--allow-empty",
                    "--signoff",
                    "-m",
                    "release: prepare fixture",
                ],
                cwd=repo,
                check=True,
            )
            source_sha = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True
            ).strip()
            subprocess.run(
                ["git", "remote", "add", "origin", str(remote)],
                cwd=repo,
                check=True,
            )
            binding = registry_release.release_candidate.render_tag_binding(
                77,
                2,
                "b" * 64,
            )

            self.assertEqual(
                "pushed",
                registry_release.ensure_candidate_tag(
                    repo,
                    tag="v0.31.1",
                    source_sha=source_sha,
                    binding=binding,
                ),
            )
            self.assertEqual(
                "existing",
                registry_release.ensure_candidate_tag(
                    repo,
                    tag="v0.31.1",
                    source_sha=source_sha,
                    binding=binding,
                ),
            )
            _, observed_source, observed_binding = (
                registry_release.local_candidate_tag(repo, "v0.31.1")
            )
            self.assertEqual(source_sha, observed_source)
            self.assertEqual(
                registry_release.release_candidate.parse_tag_binding(binding),
                observed_binding,
            )
            different_binding = registry_release.release_candidate.render_tag_binding(
                78,
                1,
                "c" * 64,
            )
            with self.assertRaisesRegex(
                registry_release.ReleasePlanError,
                "does not match the verified candidate plan",
            ):
                registry_release.ensure_candidate_tag(
                    repo,
                    tag="v0.31.1",
                    source_sha=source_sha,
                    binding=different_binding,
                )

    def test_publication_dispatch_uses_unique_correlated_request(self) -> None:
        registry_release = load_registry_release()
        request_id = "e" * 32
        run = {
            "id": 88,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/88",
        }
        with (
            mock.patch.object(
                registry_release.secrets,
                "token_hex",
                return_value=request_id,
            ),
            mock.patch.object(registry_release, "run_checked") as dispatch,
            mock.patch.object(
                registry_release,
                "wait_for_titled_workflow_run",
                return_value=run,
            ) as correlate,
        ):
            observed, observed_request_id = (
                registry_release.dispatch_publication_run(
                    "registrystack/registry-stack",
                    tag="v0.31.1",
                )
            )

        self.assertEqual(run, observed)
        self.assertEqual(request_id, observed_request_id)
        dispatch.assert_called_once_with(
            [
                "gh",
                "workflow",
                "run",
                "release.yml",
                "--repo",
                "registrystack/registry-stack",
                "--ref",
                "main",
                "-f",
                "tag=v0.31.1",
                "-f",
                f"request_id={request_id}",
            ]
        )
        correlate.assert_called_once_with(
            "registrystack/registry-stack",
            workflow="release.yml",
            event="workflow_dispatch",
            source_sha=None,
            display_title=registry_release.publication_run_title(
                "v0.31.1",
                request_id,
            ),
            label="release publication",
            request_id=request_id,
        )

    def test_docs_recovery_dispatch_uses_exact_release_identity(self) -> None:
        registry_release = load_registry_release()
        request_id = "f" * 32
        run = {
            "id": 99,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/99",
        }
        with (
            mock.patch.object(
                registry_release.secrets,
                "token_hex",
                return_value=request_id,
            ),
            mock.patch.object(registry_release, "run_checked") as dispatch,
            mock.patch.object(
                registry_release,
                "wait_for_titled_workflow_run",
                return_value=run,
            ) as correlate,
        ):
            observed, observed_request_id = (
                registry_release.dispatch_docs_publication_run(
                    "registrystack/registry-stack",
                    tag="v0.31.1",
                    docs_sha256="d" * 64,
                )
            )

        self.assertEqual(run, observed)
        self.assertEqual(request_id, observed_request_id)
        dispatch.assert_called_once_with(
            [
                "gh",
                "workflow",
                "run",
                "docs-pages.yml",
                "--repo",
                "registrystack/registry-stack",
                "--ref",
                "main",
                "-f",
                "released_tag=v0.31.1",
                "-f",
                f"docs_sha256={'d' * 64}",
                "-f",
                f"request_id={request_id}",
            ]
        )
        correlate.assert_called_once_with(
            "registrystack/registry-stack",
            workflow="docs-pages.yml",
            event="workflow_dispatch",
            source_sha=None,
            display_title=registry_release.docs_run_title(
                "v0.31.1",
                request_id,
            ),
            label="release docs",
            request_id=request_id,
        )

    def test_docs_recovery_reuses_latest_healthy_correlated_run(self) -> None:
        registry_release = load_registry_release()
        older_request = "e" * 32
        newer_request = "f" * 32
        older_publication = {
            "id": 88,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/88",
            "display_title": registry_release.publication_run_title(
                "v0.31.1",
                older_request,
            ),
        }
        newer_publication = {
            "id": 89,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/89",
            "display_title": registry_release.publication_run_title(
                "v0.31.1",
                newer_request,
            ),
        }
        healthy_docs = {
            "id": 98,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/98",
            "status": "completed",
            "conclusion": "success",
            "display_title": registry_release.docs_run_title(
                "v0.31.1",
                older_request,
            ),
        }
        failed_docs = {
            "id": 99,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/99",
            "status": "completed",
            "conclusion": "failure",
            "display_title": registry_release.docs_run_title(
                "v0.31.1",
                newer_request,
            ),
        }

        self.assertEqual(
            (older_publication, healthy_docs),
            registry_release.reusable_docs_publication_run(
                [older_publication, newer_publication],
                [healthy_docs, failed_docs],
                tag="v0.31.1",
            ),
        )

    def test_docs_recovery_rejects_reuse_of_failed_publication_run(self) -> None:
        registry_release = load_registry_release()
        request_id = "e" * 32
        failed_publication = {
            "id": 88,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/88",
            "status": "completed",
            "conclusion": "failure",
            "display_title": registry_release.publication_run_title(
                "v0.31.1",
                request_id,
            ),
        }
        healthy_docs = {
            "id": 98,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/98",
            "status": "completed",
            "conclusion": "success",
            "display_title": registry_release.docs_run_title(
                "v0.31.1",
                request_id,
            ),
        }

        with self.assertRaises(registry_release.ReleasePlanError) as raised:
            registry_release.reusable_docs_publication_run(
                [failed_publication],
                [healthy_docs],
                tag="v0.31.1",
            )

        self.assertIn("release publication run 88 concluded", str(raised.exception))
        self.assertIn("gh run rerun 88 --failed", str(raised.exception))

    def test_publish_tags_dispatches_waits_and_verifies_docs(self) -> None:
        registry_release = load_registry_release()
        plan = candidate_verification_plan(registry_release)
        source_sha = plan["release"]["source_sha"]
        binding = registry_release.release_candidate.render_tag_binding(
            77,
            2,
            "b" * 64,
        )
        publication_run = {
            "id": 88,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/88",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": source_sha,
            "status": "queued",
            "conclusion": None,
            "display_title": registry_release.publication_run_title(
                "v0.31.1",
                "e" * 32,
            ),
        }
        manifest = {
            "images": [{"final_ref": "ghcr.io/registrystack/relay:v0.31.1"}],
            "docs": {"sha256": "d" * 64},
            "workflow": {"revision": "c" * 40, "run_attempt": 2},
        }
        public_result = {"tag": "v0.31.1", "status": "verified"}
        with (
            mock.patch.object(
                registry_release,
                "verify_release_tool_prerequisites",
            ),
            mock.patch.object(
                registry_release,
                "load_candidate_verification_plan",
                return_value=plan,
            ),
            mock.patch.object(registry_release, "verify_origin_repository"),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value=source_sha,
            ),
            mock.patch.object(registry_release, "release_for_tag", return_value=None),
            mock.patch.object(registry_release, "remote_candidate_tag", return_value=None),
            mock.patch.object(
                registry_release,
                "verify_candidate_verification_plan",
                return_value=(manifest, binding),
            ),
            mock.patch.object(
                registry_release,
                "verify_absent_image_destinations",
            ) as absent_images,
            mock.patch.object(
                registry_release,
                "verify_identifier_publisher_pin",
            ) as publisher_pin,
            mock.patch.object(
                registry_release,
                "ensure_candidate_tag",
                return_value="pushed",
            ) as ensure_tag,
            mock.patch.object(
                registry_release,
                "publication_runs_for_tag",
                return_value=[],
            ),
            mock.patch.object(
                registry_release,
                "dispatch_publication_run",
                return_value=(publication_run, "e" * 32),
            ) as dispatch,
            mock.patch.object(registry_release, "validate_main_workflow_run"),
            mock.patch.object(registry_release, "watch_workflow_run") as watch,
            mock.patch.object(
                registry_release.verify_public_release,
                "verify",
                return_value=public_result,
            ) as verify_public,
            mock.patch.object(
                registry_release,
                "wait_for_docs_publication",
                return_value=99,
            ) as wait_docs,
            redirect_stdout(io.StringIO()) as output,
        ):
            result = registry_release.publish_candidate_plan(
                ROOT,
                plan_path=ROOT / "candidate-plan.json",
                repository="registrystack/registry-stack",
                wait=True,
                verbose_wait=False,
            )

        self.assertEqual(0, result)
        absent_images.assert_called_once_with(manifest["images"])
        publisher_pin.assert_called_once_with(
            ROOT,
            version="0.31.1",
            source_sha=source_sha,
        )
        ensure_tag.assert_called_once()
        dispatch.assert_called_once_with(
            "registrystack/registry-stack",
            tag="v0.31.1",
        )
        watch.assert_called_once_with(
            "registrystack/registry-stack",
            88,
            "release publication",
            verbose=False,
        )
        verify_public.assert_called_once()
        wait_docs.assert_called_once()
        self.assertIn('"status": "complete"', output.getvalue())
        self.assertIn('"docs_run_id": 99', output.getvalue())

    def test_publish_resumes_active_run_without_redispatch(self) -> None:
        registry_release = load_registry_release()
        plan = candidate_verification_plan(registry_release)
        source_sha = plan["release"]["source_sha"]
        request_id = "e" * 32
        active = {
            "id": 88,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/88",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": source_sha,
            "status": "waiting",
            "conclusion": None,
            "display_title": registry_release.publication_run_title(
                "v0.31.1",
                request_id,
            ),
        }
        binding = registry_release.release_candidate.render_tag_binding(
            77,
            2,
            "b" * 64,
        )
        marker = "registry-stack-release-candidate-v2 manifest_sha256:" + "b" * 64
        draft = {
            "tag_name": "v0.31.1",
            "name": "RegistryStack v0.31.1",
            "prerelease": False,
            "draft": True,
            "published_at": None,
            "body": marker,
        }
        with (
            mock.patch.object(
                registry_release,
                "verify_release_tool_prerequisites",
            ),
            mock.patch.object(
                registry_release,
                "load_candidate_verification_plan",
                return_value=plan,
            ),
            mock.patch.object(registry_release, "verify_origin_repository"),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value=source_sha,
            ),
            mock.patch.object(registry_release, "release_for_tag", return_value=draft),
            mock.patch.object(
                registry_release,
                "remote_candidate_tag",
                return_value={"remote": "tag"},
            ),
            mock.patch.object(
                registry_release,
                "verify_candidate_verification_plan",
                return_value=({"images": []}, binding),
            ),
            mock.patch.object(
                registry_release,
                "verify_identifier_publisher_pin",
            ) as publisher_pin,
            mock.patch.object(
                registry_release,
                "ensure_candidate_tag",
                return_value="existing",
            ),
            mock.patch.object(
                registry_release,
                "publication_runs_for_tag",
                return_value=[active],
            ),
            mock.patch.object(
                registry_release,
                "dispatch_publication_run",
            ) as dispatch,
            mock.patch.object(registry_release, "validate_main_workflow_run"),
            redirect_stdout(io.StringIO()) as output,
        ):
            result = registry_release.publish_candidate_plan(
                ROOT,
                plan_path=ROOT / "candidate-plan.json",
                repository="registrystack/registry-stack",
                wait=False,
                verbose_wait=False,
            )

        self.assertEqual(0, result)
        publisher_pin.assert_not_called()
        dispatch.assert_not_called()
        self.assertIn('"publication_run_id": 88', output.getvalue())

    def test_publish_verifies_completed_release_without_candidate_redispatch(
        self,
    ) -> None:
        registry_release = load_registry_release()
        plan = candidate_verification_plan(registry_release)
        with (
            mock.patch.object(
                registry_release,
                "verify_release_tool_prerequisites",
            ),
            mock.patch.object(
                registry_release,
                "load_candidate_verification_plan",
                return_value=plan,
            ),
            mock.patch.object(registry_release, "verify_origin_repository"),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value="e" * 40,
            ),
            mock.patch.object(
                registry_release,
                "release_for_tag",
                return_value={"draft": False},
            ),
            mock.patch.object(
                registry_release,
                "remote_candidate_tag",
                return_value={"remote": "tag"},
            ),
            mock.patch.object(registry_release, "ensure_candidate_tag") as ensure_tag,
            mock.patch.object(
                registry_release,
                "validate_candidate_source_commit",
            ) as validate_source,
            mock.patch.object(
                registry_release.verify_public_release,
                "verify",
                return_value={"tag": "v0.31.1", "status": "verified"},
            ) as verify_public,
            mock.patch.object(
                registry_release,
                "verify_candidate_verification_plan",
            ) as verify_candidate,
            mock.patch.object(
                registry_release,
                "dispatch_publication_run",
            ) as dispatch,
            redirect_stdout(io.StringIO()) as output,
        ):
            result = registry_release.publish_candidate_plan(
                ROOT,
                plan_path=ROOT / "candidate-plan.json",
                repository="registrystack/registry-stack",
                wait=False,
                verbose_wait=False,
            )

        self.assertEqual(0, result)
        ensure_tag.assert_called_once()
        validate_source.assert_called_once_with(ROOT.resolve(), "a" * 40)
        verify_public.assert_called_once()
        verify_candidate.assert_not_called()
        dispatch.assert_not_called()
        self.assertIn('"release_state": "published"', output.getvalue())

    def test_publish_recovers_docs_after_publication_workflow_failure(self) -> None:
        registry_release = load_registry_release()
        plan = candidate_verification_plan(registry_release)
        failed_publication = {
            "id": 88,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/88",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": "e" * 40,
            "status": "completed",
            "conclusion": "failure",
            "display_title": registry_release.publication_run_title(
                "v0.31.1",
                "e" * 32,
            ),
        }
        docs_run = {
            "id": 99,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/99",
        }
        with (
            mock.patch.object(
                registry_release,
                "verify_release_tool_prerequisites",
            ),
            mock.patch.object(
                registry_release,
                "load_candidate_verification_plan",
                return_value=plan,
            ),
            mock.patch.object(registry_release, "verify_origin_repository"),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value="e" * 40,
            ),
            mock.patch.object(
                registry_release,
                "release_for_tag",
                return_value={"draft": False},
            ),
            mock.patch.object(
                registry_release,
                "remote_candidate_tag",
                return_value={"remote": "tag"},
            ),
            mock.patch.object(registry_release, "ensure_candidate_tag"),
            mock.patch.object(registry_release, "validate_candidate_source_commit"),
            mock.patch.object(
                registry_release.verify_public_release,
                "verify",
                return_value={"tag": "v0.31.1", "status": "verified"},
            ),
            mock.patch.object(
                registry_release,
                "publication_runs_for_tag",
                return_value=[failed_publication],
            ),
            mock.patch.object(
                registry_release,
                "docs_runs_for_tag",
                return_value=[],
            ),
            mock.patch.object(
                registry_release,
                "dispatch_docs_publication_run",
                return_value=(docs_run, "f" * 32),
            ) as dispatch_docs,
            mock.patch.object(
                registry_release,
                "watch_docs_publication_run",
                return_value=99,
            ) as watch_docs,
            mock.patch.object(
                registry_release,
                "verify_candidate_verification_plan",
            ) as verify_candidate,
            mock.patch.object(
                registry_release,
                "dispatch_publication_run",
            ) as dispatch_publication,
            redirect_stdout(io.StringIO()) as output,
        ):
            result = registry_release.publish_candidate_plan(
                ROOT,
                plan_path=ROOT / "candidate-plan.json",
                repository="registrystack/registry-stack",
                wait=True,
                verbose_wait=False,
            )

        self.assertEqual(0, result)
        dispatch_docs.assert_called_once_with(
            "registrystack/registry-stack",
            tag="v0.31.1",
            docs_sha256="d" * 64,
        )
        watch_docs.assert_called_once_with(
            ROOT.resolve(),
            "registrystack/registry-stack",
            run=docs_run,
            verbose=False,
        )
        verify_candidate.assert_not_called()
        dispatch_publication.assert_not_called()
        self.assertIn('"docs_recovery": "dispatched"', output.getvalue())
        self.assertIn('"docs_run_id": 99', output.getvalue())

    def test_publish_reports_failed_publication_run_instead_of_false_completion(
        self,
    ) -> None:
        registry_release = load_registry_release()
        plan = candidate_verification_plan(registry_release)
        request_id = "e" * 32
        failed_publication = {
            "id": 88,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/88",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": "e" * 40,
            "status": "completed",
            "conclusion": "failure",
            "display_title": registry_release.publication_run_title(
                "v0.31.1",
                request_id,
            ),
        }
        healthy_docs = {
            "id": 98,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/98",
            "status": "completed",
            "conclusion": "success",
            "display_title": registry_release.docs_run_title(
                "v0.31.1",
                request_id,
            ),
        }
        with (
            mock.patch.object(
                registry_release,
                "verify_release_tool_prerequisites",
            ),
            mock.patch.object(
                registry_release,
                "load_candidate_verification_plan",
                return_value=plan,
            ),
            mock.patch.object(registry_release, "verify_origin_repository"),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value="e" * 40,
            ),
            mock.patch.object(
                registry_release,
                "release_for_tag",
                return_value={"draft": False},
            ),
            mock.patch.object(
                registry_release,
                "remote_candidate_tag",
                return_value={"remote": "tag"},
            ),
            mock.patch.object(registry_release, "ensure_candidate_tag"),
            mock.patch.object(registry_release, "validate_candidate_source_commit"),
            mock.patch.object(
                registry_release.verify_public_release,
                "verify",
                return_value={"tag": "v0.31.1", "status": "verified"},
            ),
            mock.patch.object(
                registry_release,
                "publication_runs_for_tag",
                return_value=[failed_publication],
            ),
            mock.patch.object(
                registry_release,
                "docs_runs_for_tag",
                return_value=[healthy_docs],
            ),
            mock.patch.object(
                registry_release,
                "dispatch_docs_publication_run",
            ) as dispatch_docs,
            mock.patch.object(
                registry_release,
                "dispatch_publication_run",
            ) as dispatch_publication,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
        ):
            result = registry_release.publish_candidate_plan(
                ROOT,
                plan_path=ROOT / "candidate-plan.json",
                repository="registrystack/registry-stack",
                wait=True,
                verbose_wait=False,
            )

        self.assertEqual(1, result)
        dispatch_docs.assert_not_called()
        dispatch_publication.assert_not_called()
        self.assertNotIn('"status": "complete"', output.getvalue())
        self.assertIn("gh run rerun 88 --failed", errors.getvalue())

    def test_identifier_publisher_pin_accepts_the_exact_release_source(self) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            repo, source_sha, catalog_sha256 = identifier_catalog_source(Path(tmp))
            with mock.patch.object(
                registry_release,
                "run_checked",
                return_value=identifier_publisher_pin(source_sha, catalog_sha256),
            ) as run_checked:
                registry_release.verify_identifier_publisher_pin(
                    repo,
                    version="0.31.1",
                    source_sha=source_sha,
                )

        run_checked.assert_called_once_with(IDENTIFIER_PUBLISHER_PIN_READ)

    def test_identifier_publisher_pin_refuses_another_source(self) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            repo, source_sha, catalog_sha256 = identifier_catalog_source(Path(tmp))
            cases = {
                "another commit": ("f" * 40, catalog_sha256),
                "another catalog digest": (source_sha, "0" * 64),
            }
            for label, (pinned_commit, pinned_digest) in cases.items():
                with self.subTest(label):
                    with (
                        mock.patch.object(
                            registry_release,
                            "run_checked",
                            return_value=identifier_publisher_pin(
                                pinned_commit,
                                pinned_digest,
                            ),
                        ),
                        self.assertRaises(registry_release.ReleasePlanError) as raised,
                    ):
                        registry_release.verify_identifier_publisher_pin(
                            repo,
                            version="0.31.1",
                            source_sha=source_sha,
                        )

                    message = str(raised.exception)
                    self.assertIn("does not pin the v0.31.1 release source", message)
                    self.assertIn(f"expected commit {source_sha}", message)
                    self.assertIn(f"catalog_sha256 {catalog_sha256}", message)
                    self.assertIn(f"found commit {pinned_commit!r}", message)
                    self.assertIn(f"catalog_sha256 {pinned_digest!r}", message)
                    self.assertIn("synchronization pull request", message)
                    self.assertIn("sync-registry-stack.yml", message)
                    self.assertIn("then run publish", message)
                    self.assertIn('release/OPERATIONS.md, "Tag and publish"', message)

    def test_identifier_publisher_pin_refuses_an_absent_pin(self) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            repo, source_sha, _ = identifier_catalog_source(Path(tmp))
            with (
                mock.patch.object(
                    registry_release,
                    "run_checked",
                    return_value=json.dumps({"version": 1}),
                ),
                self.assertRaises(registry_release.ReleasePlanError) as raised,
            ):
                registry_release.verify_identifier_publisher_pin(
                    repo,
                    version="0.31.1",
                    source_sha=source_sha,
                )

        message = str(raised.exception)
        self.assertIn("does not pin the v0.31.1 release source", message)
        self.assertIn("found commit None and catalog_sha256 None", message)

    def test_identifier_publisher_pin_refuses_when_it_cannot_be_read(self) -> None:
        registry_release = load_registry_release()
        unreadable = {
            "read failure": {
                "side_effect": registry_release.ReleasePlanError(
                    "gh api failed: HTTP 404"
                )
            },
            "invalid JSON": {"return_value": "not json"},
            "not an object": {"return_value": "[]"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            repo, source_sha, _ = identifier_catalog_source(Path(tmp))
            for label, behavior in unreadable.items():
                with self.subTest(label):
                    with (
                        mock.patch.object(registry_release, "run_checked", **behavior),
                        self.assertRaises(registry_release.ReleasePlanError) as raised,
                    ):
                        registry_release.verify_identifier_publisher_pin(
                            repo,
                            version="0.31.1",
                            source_sha=source_sha,
                        )

                    message = str(raised.exception)
                    self.assertIn(
                        "cannot read registrystack/registrystack-id main "
                        "src/upstream/source.json",
                        message,
                    )
                    self.assertIn("v0.31.1", message)

    def test_identifier_publisher_pin_refuses_a_source_without_a_catalog(
        self,
    ) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp))
            source_sha = commit_file(repo, "README.md", "no catalog\n")
            with (
                mock.patch.object(registry_release, "run_checked") as run_checked,
                self.assertRaises(registry_release.ReleasePlanError) as raised,
            ):
                registry_release.verify_identifier_publisher_pin(
                    repo,
                    version="0.31.1",
                    source_sha=source_sha,
                )

        run_checked.assert_not_called()
        self.assertIn(
            "cannot read products/identifiers/generated/catalog.v1.json at "
            f"release source {source_sha}",
            str(raised.exception),
        )

    def test_identifier_publisher_pin_predates_the_identifier_catalog(self) -> None:
        registry_release = load_registry_release()
        with mock.patch.object(registry_release, "run_checked") as run_checked:
            registry_release.verify_identifier_publisher_pin(
                ROOT,
                version="0.19.0",
                source_sha="a" * 40,
            )

        run_checked.assert_not_called()

    def publish_initial_release_with_identifier_pin(
        self,
        registry_release,
        *,
        repo: Path,
        source_sha: str,
        pin: str,
    ) -> tuple[int, list[list[str]], list[str], str]:
        """Run the first publication of a release against a fake publisher pin.

        Returns the exit status, every command the release tool ran, the order
        in which the pin was read and the tag was created, and standard error.
        """
        plan = candidate_verification_plan(registry_release)
        plan["release"]["source_sha"] = source_sha
        binding = registry_release.release_candidate.render_tag_binding(
            77,
            2,
            "b" * 64,
        )
        publication_run = {
            "id": 88,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/88",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": source_sha,
            "status": "queued",
            "conclusion": None,
            "display_title": registry_release.publication_run_title(
                "v0.31.1",
                "e" * 32,
            ),
        }
        commands: list[list[str]] = []
        events: list[str] = []

        def run_checked(command: list[str], *, cwd: Path | None = None) -> str:
            commands.append(command)
            events.append("pin-read")
            return pin

        def ensure_candidate_tag(*args: object, **kwargs: object) -> str:
            events.append("tag")
            return "pushed"

        with (
            mock.patch.object(
                registry_release,
                "verify_release_tool_prerequisites",
            ),
            mock.patch.object(
                registry_release,
                "load_candidate_verification_plan",
                return_value=plan,
            ),
            mock.patch.object(registry_release, "verify_origin_repository"),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value=source_sha,
            ),
            mock.patch.object(registry_release, "release_for_tag", return_value=None),
            mock.patch.object(registry_release, "remote_candidate_tag", return_value=None),
            mock.patch.object(
                registry_release,
                "verify_candidate_verification_plan",
                return_value=({"images": []}, binding),
            ),
            mock.patch.object(registry_release, "verify_absent_image_destinations"),
            mock.patch.object(registry_release, "run_checked", side_effect=run_checked),
            mock.patch.object(
                registry_release,
                "ensure_candidate_tag",
                side_effect=ensure_candidate_tag,
            ),
            mock.patch.object(
                registry_release,
                "publication_runs_for_tag",
                return_value=[],
            ),
            mock.patch.object(
                registry_release,
                "dispatch_publication_run",
                return_value=(publication_run, "e" * 32),
            ) as dispatch,
            mock.patch.object(registry_release, "validate_main_workflow_run"),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()) as errors,
        ):
            result = registry_release.publish_candidate_plan(
                repo,
                plan_path=repo / "candidate-plan.json",
                repository="registrystack/registry-stack",
                wait=False,
                verbose_wait=False,
            )

        if "tag" not in events:
            dispatch.assert_not_called()
        return result, commands, events, errors.getvalue()

    def test_publish_refuses_to_tag_until_the_identifier_publisher_pins_the_source(
        self,
    ) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            repo, source_sha, catalog_sha256 = identifier_catalog_source(Path(tmp))
            pins = {
                "another source": identifier_publisher_pin("f" * 40, catalog_sha256),
                "absent": json.dumps({"version": 1}),
                "unreadable": "not json",
            }
            for label, pin in pins.items():
                with self.subTest(label):
                    result, commands, events, errors = (
                        self.publish_initial_release_with_identifier_pin(
                            registry_release,
                            repo=repo,
                            source_sha=source_sha,
                            pin=pin,
                        )
                    )

                    self.assertEqual(1, result)
                    self.assertEqual([IDENTIFIER_PUBLISHER_PIN_READ], commands)
                    self.assertEqual(["pin-read"], events)
                    self.assertIn("error: ", errors)
                    self.assertIn("registrystack/registrystack-id main", errors)
                    self.assertIn("v0.31.1", errors)
            self.assertEqual("", git(repo, "tag", "--list"))

    def test_publish_tags_after_the_identifier_publisher_pins_the_source(self) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            repo, source_sha, catalog_sha256 = identifier_catalog_source(Path(tmp))
            result, commands, events, errors = (
                self.publish_initial_release_with_identifier_pin(
                    registry_release,
                    repo=repo,
                    source_sha=source_sha,
                    pin=identifier_publisher_pin(source_sha, catalog_sha256),
                )
            )

        self.assertEqual(0, result, errors)
        self.assertEqual([IDENTIFIER_PUBLISHER_PIN_READ], commands)
        self.assertEqual(["pin-read", "tag"], events)

    def test_verify_candidate_warns_when_the_identifier_publisher_pin_is_not_ready(
        self,
    ) -> None:
        registry_release = load_registry_release()
        source_sha = "a" * 40
        binding = registry_release.release_candidate.render_tag_binding(
            77,
            2,
            "b" * 64,
        )
        manifest = {
            "release": {"source_sha": source_sha, "tag": "v0.31.1"},
            "workflow": {"revision": "c" * 40, "run_id": 77, "run_attempt": 2},
            "images": [],
        }
        outcomes = {
            "not ready": registry_release.ReleasePlanError("the pin is elsewhere"),
            "ready": None,
        }
        for label, outcome in outcomes.items():
            with self.subTest(label):
                with (
                    tempfile.TemporaryDirectory() as tmp,
                    mock.patch.object(
                        registry_release,
                        "verify_release_tool_prerequisites",
                    ),
                    mock.patch.object(
                        registry_release,
                        "prepare_release_context",
                        return_value={
                            "repo": ROOT,
                            "selected": {"data": {"stack": {}}},
                        },
                    ),
                    mock.patch.object(
                        registry_release,
                        "refresh_protected_main",
                        return_value=source_sha,
                    ),
                    mock.patch.object(
                        registry_release,
                        "verify_candidate_run",
                        return_value=(manifest, binding),
                    ),
                    mock.patch.object(
                        registry_release,
                        "resolve_commit",
                        side_effect=lambda repo, revision, label: revision,
                    ),
                    mock.patch.object(registry_release, "validate_candidate_ancestry"),
                    mock.patch.object(registry_release, "validate_candidate_source_commit"),
                    mock.patch.object(registry_release, "verify_absent_tag_and_release"),
                    mock.patch.object(registry_release, "verify_absent_image_destinations"),
                    mock.patch.object(
                        registry_release,
                        "candidate_docs_sha256",
                        return_value="d" * 64,
                    ),
                    mock.patch.object(
                        registry_release,
                        "verify_identifier_publisher_pin",
                        side_effect=outcome,
                    ) as publisher_pin,
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()) as errors,
                ):
                    plan_output = Path(tmp) / "candidate-plan.json"
                    result = registry_release.verify_candidate_for_tag(
                        ROOT,
                        version="0.31.1",
                        release_id="beta-44",
                        candidate_run=77,
                        default_branch="main",
                        repository="registrystack/registry-stack",
                        plan_output=plan_output,
                    )
                    plan = json.loads(plan_output.read_text(encoding="utf-8"))

                self.assertEqual(0, result, errors.getvalue())
                self.assertEqual("ready", plan["status"])
                publisher_pin.assert_called_once_with(
                    ROOT,
                    version="0.31.1",
                    source_sha=source_sha,
                )
                self.assertIn("Candidate verification passed", errors.getvalue())
                warning = (
                    "warning: publish will refuse to tag v0.31.1: the pin is elsewhere"
                )
                if outcome is None:
                    self.assertNotIn("warning:", errors.getvalue())
                else:
                    self.assertIn(warning, errors.getvalue())

    def test_recovery_draft_must_keep_the_candidate_binding(self) -> None:
        registry_release = load_registry_release()
        manifest_sha = "b" * 64
        marker = f"registry-stack-release-candidate-v2 manifest_sha256:{manifest_sha}"
        release = {
            "tag_name": "v1.2.3",
            "name": "RegistryStack v1.2.3",
            "prerelease": False,
            "draft": True,
            "published_at": None,
            "body": marker,
        }
        self.assertEqual(
            "draft",
            registry_release.validate_recovery_release(
                release,
                tag="v1.2.3",
                manifest_sha256=manifest_sha,
            ),
        )

        release["body"] = "different candidate"
        with self.assertRaisesRegex(
            registry_release.ReleasePlanError,
            "not bound to this candidate",
        ):
            registry_release.validate_recovery_release(
                release,
                tag="v1.2.3",
                manifest_sha256=manifest_sha,
            )

    def test_recovery_requires_the_local_tag_to_match_origin(self) -> None:
        registry_release = load_registry_release()
        reference = "refs/tags/v1.2.3"
        local_object = "a" * 40
        remote_object = "b" * 40
        source = "c" * 40

        def checked(command, **_kwargs):
            if command == ["git", "cat-file", "-t", reference]:
                return "tag\n"
            if command == ["git", "rev-parse", reference]:
                return f"{local_object}\n"
            if command[:3] == ["git", "ls-remote", "--tags"]:
                return (
                    f"{remote_object}\t{reference}\n"
                    f"{source}\t{reference}^{{}}\n"
                )
            raise AssertionError(command)

        with self.assertRaisesRegex(
            registry_release.ReleasePlanError,
            "does not exactly match origin",
        ):
            with (
                mock.patch.object(registry_release, "run_checked", side_effect=checked),
                mock.patch.object(
                    registry_release,
                    "resolve_commit",
                    return_value=source,
                ),
            ):
                registry_release.tagged_candidate_binding(ROOT, "v1.2.3")

    def test_recovery_verification_emits_exact_retry_command(self) -> None:
        registry_release = load_registry_release()
        manifest_sha = "b" * 64
        source_sha = "a" * 40
        workflow_revision = "c" * 40
        protected_main = "d" * 40
        binding = registry_release.release_candidate.render_tag_binding(
            77,
            1,
            manifest_sha,
        )
        with (
            mock.patch.object(registry_release, "verify_origin_repository"),
            mock.patch.object(
                registry_release,
                "tagged_candidate_binding",
                return_value=(
                    source_sha,
                    registry_release.release_candidate.parse_tag_binding(binding),
                ),
            ),
            mock.patch.object(registry_release, "release_for_tag", return_value=None),
            mock.patch.object(
                registry_release,
                "verify_candidate_run",
                return_value=(
                    {
                        "release": {"version": "0.22.0"},
                        "workflow": {"revision": workflow_revision},
                    },
                    binding,
                ),
            ),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value=protected_main,
            ),
            mock.patch.object(
                registry_release,
                "resolve_commit",
                return_value=workflow_revision,
            ),
            mock.patch.object(
                registry_release,
                "validate_candidate_ancestry",
            ) as validate_ancestry,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
        ):
            result = registry_release.verify_release_recovery(
                ROOT,
                tag="v0.22.0",
                repository="registrystack/registry-stack",
            )

        self.assertEqual(0, result)
        expected = (
            "gh workflow run release.yml --repo registrystack/registry-stack "
            "--ref main -f tag=v0.22.0"
        )
        self.assertIn(expected, output.getvalue())
        self.assertIn(expected, errors.getvalue())
        validate_ancestry.assert_called_once_with(
            ROOT,
            source_sha=source_sha,
            workflow_revision=workflow_revision,
            protected_main_sha=protected_main,
        )

    def test_recovery_verification_rejects_unreachable_candidate_source(self) -> None:
        registry_release = load_registry_release()
        source_sha = "a" * 40
        workflow_revision = "c" * 40
        protected_main = "d" * 40
        manifest_sha = "b" * 64
        binding = registry_release.release_candidate.render_tag_binding(
            77,
            1,
            manifest_sha,
        )
        with (
            mock.patch.object(registry_release, "verify_origin_repository"),
            mock.patch.object(registry_release, "release_for_tag", return_value=None),
            mock.patch.object(
                registry_release,
                "tagged_candidate_binding",
                return_value=(
                    source_sha,
                    registry_release.release_candidate.parse_tag_binding(binding),
                ),
            ),
            mock.patch.object(
                registry_release,
                "verify_candidate_run",
                return_value=(
                    {
                        "release": {"version": "0.22.0"},
                        "workflow": {"revision": workflow_revision},
                    },
                    binding,
                ),
            ),
            mock.patch.object(
                registry_release,
                "refresh_protected_main",
                return_value=protected_main,
            ),
            mock.patch.object(
                registry_release,
                "resolve_commit",
                return_value=workflow_revision,
            ),
            mock.patch.object(
                registry_release,
                "validate_candidate_ancestry",
                side_effect=registry_release.ReleasePlanError(
                    f"candidate source {source_sha} is not reachable from protected main"
                ),
            ),
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
        ):
            result = registry_release.verify_release_recovery(
                ROOT,
                tag="v0.22.0",
                repository="registrystack/registry-stack",
            )

        self.assertEqual(1, result)
        self.assertNotIn("workflow run", output.getvalue())
        self.assertIn("not reachable from protected main", errors.getvalue())

    def test_recovery_verification_rejects_tags_publication_cannot_dispatch(
        self,
    ) -> None:
        registry_release = load_registry_release()
        for tag, expected_error in (
            ("v1.2.3", "Beta publication accepts only v0.x.y release tags"),
            ("v0.18.0", "pre-v0.19 releases are immutable historical evidence"),
        ):
            with self.subTest(tag=tag):
                with (
                    mock.patch.object(registry_release, "verify_origin_repository"),
                    mock.patch.object(
                        registry_release,
                        "release_for_tag",
                        return_value=None,
                    ),
                    mock.patch.object(
                        registry_release,
                        "tagged_candidate_binding",
                    ) as candidate,
                    redirect_stdout(io.StringIO()),
                    redirect_stderr(io.StringIO()) as errors,
                ):
                    result = registry_release.verify_release_recovery(
                        ROOT,
                        tag=tag,
                        repository="registrystack/registry-stack",
                    )

                self.assertEqual(1, result)
                candidate.assert_not_called()
                self.assertIn(expected_error, errors.getvalue())

    def test_published_recovery_routes_to_public_verification_without_retry(self) -> None:
        registry_release = load_registry_release()
        public = {"tag": "v1.2.3", "status": "verified"}
        with (
            mock.patch.object(registry_release, "verify_origin_repository"),
            mock.patch.object(
                registry_release,
                "release_for_tag",
                return_value={"draft": False},
            ),
            mock.patch.object(
                registry_release.verify_public_release,
                "verify",
                return_value=public,
            ) as verify_public,
            mock.patch.object(registry_release, "verify_candidate_run") as candidate,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as errors,
        ):
            result = registry_release.verify_release_recovery(
                ROOT,
                tag="v1.2.3",
                repository="registrystack/registry-stack",
            )

        self.assertEqual(0, result)
        verify_public.assert_called_once()
        candidate.assert_not_called()
        self.assertIn('"status": "complete"', output.getvalue())
        self.assertNotIn("workflow run", output.getvalue())
        self.assertIn("do not retry", errors.getvalue())

    def test_candidate_ancestry_accepts_main_advancement_and_rejects_unreachable_source(
        self,
    ) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True)
            subprocess.run(
                ["git", "config", "user.email", "test@example.invalid"],
                cwd=repo,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Test"],
                cwd=repo,
                check=True,
            )
            (repo / "source").write_text("source\n", encoding="utf-8")
            subprocess.run(["git", "add", "source"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "source"], cwd=repo, check=True)
            source = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True
            ).strip()
            (repo / "advance").write_text("advance\n", encoding="utf-8")
            subprocess.run(["git", "add", "advance"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "advance"], cwd=repo, check=True)
            advanced_main = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True
            ).strip()

            registry_release.validate_candidate_ancestry(
                repo,
                source_sha=source,
                workflow_revision=source,
                protected_main_sha=advanced_main,
            )

            tree = subprocess.check_output(
                ["git", "rev-parse", f"{source}^{{tree}}"], cwd=repo, text=True
            ).strip()
            unrelated = subprocess.check_output(
                ["git", "commit-tree", tree, "-m", "unrelated"],
                cwd=repo,
                text=True,
            ).strip()
            with self.assertRaisesRegex(
                registry_release.ReleasePlanError,
                "not reachable from protected main",
            ):
                registry_release.validate_candidate_ancestry(
                    repo,
                    source_sha=unrelated,
                    workflow_revision=source,
                    protected_main_sha=advanced_main,
                )

    def test_candidate_artifact_download_removes_transport_archive(self) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            destination = root / "candidate" / "payload"
            archive = destination.parent / "artifact-42.zip"

            def download(_endpoint: str, path: Path) -> None:
                self.assertTrue(path.parent.is_dir())
                path.write_bytes(b"archive")

            def extract(
                path: Path,
                output: Path,
                *,
                expected_sha256: str,
            ) -> None:
                self.assertEqual(archive, path)
                self.assertEqual("a" * 64, expected_sha256)
                output.mkdir()
                (output / "payload.txt").write_text("verified\n", encoding="utf-8")

            with (
                mock.patch.object(
                    registry_release,
                    "download_gh_api_bytes",
                    side_effect=download,
                ),
                mock.patch.object(
                    registry_release.release_candidate,
                    "extract_artifact_archive",
                    side_effect=extract,
                ),
            ):
                registry_release.download_candidate_artifact(
                    "registrystack/registry-stack",
                    42,
                    destination,
                    expected_archive_sha256="a" * 64,
                )

            self.assertFalse(archive.exists())
            self.assertEqual(
                "verified\n",
                (destination / "payload.txt").read_text(encoding="utf-8"),
            )

    def test_candidate_artifact_download_removes_archive_after_rejection(self) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "candidate" / "payload"
            archive = destination.parent / "artifact-42.zip"

            def download(_endpoint: str, path: Path) -> None:
                path.write_bytes(b"archive")

            with (
                mock.patch.object(
                    registry_release,
                    "download_gh_api_bytes",
                    side_effect=download,
                ),
                mock.patch.object(
                    registry_release.release_candidate,
                    "extract_artifact_archive",
                    side_effect=registry_release.release_candidate.CandidateError(
                        "digest mismatch"
                    ),
                ),
                self.assertRaisesRegex(
                    registry_release.ReleasePlanError,
                    "cannot verify candidate artifact 42: digest mismatch",
                ),
            ):
                registry_release.download_candidate_artifact(
                    "registrystack/registry-stack",
                    42,
                    destination,
                    expected_archive_sha256="a" * 64,
                )

            self.assertFalse(archive.exists())




    def test_required_ci_contexts_wrap_path_gated_jobs(self) -> None:
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        )
        jobs = workflow["jobs"]
        required_contexts = {
            "release-tool": (
                "release-tool-required",
                "Release tooling",
                "release_tool",
                "${{ !cancelled() && needs.changes.result == 'success' && "
                "needs.changes.outputs.release_tool == 'true' }}",
            ),
            "release-source-proof": (
                "release-source-proof-required",
                "Release source proof",
                "release_source_proof",
                "${{ !cancelled() && needs.changes.result == 'success' && "
                "needs.changes.outputs.release_source_proof == 'true' }}",
            ),
            "docs": (
                "docs-required",
                "Docs",
                "docs",
                "needs.changes.outputs.docs == 'true'",
            ),
        }

        for check_job_id, (
            required_job_id,
            context_name,
            path_output,
            expected_condition,
        ) in required_contexts.items():
            with self.subTest(context=context_name):
                check_job = jobs[check_job_id]
                self.assertEqual(f"{context_name} checks", check_job["name"])
                self.assertEqual(expected_condition, check_job["if"])

                required_job = jobs[required_job_id]
                self.assertEqual(context_name, required_job["name"])
                expected_needs = {"changes", check_job_id}
                if check_job_id == "release-tool":
                    expected_needs.add("release-tool-native")
                if check_job_id == "docs":
                    expected_needs.add("docs-archives")
                self.assertEqual(expected_needs, set(required_job["needs"]))
                self.assertEqual("${{ always() }}", required_job["if"])
                self.assertEqual(1, len(required_job["steps"]))
                step = required_job["steps"][0]
                self.assertEqual(
                    "${{ needs.changes.result }}",
                    step["env"]["CHANGES_RESULT"],
                )
                self.assertEqual(
                    f"${{{{ needs.changes.outputs.{path_output} }}}}",
                    step["env"]["REQUIRED"],
                )
                self.assertEqual(
                    f"${{{{ needs.{check_job_id}.result }}}}",
                    step["env"]["RESULT"],
                )
                self.assertIn(
                    "success:true:success|success:false:skipped",
                    step["run"].replace(" ", ""),
                )

    def test_release_tooling_requires_both_suites_when_selected(self) -> None:
        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
        for module in ("zig_glibc_compiler", "release_native_platform"):
            command = f"python3 -m unittest release/scripts/test_{module}.py"
            self.assertEqual(
                ["release-tool-native"],
                [
                    name
                    for name, job in jobs.items()
                    for step in job.get("steps", [])
                    if step.get("run") == command and "if" not in step
                ],
            )
        gate = jobs["release-tool-required"]["steps"][0]
        self.assertEqual(
            "${{ needs.release-tool-native.result }}", gate["env"]["NATIVE_RESULT"]
        )
        for required, expected in (("true", "success"), ("false", "skipped")):
            for first in ("success", "failure", "cancelled", "skipped"):
                for second in ("success", "failure", "cancelled", "skipped"):
                    with self.subTest(required=required, first=first, second=second):
                        result = subprocess.run(
                            ["bash", "-c", gate["run"]],
                            check=False,
                            capture_output=True,
                            text=True,
                            env=dict(
                                os.environ,
                                CHANGES_RESULT="success",
                                REQUIRED=required,
                                RESULT=first,
                                NATIVE_RESULT=second,
                            ),
                        )
                        self.assertEqual(
                            result.returncode == 0, first == second == expected, result.stderr
                        )

    def test_retirement_recognizes_the_last_manifest_and_refuses_stale_artifacts(self) -> None:
        module = load_registry_release()
        manifest = ROOT / "release/manifests/registry-stack-beta-76.yaml"
        previous = yaml.safe_load(manifest.read_text())["artifacts"]
        self.assertEqual([], module.artifact_inventory_errors("0.62.0", previous))
        retired = {"coordinator", "coordinatorctl", "coordinator-installer"}
        self.assertLessEqual(retired, set(previous))
        renamed = {
            "scheduling": "booking", "schedulingctl": "bookingctl", "scheduling-installer": "booking-installer",
            "messaging": "notifications", "messagingctl": "notificationsctl",
            "messaging-installer": "notifications-installer",
            "registry-render": "registry-document-generation",
            "registry-render-installer": "registry-document-generation-installer",
            "breg-mcp": "registry-mcp", "breg-mcp-installer": "registry-mcp-installer",
            "breg-review": "confirmation", "breg-review-installer": "confirmation-installer",
        }
        current = {renamed.get(name, name): "0.63.0" for name in previous if name not in retired}
        current.update(dict.fromkeys(("flow", "flow-host", "flow-runtime"), "0.63.0"))
        self.assertEqual([], module.artifact_inventory_errors("0.63.0", current))
        for name in retired | set(renamed):
            with self.subTest(name=name):
                errors = module.artifact_inventory_errors("0.63.0", {**current, name: "0.63.0"})
                self.assertIn(f"unexpected {name}", " ".join(errors))

    def test_v0_44_binaries_and_installers_are_required_in_manifest(self) -> None:
        module = load_registry_release()
        with tempfile.TemporaryDirectory() as temporary:
            manifest_path = write_manifest(
                Path(temporary), version="0.44.0", source_ref="HEAD"
            )
            artifacts = yaml.safe_load(manifest_path.read_text())["artifacts"]
        additions = {
            "coordinator",
            "coordinatorctl",
            "rstack",
            "rstack-installer",
            *(f"{name}-installer" for name in
              module.release_roster.additional_installers((0, 44, 0))),
        }
        self.assertLessEqual(additions, set(artifacts))
        self.assertFalse(module.release_roster.coordinator_in_release((0, 44, 0)))
        self.assertEqual([], module.artifact_inventory_errors("0.44.0", artifacts))
        for name in additions:
            with self.subTest(missing=name):
                incomplete = {
                    key: value for key, value in artifacts.items() if key != name
                }
                self.assertNotEqual(
                    [], module.artifact_inventory_errors("0.44.0", incomplete)
                )

        with tempfile.TemporaryDirectory() as temporary:
            historical_path = write_manifest(
                Path(temporary), version="0.43.0", source_ref="HEAD"
            )
            historical = yaml.safe_load(historical_path.read_text())["artifacts"]
        self.assertNotIn("rstack", historical)
        self.assertNotIn("rstack-installer", historical)
        self.assertEqual([], module.artifact_inventory_errors("0.43.0", historical))

    @mock.patch.object(load_release_roster(), "COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_required_rust_context_aggregates_path_gated_shards(self) -> None:
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        )
        jobs = workflow["jobs"]
        rust_result = jobs["rust-result"]

        self.assertEqual("Rust workspace", rust_result["name"])
        self.assertEqual("always()", rust_result["if"])
        self.assertEqual(
            {
                "changes",
                "rust-policy",
                "rust-quality",
                "rust-tests",
                "discovery-contracts",
                "evidence-contracts",
                "evidence-doctor",
                "evidence-postgres",
                "identifiers",
                "breg-contracts",
                "breg-postgres-18",
                "casework-postgres",
                "booking-contracts",
                "booking-postgres",
                "notifications-contracts",
                "notifications-postgres",
                "notifications-smtp",
                "documents-contracts",
                "documents-postgres",
                "adapter-contracts",
                "adapter-job-postgres",
                "adapter-live-postgres",
                "adapter-native-boundaries",
                "adapter-native-payment",
                "adapter-openbao",
                "session-gateway",
                "config-conformance",
                "config-schemas",
            },
            set(rust_result["needs"]),
        )
        self.assertEqual(
            "${{ toJSON(needs) }}",
            rust_result["env"]["RUST_JOB_RESULTS"],
        )
        self.assertEqual(1, len(rust_result["steps"]))
        self.assertIn(
            'details["result"] not in {"success", "skipped"}',
            rust_result["steps"][0]["run"],
        )




    def test_debian13_contract_binds_builder_to_candidate_workflow(self) -> None:
        module = load_debian13_image_check()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in module.MAINTAINED_TEXT_PATHS:
                destination = root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(
                    (ROOT / relative).read_text(encoding="utf-8"),
                    encoding="utf-8",
                )

            candidate_path = root / ".github/workflows/release-candidate.yml"
            candidate = candidate_path.read_text(encoding="utf-8").replace(
                f"  RELEASE_BUILDER_IMAGE: {module.RUST_BUILDER}\n",
                "",
                1,
            )
            candidate_path.write_text(candidate, encoding="utf-8")

            release_path = root / ".github/workflows/release.yml"
            release = release_path.read_text(encoding="utf-8").replace(
                "env:\n",
                f"env:\n  RELEASE_BUILDER_IMAGE: {module.RUST_BUILDER}\n",
                1,
            )
            release_path.write_text(release, encoding="utf-8")

            failures = module.check_repository(root)
            self.assertTrue(
                any(
                    ".github/workflows/release-candidate.yml: missing pinned "
                    "Debian 13 release builder" in failure
                    for failure in failures
                )
            )
            self.assertTrue(
                any(
                    "promotion workflow must not rebuild candidate artifacts"
                    in failure
                    for failure in failures
                )
            )

    def test_contributing_documents_major_functionality_test_policy(self) -> None:
        text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")

        self.assertIn("major new functionality MUST add", text)
        self.assertIn("automated test suite", text)
        self.assertIn("change proposal or pull request", text)

    def test_contributing_documents_proportional_repeatability_policy(self) -> None:
        text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")

        self.assertIn("Repeatable Builds And Generated Outputs", text)
        self.assertIn("built once from an exact protected-main commit", text)
        self.assertIn(".github/workflows/release-candidate.yml", text)
        self.assertIn("not a\nduplicate build in every ordinary Beta", text)


    def test_release_image_packaging_uses_release_dockerfiles(self) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        recipe = (ROOT / "release/scripts/build-release-image.sh").read_text(
            encoding="utf-8"
        )
        release_dockerfiles = [
            "release/docker/Dockerfile.discovery",
            "release/docker/Dockerfile.evidence",
            "release/docker/Dockerfile.breg",
            "release/docker/Dockerfile.casework",
        ]

        for dockerfile in release_dockerfiles:
            self.assertIn("release/docker/Dockerfile.${name}", recipe)
            text = (ROOT / dockerfile).read_text(encoding="utf-8")
            self.assertIn("dist/image-bin", text)
        self.assertFalse((ROOT / "release/docker/Dockerfile.registry-relay").exists())
        self.assertFalse((ROOT / "release/docker/Dockerfile.relay").exists())
        self.assertIn("release/scripts/build-release-image.sh", workflow)

    def test_candidate_checks_current_image_labels_before_credentials_and_scanning(
        self,
    ) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        checker = "python3 release/scripts/check-release-image-oci-labels.py"
        self.assertEqual(2, workflow.count(checker))
        first_check = workflow.index(checker)
        second_check = workflow.index(checker, first_check + 1)
        for start in (first_check, second_check):
            invocation = workflow[start : start + 500]
            self.assertIn('--source "https://github.com/${GITHUB_REPOSITORY}"', invocation)
            self.assertIn('--revision "${{ needs.validate.outputs.source_sha }}"', invocation)
            self.assertIn('--version "${{ needs.validate.outputs.version }}"', invocation)
        self.assertNotIn("--expected-label", workflow)

        local_check = workflow.index(
            "Verify local image layouts before package credentials are used"
        )
        registry_login = workflow.index("oras login", local_check)
        self.assertLess(first_check, registry_login)

        candidate_check = second_check
        scan = workflow.index('scan_image \\\n              "${candidate_ref}"', candidate_check)
        self.assertLess(candidate_check, scan)

    def test_release_builds_and_packages_evidence_oid4vci_on_every_platform(self) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        platform_job = workflow[
            workflow.index("\n  build-platforms:") : workflow.index("\n  clients:")
        ]
        linux_recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        installer = (ROOT / "crates/registry-evidencectl/install.sh").read_text(
            encoding="utf-8"
        )

        self.assertIn("-p registry-evidence-oid4vci", platform_job)
        self.assertIn(
            "for evidence_binary in evidence evidencectl evidence-oid4vci",
            platform_job,
        )
        self.assertIn("-p registry-evidence-oid4vci", linux_recipe)
        self.assertIn(
            '"evidence-oid4vci-${tag}-linux-amd64"',
            linux_recipe,
        )
        self.assertIn(
            "binaries=(evidence evidencectl evidence-oid4vci)", installer
        )
        self.assertIn(
            'EVIDENCECTL_INSTALL_DIR="${evidence_install_dir}"', workflow
        )
        self.assertIn(
            "for binary in evidence evidencectl evidence-oid4vci",
            workflow,
        )

    def test_release_builds_installs_and_smokes_breg_from_v0_26(self) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        platform_job = workflow[
            workflow.index("\n  build-platforms:") : workflow.index("\n  clients:")
        ]
        assemble = workflow.split("\n  assemble:", 1)[1].split("\n  attest:", 1)[0]
        installer = ROOT / "crates/registry-breg/install.sh"
        installer_text = installer.read_text(encoding="utf-8")

        self.assertIn("release_minor >= 26", platform_job)
        self.assertIn("-p registry-breg --bin breg --features runtime", platform_job)
        self.assertIn("-p registry-bregctl", platform_job)
        self.assertIn(
            "for breg_binary in breg bregctl",
            platform_job,
        )
        self.assertIn(
            'breg_installer="breg-${{ needs.validate.outputs.tag }}-install.sh"',
            assemble,
        )
        self.assertIn("crates/registry-breg/install.sh", assemble)
        self.assertIn("BREG_ASSET_DIR", assemble)
        self.assertIn("BREG_INSTALL_DIR", assemble)
        self.assertIn('init "${breg_project}"', assemble)
        self.assertIn('check "${breg_project}"', assemble)
        self.assertIn(
            "binaries=(breg bregctl)", installer_text
        )
        self.assertIn(
            '"bregctl-${{ needs.validate.outputs.tag }}-linux-amd64" \\\n                > SHA256SUMS',
            assemble,
        )
        self.assertIn("for breg_binary in breg bregctl; do", assemble)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            assets = root / "assets"
            destination = root / "bin"
            assets.mkdir()
            os_name = subprocess.run(
                ["uname", "-s"], check=True, capture_output=True, text=True
            ).stdout.strip()
            architecture = subprocess.run(
                ["uname", "-m"], check=True, capture_output=True, text=True
            ).stdout.strip()
            if os_name == "Darwin" and architecture in {"arm64", "aarch64"}:
                platform_name = "macos-arm64"
            elif os_name == "Linux" and architecture in {"x86_64", "amd64"}:
                platform_name = "linux-amd64"
            elif os_name == "Linux" and architecture in {"arm64", "aarch64"}:
                platform_name = "linux-arm64"
            else:
                raise SkipTest(f"installer has no release asset for {os_name}/{architecture}")
            checksums = []
            for binary in ("breg", "bregctl"):
                name = f"{binary}-v0.26.0-{platform_name}"
                # The installer starts each staged Linux binary, so the fixture
                # is a script that starts.
                body = f"#!/bin/sh\necho '{binary} fixture'\n".encode()
                (assets / name).write_bytes(body)
                checksums.append(f"{hashlib.sha256(body).hexdigest()}  {name}\n")
            (assets / "SHA256SUMS").write_text("".join(checksums), encoding="utf-8")
            environment = os.environ.copy()
            environment.update(
                {
                    "BREG_VERSION": "v0.26.0",
                    "BREG_ASSET_DIR": str(assets),
                    "BREG_INSTALL_DIR": str(destination),
                }
            )
            result = subprocess.run(
                ["bash", str(installer)],
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            for binary in ("breg", "bregctl"):
                installed = destination / binary
                self.assertEqual(
                    f"#!/bin/sh\necho '{binary} fixture'\n", installed.read_text()
                )
                self.assertTrue(installed.stat().st_mode & stat.S_IXUSR)

    def test_release_builds_installs_and_smokes_casework_from_v0_30(self) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        assemble = workflow.split("\n  assemble:", 1)[1].split("\n  attest:", 1)[0]
        installer = ROOT / "crates/registry-casework/install.sh"
        installer_text = installer.read_text(encoding="utf-8")
        self.assertIn("release_minor >= 30", workflow)
        self.assertIn("-p registry-casework --bin casework", workflow)
        self.assertIn("-p registry-caseworkctl --bin caseworkctl", workflow)
        self.assertIn("binaries=(casework caseworkctl)", installer_text)
        self.assertIn("CASEWORK_ASSET_DIR", workflow)
        self.assertIn("CASEWORK_INSTALL_DIR", workflow)
        self.assertIn("--template standalone-decision", workflow)
        self.assertIn(
            '"caseworkctl-${{ needs.validate.outputs.tag }}-linux-amd64" \\\n'
            "                > SHA256SUMS",
            assemble,
        )
        self.assertIn(
            "for casework_binary in casework caseworkctl; do", assemble
        )
        self.assertIn('caseworkctl\" check', workflow)
        self.assertIn('caseworkctl\" test', workflow)
        self.assertIn('caseworkctl\" package', workflow)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            assets = root / "assets"
            destination = root / "bin"
            assets.mkdir()
            os_name = subprocess.run(
                ["uname", "-s"], check=True, capture_output=True, text=True
            ).stdout.strip()
            architecture = subprocess.run(
                ["uname", "-m"], check=True, capture_output=True, text=True
            ).stdout.strip()
            if os_name == "Darwin" and architecture in {"arm64", "aarch64"}:
                platform_name = "macos-arm64"
            elif os_name == "Linux" and architecture in {"x86_64", "amd64"}:
                platform_name = "linux-amd64"
            elif os_name == "Linux" and architecture in {"arm64", "aarch64"}:
                platform_name = "linux-arm64"
            else:
                raise SkipTest(
                    f"installer has no release asset for {os_name}/{architecture}"
                )
            checksums = []
            for binary in ("casework", "caseworkctl"):
                name = f"{binary}-v0.30.0-{platform_name}"
                # The installer starts each staged Linux binary, so the fixture
                # is a script that starts.
                body = f"#!/bin/sh\necho '{binary} fixture'\n".encode()
                (assets / name).write_bytes(body)
                checksums.append(f"{hashlib.sha256(body).hexdigest()}  {name}\n")
            (assets / "SHA256SUMS").write_text("".join(checksums), encoding="utf-8")
            environment = os.environ.copy()
            environment.update(
                {
                    "CASEWORK_VERSION": "v0.30.0",
                    "CASEWORK_ASSET_DIR": str(assets),
                    "CASEWORK_INSTALL_DIR": str(destination),
                }
            )
            result = subprocess.run(
                ["bash", str(installer)],
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            for binary in ("casework", "caseworkctl"):
                installed = destination / binary
                self.assertEqual(
                    f"#!/bin/sh\necho '{binary} fixture'\n", installed.read_text()
                )
                self.assertTrue(installed.stat().st_mode & stat.S_IXUSR)







    def test_product_name_exercise_starts_fresh(self):
        exercise = (ROOT / "release/exercises/product-names.md").read_text()
        self.assertNotIn("--from-tag v0.62.0", exercise)
        self.assertIn("new databases", exercise)
        self.assertIn("audit.schedulingctl.ndjson", exercise)
        self.assertIn("audit.messagingctl.ndjson", exercise)

    def test_v064_opens_with_the_stack_installation_boundary(self):
        manifest = yaml.safe_load((ROOT / "release/manifests/registry-stack-beta-78.yaml").read_text())
        self.assertEqual(manifest["stack"]["version"], "0.64.0")
        warning, = [entry for entry in manifest["warnings"] if entry["code"] == "fresh-installation"]
        self.assertIn("flow", warning["products"])
        self.assertEqual("breaking-change", warning["classification"])
        notes = (ROOT / "release/notes/v0.64.0.md").read_text()
        self.assertIn("new installations only", notes.split("\n\n")[1])
        self.assertIn("v0.63.0", notes.split("\n\n")[1])
        self.assertIn(f'### {warning["notes"]}\n', notes)

    def test_product_name_warnings_have_matching_notes_and_checks(self):
        module = load_registry_release()
        warnings = yaml.safe_load((ROOT / "release/exercises/product-name-warnings.yaml").read_text())
        self.assertEqual([entry["products"] for entry in warnings],
                         [["booking"], ["document-generation"], ["notifications"]])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "release/notes").mkdir(parents=True)
            shutil.copy2(ROOT / "release/notes/v0.63.0.md", root / "release/notes")
            for warning in warnings:
                product = root / "products" / warning["products"][0]
                product.mkdir(parents=True)
                (product / "CHANGELOG.md").write_text(
                    "## Unreleased\n\n- BREAKING: " + warning["detail"] + "\n")
            self.assertEqual([], module.warnings_errors("0.63.0", warnings, root))

    def test_release_builds_installs_and_smokes_booking(self) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        assemble = workflow.split("\n  assemble:", 1)[1].split("\n  attest:", 1)[0]
        macos = workflow.split("\n  build-macos-platforms:", 1)[1].split(
            "\n  clients:", 1
        )[0]
        installer = ROOT / "crates/registry-booking/install.sh"
        installer_text = installer.read_text(encoding="utf-8")

        self.assertIn("scheduling-installer-in-release", assemble)
        self.assertIn(
            'booking_installer="booking-${{ needs.validate.outputs.tag }}-install.sh"',
            assemble,
        )
        self.assertIn("' crates/registry-booking/install.sh \\\n", assemble)
        self.assertIn(
            "candidate/bundle-root/booking-install.sh", assemble
        )
        self.assertIn(
            '"bookingctl-${{ needs.validate.outputs.tag }}-linux-amd64" \\\n'
            "                > SHA256SUMS",
            assemble,
        )
        self.assertIn('BOOKING_ASSET_DIR="${GITHUB_WORKSPACE}/candidate/bundle-root"', assemble)
        self.assertIn('BOOKING_INSTALL_DIR="${booking_install_dir}"', assemble)
        self.assertIn(
            "for booking_binary in booking bookingctl; do", assemble
        )
        self.assertIn("--template standalone-exact-time", assemble)
        self.assertIn('bookingctl" check', assemble)
        self.assertIn('bookingctl" test', assemble)
        self.assertIn('bookingctl" package', assemble)
        # The macOS booking shard is the complete macOS Booking toolset,
        # so its installer joins the relocated-bytes smoke beside core and
        # casework.
        self.assertIn('"${{ matrix.group }}" == booking', macos)
        self.assertIn('BOOKING_ASSET_DIR="${installer_assets}"', macos)
        self.assertIn("bash crates/registry-booking/install.sh", macos)
        self.assertIn("binaries=(booking bookingctl)", installer_text)
        self.assertIn(
            "releases/latest/download/booking-install.sh", installer_text
        )

        os_name = subprocess.run(
            ["uname", "-s"], check=True, capture_output=True, text=True
        ).stdout.strip()
        architecture = subprocess.run(
            ["uname", "-m"], check=True, capture_output=True, text=True
        ).stdout.strip()
        if os_name == "Linux" and architecture in {"x86_64", "amd64"}:
            platform_name = "linux-amd64"
            binaries = ("booking", "bookingctl")
        elif os_name == "Linux" and architecture in {"arm64", "aarch64"}:
            platform_name = "linux-arm64"
            binaries = ("booking", "bookingctl")
        else:
            # The macOS bundle path is covered by test_macos_installers.
            raise SkipTest(
                f"plain-binary installer fixture does not cover {os_name}/{architecture}"
            )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            assets = root / "assets"
            destination = root / "bin"
            assets.mkdir()
            checksums = []
            for binary in binaries:
                name = f"{binary}-v0.63.0-{platform_name}"
                # The installer starts each staged Linux binary, so the fixture
                # is a script that starts.
                body = f"#!/bin/sh\necho '{binary} fixture'\n".encode()
                (assets / name).write_bytes(body)
                checksums.append(f"{hashlib.sha256(body).hexdigest()}  {name}\n")
            (assets / "SHA256SUMS").write_text("".join(checksums), encoding="utf-8")
            stamped = root / "booking-v0.63.0-install.sh"
            stamped.write_text(
                installer_text.replace(
                    'default_version=""', 'default_version="v0.63.0"', 1
                ),
                encoding="utf-8",
            )
            environment = os.environ.copy()
            environment.pop("BOOKING_VERSION", None)
            environment.update(
                {
                    "BOOKING_ASSET_DIR": str(assets),
                    "BOOKING_INSTALL_DIR": str(destination),
                }
            )
            result = subprocess.run(
                ["bash", str(stamped)],
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            for binary in binaries:
                installed = destination / binary
                self.assertEqual(
                    f"#!/bin/sh\necho '{binary} fixture'\n", installed.read_text()
                )
                self.assertTrue(installed.stat().st_mode & stat.S_IXUSR)
            if "booking" not in binaries:
                self.assertFalse((destination / "booking").exists())

    def test_release_image_scans_are_policy_enforced_and_preserved(self) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        assemble = workflow.split("\n  assemble:", 1)[1].split("\n  attest:", 1)[0]
        scan_step = assemble.index("Verify and scan exact candidate images")
        package_step = assemble.index(
            "Assemble public payload and validate version-appropriate install inputs"
        )
        self.assertLess(scan_step, package_step)
        scan_body = assemble[scan_step:package_step]
        self.assertIn("scan_image() {", scan_body)
        self.assertIn('grype "${image_ref}" -o json > "${report}"', scan_body)
        self.assertIn("set +e", scan_body)
        self.assertIn('status=$?', scan_body)
        status_guard = scan_body.index("if (( status != 0 )); then")
        failure = scan_body.index(
            'echo "Grype failed (exit ${status}); refusing candidate scan" >&2',
            status_guard,
        )
        failure_exit = scan_body.index("exit 1", failure)
        report_validation = scan_body.index("if ! jq -e '", failure_exit)
        self.assertLess(status_guard, failure)
        self.assertLess(failure, failure_exit)
        self.assertLess(failure_exit, report_validation)
        self.assertIn('(.matches | type == "array")', scan_body)
        self.assertIn('(.source.type == "image")', scan_body)
        self.assertIn(
            ".descriptor.db.built // .descriptor.db.status.built",
            scan_body,
        )
        self.assertIn(
            'test("checksum=sha256%3A[0-9a-fA-F]{64}")',
            scan_body,
        )
        self.assertIn(
            "Grype did not emit a complete scan report",
            scan_body,
        )
        self.assertNotIn("::warning::Grype exited", scan_body)
        self.assertIn("now_epoch - db_built_epoch > 259200", scan_body)
        self.assertIn("for name in ${RELEASE_IMAGE_NAMES}; do", scan_body)
        self.assertIn(
            "candidate/security/image-sbom/${name}.spdx.json",
            scan_body,
        )
        self.assertIn("candidate/security/syft/${name}.syft.json", scan_body)
        self.assertIn("candidate/security/grype/${name}.grype.json", scan_body)
        self.assertIn("SYFT_FILE_METADATA_SELECTION=all", scan_body)
        self.assertIn("SYFT_FILE_METADATA_DIGESTS=sha256", scan_body)
        self.assertIn('crane export "${candidate_ref}" -', scan_body)
        self.assertIn(
            'candidate/security/oci-config/${name}.json',
            scan_body,
        )
        self.assertIn('crane config "${candidate_ref}"', scan_body)
        self.assertIn(
            '.architecture == "amd64"',
            scan_body,
        )
        self.assertIn('.os == "linux"', scan_body)
        self.assertIn('(.config | type == "object")', scan_body)
        self.assertIn('(.rootfs.type == "layers")', scan_body)
        self.assertIn('((.rootfs.diff_ids | type) == "array")', scan_body)
        self.assertIn('(.rootfs.diff_ids | length > 0)', scan_body)
        self.assertIn(
            '--directory="candidate/security/rootfs/${name}"', scan_body
        )
        self.assertIn("contains a forbidden special file", scan_body)
        self.assertIn(
            "python3 release/scripts/check-advisory-baselines.py",
            scan_body,
        )
        self.assertNotIn("products/relay-v2/", scan_body)
        self.assertIn(
            '--syft-report "candidate/security/syft/${name}.syft.json"',
            scan_body,
        )
        self.assertIn(
            '--rootfs "candidate/security/rootfs/${name}"',
            scan_body,
        )
        self.assertIn(
            '--candidate-image-digest "${digest}"',
            scan_body,
        )
        self.assertIn(
            '--source-revision "${{ needs.validate.outputs.source_sha }}"',
            scan_body,
        )
        self.assertIn(
            '--oci-config "candidate/security/oci-config/${name}.json"',
            scan_body,
        )
        self.assertIn(
            'baseline="release/security/${name}-advisory-baseline.json"',
            scan_body,
        )
        self.assertIn('--subject "${name}-image"', scan_body)
        self.assertIn("for name in ${RELEASE_IMAGE_NAMES}; do", scan_body)
        self.assertIn("printf '%s-image\\n' \"${name}\"", scan_body)
        self.assertIn('--argjson subjects "${advisory_subjects}"', scan_body)
        self.assertIn("docker run --rm", scan_body)
        self.assertIn("--network none", scan_body)
        self.assertIn("--read-only", scan_body)
        self.assertIn("--cap-drop ALL", scan_body)
        self.assertIn("--security-opt no-new-privileges", scan_body)
        self.assertIn("rm -rf candidate/security/rootfs", scan_body)
        self.assertNotIn("postgresql", scan_body.lower())
        self.assertNotIn("registry-relay", scan_body)
        package_body = assemble[package_step:]
        self.assertIn(
            "image-sbom syft grype advisory-verdict.json",
            package_body,
        )
        self.assertNotIn(
            "cp candidate/security/grype/*.grype.json",
            package_body,
        )

    def test_release_image_version_check_expects_render_typst_pin(self) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        assemble = workflow.split("\n  assemble:", 1)[1].split("\n  attest:", 1)[0]
        scan_body = assemble[
            assemble.index("Verify and scan exact candidate images"):assemble.index(
                "Assemble public payload and validate version-appropriate install inputs"
            )
        ]
        self.assertNotIn(
            'test "${observed}" = "${name} ${{ needs.validate.outputs.version }}"',
            scan_body,
        )
        start = scan_body.index('expected_image_version="${name} ')
        final = 'test "${observed}" = "${expected_image_version}"'
        end = scan_body.index(final, start) + len(final)
        snippet = "\n".join(
            line.strip() for line in scan_body[start:end].splitlines()
        ).replace("${{ needs.validate.outputs.version }}", "0.38.0")
        lib = (ROOT / "crates/registry-document-generation/src/lib.rs").read_text(encoding="utf-8")
        pin = lib.split('pub const TYPST_PIN: &str = "', 1)[1].split('"', 1)[0]

        def check(name: str, observed: str) -> int:
            return subprocess.run(
                ["bash", "-c", "set -euo pipefail\n" + snippet],
                cwd=ROOT,
                env={**os.environ, "name": name, "observed": observed},
                capture_output=True,
                check=False,
            ).returncode

        self.assertEqual(
            0, check("registry-document-generation", f"registry-document-generation 0.38.0 (typst {pin})")
        )
        self.assertNotEqual(0, check("registry-document-generation", "registry-document-generation 0.38.0"))
        for name in ("relay", "evidence-oid4vci", "registry-mcp", "notifications"):
            self.assertEqual(0, check(name, f"{name} 0.38.0"))
            self.assertNotEqual(0, check(name, f"{name} 0.38.0 (typst {pin})"))

    def test_candidate_workflow_uses_only_the_current_release_roster(self) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        canonical = workflow.split("\n  build-canonical:", 1)[1].split(
            "\n  build-platforms:", 1
        )[0]
        canonical_binaries = workflow.split(
            "\n  build-canonical-binaries:", 1
        )[1].split("\n  build-canonical:", 1)[0]
        binary_recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )

        for current in (
            "release_candidate.py image-names",
            "RELEASE_IMAGE_NAMES: ${{ needs.validate.outputs.image_names }}",
            "echo \"image_names=${release_image_names}\"",
        ):
            self.assertIn(current, workflow)
        self.assertIn("registry-manifest-${RELEASE_TAG}-linux-amd64", binary_recipe)
        for retired in (
            "registry-relay-v2",
            "registry-relayctl",
            "relay-${{ needs.validate.outputs.tag }}",
            "relayctl-${{ needs.validate.outputs.tag }}",
            "-p registryctl ",
            "for name in registry-relay; do",
            "registry-relay-rhai-worker",
            "registryctl-${{ needs.validate.outputs.tag }}-install.sh",
            "registryctl-postgresql-image.ref",
            "render-registryctl-image-lock",
            "*-image-lock.json",
            "check-registryctl-tutorials.sh",
            "import-map-2026-06-24.yaml",
        ):
            self.assertNotIn(retired, workflow)
        cache_key = next(
            line.strip()
            for line in canonical_binaries.splitlines()
            if line.strip().startswith("key:")
        )
        self.assertNotIn("key:", canonical)
        self.assertIn("${{ matrix.group }}", cache_key)
        self.assertIn("Cargo.lock", cache_key)
        self.assertIn("--locked", workflow)
        self.assertIn(
            "GHCR package ${package} must be provisioned before release",
            workflow,
        )
        self.assertIn('candidate_package="${package}-candidate"', workflow)
        self.assertIn(
            "GHCR package ${candidate_package} must be provisioned before release",
            workflow,
        )
        self.assertNotIn("candidate_package_status", workflow)
        candidate_visibility = workflow.index(
            '--package "${candidate_package}" \\\n'
            '              --visibility private'
        )
        self.assertLess(
            workflow.index('candidate_package_metadata="${RUNNER_TEMP}/'),
            candidate_visibility,
        )
        self.assertIn('elif [[ "${package_status}" != 404 ]]', workflow)
        self.assertLess(
            workflow.index('elif [[ "${package_status}" != 404 ]]'),
            workflow.index("oras cp --from-oci-layout"),
        )
        self.assertIn("require-package-visibility", workflow)
        onboarding = workflow.index("check-image-onboarding")
        self.assertLess(onboarding, workflow.index("cargo metadata --locked"))
        self.assertIn("--allow-missing-baseline", workflow[onboarding:])

    def test_publication_omits_legacy_image_lock_from_v0_19(self) -> None:
        workflow = (ROOT / ".github/workflows/release.yml").read_text(
            encoding="utf-8"
        )

        self.assertNotIn("registryctl", workflow)
        self.assertNotIn("image-lock", workflow)
        self.assertNotIn("if ((minor < 19)); then", workflow)
        steps = yaml.safe_load(workflow)["jobs"]["promote-images"]["steps"]
        promotion = "\n".join(step.get("run", "") for step in steps)
        self.assertIn("require-package-visibility", promotion)
        self.assertIn("--visibility public", promotion)
        self.assertNotIn("if ((minor >= 19)); then", workflow)
        self.assertNotIn("if ((minor < 19)); then", workflow)
        major, minor, _patch = (int(part) for part in "1.0.0".split("."))
        self.assertTrue(major > 0 or minor >= 19)

    def test_release_canary_exercises_the_current_image_contract(self) -> None:
        workflow = (ROOT / ".github/workflows/release-canary.yml").read_text(
            encoding="utf-8"
        )

        for current in (
            "_release_payload_inventory",
            "payloads: $payloads[0]",
            'canary_image_names="$(python3 release/scripts/release_candidate.py \\\n'
            '            image-names --version "${version}")"\n'
            '          read -r -a image_names <<<"${canary_image_names}"\n',
            "images: $images[0]",
            "scans: $scans[0]",
            'subjects:($ARGS.positional | map(. + "-image"))',
            "}' --args \"${image_names[@]}\" > \"${evidence_root}/advisory-verdict.json\"",
        ):
            self.assertIn(current, workflow)
        # The canary derives its image roster from release_candidate.py, so it
        # names no product image of its own, Messaging, breg-mcp, and
        # breg-review included.
        self.assertNotIn("image_names=(", workflow)
        self.assertNotIn('"messaging-image"', workflow)
        self.assertNotIn('"breg-mcp-image"', workflow)
        self.assertNotIn('"breg-review-image"', workflow)
        for retired in (
            "registry-relay",
            "registryctl-",
            "postgresql",
        ):
            self.assertNotIn(retired, workflow)

    def test_retained_image_scan_workflow_contract_detects_structural_mutations(
        self,
    ) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        assemble = workflow.split("\n  assemble:", 1)[1].split("\n  attest:", 1)[0]

        def assert_contract(text: str) -> None:
            for fragment in (
                'grype "${image_ref}" -o json > "${report}"',
                'if (( status != 0 )); then\n'
                '              echo "Grype failed (exit ${status}); refusing candidate scan" >&2\n'
                "              exit 1\n"
                "            fi",
                "Grype did not emit a complete scan report",
                "now_epoch - db_built_epoch > 259200",
                'release/security/${name}-advisory-baseline.json',
                "printf '%s-image\\n' \"${name}\"",
                '--argjson subjects "${advisory_subjects}"',
                "image-sbom syft grype advisory-verdict.json",
            ):
                self.assertIn(fragment, text)

        assert_contract(assemble)
        for fragment in (
            'grype "${image_ref}" -o json > "${report}"',
            'if (( status != 0 )); then\n'
            '              echo "Grype failed (exit ${status}); refusing candidate scan" >&2\n'
            "              exit 1\n"
            "            fi",
            "Grype did not emit a complete scan report",
            "now_epoch - db_built_epoch > 259200",
            'release/security/${name}-advisory-baseline.json',
            "printf '%s-image\\n' \"${name}\"",
            '--argjson subjects "${advisory_subjects}"',
            "image-sbom syft grype advisory-verdict.json",
        ):
            with self.subTest(fragment=fragment):
                with self.assertRaises(AssertionError):
                    assert_contract(assemble.replace(fragment, "", 1))



    @mock.patch.object(load_release_roster(), "COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_release_packaging_uses_retained_artifact_identities(self) -> None:
        binary_recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        image_recipe = (ROOT / "release/scripts/build-release-image.sh").read_text(
            encoding="utf-8"
        )
        release_dockerfiles = {
            name: (ROOT / f"release/docker/Dockerfile.{name}").read_text(
                encoding="utf-8"
            )
            for name in (
                "discovery",
                "evidence",
                "breg",
                "breg-mcp",
                "breg-review",
                "casework",
                "booking",
                "notifications",
                "registry-session",
            )
        }

        self.assertIn("-p registry-manifest-cli", binary_recipe)
        self.assertNotIn("registry-relay", binary_recipe)
        self.assertIn("-p registry-discovery", binary_recipe)
        self.assertIn("--bin discovery", binary_recipe)
        for artifact in ("discovery", "registry-manifest"):
            self.assertIn(
                f'"dist/bin/{artifact}-${{RELEASE_TAG}}-linux-amd64"',
                binary_recipe,
            )
        self.assertNotIn("-p registryctl ", binary_recipe)
        self.assertNotIn("-p registry-relay ", binary_recipe)
        self.assertNotIn("registry-relay-rhai-worker", binary_recipe)
        for name in (
            "discovery",
            "evidence",
            "breg",
            "casework",
            "booking",
            "notifications",
            "registry-session",
        ):
            self.assertIn(
                f"cp target/release/{name} dist/image-bin/{name}",
                binary_recipe,
            )
            self.assertIn(
                f"install -m 0755 /workspace/image-bin/{name} "
                f"/workspace/runtime-root/usr/local/bin/{name}",
                release_dockerfiles[name],
            )
        for tool in ("bregctl", "caseworkctl", "bookingctl"):
            runtime = tool.removesuffix("ctl")
            self.assertIn(
                f"cp target/release/{tool} dist/image-bin/{tool}",
                binary_recipe,
            )
            self.assertIn(
                f"install -m 0755 /workspace/image-bin/{tool} "
                f"/workspace/runtime-root/usr/local/bin/{tool}",
                release_dockerfiles[runtime],
            )
            self.assertIn(
                f'ENTRYPOINT ["/usr/local/bin/{runtime}"]',
                release_dockerfiles[runtime],
            )
            self.assertNotIn(
                f'ENTRYPOINT ["/usr/local/bin/{tool}"]',
                release_dockerfiles[runtime],
            )
        for name in (
            "evidence",
            "breg",
            "breg-mcp",
            "breg-review",
            "casework",
            "booking",
            "notifications",
            "registry-session",
        ):
            self.assertIn(
                "--mount=type=bind,source=THIRD_PARTY_NOTICES,"
                "target=/workspace/THIRD_PARTY_NOTICES,readonly",
                release_dockerfiles[name],
            )
            self.assertIn(
                "install -m 0644 /workspace/THIRD_PARTY_NOTICES "
                f"/workspace/runtime-root/licenses/{name}/THIRD_PARTY_NOTICES",
                release_dockerfiles[name],
            )
        self.assertNotIn("THIRD_PARTY_NOTICES", release_dockerfiles["discovery"])
        self.assertIn(
            "discovery | evidence | evidence-oid4vci | evidence-oid4vp | registry-document-generation | breg | breg-mcp | breg-review | casework | booking | notifications | adapter | documents | registry-session | registry-compact)",
            image_recipe,
        )
        self.assertNotIn("registry-relay)", image_recipe)

    def test_breg_release_image_keeps_deployment_inputs_external(self) -> None:
        dockerfile = (
            ROOT / "release/docker/Dockerfile.breg"
        ).read_text(encoding="utf-8")
        bind_mounts = [
            line.strip()
            for line in dockerfile.splitlines()
            if "--mount=type=bind,source=" in line
        ]
        copy_instructions = [
            line.strip()
            for line in dockerfile.splitlines()
            if line.lstrip().startswith(("COPY ", "ADD "))
        ]

        self.assertEqual(
            [
                "RUN --mount=type=bind,source=dist/image-bin,target=/workspace/image-bin \\",
                "--mount=type=bind,source=LICENSE,target=/workspace/LICENSE \\",
                "--mount=type=bind,source=THIRD_PARTY_NOTICES,"
                + "target=/workspace/THIRD_PARTY_NOTICES,readonly \\",
                "--mount=type=bind,source=release/scripts/install-runtime-packages.sh,"
                + "target=/workspace/install-runtime-packages.sh,readonly \\",
            ],
            bind_mounts,
        )
        self.assertEqual(
            [
                "ADD --checksum=sha256:e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e "
                + "https://snapshot.debian.org/archive/debian-security/20261208T173612Z/"
                + "pool/updates/main/g/glibc/libc6_2.41-12+deb13u6_amd64.deb "
                + "/workspace/runtime-packages/libc6_2.41-12+deb13u6_amd64.deb",
                "ADD --checksum=sha256:ebcfd639bfc151e63d4826ea573aebc2a1cda2e0558b544fe712ea0fbd58ac30 "
                + "https://snapshot.debian.org/archive/debian-security/20261208T173612Z/"
                + "pool/updates/main/g/glibc/libc6_2.41-12+deb13u6_arm64.deb "
                + "/workspace/runtime-packages/libc6_2.41-12+deb13u6_arm64.deb",
                "ADD --checksum=sha256:0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031 "
                + "https://snapshot.debian.org/archive/debian-security/20261204T051318Z/"
                + "pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_amd64.deb "
                + "/workspace/runtime-packages/libssl3t64_3.5.10-1~deb13u1_amd64.deb",
                "ADD --checksum=sha256:4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56 "
                + "https://snapshot.debian.org/archive/debian-security/20261204T051318Z/"
                + "pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_arm64.deb "
                + "/workspace/runtime-packages/libssl3t64_3.5.10-1~deb13u1_arm64.deb",
                "ADD --checksum=sha256:8c27c342230503b73dfde629642c3b352e87b554e06d60cf58772f236a305ceb "
                + "https://snapshot.debian.org/archive/debian-security/20261107T075304Z/"
                + "pool/updates/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb "
                + "/workspace/runtime-packages/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_amd64.deb",
                "ADD --checksum=sha256:0e41b3d7ad8ad7fcd36dd4d61ca91a70018478fc4af652e044f4be770784ddff "
                + "https://snapshot.debian.org/archive/debian-security/20261107T075304Z/"
                + "pool/updates/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_arm64.deb "
                + "/workspace/runtime-packages/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_arm64.deb",
                "ADD --checksum=sha256:23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75 "
                + "https://snapshot.debian.org/archive/debian-security/20261124T215723Z/"
                + "pool/updates/main/libz/libzstd/libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb "
                + "/workspace/runtime-packages/libzstd1_1.5.7+dfsg-1+deb13u1_amd64.deb",
                "ADD --checksum=sha256:ab5ad90f986b315bfa12be50f438aa3453e32da3b29540844d2d847800d2ce08 "
                + "https://snapshot.debian.org/archive/debian-security/20261124T215723Z/"
                + "pool/updates/main/libz/libzstd/libzstd1_1.5.7+dfsg-1+deb13u1_arm64.deb "
                + "/workspace/runtime-packages/libzstd1_1.5.7+dfsg-1+deb13u1_arm64.deb",
                "COPY --from=runtime-root /workspace/runtime-root/ /",
            ],
            copy_instructions,
        )
        # The operator tool is always installed beside the runtime, and nothing
        # else in the image refers to it.
        self.assertEqual(
            [
                "&& install -m 0755 /workspace/image-bin/bregctl "
                + "/workspace/runtime-root/usr/local/bin/bregctl \\",
            ],
            [
                line.strip()
                for line in dockerfile.splitlines()
                if "bregctl" in line and not line.lstrip().startswith("#")
            ],
        )

    def test_discovery_runtime_artifact_joins_the_inventory_at_v0_24(self) -> None:
        module = load_registry_release()
        without_discovery = {
            name: "0.24.0"
            for name in (
                *module.RELAY_V2_ARTIFACT_INVENTORY,
                "relay-installer",
                "registry-docs",
                "relay-client-node",
                "relay-client-python",
                "discovery-client-node",
                "discovery-client-python",
            )
        }

        self.assertNotEqual(
            [], module.artifact_inventory_errors("0.24.0", without_discovery)
        )
        self.assertEqual(
            [],
            module.artifact_inventory_errors(
                "0.24.0", without_discovery | {"discovery": "0.24.0"}
            ),
        )
        self.assertEqual(
            [],
            module.artifact_inventory_errors(
                "0.23.0", {name: "0.23.0" for name in without_discovery}
            ),
        )
        self.assertNotEqual(
            [],
            module.artifact_inventory_errors(
                "0.23.0",
                {name: "0.23.0" for name in without_discovery}
                | {"discovery": "0.23.0"},
            ),
        )

    def test_binary_recipe_stages_discovery_only_from_its_first_release(self) -> None:
        # The recipe runs for every supported version, including a rebuilt
        # candidate for a version whose recorded inventory predates Discovery.
        # Run the recipe's own gate rather than a copy of it.
        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        start = recipe.index("IFS=. read -r version_major")
        end = recipe.index("fi\n", recipe.index("include_discovery=1")) + len("fi\n")
        gate = recipe[start:end]

        def include_discovery(version: str) -> str:
            completed = subprocess.run(
                [
                    "bash",
                    "-c",
                    "set -euo pipefail\n"
                    'version="$1"\n'
                    f"{gate}"
                    'printf "%s" "${include_discovery}"',
                    "build-release-binaries",
                    version,
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            return completed.stdout

        for version in ("0.19.0", "0.21.0", "0.23.0", "0.23.9"):
            with self.subTest(version=version):
                self.assertEqual("0", include_discovery(version))
        for version in ("0.24.0", "0.24.1", "0.25.0", "1.0.0"):
            with self.subTest(version=version):
                self.assertEqual("1", include_discovery(version))

        # The staged asset lists follow the same gate, so an earlier candidate
        # neither checksums nor chmods an asset the recipe did not build.
        self.assertIn(
            'bin_assets+=("discovery-${tag}-linux-amd64")',
            recipe,
        )
        self.assertIn("image_bin_binaries+=(discovery)", recipe)

    def test_breg_release_surface_begins_at_v0_26(self) -> None:
        module = load_registry_release()
        current = {
            name: "0.26.0"
            for name in (
                *module.RELAY_V2_ARTIFACT_INVENTORY,
                "relay-installer",
                "registry-docs",
                "relay-client-node",
                "relay-client-python",
                "discovery-client-node",
                "discovery-client-python",
                "discovery",
            )
        }
        breg = {
            "breg": "0.26.0",
            "bregctl": "0.26.0",
            "breg-installer": "0.26.0",
        }

        self.assertNotEqual(
            [], module.artifact_inventory_errors("0.26.0", current)
        )
        self.assertEqual(
            [],
            module.artifact_inventory_errors(
                "0.26.0", current | breg
            ),
        )
        self.assertEqual(
            [],
            module.artifact_inventory_errors(
                "0.25.0", {name: "0.25.0" for name in current}
            ),
        )

        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("RELEASE_INCLUDE_BREG", recipe)
        self.assertIn("-p registry-breg", recipe)
        self.assertIn("--features runtime", recipe)
        self.assertIn("-p registry-bregctl", recipe)
        self.assertIn(
            '"breg-${tag}-linux-amd64"', recipe
        )
        self.assertIn(
            '"bregctl-${tag}-linux-amd64"', recipe
        )
        self.assertIn("image_bin_binaries+=(breg)", recipe)

        builder = (ROOT / "release/docker/Dockerfile.builder").read_text(
            encoding="utf-8"
        )
        self.assertIn("release/docker/Dockerfile.builder", recipe)
        self.assertIn("20250810T000000Z", builder)
        self.assertIn("cmake=3.31.6-2", builder)
        self.assertIn("golang-go=2:1.24~2", builder)
        self.assertIn("libclang-19-dev=1:19.1.7-3+b1", builder)
        self.assertIn("protobuf-compiler=3.21.12-11", builder)
        self.assertIn("snapshot.debian.org/archive/debian/", builder)
        self.assertIn("RELEASE_BUILDER_READY=1", recipe)
        self.assertIn(
            "RELEASE_BUILDER_READY is internal to the canonical builder container",
            recipe,
        )
        self.assertIn('${repo_root}" != "/workspace"', recipe)
        self.assertIn('--user "$(id -u):$(id -g)"', recipe)

    def test_casework_release_surface_begins_after_published_v0_29(self) -> None:
        module = load_registry_release()
        published_names = {
            *module.RELAY_V2_ARTIFACT_INVENTORY,
            "relay-installer",
            "registry-docs",
            "discovery",
            "breg",
            "bregctl",
            "breg-installer",
            "registry-client-node",
            "registry-client-python",
        }
        published_names.difference_update(
            {
                "evidence-client-node",
                "evidence-client-python",
                "relay-client-node",
                "relay-client-python",
                "discovery-client-node",
                "discovery-client-python",
            }
        )
        published = {
            name: "0.29.0"
            for name in published_names
        }
        self.assertEqual([], module.artifact_inventory_errors("0.29.0", published))
        future = {name: "0.30.0" for name in published}
        future.update(
            {
                "casework": "0.30.0",
                "caseworkctl": "0.30.0",
                "casework-installer": "0.30.0",
            }
        )
        self.assertEqual([], module.artifact_inventory_errors("0.30.0", future))
        patch = {name: "0.30.1" for name in future}
        self.assertEqual([], module.artifact_inventory_errors("0.30.1", patch))
        retired = {name: "0.31.0" for name in future if name != "mint"}
        self.assertEqual([], module.artifact_inventory_errors("0.31.0", retired))
        self.assertNotEqual([], module.artifact_inventory_errors("0.30.1", retired))
        del future["caseworkctl"]
        self.assertNotEqual([], module.artifact_inventory_errors("0.30.0", future))

        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("RELEASE_INCLUDE_CASEWORK", recipe)
        self.assertIn("-p registry-casework --bin casework", recipe)
        self.assertIn("-p registry-caseworkctl --bin caseworkctl", recipe)
        self.assertIn('"casework-${tag}-linux-amd64"', recipe)
        self.assertIn('"caseworkctl-${tag}-linux-amd64"', recipe)
        self.assertIn("image_bin_binaries+=(casework)", recipe)

    def test_scheduling_image_release_surface_begins_after_published_v0_32(
        self,
    ) -> None:
        module = load_registry_release()
        published = {
            name: "0.32.0"
            for name in (
                module.RELAY_V2_ARTIFACT_INVENTORY
                | {
                    "relay-installer",
                    "registry-docs",
                    "discovery",
                    "breg",
                    "bregctl",
                    "breg-installer",
                    "casework",
                    "caseworkctl",
                    "casework-installer",
                    "registry-client-node",
                    "registry-client-python",
                }
            )
            if name != "mint"
            and name
            not in {
                "evidence-client-node",
                "evidence-client-python",
            }
        }
        self.assertEqual([], module.artifact_inventory_errors("0.32.0", published))
        future = {name: "0.33.0" for name in published}
        future["scheduling"] = "0.33.0"
        self.assertEqual([], module.artifact_inventory_errors("0.33.0", future))
        self.assertNotEqual(
            [],
            module.artifact_inventory_errors(
                "0.32.0", published | {"scheduling": "0.32.0"}
            ),
        )
        del future["scheduling"]
        self.assertNotEqual([], module.artifact_inventory_errors("0.33.0", future))

        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('-p "registry-${booking}" --bin "${booking}"', recipe)
        self.assertIn('"${booking}-${tag}-linux-amd64"', recipe)
        self.assertIn('image_bin_binaries+=("${booking}")', recipe)

    def test_schedulingctl_release_surface_begins_after_published_v0_35(
        self,
    ) -> None:
        module = load_registry_release()
        published = {
            name: "0.35.0"
            for name in module.RELAY_V2_ARTIFACT_INVENTORY
            | {
                "relay-installer",
                "registry-docs",
                "discovery",
                "breg",
                "bregctl",
                "breg-installer",
                "casework",
                "caseworkctl",
                "casework-installer",
                "scheduling",
                "registry-client-node",
                "registry-client-python",
            }
            if name
            not in {"mint", "evidence-client-node", "evidence-client-python"}
        }
        self.assertEqual([], module.artifact_inventory_errors("0.35.0", published))
        self.assertNotEqual(
            [],
            module.artifact_inventory_errors(
                "0.35.0", published | {"schedulingctl": "0.35.0"}
            ),
        )
        future = {name: "0.36.0" for name in published}
        self.assertNotEqual([], module.artifact_inventory_errors("0.36.0", future))
        future["schedulingctl"] = "0.36.0"
        self.assertEqual([], module.artifact_inventory_errors("0.36.0", future))

        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('-p "registry-${booking}ctl" --bin "${booking}ctl"', recipe)
        self.assertIn('"${booking}ctl-${tag}-linux-amd64"', recipe)
        self.assertIn('image_bin_binaries+=("${booking}ctl")', recipe)

    def test_scheduling_installer_release_surface_begins_at_v0_42(self) -> None:
        module = load_registry_release()
        published = {
            name: "0.41.0"
            for name in module.RELAY_V2_ARTIFACT_INVENTORY
            | {
                "registry-docs",
                "discovery",
                "discoveryctl",
                "breg",
                "bregctl",
                "breg-installer",
                "breg-mcp",
                "breg-review",
                "casework",
                "caseworkctl",
                "casework-installer",
                "scheduling",
                "schedulingctl",
                "messaging",
                "messagingctl",
                "registry-render",
                "registry-client-node",
                "registry-client-python",
            }
            if name != "mint"
            and not name.startswith("relay")
            and name not in {"evidence-client-node", "evidence-client-python"}
        }
        self.assertEqual([], module.artifact_inventory_errors("0.41.0", published))
        self.assertNotEqual(
            [],
            module.artifact_inventory_errors(
                "0.41.0", published | {"scheduling-installer": "0.41.0"}
            ),
        )
        future = {name: "0.42.0" for name in published}
        self.assertNotEqual([], module.artifact_inventory_errors("0.42.0", future))
        future["scheduling-installer"] = "0.42.0"
        self.assertEqual([], module.artifact_inventory_errors("0.42.0", future))

    @mock.patch.object(load_release_roster(), "COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_messaging_release_surface_begins_at_its_first_release(self) -> None:
        module = load_registry_release()
        previous = {
            name: "0.34.0"
            for name in (
                module.RELAY_V2_ARTIFACT_INVENTORY
                | {
                    "relay-installer",
                    "registry-docs",
                    "discovery",
                    "breg",
                    "bregctl",
                    "breg-installer",
                    "casework",
                    "caseworkctl",
                    "casework-installer",
                    "scheduling",
                    "registry-client-node",
                    "registry-client-python",
                }
            )
            if name != "mint"
            and name
            not in {
                "evidence-client-node",
                "evidence-client-python",
            }
        }

        def released(version: str) -> dict[str, str]:
            # schedulingctl joins every inventory from v0.36.0.
            inventory = {name: version for name in previous}
            if tuple(int(part) for part in version.split(".")) >= (0, 36, 0):
                inventory["schedulingctl"] = version
            version_tuple = tuple(map(int, version.split(".")))
            if module.release_roster.render_in_release(version_tuple):
                inventory["registry-render"] = version
            if module.release_roster.breg_services_in_release(version_tuple):
                inventory.update({"breg-mcp": version, "breg-review": version})
            if module.release_roster.discoveryctl_in_release(version_tuple):
                inventory["discoveryctl"] = version
            if module.release_roster.coordinator_binaries_in_release(version_tuple):
                inventory.update({"coordinator": version, "coordinatorctl": version})
            if module.release_roster.adapter_in_release(version_tuple):
                inventory.update({"adapter": version, "adapterctl": version})
            if module.release_roster.documents_in_release(version_tuple):
                inventory.update({"documents": version, "documentsctl": version})
            if version_tuple >= (0, 63, 0):
                inventory.update({"flow": version, "flow-host": version, "flow-runtime": version})
            if module.release_roster.rstack_in_release(version_tuple):
                inventory.update({"rstack": version, "rstack-installer": version})
            if module.release_roster.language_server_in_release(version_tuple):
                inventory["registry-language-server"] = version
            if module.release_roster.session_in_release(version_tuple):
                inventory["registry-session"] = version
            if module.release_roster.evidence_oid4vp_in_release(version_tuple):
                inventory["evidence-oid4vp"] = version
            if module.release_roster.compact_in_release(version_tuple):
                inventory["registry-compact"] = version
            if module.release_roster.scheduling_installer_in_release(version_tuple):
                inventory["scheduling-installer"] = version
            if version_tuple >= (0, 39, 0):
                inventory = {name: value for name, value in inventory.items() if not name.startswith("relay")}
            inventory.update({f"{name}-installer": version for name in module.release_roster.additional_installers(version_tuple)})
            return {module.release_roster.release_name(version_tuple, name): value
                    for name, value in inventory.items()}

        # No version ships Messaging while the roster names no first release.
        with mock.patch.object(
            module.release_roster, "MESSAGING_FIRST_RELEASE", None
        ):
            for version in ("0.34.0", "0.35.0", "0.36.0", "1.0.0"):
                with self.subTest(version=version, roster=None):
                    current = released(version)
                    self.assertEqual(
                        [], module.artifact_inventory_errors(version, current)
                    )
                    self.assertNotEqual(
                        [],
                        module.artifact_inventory_errors(
                            version,
                            current
                            | {"messaging": version, "messagingctl": version},
                        ),
                    )

        # A hypothetical first release keeps the inclusion path covered.
        with mock.patch.object(
            module.release_roster, "MESSAGING_FIRST_RELEASE", (0, 37, 0)
        ):
            earlier = released("0.36.0")
            self.assertEqual([], module.artifact_inventory_errors("0.36.0", earlier))
            self.assertNotEqual(
                [],
                module.artifact_inventory_errors(
                    "0.36.0",
                    earlier | {"messaging": "0.36.0", "messagingctl": "0.36.0"},
                ),
            )
            future = released("0.37.0")
            future.update({"messaging": "0.37.0", "messagingctl": "0.37.0"})
            self.assertEqual([], module.artifact_inventory_errors("0.37.0", future))
            for missing in ("messaging", "messagingctl"):
                with self.subTest(missing=missing):
                    incomplete = dict(future)
                    del incomplete[missing]
                    self.assertNotEqual(
                        [], module.artifact_inventory_errors("0.37.0", incomplete)
                    )

        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("RELEASE_INCLUDE_NOTIFICATIONS", recipe)
        self.assertIn('-p "registry-${notifications}" --bin "${notifications}"', recipe)
        self.assertIn('-p "registry-${notifications}ctl" --bin "${notifications}ctl"', recipe)
        self.assertIn('"${notifications}-${tag}-linux-amd64"', recipe)
        self.assertIn('"${notifications}ctl-${tag}-linux-amd64"', recipe)
        self.assertIn('image_bin_binaries+=("${notifications}")', recipe)

    def test_document_store_release_surface_begins_at_its_first_release(self) -> None:
        module = load_registry_release()
        roster = load_release_roster()
        documents = {"documents", "documentsctl", "documents-installer"}

        def missing(version: str) -> set[str]:
            errors = module.artifact_inventory_errors(version, {})
            self.assertEqual(1, len(errors))
            details = errors[0].split("missing ", 1)[1]
            return set(details.split("; ", 1)[0].split(", "))

        with mock.patch.object(roster, "DOCUMENTS_FIRST_RELEASE", None):
            held = {version: missing(version) for version in ("0.56.0", "0.57.0")}
        self.assertEqual(set(), documents & held["0.57.0"])
        with mock.patch.object(roster, "DOCUMENTS_FIRST_RELEASE", (0, 57, 0)):
            # An earlier release keeps its expected inventory unchanged.
            self.assertEqual(held["0.56.0"], missing("0.56.0"))
            expected = missing("0.57.0")
            self.assertEqual(held["0.57.0"] | documents, expected)
            complete = {name: "0.57.0" for name in expected}
            self.assertEqual([], module.artifact_inventory_errors("0.57.0", complete))
            for name in sorted(documents):
                with self.subTest(missing=name):
                    incomplete = dict(complete)
                    del incomplete[name]
                    self.assertNotEqual(
                        [], module.artifact_inventory_errors("0.57.0", incomplete)
                    )

    def test_adapter_release_surface_begins_at_v0_46_0(self) -> None:
        module = load_registry_release()
        adapter = {"adapter", "adapterctl", "adapter-installer"}

        def missing(version: str) -> set[str]:
            errors = module.artifact_inventory_errors(version, {})
            self.assertEqual(1, len(errors))
            details = errors[0].split("missing ", 1)[1]
            return set(details.split("; ", 1)[0].split(", "))

        self.assertEqual(set(), adapter & missing("0.45.0"))
        self.assertEqual(adapter, adapter & missing("0.46.0"))

    @mock.patch.object(load_release_roster(), "COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_coordinator_release_surface_begins_at_its_first_release(self) -> None:
        module = load_registry_release()
        published = {
            name
            for name in (
                module.RELAY_V2_ARTIFACT_INVENTORY
                | {
                    "registry-docs",
                    "discovery",
                    "breg",
                    "bregctl",
                    "breg-installer",
                    "casework",
                    "caseworkctl",
                    "casework-installer",
                    "scheduling",
                    "schedulingctl",
                    "registry-client-node",
                    "registry-client-python",
                }
            )
            if name != "mint"
            and not name.startswith("relay")
            and name
            not in {
                "evidence-client-node",
                "evidence-client-python",
            }
        }

        def released(version: str) -> dict[str, str]:
            version_tuple = tuple(map(int, version.split(".")))
            roster = module.release_roster
            inventory = {name: version for name in published}
            if roster.render_in_release(version_tuple):
                inventory["registry-render"] = version
            if roster.breg_services_in_release(version_tuple):
                inventory.update({"breg-mcp": version, "breg-review": version})
            if roster.discoveryctl_in_release(version_tuple):
                inventory["discoveryctl"] = version
            if roster.messaging_in_release(version_tuple):
                inventory.update({"messaging": version, "messagingctl": version})
            if roster.coordinator_binaries_in_release(version_tuple):
                inventory.update({"coordinator": version, "coordinatorctl": version})
            if roster.adapter_in_release(version_tuple):
                inventory.update({"adapter": version, "adapterctl": version})
            if roster.documents_in_release(version_tuple):
                inventory.update({"documents": version, "documentsctl": version})
            if version_tuple >= (0, 63, 0):
                inventory.update({"flow": version, "flow-host": version, "flow-runtime": version})
            if roster.rstack_in_release(version_tuple):
                inventory.update({"rstack": version, "rstack-installer": version})
            if roster.language_server_in_release(version_tuple):
                inventory["registry-language-server"] = version
            if roster.session_in_release(version_tuple):
                inventory["registry-session"] = version
            if roster.evidence_oid4vp_in_release(version_tuple):
                inventory["evidence-oid4vp"] = version
            if roster.compact_in_release(version_tuple):
                inventory["registry-compact"] = version
            if roster.scheduling_installer_in_release(version_tuple):
                inventory["scheduling-installer"] = version
            inventory.update({f"{name}-installer": version for name in module.release_roster.additional_installers(version_tuple)})
            return {module.release_roster.release_name(version_tuple, name): value
                    for name, value in inventory.items()}

        historical = released("0.40.0")
        self.assertNotIn("coordinator", historical)
        self.assertNotIn("coordinatorctl", historical)
        self.assertEqual([], module.artifact_inventory_errors("0.40.0", historical))
        self.assertNotEqual(
            [],
            module.artifact_inventory_errors(
                "0.40.0",
                historical | {"coordinator": "0.40.0", "coordinatorctl": "0.40.0"},
            ),
        )

        current = released("0.42.0")
        self.assertEqual("0.42.0", current["coordinator"])
        self.assertEqual("0.42.0", current["coordinatorctl"])
        self.assertEqual([], module.artifact_inventory_errors("0.42.0", current))
        for missing in ("coordinator", "coordinatorctl"):
            with self.subTest(missing=missing):
                incomplete = dict(current)
                del incomplete[missing]
                self.assertNotEqual(
                    [], module.artifact_inventory_errors("0.42.0", incomplete)
                )

        before_session = released("0.50.0")
        at_session = released("0.51.0")
        session = "registry-session"
        self.assertNotIn(session, before_session)
        self.assertEqual("0.51.0", at_session[session])
        self.assertEqual([], module.artifact_inventory_errors("0.50.0", before_session))
        self.assertTrue(module.artifact_inventory_errors("0.50.0", before_session | {session: "0.50.0"}))
        self.assertEqual([], module.artifact_inventory_errors("0.51.0", at_session))
        without_session = {name: value for name, value in at_session.items() if name != session}
        self.assertTrue(module.artifact_inventory_errors("0.51.0", without_session))

        before_compact = released("0.60.0")
        at_compact = released("0.61.0")
        compact = "registry-compact"
        self.assertNotIn(compact, before_compact)
        self.assertEqual([], module.artifact_inventory_errors("0.60.0", before_compact))
        self.assertTrue(module.artifact_inventory_errors("0.60.0", before_compact | {compact: "0.60.0"}))
        self.assertEqual([], module.artifact_inventory_errors("0.61.0", at_compact))
        without_compact = {name: value for name, value in at_compact.items() if name != compact}
        self.assertTrue(module.artifact_inventory_errors("0.61.0", without_compact))

        # Holding the image does not hold the independently released binaries.
        with mock.patch.object(
            module.release_roster, "COORDINATOR_FIRST_RELEASE", None
        ):
            for version in ("0.42.0", "0.43.0"):
                with self.subTest(version=version, roster=None):
                    held = released(version)
                    self.assertNotIn("coordinator", held)
                    self.assertEqual(
                        [], module.artifact_inventory_errors(version, held)
                    )
                    self.assertNotEqual(
                        [],
                        module.artifact_inventory_errors(
                            version,
                            held | {"coordinator": version, "coordinatorctl": version},
                        ),
                    )

        # The Document Store binaries and installer join from
        # DOCUMENTS_FIRST_RELEASE; an earlier inventory naming them is refused.
        self.assertEqual((0, 57, 0), module.release_roster.DOCUMENTS_FIRST_RELEASE)
        for version in ("0.44.0", "0.56.0"):
            with self.subTest(version=version, product="documents"):
                held = released(version)
                self.assertNotIn("documents", held)
                self.assertEqual([], module.artifact_inventory_errors(version, held))
                self.assertNotEqual(
                    [],
                    module.artifact_inventory_errors(
                        version,
                        held | {"documents": version, "documentsctl": version},
                    ),
                )
        for version in ("0.57.0", "1.0.0"):
            with self.subTest(version=version, product="documents"):
                shipped = released(version)
                self.assertEqual(version, shipped["documents-installer"])
                self.assertEqual([], module.artifact_inventory_errors(version, shipped))
                for name in ("documents", "documentsctl", "documents-installer"):
                    incomplete = dict(shipped)
                    del incomplete[name]
                    self.assertNotEqual(
                        [], module.artifact_inventory_errors(version, incomplete)
                    )

        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("RELEASE_INCLUDE_COORDINATOR", recipe)
        self.assertIn(
            "-p registry-coordinator --bin coordinator --bin coordinatorctl", recipe
        )
        self.assertIn('"coordinator-${tag}-linux-amd64"', recipe)
        self.assertIn('"coordinatorctl-${tag}-linux-amd64"', recipe)
        self.assertIn("image_bin_binaries+=(coordinator coordinatorctl)", recipe)

    def test_release_candidate_smokes_notifications_assets_from_its_first_release(
        self,
    ) -> None:
        workflow = (ROOT / ".github/workflows/release-candidate.yml").read_text(
            encoding="utf-8"
        )
        assemble = workflow.split("\n  assemble:", 1)[1].split("\n  attest:", 1)[0]
        gate = (
            '          notifications_in_release="$(python3 release/scripts/release_roster.py \\\n'
            '            messaging-in-release "${version}")"\n'
            '          if [[ "${notifications_in_release}" == true ]]; then\n'
        )
        self.assertIn(gate, assemble)
        smoke = assemble.split(gate, 1)[1].split("\n          fi\n", 1)[0]
        self.assertIn("for notifications_binary in notifications notificationsctl; do", smoke)
        self.assertIn(
            '"candidate/bundle-root/${notifications_binary}-'
            '${{ needs.validate.outputs.tag }}-linux-amd64" --version',
            smoke,
        )
        self.assertIn(
            '"${notifications_binary} ${{ needs.validate.outputs.version }}"', smoke
        )
        self.assertIn('init "${notifications_project}"', smoke)
        self.assertIn('check "${notifications_project}"', smoke)
        self.assertNotIn("--project", smoke)
        self.assertIn(
            'package "${notifications_project}" --output "${notifications_project}-installed"',
            smoke,
        )
        self.assertIn('check --package "${notifications_project}-installed"', smoke)

    @mock.patch.object(load_release_roster(), "COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_breg_services_release_surface_begins_at_their_first_release(
        self,
    ) -> None:
        module = load_registry_release()
        published = {
            name
            for name in (
                module.RELAY_V2_ARTIFACT_INVENTORY
                | {
                    "relay-installer",
                    "registry-docs",
                    "discovery",
                    "breg",
                    "bregctl",
                    "breg-installer",
                    "casework",
                    "caseworkctl",
                    "casework-installer",
                    "scheduling",
                    "schedulingctl",
                    "registry-client-node",
                    "registry-client-python",
                }
            )
            if name != "mint"
            and name
            not in {
                "evidence-client-node",
                "evidence-client-python",
            }
        }
        # No version ships either service while the roster names no first
        # release, including the current and the next minor.
        with mock.patch.object(module.release_roster, "BREG_SERVICES_FIRST_RELEASE", None):
            for version in ("0.36.0", "0.37.0", "1.0.0"):
                with self.subTest(version=version, roster=None):
                    current = {name: version for name in published}
                    if module.release_roster.render_in_release(tuple(map(int, version.split(".")))):
                        current["registry-render"] = version
                    version_tuple = tuple(map(int, version.split(".")))
                    if module.release_roster.discoveryctl_in_release(version_tuple):
                        current["discoveryctl"] = version
                    if module.release_roster.messaging_in_release(version_tuple):
                        current.update({"messaging": version, "messagingctl": version})
                    if module.release_roster.coordinator_binaries_in_release(version_tuple):
                        current.update({"coordinator": version, "coordinatorctl": version})
                    if module.release_roster.adapter_in_release(version_tuple):
                        current.update({"adapter": version, "adapterctl": version})
                    if module.release_roster.documents_in_release(version_tuple):
                        current.update({"documents": version, "documentsctl": version})
                    if version_tuple >= (0, 63, 0):
                        current.update({"flow": version, "flow-host": version, "flow-runtime": version})
                    if module.release_roster.rstack_in_release(version_tuple):
                        current.update({"rstack": version, "rstack-installer": version})
                    if module.release_roster.language_server_in_release(version_tuple):
                        current["registry-language-server"] = version
                    if module.release_roster.session_in_release(version_tuple):
                        current["registry-session"] = version
                    if module.release_roster.evidence_oid4vp_in_release(version_tuple):
                        current["evidence-oid4vp"] = version
                    if module.release_roster.compact_in_release(version_tuple):
                        current["registry-compact"] = version
                    if module.release_roster.scheduling_installer_in_release(version_tuple):
                        current["scheduling-installer"] = version
                    current.update({f"{name}-installer": version for name in module.release_roster.additional_installers(version_tuple)})
                    current = {module.release_roster.release_name(version_tuple, name): value
                               for name, value in current.items()}
                    if version_tuple >= (0, 39, 0):
                        current = {name: value for name, value in current.items() if not name.startswith("relay")}
                    self.assertEqual(
                        [], module.artifact_inventory_errors(version, current)
                    )
                    for service in ("breg-mcp", "breg-review"):
                        self.assertNotEqual(
                            [],
                            module.artifact_inventory_errors(
                                version, current | {service: version}
                            ),
                        )

        # A hypothetical first release keeps the inclusion path covered.
        with mock.patch.object(
            module.release_roster,
            "BREG_SERVICES_FIRST_RELEASE",
            HYPOTHETICAL_BREG_SERVICES_FIRST_RELEASE,
        ):
            earlier = {name: "0.36.0" for name in published}
            self.assertEqual([], module.artifact_inventory_errors("0.36.0", earlier))
            future = {name: "0.37.0" for name in published}
            future["breg-mcp"] = "0.37.0"
            future["breg-review"] = "0.37.0"
            self.assertEqual([], module.artifact_inventory_errors("0.37.0", future))
            for service in ("breg-mcp", "breg-review"):
                with self.subTest(service=service):
                    self.assertNotEqual(
                        [],
                        module.artifact_inventory_errors(
                            "0.36.0", earlier | {service: "0.36.0"}
                        ),
                    )
                    missing = dict(future)
                    del missing[service]
                    self.assertNotEqual(
                        [], module.artifact_inventory_errors("0.37.0", missing)
                    )

        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("-p registry-mcp --bin registry-mcp", recipe)
        self.assertIn("-p registry-confirmation --bin confirmation", recipe)
        self.assertIn('"${gateway}-${tag}-linux-amd64"', recipe)
        self.assertIn('"${confirmation}-${tag}-linux-amd64"', recipe)
        self.assertIn('image_bin_binaries+=("${gateway}" "${confirmation}")', recipe)

    def test_breg_service_images_run_serve_over_an_owner_controlled_data_directory(
        self,
    ) -> None:
        for name in ("breg-mcp", "breg-review"):
            with self.subTest(name=name):
                dockerfile = (ROOT / f"release/docker/Dockerfile.{name}").read_text(
                    encoding="utf-8"
                )
                self.assertIn(
                    f"chown -R 65532:65532 /workspace/runtime-root/var/lib/{name} ",
                    dockerfile,
                )
                self.assertIn(
                    f"chmod 0700 /workspace/runtime-root/var/lib/{name} ",
                    dockerfile,
                )
                self.assertIn(f"WORKDIR /var/lib/{name}\n", dockerfile)
                self.assertIn(
                    f'ENTRYPOINT ["/usr/local/bin/{name}"]\n'
                    f'CMD ["--runtime-config", "/etc/{name}/runtime.yaml", "serve"]\n',
                    dockerfile,
                )
                self.assertIn(
                    "FROM gcr.io/distroless/cc-debian13:nonroot@sha256:", dockerfile
                )
                self.assertNotIn("USER ", dockerfile)
                self.assertNotIn("bregctl", dockerfile)

    def test_unified_client_manifest_surface_replaces_individual_clients(self) -> None:
        module = load_registry_release()
        base = {
            name: "0.26.1"
            for name in module.RELAY_V2_ARTIFACT_INVENTORY
            if name not in {"evidence-client-node", "evidence-client-python"}
        }
        base.update(
            {
                "relay-installer": "0.26.1",
                "registry-docs": "0.26.1",
                "discovery": "0.26.1",
                "breg": "0.26.1",
                "bregctl": "0.26.1",
                "breg-installer": "0.26.1",
                "registry-client-node": "0.26.1",
                "registry-client-python": "0.26.1",
            }
        )
        self.assertEqual([], module.artifact_inventory_errors("0.26.1", base))
        self.assertNotEqual(
            [],
            module.artifact_inventory_errors(
                "0.26.1",
                base | {"relay-client-node": "0.26.1"},
            ),
        )
    def test_release_packaging_excludes_retired_notary(self) -> None:
        binary_recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        image_recipe = (ROOT / "release/scripts/build-release-image.sh").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("registry-notary", binary_recipe)
        self.assertNotIn("registry-notary", image_recipe)
        self.assertFalse(
            (ROOT / "release/docker/Dockerfile.registry-notary").exists()
        )

    def test_release_product_images_preown_managed_audit_and_state_directories(
        self,
    ) -> None:
        contracts = {
            "evidence": (
                "/workspace/runtime-root/var/lib/registry-evidence/audit",
                "/workspace/runtime-root/var/lib/registry-evidence/authority",
            ),
        }
        for name, state_paths in contracts.items():
            with self.subTest(name=name):
                dockerfile = (
                    ROOT / f"release/docker/Dockerfile.{name}"
                ).read_text(encoding="utf-8")
                logical_recipe = " ".join(dockerfile.replace("\\\n", " ").split())
                for state_path in state_paths:
                    self.assertIn(state_path, dockerfile)
                self.assertIn(
                    f"chmod 0700 {' '.join(state_paths)}",
                    logical_recipe,
                )

    def test_nightly_security_scans_every_release_dockerfile(self) -> None:
        workflow = (ROOT / ".github/workflows/nightly-security.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            'Path("release/docker").glob("Dockerfile.*")',
            workflow,
        )
        self.assertIn("if not release_paths:", workflow)










    def test_validate_docsets_matches_release_manifests(self) -> None:
        result = run_tool("validate-docsets")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertRegex(
            result.stdout,
            r"validated [1-9][0-9]* versioned docsets against release manifests",
        )

    def test_validate_docsets_rejects_external_ref_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["docsets"][0]["products"]["crosswalk"]["ref"] = "b" * 40
            docsets.write_text(yaml.safe_dump(data), encoding="utf-8")

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("external crosswalk ref", result.stderr)

    def test_validate_docsets_rejects_monorepo_ref_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["docsets"][0]["products"]["registry-stack"]["ref"] = "b" * 40
            docsets.write_text(yaml.safe_dump(data), encoding="utf-8")

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("product registry-stack ref", result.stderr)

    def test_validate_docsets_accepts_active_candidate_tag_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            manifest_path = manifest_dir / "registry-stack-beta-6.yaml"
            manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            del manifest["stack"]["source_ref"]
            del manifest["stack"]["status"]
            manifest_path.write_text(
                yaml.safe_dump(manifest, sort_keys=False),
                encoding="utf-8",
            )
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["docsets"][0]["availability"] = "candidate"
            data["docsets"][0]["products"]["registry-stack"]["ref"] = "v0.8.0"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertEqual(0, result.returncode, result.stderr)

    def test_validate_docsets_rejects_active_candidate_tag_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            manifest_path = manifest_dir / "registry-stack-beta-6.yaml"
            manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            del manifest["stack"]["source_ref"]
            del manifest["stack"]["status"]
            manifest_path.write_text(
                yaml.safe_dump(manifest, sort_keys=False),
                encoding="utf-8",
            )
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["docsets"][0]["availability"] = "candidate"
            data["docsets"][0]["products"]["registry-stack"]["ref"] = "v0.8.1"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("product registry-stack ref", result.stderr)

    def test_validate_docsets_rejects_source_marker_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["docsets"][0]["source"] = "manual-docset"
            docsets.write_text(yaml.safe_dump(data), encoding="utf-8")

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("source 'manual-docset'", result.stderr)

    def test_validate_docsets_rejects_candidate_docs_for_released_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            manifest_path = manifest_dir / "registry-stack-beta-6.yaml"
            manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            manifest["stack"]["status"] = "released"
            manifest_path.write_text(
                yaml.safe_dump(manifest, sort_keys=False),
                encoding="utf-8",
            )
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "candidate"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docset v0.8.0 availability must be 'released' because its "
            "release manifest status is 'released'",
            result.stderr,
        )

    def test_validate_docsets_rejects_stale_released_selector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            manifest_path = manifest_dir / "registry-stack-beta-6.yaml"
            manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            manifest["stack"]["status"] = "released"
            manifest_path.write_text(
                yaml.safe_dump(manifest, sort_keys=False),
                encoding="utf-8",
            )
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.7.0"
            data["docsets"][0]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docsets.yaml released selector must be 'v0.8.0', the newest "
            "released manifest, not 'v0.7.0'",
            result.stderr,
        )

    def test_validate_docsets_accepts_published_released_selector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )
            published = write_published_releases(root, "v0.7.0", "v0.8.0")

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
                "--published-releases",
                str(published),
            )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(
            "validated the docsets.yaml released selector against the "
            "published release list",
            result.stdout,
        )

    def test_validate_docsets_accepts_selector_behind_published_release(self) -> None:
        """A prepared tree keeps its selector while its release goes public.

        release.yml dispatches the docs deployment against the tree it
        published from, so the committed selector still names the previous
        release for that run. The deployment receives the release it must
        serve as an input.
        """

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            write_prepared_next_release(root, manifest_dir, docsets)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )
            published = write_published_releases(root, "v0.8.0", "v0.9.0")

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
                "--published-releases",
                str(published),
            )

        self.assertEqual(0, result.returncode, result.stderr)

    def test_validate_docsets_rejects_unpublished_selector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )
            published = write_published_releases(root, "v0.7.0", "v0.8.0")
            metadata = json.loads(published.read_text(encoding="utf-8"))
            metadata[1]["prerelease"] = True
            published.write_text(json.dumps(metadata), encoding="utf-8")

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
                "--published-releases",
                str(published),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docsets.yaml released selector 'v0.8.0' names no published "
            "release",
            result.stderr,
        )

    def test_validate_docsets_ignores_prepared_release_note(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            write_prepared_next_release(root, manifest_dir, docsets)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )
            published = write_published_releases(root, "v0.8.0")

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
                "--published-releases",
                str(published),
            )

        self.assertEqual(0, result.returncode, result.stderr)

    def test_validate_docsets_rejects_selector_on_prepared_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            write_prepared_next_release(root, manifest_dir, docsets)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.9.0"
            data["docsets"][0]["availability"] = "released"
            data["docsets"][1]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )
            published = write_published_releases(root, "v0.8.0")

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
                "--published-releases",
                str(published),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docsets.yaml released selector 'v0.9.0' names no published "
            "release",
            result.stderr,
        )
        self.assertIn(
            "docset v0.9.0 claims availability 'released' but no such release "
            "is published; the newest published release is v0.8.0",
            result.stderr,
        )

    def test_validate_docsets_rejects_selector_behind_unpromoted_release(self) -> None:
        """A published release that was never promoted fails the Pages gate.

        v0.9.0 is public but its docset is still a candidate and the selector
        still names v0.8.0, while v0.10.0 is already prepared. Only the newest
        prepared candidate may be ahead of the selector.
        """

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            write_prepared_next_release(root, manifest_dir, docsets)
            write_prepared_next_release(
                root, manifest_dir, docsets, version="0.10.0", release_id="beta-8"
            )
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )
            published = write_published_releases(root, "v0.8.0", "v0.9.0")

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
                "--published-releases",
                str(published),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docsets.yaml released selector 'v0.8.0' is behind published "
            "release v0.9.0; promote each published release "
            '(release/OPERATIONS.md, "Promote the published documentation")',
            result.stderr,
        )

    def test_validate_docsets_rejects_selector_behind_release_without_docset(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )
            published = write_published_releases(
                root, "v0.8.0", "v0.9.0", "v0.10.0"
            )

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
                "--published-releases",
                str(published),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docsets.yaml released selector 'v0.8.0' is behind published "
            "releases v0.9.0, v0.10.0; promote each published release "
            '(release/OPERATIONS.md, "Promote the published documentation")',
            result.stderr,
        )

    def test_validate_docsets_rejects_two_docsets_ahead_of_selector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            write_prepared_next_release(root, manifest_dir, docsets)
            write_prepared_next_release(
                root, manifest_dir, docsets, version="0.10.0", release_id="beta-8"
            )
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docsets.yaml released selector 'v0.8.0' is behind docsets "
            "v0.9.0, v0.10.0; only the newest prepared candidate may be ahead "
            "of it; promote each published release (release/OPERATIONS.md, "
            '"Promote the published documentation")',
            result.stderr,
        )

    def test_validate_docsets_rejects_released_docset_ahead_of_selector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            write_prepared_next_release(root, manifest_dir, docsets)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "released"
            data["docsets"][1]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docsets.yaml released selector 'v0.8.0' is behind docset "
            "v0.9.0; only the newest prepared candidate may be ahead of it",
            result.stderr,
        )

    def test_validate_docsets_accepts_one_prepared_candidate_ahead(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            write_prepared_next_release(root, manifest_dir, docsets)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )
            unpublished = write_published_releases(root, "v0.7.0", "v0.8.0")
            unpublished_result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
                "--published-releases",
                str(unpublished),
            )
            offline_result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertEqual(0, unpublished_result.returncode, unpublished_result.stderr)
        self.assertEqual(0, offline_result.returncode, offline_result.stderr)

    def validate_prepared_docset_products(
        self, products: dict, *, artifacts: dict | None = None, **frozen: dict
    ) -> subprocess.CompletedProcess[str]:
        """Validate the prepared v0.9.0 docset fixture with extra product entries.

        The fixture's ``applies_from`` is v0.9.0, so the prepared docset is held
        to the shipped-product rule and the frozen v0.8.0 docset is not.
        """

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            write_prepared_next_release(root, manifest_dir, docsets)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["docsets"][0]["products"].update(frozen.get("v0.8.0", {}))
            data["docsets"][1]["products"].update(products)
            docsets.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
            if artifacts is not None:
                (root / "docset-release-artifacts.yaml").write_text(
                    yaml.safe_dump(artifacts), encoding="utf-8"
                )
            return run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

    def test_validate_docsets_accepts_main_source_label_for_unshipped_product(
        self,
    ) -> None:
        result = self.validate_prepared_docset_products(
            {
                "registry-coordinator": {
                    "version": "main source (unreleased)",
                    "ref": "f30a541df539c2e16de09733c5944c744a60493c",
                }
            }
        )

        self.assertEqual(0, result.returncode, result.stderr)

    def test_validate_docsets_rejects_release_label_for_unshipped_product(
        self,
    ) -> None:
        result = self.validate_prepared_docset_products(
            {
                "registry-coordinator": {
                    "version": "v0.9.0",
                    "ref": "f30a541df539c2e16de09733c5944c744a60493c",
                }
            }
        )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docset v0.9.0 product registry-coordinator version 'v0.9.0' must be "
            "'main source (unreleased)' because release manifest v0.9.0 ships no "
            "coordinator artifact",
            result.stderr,
        )

    def test_validate_docsets_rejects_main_source_label_for_shipped_product(
        self,
    ) -> None:
        result = self.validate_prepared_docset_products(
            {
                "registry-stack": {
                    "version": "main source (unreleased)",
                    "ref": "f30a541df539c2e16de09733c5944c744a60493c",
                }
            }
        )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docset v0.9.0 product registry-stack version 'main source (unreleased)' "
            "does not match release manifest version 'v0.9.0'",
            result.stderr,
        )

    def test_validate_docsets_rejects_unshipped_product_on_another_ref(self) -> None:
        result = self.validate_prepared_docset_products(
            {
                "registry-coordinator": {
                    "version": "main source (unreleased)",
                    "ref": "HEAD",
                }
            }
        )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("product registry-coordinator ref 'HEAD'", result.stderr)

    def test_validate_docsets_rejects_product_without_release_artifact(self) -> None:
        result = self.validate_prepared_docset_products(
            {
                "registry-unknown": {
                    "version": "v0.9.0",
                    "ref": "f30a541df539c2e16de09733c5944c744a60493c",
                }
            }
        )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "docset v0.9.0 product registry-unknown names no release artifact "
            "in docset-release-artifacts.yaml",
            result.stderr,
        )

    def test_validate_docsets_reads_the_artifact_name_of_the_release(self) -> None:
        for first, succeeds in (("v0.9.0", True), ("v0.10.0", False), ("next", False)):
            with self.subTest(first=first):
                result = self.validate_prepared_docset_products(
                    {
                        "registry-example": {
                            "version": "v0.9.0",
                            "ref": "f30a541df539c2e16de09733c5944c744a60493c",
                        }
                    },
                    artifacts={
                        "applies_from": "v0.9.0",
                        "products": {
                            "registry-stack": "registry-manifest",
                            "registry-example": "earlier-example",
                        },
                        "renamed": {first: {"registry-example": "registry-manifest"}},
                    },
                )

                self.assertEqual(0 if succeeds else 1, result.returncode, result.stderr)
        self.assertIn("docset-release-artifacts.yaml", result.stderr)

    def test_docset_artifact_names_follow_the_release_roster(self) -> None:
        release_roster = load_release_roster()
        module = load_registry_release()
        artifacts = yaml.safe_load(
            (ROOT / "docs/site/src/data/docset-release-artifacts.yaml").read_text(encoding="utf-8")
        )
        for version in ((0, 43, 0), (0, 62, 0), (0, 63, 0), (1, 0, 0)):
            with self.subTest(version=version):
                self.assertEqual(
                    release_roster.release_name(version, "breg-mcp"),
                    module.docset_product_artifacts(artifacts, version)["registry-breg-services"],
                )

    def test_validate_docsets_leaves_docsets_before_applies_from_as_published(
        self,
    ) -> None:
        result = self.validate_prepared_docset_products(
            {},
            **{
                "v0.8.0": {
                    "registry-coordinator": {
                        "version": "v0.8.0",
                        "ref": "f30a541df539c2e16de09733c5944c744a60493c",
                    }
                }
            },
        )

        self.assertEqual(0, result.returncode, result.stderr)

    def test_validate_docsets_requires_release_artifact_map(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            (root / "docset-release-artifacts.yaml").unlink()
            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("docset-release-artifacts.yaml", result.stderr)

    def test_validate_docsets_rejects_unusable_published_release_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["released"] = "v0.8.0"
            data["docsets"][0]["availability"] = "released"
            docsets.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )
            published = root / "published-releases.json"
            published.write_text("[]", encoding="utf-8")

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
                "--published-releases",
                str(published),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("published release metadata is unusable", result.stderr)

    def test_validate_docsets_rejects_missing_release_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, docsets = write_docset_fixture(root)
            empty_manifest_dir = root / "empty-manifests"
            empty_manifest_dir.mkdir()

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(empty_manifest_dir),
                "--docsets",
                str(docsets),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("has no release manifest", result.stderr)

    def test_validate_docsets_rejects_missing_archive_lock_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir, docsets = write_docset_fixture(root)
            archive_lock = root / "archive-lock.yaml"
            archive_lock.write_text(
                yaml.safe_dump(
                    {
                        "schema_version": "registry-docs.archive-lock.v1",
                        "archives": {},
                    }
                ),
                encoding="utf-8",
            )

            result = run_tool(
                "validate-docsets",
                "--manifest-dir",
                str(manifest_dir),
                "--docsets",
                str(docsets),
                "--archive-lock",
                str(archive_lock),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("missing lock-backed docset v0.8.0", result.stderr)

    def test_validate_docsets_accepts_historical_and_dual_tree_archive_locks(
        self,
    ) -> None:
        shapes = (
            {
                "bundle_sha256": "a" * 64,
                "tree_sha256": "b" * 64,
            },
            {
                "bundle_sha256": "a" * 64,
                "root_tree_sha256": "b" * 64,
                "version_tree_sha256": "c" * 64,
            },
        )
        for entry in shapes:
            with self.subTest(fields=sorted(entry)), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                manifest_dir, docsets = write_docset_fixture(root)
                archive_lock = root / "archive-lock.yaml"
                archive_lock.write_text(
                    yaml.safe_dump(
                        {
                            "schema_version": "registry-docs.archive-lock.v1",
                            "archives": {"v0.8.0": entry},
                        },
                        sort_keys=False,
                    ),
                    encoding="utf-8",
                )

                result = run_tool(
                    "validate-docsets",
                    "--manifest-dir",
                    str(manifest_dir),
                    "--docsets",
                    str(docsets),
                    "--archive-lock",
                    str(archive_lock),
                )

            self.assertEqual(0, result.returncode, result.stderr)

    def test_validate_docsets_rejects_mixed_partial_and_open_archive_locks(
        self,
    ) -> None:
        invalid_entries = (
            (
                {
                    "bundle_sha256": "a" * 64,
                    "root_tree_sha256": "b" * 64,
                },
                "must contain exactly",
            ),
            (
                {
                    "bundle_sha256": "a" * 64,
                    "tree_sha256": "b" * 64,
                    "root_tree_sha256": "c" * 64,
                    "version_tree_sha256": "d" * 64,
                },
                "must contain exactly",
            ),
            (
                {
                    "bundle_sha256": "a" * 64,
                    "tree_sha256": "b" * 64,
                    "telemetry": "not promotion data",
                },
                "unknown field telemetry",
            ),
            (
                {
                    "bundle_sha256": "a" * 64,
                    "root_tree_sha256": "b" * 64,
                    "version_tree_sha256": "INVALID",
                },
                "version_tree_sha256 must be 64 lowercase hex characters",
            ),
        )
        for entry, expected in invalid_entries:
            with self.subTest(fields=sorted(entry)), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                manifest_dir, docsets = write_docset_fixture(root)
                archive_lock = root / "archive-lock.yaml"
                archive_lock.write_text(
                    yaml.safe_dump(
                        {
                            "schema_version": "registry-docs.archive-lock.v1",
                            "archives": {"v0.8.0": entry},
                        },
                        sort_keys=False,
                    ),
                    encoding="utf-8",
                )

                result = run_tool(
                    "validate-docsets",
                    "--manifest-dir",
                    str(manifest_dir),
                    "--docsets",
                    str(docsets),
                    "--archive-lock",
                    str(archive_lock),
                )

            self.assertNotEqual(0, result.returncode)
            self.assertIn(expected, result.stderr)

    def test_audit_import_map(self) -> None:
        result = run_tool("audit", "release/manifests/import-map-2026-06-24.yaml")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("audited 7 imports", result.stdout)

    def test_removed_stub_commands_are_not_registered(self) -> None:
        for command in ("classify-warning", "generate-docset", "collect-artifacts"):
            with self.subTest(command=command):
                result = run_tool(command)
                self.assertEqual(2, result.returncode)
                self.assertIn("invalid choice", result.stderr)

    def test_validate_rejects_mismatched_source_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_manifest(Path(tmp), source_tag="v9.9.9")
            result = run_tool("validate", str(manifest))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("stack.source_tag must be v0.19.0", result.stderr)

    def test_validate_rejects_head_for_non_draft_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_manifest(
                Path(tmp), source_ref="HEAD", status="release-candidate"
            )
            result = run_tool("validate", str(manifest))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("stack.source_ref may be HEAD only", result.stderr)

    def test_validate_accepts_active_manifest_without_future_source_or_status(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_manifest(Path(tmp), version="0.19.0")
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            data["stack"].pop("source_ref")
            data["stack"].pop("status")
            manifest.write_text(
                yaml.safe_dump(data, sort_keys=False),
                encoding="utf-8",
            )

            result = run_tool("validate", str(manifest))

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("validated", result.stdout)

    def _manifest_with_externals(self, directory: Path, externals: dict, **kwargs) -> Path:
        if "source_ref" not in kwargs:
            kwargs["source_ref"] = git(ROOT, "rev-parse", "HEAD")
        manifest = write_manifest(directory, **kwargs)
        data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        data["external"].update(externals)
        manifest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        return manifest

    def test_validate_accepts_matching_external_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self._manifest_with_externals(Path(tmp), thunderid_and_authenticator_pins())
            result = run_tool("validate", str(manifest))
        self.assertEqual(0, result.returncode, result.stderr)

    def test_validate_rejects_tag_only_pin_image(self) -> None:
        pins = thunderid_and_authenticator_pins()
        pins["esignet-relay-authenticator"]["images"]["oidc-ui"] = (
            "ghcr.io/registrystack/esignet-oidc-ui:0.6.1"
        )
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self._manifest_with_externals(Path(tmp), pins)
            result = run_tool("validate", str(manifest))
        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "external.esignet-relay-authenticator.images.oidc-ui must be pinned by sha256 digest",
            result.stderr,
        )

    def test_validate_rejects_thunderid_pin_drift(self) -> None:
        pins = thunderid_and_authenticator_pins()
        pins["thunderid"]["images"]["thunderid"] = "ghcr.io/thunder-id/thunderid:1.0.0@sha256:" + "0" * 64
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self._manifest_with_externals(Path(tmp), pins)
            result = run_tool("validate", str(manifest))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("external.thunderid.images.thunderid must equal", result.stderr)

    def test_validate_rejects_pin_without_source_record(self) -> None:
        pins = thunderid_and_authenticator_pins()
        pins["esignet-relay-authenticator"]["ref"] = "not-a-commit"
        pins["esignet-relay-authenticator"]["images"] = {}
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self._manifest_with_externals(Path(tmp), pins)
            result = run_tool("validate", str(manifest))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("external.esignet-relay-authenticator.ref must be a 40-character commit", result.stderr)
        self.assertIn("external.esignet-relay-authenticator.images must be a non-empty object", result.stderr)

    def test_validate_rejects_images_on_an_unclassified_external_entry(self) -> None:
        pins = thunderid_and_authenticator_pins()
        del pins["esignet-relay-authenticator"]["kind"]
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self._manifest_with_externals(Path(tmp), pins)
            result = run_tool("validate", str(manifest))
        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "external.esignet-relay-authenticator declares images and must set kind: image-pin",
            result.stderr,
        )

    def test_validate_rejects_unknown_external_kind(self) -> None:
        pins = thunderid_and_authenticator_pins()
        pins["esignet-relay-authenticator"]["kind"] = "mirror"
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self._manifest_with_externals(Path(tmp), pins)
            result = run_tool("validate", str(manifest))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("external.esignet-relay-authenticator.kind must be image-pin", result.stderr)

    def test_validate_rejects_thunderid_pin_repo_drift(self) -> None:
        pins = thunderid_and_authenticator_pins()
        pins["thunderid"]["repo"] = "example/thunderid-fork"
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self._manifest_with_externals(Path(tmp), pins)
            result = run_tool("validate", str(manifest))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("external.thunderid.repo must equal 'thunder-id/thunderid'", result.stderr)

    def test_validate_accepts_a_digest_without_a_tag(self) -> None:
        pins = thunderid_and_authenticator_pins()
        pins["esignet-relay-authenticator"]["images"]["oidc-ui"] = (
            "ghcr.io/registrystack/esignet-oidc-ui@sha256:" + "2" * 64
        )
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self._manifest_with_externals(Path(tmp), pins)
            result = run_tool("validate", str(manifest))
        self.assertEqual(0, result.returncode, result.stderr)

    def test_validate_docsets_rejects_images_on_a_docset_product(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest_dir, docsets = write_docset_fixture(Path(tmp))
            data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
            data["docsets"][0]["products"]["registry-stack"]["images"] = {
                "x": "ghcr.io/example/x@sha256:" + "1" * 64
            }
            docsets.write_text(yaml.safe_dump(data), encoding="utf-8")
            result = run_tool(
                "validate-docsets",
                "--manifest-dir", str(manifest_dir),
                "--docsets", str(docsets),
            )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("docset v0.8.0 product registry-stack must not declare images", result.stderr)

    def test_validate_requires_thunderid_pin_after_beta_57(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self._manifest_with_externals(
                Path(tmp), {}, version="0.46.0", source_ref=git(ROOT, "rev-parse", "HEAD")
            )
            result = run_tool("validate", str(manifest))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("external.thunderid is required after release 0.45.0", result.stderr)

    def test_validate_requires_thunderid_pin_whatever_external_holds(self) -> None:
        for label, external in (("missing", None), ("list", []), ("text", "none")):
            with self.subTest(external=label), tempfile.TemporaryDirectory() as tmp:
                manifest = write_manifest(
                    Path(tmp), version="0.46.0", source_ref=git(ROOT, "rev-parse", "HEAD")
                )
                data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
                if external is None:
                    del data["external"]
                else:
                    data["external"] = external
                manifest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
                result = run_tool("validate", str(manifest))
                self.assertNotEqual(0, result.returncode)
                self.assertIn("external.thunderid is required after release 0.45.0", result.stderr)

    def test_validate_rejects_unparsable_stack_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_manifest(Path(tmp), version="0.19.0")
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            data["stack"]["version"] = "next"
            data["stack"]["source_tag"] = "vnext"
            manifest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
            result = run_tool("validate", str(manifest))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("version must be canonical semantic version text", result.stderr)

    def test_validate_does_not_require_thunderid_pin_through_beta_57(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self._manifest_with_externals(
                Path(tmp), {}, version="0.45.0", source_ref=git(ROOT, "rev-parse", "HEAD")
            )
            result = run_tool("validate", str(manifest))
        self.assertNotIn("external.thunderid", result.stderr)

    def test_validate_historical_manifests_against_available_source(self) -> None:
        registry_release = load_registry_release()
        for manifest in sorted((ROOT / "release/manifests").glob("registry-stack-*.yaml")):
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            version = data["stack"]["version"]
            if tuple(int(part) for part in str(version).split(".")) < (0, 19, 0):
                continue  # validate refuses pre-v0.19 manifests by design
            with self.subTest(manifest=manifest.name):
                source_tag = data["stack"]["source_tag"]
                tag_target = subprocess.run(
                    [
                        "git",
                        "rev-parse",
                        "--verify",
                        f"refs/tags/{source_tag}^{{}}",
                    ],
                    cwd=ROOT,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                if "source_ref" in data["stack"] or tag_target.returncode == 0:
                    result = run_tool("validate", str(manifest))
                    self.assertEqual(0, result.returncode, result.stderr)
                else:
                    errors = io.StringIO()
                    with redirect_stdout(io.StringIO()), redirect_stderr(errors):
                        result = registry_release.validate_manifest_ci(manifest, None)
                    if manifest.name == "registry-stack-beta-32.yaml":
                        # The manifest was restored after the catalog changed.
                        # Only v0.21.0 binds it to the shipped catalog bytes.
                        self.assertEqual(1, result, errors.getvalue())
                        self.assertEqual(
                            "error: identifier_catalog.sha256 does not match the "
                            "committed catalog bytes\n",
                            errors.getvalue(),
                        )
                    else:
                        self.assertEqual(0, result, errors.getvalue())

    def test_validate_uses_the_thunderid_pin_at_the_manifest_source(self) -> None:
        registry_release = load_registry_release()
        pin_path = registry_release.THUNDERID_VERSION_PIN_PATH
        pin = json.loads((ROOT / pin_path).read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp))
            catalog_path = registry_release.IDENTIFIER_CATALOG_RELATIVE_PATH
            for path in (catalog_path, pin_path):
                (repo / path).parent.mkdir(parents=True, exist_ok=True)
            commit_file(
                repo,
                catalog_path,
                json.dumps({"entries": [{"status": "active"}]}),
            )
            source = commit_file(repo, pin_path, json.dumps(pin))
            manifest = write_manifest(repo, version="0.46.0", source_ref=source)
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            data["external"].update(thunderid_and_authenticator_pins())
            manifest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
            pin["source"]["commit"] = "1" * 40
            commit_file(repo, pin_path, json.dumps(pin))

            recorded = run_tool("validate", str(manifest))
            self.assertEqual(0, recorded.returncode, recorded.stderr)

            del data["stack"]["source_ref"]
            del data["stack"]["status"]
            manifest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
            proposed = run_tool("validate", str(manifest))
            self.assertNotEqual(0, proposed.returncode)
            self.assertIn("external.thunderid.ref must equal", proposed.stderr)

            git(repo, "tag", "v0.46.0", source)
            tagged = run_tool("validate", str(manifest))
            self.assertEqual(0, tagged.returncode, tagged.stderr)

    def test_validate_current_ci_uses_inherited_source_and_refuses_proposed_drift(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = init_repo(Path(tmp))
            catalog_path = root / "products/identifiers/generated/catalog.v1.json"
            catalog_path.parent.mkdir(parents=True)
            catalog_path.write_text(
                json.dumps({"version": 1, "entries": [{"status": "active"}]})
                + "\n",
                encoding="utf-8",
            )
            git(root, "add", str(catalog_path.relative_to(root)))
            git(root, "commit", "-m", "record release catalog")
            catalog_ref = git(root, "rev-parse", "HEAD")
            manifest = write_manifest(
                root,
                version="0.19.1",
                source_ref=catalog_ref,
            )
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            del data["stack"]["source_ref"]
            del data["stack"]["status"]
            manifest_dir = root / "release/manifests"
            manifest_dir.mkdir(parents=True)
            manifest = manifest_dir / "registry-stack-beta-6.yaml"
            manifest.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )
            prepared_manifest = manifest.read_bytes()
            git(root, "add", str(manifest.relative_to(root)))
            git(root, "commit", "-m", "prepare release manifest")
            baseline_ref = git(root, "rev-parse", "HEAD")

            catalog_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "entries": [
                            {"status": "active"},
                            {"status": "active"},
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            git(root, "add", str(catalog_path.relative_to(root)))
            git(root, "commit", "-m", "advance current catalog")
            manifest.write_bytes(prepared_manifest + b"# transient manifest touch\n")
            git(root, "add", str(manifest.relative_to(root)))
            git(root, "commit", "-m", "touch inherited manifest")
            manifest.write_bytes(prepared_manifest)
            git(root, "add", str(manifest.relative_to(root)))
            git(root, "commit", "-m", "restore inherited manifest")

            inherited = run_tool(
                "validate-current-ci",
                "--manifest-dir",
                str(manifest_dir),
                "--base-ref",
                baseline_ref,
            )
            strict = run_tool(
                "validate-current",
                "--manifest-dir",
                str(manifest_dir),
            )

            manifest.write_text(
                manifest.read_text(encoding="utf-8") + "# proposed manifest update\n",
                encoding="utf-8",
            )
            git(root, "add", str(manifest.relative_to(root)))
            git(root, "commit", "-m", "change proposed release manifest")
            proposed = run_tool(
                "validate-current-ci",
                "--manifest-dir",
                str(manifest_dir),
                "--base-ref",
                baseline_ref,
            )

        self.assertEqual(0, inherited.returncode, inherited.stderr)
        self.assertNotEqual(0, strict.returncode)
        self.assertIn(
            "identifier_catalog.sha256 does not match the committed catalog bytes",
            strict.stderr,
        )
        self.assertNotEqual(0, proposed.returncode)
        self.assertIn(
            "identifier_catalog.sha256 does not match the committed catalog bytes",
            proposed.stderr,
        )

    def test_validate_docsets_skips_external_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest_dir, docsets = write_docset_fixture(Path(tmp))
            manifest_path = manifest_dir / "registry-stack-beta-6.yaml"
            data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            data["external"].update(thunderid_and_authenticator_pins())
            manifest_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
            result = run_tool(
                "validate-docsets",
                "--manifest-dir", str(manifest_dir),
                "--docsets", str(docsets),
            )
        self.assertEqual(0, result.returncode, result.stderr)

    def test_validate_current_selects_highest_semver_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _repo, manifest_path, source_sha = _warnings_fixture_repo(
                Path(tmp),
                version="0.92.0",
                release_id="beta-30",
                record_source_ref=False,
            )
            manifest_dir = manifest_path.parent
            _write_fixture_manifest(
                manifest_dir,
                version="0.91.0",
                release_id="beta-29",
                source_ref=source_sha,
                record_source_ref=False,
            )

            result = run_tool(
                "validate-current",
                "--manifest-dir",
                str(manifest_dir),
            )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("beta-30 0.92.0", result.stdout)
        self.assertNotIn("beta-29", result.stdout)

    def test_validate_current_requires_a_release_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = run_tool(
                "validate-current",
                "--manifest-dir",
                tmp,
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("no Registry Stack release manifests found", result.stderr)

    def test_validate_current_rejects_mismatched_release_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest_dir = Path(tmp) / "manifests"
            manifest_dir.mkdir()
            manifest = write_manifest(manifest_dir)
            manifest.rename(manifest_dir / "registry-stack-beta-29.yaml")

            result = run_tool(
                "validate-current",
                "--manifest-dir",
                str(manifest_dir),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "filename registry-stack-beta-29.yaml does not match stack.release 'beta-6'",
            result.stderr,
        )

    def test_validate_current_rejects_invalid_release_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest_dir = Path(tmp) / "manifests"
            manifest_dir.mkdir()
            manifest = write_manifest(manifest_dir)
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            data["stack"]["release"] = "invalid release"
            manifest = manifest_dir / "registry-stack-invalid-release.yaml"
            manifest.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )

            result = run_tool(
                "validate-current",
                "--manifest-dir",
                str(manifest_dir),
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("release ID must start with", result.stderr)

    def test_validate_rejects_partially_removed_legacy_source_state(self) -> None:
        for removed in ("source_ref", "status"):
            with self.subTest(removed=removed), tempfile.TemporaryDirectory() as tmp:
                manifest = write_manifest(Path(tmp))
                data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
                data["stack"].pop(removed)
                manifest.write_text(
                    yaml.safe_dump(data, sort_keys=False),
                    encoding="utf-8",
                )

                result = run_tool("validate", str(manifest))

            self.assertNotEqual(0, result.returncode)
            self.assertIn(
                "must both be present for a historical manifest or both omitted",
                result.stderr,
            )









    def test_validate_requires_exact_v0_19_adopter_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_manifest(Path(tmp), version="0.19.0")
            accepted = run_tool("validate", str(manifest))

            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            del data["artifacts"]["relayctl"]
            data["artifacts"]["registryctl"] = "0.19.0"
            data["artifacts"]["registryctl-installer"] = "0.19.0"
            manifest.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )
            rejected = run_tool("validate", str(manifest))

        self.assertEqual(0, accepted.returncode, accepted.stderr)
        self.assertNotEqual(0, rejected.returncode)
        self.assertIn("missing relayctl", rejected.stderr)
        self.assertIn("unexpected registryctl", rejected.stderr)
        self.assertIn("registryctl-installer", rejected.stderr)

    def test_validate_v0_19_does_not_require_registryctl_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_manifest(Path(tmp), version="0.19.0")
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))

            result = run_tool("validate", str(manifest))

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNotIn("registryctl-image-lock", data["artifacts"])
        self.assertNotIn("registryctl-installer", data["artifacts"])
        self.assertNotIn("registry-docs", data["artifacts"])

    def test_validate_requires_exact_identifier_catalog_after_v0_19_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            catalog_source_ref = git(ROOT, "rev-parse", "HEAD")
            manifest = write_manifest(
                root,
                version="0.19.1",
                source_ref=catalog_source_ref,
            )
            accepted = run_tool("validate", str(manifest))

            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            data["identifier_catalog"]["sha256"] = "0" * 64
            manifest.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )
            mismatched = run_tool("validate", str(manifest))

            missing = write_manifest(
                root,
                version="0.19.1",
                source_ref=catalog_source_ref,
            )
            data = yaml.safe_load(missing.read_text(encoding="utf-8"))
            del data["identifier_catalog"]
            missing.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )
            absent = run_tool("validate", str(missing))

        self.assertEqual(0, accepted.returncode, accepted.stderr)
        self.assertNotEqual(0, mismatched.returncode)
        self.assertIn("does not match the committed catalog bytes", mismatched.stderr)
        self.assertNotEqual(0, absent.returncode)
        self.assertIn("identifier_catalog is required", absent.stderr)

    def test_validate_uses_identifier_catalog_from_recorded_source_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = init_repo(Path(tmp))
            catalog_path = (
                root / "products/identifiers/generated/catalog.v1.json"
            )
            catalog_path.parent.mkdir(parents=True)
            source_catalog = (
                ROOT / "products/identifiers/generated/catalog.v1.json"
            ).read_bytes()
            catalog_path.write_bytes(source_catalog)
            git(root, "add", str(catalog_path.relative_to(root)))
            git(root, "commit", "-m", "record release catalog")
            source_ref = git(root, "rev-parse", "HEAD")
            manifest = write_manifest(
                root,
                version="0.19.1",
                source_ref=source_ref,
                status="released",
            )

            catalog_path.write_text(
                json.dumps({"version": 1, "entries": [{"status": "active"}]})
                + "\n",
                encoding="utf-8",
            )
            accepted = run_tool("validate", str(manifest))

            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            data["identifier_catalog"]["sha256"] = hashlib.sha256(
                catalog_path.read_bytes()
            ).hexdigest()
            manifest.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )
            mismatched = run_tool("validate", str(manifest))

        self.assertEqual(0, accepted.returncode, accepted.stderr)
        self.assertNotEqual(0, mismatched.returncode)
        self.assertIn("does not match the committed catalog bytes", mismatched.stderr)

    def test_validate_refuses_missing_recorded_catalog_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = init_repo(Path(tmp))
            catalog_path = root / "products/identifiers/generated/catalog.v1.json"
            catalog_path.parent.mkdir(parents=True)
            catalog_path.write_text(
                json.dumps({"version": 1, "entries": [{"status": "active"}]})
                + "\n",
                encoding="utf-8",
            )
            git(root, "add", str(catalog_path.relative_to(root)))
            git(root, "commit", "-m", "record release catalog")
            source_ref = git(root, "rev-parse", "HEAD")
            manifest = write_manifest(
                root,
                version="0.19.1",
                source_ref=source_ref,
                status="released",
            )
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            data["stack"]["source_ref"] = "f" * 40
            manifest.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )

            result = run_tool("validate", str(manifest))

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "the identifier catalog is missing from the recorded stack.source_ref",
            result.stderr,
        )

    def test_validate_uses_identifier_catalog_from_existing_source_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = init_repo(Path(tmp))
            catalog_path = root / "products/identifiers/generated/catalog.v1.json"
            catalog_path.parent.mkdir(parents=True)
            catalog_path.write_text(
                json.dumps({"version": 1, "entries": [{"status": "active"}]})
                + "\n",
                encoding="utf-8",
            )
            git(root, "add", str(catalog_path.relative_to(root)))
            git(root, "commit", "-m", "record tagged catalog")
            tagged_source = git(root, "rev-parse", "HEAD")
            git(root, "tag", "v0.19.1")
            manifest = write_manifest(
                root,
                version="0.19.1",
                source_ref=tagged_source,
            )
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            del data["stack"]["source_ref"]
            del data["stack"]["status"]
            manifest.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )

            catalog_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "entries": [
                            {"status": "active"},
                            {"status": "active"},
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            git(root, "add", str(catalog_path.relative_to(root)))
            git(root, "commit", "-m", "advance current catalog")
            accepted = run_tool("validate", str(manifest))

            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            data["identifier_catalog"]["sha256"] = hashlib.sha256(
                catalog_path.read_bytes()
            ).hexdigest()
            data["identifier_catalog"]["entry_count"] = 2
            manifest.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )
            mismatched = run_tool("validate", str(manifest))

        self.assertEqual(0, accepted.returncode, accepted.stderr)
        self.assertNotEqual(0, mismatched.returncode)
        self.assertIn("does not match the committed catalog bytes", mismatched.stderr)

    def test_validate_copied_manifest_uses_tool_repository_source_tag(self) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "tool-repo"
            repo.mkdir()
            init_repo(repo)
            catalog_path = registry_release.IDENTIFIER_CATALOG_RELATIVE_PATH
            (repo / catalog_path).parent.mkdir(parents=True)
            catalog_ref = commit_file(
                repo, catalog_path, '{"entries": [{"id": "first", "status": "active"}]}\n'
            )
            manifest = write_manifest(repo, version="0.19.1", source_ref=catalog_ref)
            data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
            del data["stack"]["source_ref"]
            del data["stack"]["status"]
            prepared = yaml.safe_dump(data, sort_keys=False)
            release_ref = commit_file(repo, manifest.name, prepared)
            commit_file(
                repo, catalog_path, '{"entries": [{"id": "second", "status": "active"}]}\n'
            )
            commit_file(repo, manifest.name, prepared + "# restored release manifest\n")

            errors = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(errors):
                tagless = registry_release.validate_manifest_ci(manifest, None)
            self.assertEqual(1, tagless, errors.getvalue())
            self.assertEqual(
                "error: identifier_catalog.sha256 does not match the committed catalog bytes\n",
                errors.getvalue(),
            )

            git(repo, "tag", "v0.19.1", release_ref)
            copied = Path(tmp) / manifest.name
            copied.write_bytes(manifest.read_bytes())
            output, errors = io.StringIO(), io.StringIO()
            with (
                mock.patch.object(registry_release, "ROOT", repo),
                redirect_stdout(output),
                redirect_stderr(errors),
            ):
                tagged = registry_release.validate(copied)

        self.assertEqual(0, tagged, errors.getvalue())
        self.assertIn("validated", output.getvalue())

    def test_relay_installer_joins_the_exact_inventory_after_v0_19_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            historical = write_manifest(root, version="0.19.0")
            historical_result = run_tool("validate", str(historical))
            historical_data = yaml.safe_load(
                historical.read_text(encoding="utf-8")
            )

            current = write_manifest(
                root,
                version="0.19.1",
                source_ref=git(ROOT, "rev-parse", "HEAD"),
            )
            current_result = run_tool("validate", str(current))
            data = yaml.safe_load(current.read_text(encoding="utf-8"))
            self.assertNotIn("relay-client-node", historical_data["artifacts"])
            self.assertEqual("0.19.1", data["artifacts"]["relay-client-node"])
            self.assertEqual("0.19.1", data["artifacts"]["relay-client-python"])
            del data["artifacts"]["relay-installer"]
            current.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )
            missing_result = run_tool("validate", str(current))

            current = write_manifest(
                root,
                version="0.19.1",
                source_ref=git(ROOT, "rev-parse", "HEAD"),
            )
            data = yaml.safe_load(current.read_text(encoding="utf-8"))
            del data["artifacts"]["registry-docs"]
            current.write_text(
                yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
            )
            missing_docs_result = run_tool("validate", str(current))

        self.assertEqual(0, historical_result.returncode, historical_result.stderr)
        self.assertEqual(0, current_result.returncode, current_result.stderr)
        self.assertNotEqual(0, missing_result.returncode)
        self.assertIn("missing relay-installer", missing_result.stderr)
        self.assertNotEqual(0, missing_docs_result.returncode)
        self.assertIn("missing registry-docs", missing_docs_result.stderr)


    def test_validate_still_rejects_unknown_artifacts_beside_the_evidence_toolset(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_manifest(
                Path(tmp),
                version="0.19.0",
            )
            contents = manifest.read_text(encoding="utf-8")
            contents = contents.replace(
                "evidencectl-installer:", "registry-lab: '0.19.0'\n  evidencectl-installer:"
            )
            manifest.write_text(contents, encoding="utf-8")
            rejected = run_tool("validate", str(manifest))

        self.assertNotEqual(0, rejected.returncode)
        self.assertIn("unexpected registry-lab", rejected.stderr)













    def test_validate_source_accepts_ancestor_source_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp))
            source_ref = commit_file(repo, "source.txt", "source\n")
            commit_file(repo, "release.txt", "release\n")
            git(repo, "tag", "v0.19.0")
            manifest = write_manifest(repo, source_ref=source_ref)

            result = run_tool(
                "validate-source",
                str(manifest),
                "--tag",
                "v0.19.0",
                "--repo",
                str(repo),
                "--default-branch",
                "main",
            )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("validated source lineage", result.stdout)

    def test_validate_source_rejects_mismatched_source_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp))
            source_ref = commit_file(repo, "source.txt", "source\n")
            git(repo, "tag", "v0.19.0")
            manifest = write_manifest(repo, source_ref=source_ref, source_tag="v9.9.9")

            result = run_tool(
                "validate-source",
                str(manifest),
                "--tag",
                "v0.19.0",
                "--repo",
                str(repo),
                "--default-branch",
                "main",
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("does not match checked-out release tag", result.stderr)

    def test_validate_source_rejects_non_ancestor_source_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp))
            commit_file(repo, "main.txt", "main\n")
            git(repo, "checkout", "-b", "side")
            side_ref = commit_file(repo, "side.txt", "side\n")
            git(repo, "checkout", "main")
            commit_file(repo, "release.txt", "release\n")
            git(repo, "tag", "v0.19.0")
            manifest = write_manifest(repo, source_ref=side_ref)

            result = run_tool(
                "validate-source",
                str(manifest),
                "--tag",
                "v0.19.0",
                "--repo",
                str(repo),
                "--default-branch",
                "main",
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("is not an ancestor of release tag target", result.stderr)

    def test_validate_source_allows_draft_not_reachable_from_default_branch(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = init_repo(Path(tmp))
            commit_file(repo, "main.txt", "main\n")
            git(repo, "checkout", "--orphan", "draft")
            commit_file(repo, "draft.txt", "draft\n")
            git(repo, "tag", "v0.19.0")
            manifest = write_manifest(repo, source_ref="HEAD", status="draft")

            result = run_tool(
                "validate-source",
                str(manifest),
                "--tag",
                "v0.19.0",
                "--repo",
                str(repo),
                "--default-branch",
                "main",
            )

        self.assertEqual(0, result.returncode, result.stderr)
































    def test_bind_spdx_subject_adds_digest_bound_described_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spdx = root / "registry-notary.spdx.json"
            spdx.write_text(
                json.dumps(
                    {
                        "spdxVersion": "SPDX-2.3",
                        "name": "syft-registry-notary-output",
                        "documentDescribes": ["SPDXRef-DocumentRoot"],
                        "packages": [
                            {
                                "SPDXID": "SPDXRef-DocumentRoot",
                                "name": "registry-notary",
                                "downloadLocation": "NOASSERTION",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            result = run_tool(
                "bind-spdx-subject",
                str(spdx),
                "--image-name",
                "registry-notary",
                "--digest-ref",
                IMAGE_DIGEST_REF,
            )

            data = json.loads(spdx.read_text(encoding="utf-8"))

        self.assertEqual(0, result.returncode, result.stderr)
        described = set(data["documentDescribes"])
        subject_packages = [
            package for package in data["packages"] if package["SPDXID"] in described
        ]
        self.assertTrue(
            any(package["name"] == IMAGE_DIGEST_REF for package in subject_packages)
        )
        self.assertTrue(
            any(IMAGE_DIGEST in json.dumps(package) for package in subject_packages)
        )

    def test_bind_spdx_file_subject_adds_sha256_bound_described_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spdx = root / "relayctl.spdx.json"
            digest = "a" * 64
            spdx.write_text(
                json.dumps(
                    {
                        "spdxVersion": "SPDX-2.3",
                        "name": "syft-relayctl-output",
                        "documentDescribes": ["SPDXRef-DocumentRoot"],
                        "packages": [
                            {
                                "SPDXID": "SPDXRef-DocumentRoot",
                                "name": "relayctl",
                                "downloadLocation": "NOASSERTION",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            result = run_tool(
                "bind-spdx-file-subject",
                str(spdx),
                "--file-name",
                "relayctl-v0.19.0-linux-amd64",
                "--sha256",
                digest,
            )

            data = json.loads(spdx.read_text(encoding="utf-8"))

        self.assertEqual(0, result.returncode, result.stderr)
        described = set(data["documentDescribes"])
        subject_packages = [
            package for package in data["packages"] if package["SPDXID"] in described
        ]
        self.assertTrue(
            any(
                package["name"] == "relayctl-v0.19.0-linux-amd64"
                and package["checksums"][0]["checksumValue"] == digest
                for package in subject_packages
            )
        )

    def test_configure_line_buffered_stdout_sets_line_buffering(self) -> None:
        registry_release = load_registry_release()
        with mock.patch.object(registry_release.sys.stdout, "reconfigure") as reconfigure:
            registry_release.configure_line_buffered_stdout()

        reconfigure.assert_called_once_with(line_buffering=True)

    def test_main_enables_line_buffering_before_dispatch(self) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as empty_manifest_dir:
            with (
                mock.patch.object(
                    registry_release.sys,
                    "argv",
                    [
                        "registry-release",
                        "validate-current",
                        "--manifest-dir",
                        empty_manifest_dir,
                    ],
                ),
                mock.patch.object(
                    registry_release, "configure_line_buffered_stdout"
                ) as configure,
                redirect_stderr(io.StringIO()),
            ):
                exit_code = registry_release.main()

        configure.assert_called_once_with()
        self.assertEqual(1, exit_code)

    def test_release_tool_prerequisites_reject_absent_and_incapable_tools_offline(
        self,
    ) -> None:
        stdout_sentinel = "HARMLESS_PROBE_STDOUT_SENTINEL"
        stderr_sentinel = "HARMLESS_PROBE_STDERR_SENTINEL"
        failing_probe = (
            "#!/bin/sh\n"
            f'printf "%s\\n" "{stdout_sentinel}"\n'
            f'printf "%s\\n" "{stderr_sentinel}" >&2\n'
            "exit 7\n"
        )
        gh_missing_flags = fake_help_tool(
            ("attestation", "verify", "--help"),
            "  -b, --bundle  -R, --repo  --signer-workflow  --deny-self-hosted-runners\n",
        )
        cosign_missing_flags = fake_help_tool(
            ("verify-blob", "--help"),
            "  --bundle='':  --certificate-identity-regexp='':\n",
        )
        cases = (
            (
                "absent-gh",
                {"cosign": USABLE_COSIGN_SCRIPT},
                ("gh is not installed or not on PATH", "`gh attestation verify`", "v2.68.0"),
                ("cosign is not installed",),
            ),
            (
                "absent-cosign",
                {"gh": USABLE_GH_SCRIPT},
                ("cosign is not installed or not on PATH", "`cosign verify-blob`", "v3.0.4"),
                ("gh is not installed",),
            ),
            (
                "both-absent",
                {},
                (
                    "gh is not installed or not on PATH",
                    "cosign is not installed or not on PATH",
                    "v2.68.0",
                    "v3.0.4",
                ),
                (),
            ),
            (
                "gh-failing-probe",
                {"gh": failing_probe, "cosign": USABLE_COSIGN_SCRIPT},
                ("gh does not support `gh attestation verify`", "exit 7", "v2.68.0"),
                (stdout_sentinel, stderr_sentinel),
            ),
            (
                "gh-missing-flags",
                {"gh": gh_missing_flags, "cosign": USABLE_COSIGN_SCRIPT},
                (
                    "`gh attestation verify` is missing required options",
                    "--signer-digest",
                    "--source-ref",
                    "--source-digest",
                ),
                (),
            ),
            (
                "cosign-failing-probe",
                {"gh": USABLE_GH_SCRIPT, "cosign": failing_probe},
                ("cosign does not support `cosign verify-blob`", "exit 7", "v3.0.4"),
                (stdout_sentinel, stderr_sentinel),
            ),
            (
                "cosign-missing-flags",
                {"gh": USABLE_GH_SCRIPT, "cosign": cosign_missing_flags},
                (
                    "`cosign verify-blob` is missing required options",
                    "--certificate-identity",
                    "--certificate-oidc-issuer",
                ),
                (),
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan_path = root / "candidate-plan.json"
            plan_path.write_text("{}", encoding="utf-8")
            plan_output = root / "must-not-write-candidate-plan.json"
            invocations = (
                (
                    "verify-candidate",
                    "--version", "0.31.1",
                    "--release-id", "beta-44",
                    "--candidate-run", "77",
                    "--repo", str(root),
                    "--plan-output", str(plan_output),
                ),
                ("publish", "--plan", str(plan_path), "--repo", str(root)),
                ("verify-public", "--tag", "v0.31.1", "--repo", str(root)),
            )
            for label, tools, expected, forbidden in cases:
                fake_bin = build_isolated_tool_dir(root / label, tools)
                for argv in invocations:
                    with self.subTest(case=label, command=argv[0]):
                        result = run_tool_with_path(fake_bin, *argv)
                        self.assertEqual(1, result.returncode)
                        self.assertEqual("", result.stdout)
                        self.assertIn(
                            f"error: {argv[0]} requires usable release verification tools",
                            result.stderr,
                        )
                        self.assertIn(
                            'release/OPERATIONS.md, "Operator CLI prerequisites"',
                            result.stderr,
                        )
                        for fragment in expected:
                            self.assertIn(fragment, result.stderr)
                        for fragment in forbidden:
                            self.assertNotIn(fragment, result.stderr)
                        self.assertFalse(plan_output.exists())

    def test_verify_public_cli_checks_gh_attestation_and_cosign_before_git_or_network(
        self,
    ) -> None:
        sentinel = "HARMLESS_PUBLIC_PROBE_SENTINEL"
        failing = f'#!/bin/sh\nprintf "%s\\n" "{sentinel}" >&2\nexit 5\n'
        cases = (
            ("absent-gh", {"cosign": USABLE_COSIGN_SCRIPT}, "gh is not installed or not on PATH"),
            (
                "incapable-gh",
                {"gh": failing, "cosign": USABLE_COSIGN_SCRIPT},
                "gh does not support `gh attestation verify` (exit 5",
            ),
            ("absent-cosign", {"gh": USABLE_GH_SCRIPT}, "cosign is not installed or not on PATH"),
            (
                "incapable-cosign",
                {"gh": USABLE_GH_SCRIPT, "cosign": failing},
                "cosign does not support `cosign verify-blob` (exit 5",
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for label, tools, expected in cases:
                with self.subTest(case=label):
                    git_log = root / f"{label}.git.log"
                    fake_bin = build_isolated_tool_dir(
                        root / label,
                        {
                            **tools,
                            "git": f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{git_log}"\n',
                        },
                    )
                    result = run_tool_with_path(
                        fake_bin, "verify-public", "--tag", "v0.31.1", "--repo", str(root)
                    )
                    self.assertEqual(1, result.returncode)
                    self.assertEqual("", result.stdout)
                    self.assertIn(expected, result.stderr)
                    self.assertNotIn(sentinel, result.stderr)
                    self.assertIn(
                        'release/OPERATIONS.md, "Operator CLI prerequisites"',
                        result.stderr,
                    )
                    self.assertFalse(
                        git_log.exists(), "git must not run when prerequisites fail"
                    )

    def test_release_tool_probes_bound_oserror_diagnostics(self) -> None:
        registry_release = load_registry_release()
        oserror_sentinel = "HARMLESS_OSERROR_SENTINEL"
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = build_isolated_tool_dir(
                Path(tmp) / "oserror-tools",
                {"gh": USABLE_GH_SCRIPT, "cosign": USABLE_COSIGN_SCRIPT},
            )
            with (
                mock.patch.dict(os.environ, {"PATH": str(fake_bin)}),
                mock.patch.object(
                    registry_release.subprocess,
                    "run",
                    side_effect=OSError(oserror_sentinel),
                ),
                self.assertRaises(registry_release.ReleasePlanError) as raised,
            ):
                registry_release.verify_release_tool_prerequisites("verify-candidate")
        message = str(raised.exception)
        self.assertNotIn(oserror_sentinel, message)
        for fragment in (
            "gh could not run `gh attestation verify` probe",
            "cosign could not run `cosign verify-blob` probe",
            "status: cannot execute",
            'release/OPERATIONS.md, "Operator CLI prerequisites"',
        ):
            self.assertIn(fragment, message)

    def test_entry_tool_checks_stop_before_any_write_or_remote_action(self) -> None:
        registry_release = load_registry_release()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = build_isolated_tool_dir(root / "empty-tools", {})
            plan_output = root / "must-not-be-written.json"
            plan_input = root / "candidate-plan.json"
            plan_input.write_text(
                json.dumps(candidate_verification_plan(registry_release)),
                encoding="utf-8",
            )
            calls = (
                (
                    "verify-candidate",
                    ("prepare_selected_context", "refresh_protected_main", "verify_candidate_run", "emit_release_plan"),
                    lambda: registry_release.verify_candidate_for_tag(
                        root, version="0.31.1", release_id="beta-44", candidate_run=77,
                        default_branch="origin/main", repository="registrystack/registry-stack",
                        plan_output=plan_output,
                    ),
                ),
                (
                    "publish",
                    ("load_candidate_verification_plan", "verify_origin_repository", "refresh_protected_main",
                     "ensure_candidate_tag", "dispatch_publication_run"),
                    lambda: registry_release.publish_candidate_plan(
                        root, plan_path=plan_input, repository="registrystack/registry-stack",
                        wait=False, verbose_wait=False,
                    ),
                ),
                (
                    "verify-public",
                    ("verify_origin_repository",),
                    lambda: registry_release.verify_public_command(
                        root, repository="registrystack/registry-stack", tag="v0.31.1",
                    ),
                ),
            )
            with (
                mock.patch.dict(os.environ, {"PATH": str(fake_bin)}),
                mock.patch.object(registry_release.verify_public_release, "verify") as verify_public,
            ):
                for command_name, collaborators, invoke in calls:
                    with (
                        self.subTest(command=command_name),
                        mock.patch.multiple(registry_release, **{name: mock.DEFAULT for name in collaborators}) as mocks,
                        redirect_stdout(io.StringIO()) as out,
                        redirect_stderr(io.StringIO()) as err,
                    ):
                        self.assertEqual(1, invoke())
                        self.assertEqual("", out.getvalue())
                        self.assertIn(f"{command_name} requires usable release verification tools", err.getvalue())
                        for mocked in mocks.values():
                            mocked.assert_not_called()
                verify_public.assert_not_called()
            self.assertFalse(plan_output.exists())

    def test_usable_fake_tools_preserve_existing_machine_output_for_all_three_commands(
        self,
    ) -> None:
        registry_release = load_registry_release()
        source_sha = "a" * 40
        binding = registry_release.release_candidate.render_tag_binding(77, 2, "b" * 64)
        manifest = {
            "release": {"source_sha": source_sha, "tag": "v0.31.1"},
            "workflow": {"revision": "c" * 40, "run_id": 77, "run_attempt": 2},
            "images": [],
        }
        plan = candidate_verification_plan(registry_release)
        publication_run = {
            "id": 88,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/88",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": source_sha,
            "status": "queued",
            "conclusion": None,
            "display_title": registry_release.publication_run_title("v0.31.1", "e" * 32),
        }
        expected_public = {"release_unit": "stack", "status": "verified", "tag": "v0.31.1"}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = build_isolated_tool_dir(
                root / "usable-tools",
                {"gh": USABLE_GH_SCRIPT, "cosign": USABLE_COSIGN_SCRIPT},
            )
            plan_output = root / "candidate-plan.json"
            with mock.patch.dict(os.environ, {"PATH": str(fake_bin)}):
                with (
                    mock.patch.multiple(
                        registry_release,
                        prepare_release_context=mock.MagicMock(
                            return_value={"repo": ROOT, "selected": {"data": {"stack": {}}}}
                        ),
                        refresh_protected_main=mock.MagicMock(return_value=source_sha),
                        verify_candidate_run=mock.MagicMock(return_value=(manifest, binding)),
                        resolve_commit=mock.MagicMock(side_effect=lambda _r, rev, _l: rev),
                        validate_candidate_ancestry=mock.MagicMock(),
                        validate_candidate_source_commit=mock.MagicMock(),
                        verify_absent_tag_and_release=mock.MagicMock(),
                        verify_absent_image_destinations=mock.MagicMock(),
                        candidate_docs_sha256=mock.MagicMock(return_value="d" * 64),
                        verify_identifier_publisher_pin=mock.MagicMock(),
                    ),
                    redirect_stdout(io.StringIO()) as vc_out,
                    redirect_stderr(io.StringIO()) as vc_err,
                ):
                    vc_code = registry_release.verify_candidate_for_tag(
                        ROOT, version="0.31.1", release_id="beta-44", candidate_run=77,
                        default_branch="origin/main", repository="registrystack/registry-stack",
                        plan_output=plan_output,
                    )
                self.assertEqual(0, vc_code, vc_err.getvalue())
                self.assertEqual("ready", json.loads(vc_out.getvalue())["status"])
                self.assertEqual(vc_out.getvalue(), plan_output.read_text(encoding="utf-8"))

                with (
                    mock.patch.multiple(
                        registry_release,
                        load_candidate_verification_plan=mock.MagicMock(return_value=plan),
                        verify_origin_repository=mock.MagicMock(),
                        refresh_protected_main=mock.MagicMock(return_value=source_sha),
                        release_for_tag=mock.MagicMock(return_value=None),
                        remote_candidate_tag=mock.MagicMock(return_value=None),
                        verify_candidate_verification_plan=mock.MagicMock(return_value=({"images": []}, binding)),
                        verify_absent_image_destinations=mock.MagicMock(),
                        verify_identifier_publisher_pin=mock.MagicMock(),
                        ensure_candidate_tag=mock.MagicMock(return_value="pushed"),
                        publication_runs_for_tag=mock.MagicMock(return_value=[]),
                        dispatch_publication_run=mock.MagicMock(return_value=(publication_run, "e" * 32)),
                        validate_main_workflow_run=mock.MagicMock(),
                    ),
                    redirect_stdout(io.StringIO()) as pub_out,
                    redirect_stderr(io.StringIO()) as pub_err,
                ):
                    pub_code = registry_release.publish_candidate_plan(
                        ROOT, plan_path=plan_output, repository="registrystack/registry-stack",
                        wait=False, verbose_wait=False,
                    )
                self.assertEqual(0, pub_code, pub_err.getvalue())
                self.assertEqual("", pub_err.getvalue())
                pub_lines = pub_out.getvalue().splitlines()
                self.assertTrue(pub_lines[0].startswith("release publication: run 88 "))
                self.assertEqual(
                    {
                        "operation": "publish",
                        "publication_run_id": 88,
                        "status": "dispatched",
                        "tag": "v0.31.1",
                        "tag_state": "pushed",
                    },
                    json.loads("\n".join(pub_lines[1:])),
                )

                with (
                    mock.patch.object(registry_release, "verify_origin_repository"),
                    mock.patch.object(registry_release.verify_public_release, "verify", return_value=expected_public),
                    redirect_stdout(io.StringIO()) as vp_out,
                    redirect_stderr(io.StringIO()) as vp_err,
                ):
                    vp_code = registry_release.verify_public_command(
                        ROOT, repository="registrystack/registry-stack", tag="v0.31.1",
                    )
                self.assertEqual(0, vp_code, vp_err.getvalue())
                self.assertEqual("", vp_err.getvalue())
                self.assertEqual(
                    json.dumps(expected_public, indent=2, sort_keys=True) + "\n",
                    vp_out.getvalue(),
                )

    def test_help_and_unrelated_commands_stay_usable_without_gh_or_cosign(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = build_isolated_tool_dir(Path(tmp) / "no-release-tools", {})
            for argv in (
                ("--help",),
                ("verify-candidate", "--help"),
                ("publish", "--help"),
                ("verify-public", "--help"),
                ("validate-current-ci",),
                ("audit", "release/manifests/import-map-2026-06-24.yaml"),
            ):
                with self.subTest(argv=argv):
                    result = run_tool_with_path(fake_bin, *argv)
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertEqual("", result.stderr)


def fake_help_tool(expected_args: tuple[str, ...], help_body: str) -> str:
    checks = " && ".join(f'[ "${i}" = "{arg}" ]' for i, arg in enumerate(expected_args, 1))
    escaped = help_body.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'#!/bin/sh\nif {checks}; then\n  printf "{escaped}"\n  exit 0\nfi\nexit 1\n'


USABLE_GH_SCRIPT = fake_help_tool(
    ("attestation", "verify", "--help"),
    "Flags:\n  -b, --bundle string\n  -R, --repo string\n"
    "  --signer-workflow string\n  --signer-digest string\n"
    "  --source-ref string\n  --source-digest string\n"
    "  --deny-self-hosted-runners[=true|false]\n",
)
USABLE_COSIGN_SCRIPT = fake_help_tool(
    ("verify-blob", "--help"),
    "Flags:\n  --bundle='':\n  --certificate-identity='':\n  --certificate-oidc-issuer='':\n",
)


def build_isolated_tool_dir(directory: Path, tools: dict[str, str]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    if "git" not in tools:
        git_path = shutil.which("git")
        if git_path is not None:
            (directory / "git").symlink_to(git_path)
    for name, body in tools.items():
        path = directory / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)
    return directory


def run_tool_with_path(tool_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=ROOT,
        env={**os.environ, "PATH": str(tool_dir)},
        text=True,
        capture_output=True,
        check=False,
    )


def run_tool(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()


def init_repo(repo: Path) -> Path:
    git(repo, "init", "-b", "main")
    git(repo, "config", "user.email", "release-test@example.invalid")
    git(repo, "config", "user.name", "Release Test")
    return repo




def commit_file(repo: Path, name: str, body: str) -> str:
    path = repo / name
    path.write_text(body, encoding="utf-8")
    git(repo, "add", name)
    git(repo, "commit", "-m", f"add {name}")
    return git(repo, "rev-parse", "HEAD")


def write_manifest(
    directory: Path,
    *,
    source_ref: str = "f30a541df539c2e16de09733c5944c744a60493c",
    source_tag: str | None = None,
    status: str = "release-candidate",
    version: str = "0.19.0",
) -> Path:
    if source_tag is None:
        source_tag = f"v{version}"
    version_tuple = tuple(int(part) for part in version.split("."))
    artifacts = {
        name: version
        for name in (
            "registry-manifest",
            "relay",
            "relayctl",
            "evidence",
            "evidencectl",
            "mint",
            "evidence-oid4vci",
            "evidencectl-installer",
            "evidence-client-node",
            "evidence-client-python",
        )
    }
    if version_tuple >= (0, 19, 1):
        artifacts["relay-installer"] = version
        artifacts["registry-docs"] = version
        artifacts["relay-client-node"] = version
        artifacts["relay-client-python"] = version
    if version_tuple >= (0, 23, 0):
        artifacts["discovery-client-node"] = version
        artifacts["discovery-client-python"] = version
    if version_tuple >= (0, 24, 0):
        artifacts["discovery"] = version
    if version_tuple >= (0, 26, 0):
        artifacts["breg"] = version
        artifacts["bregctl"] = version
        artifacts["breg-installer"] = version
    if version_tuple >= (0, 26, 1):
        for artifact in (
            "evidence-client-node",
            "evidence-client-python",
            "relay-client-node",
            "relay-client-python",
            "discovery-client-node",
            "discovery-client-python",
        ):
            artifacts.pop(artifact, None)
        artifacts["registry-client-node"] = version
        artifacts["registry-client-python"] = version
    if version_tuple >= (0, 30, 0):
        artifacts["casework"] = version
        artifacts["caseworkctl"] = version
        artifacts["casework-installer"] = version
    if version_tuple >= (0, 31, 0):
        artifacts.pop("mint")
    if version_tuple >= (0, 33, 0):
        artifacts["scheduling"] = version
    if version_tuple >= (0, 36, 0):
        artifacts["schedulingctl"] = version
    if load_release_roster().breg_services_in_release(version_tuple):
        artifacts["breg-mcp"] = version
        artifacts["breg-review"] = version
    if load_release_roster().discoveryctl_in_release(version_tuple):
        artifacts["discoveryctl"] = version
    if load_release_roster().render_in_release(version_tuple):
        artifacts["registry-render"] = version
    if load_release_roster().messaging_in_release(version_tuple):
        artifacts["messaging"] = version
        artifacts["messagingctl"] = version
    if load_release_roster().coordinator_binaries_in_release(version_tuple):
        artifacts["coordinator"] = version
        artifacts["coordinatorctl"] = version
    if load_release_roster().adapter_in_release(version_tuple):
        artifacts["adapter"] = version
        artifacts["adapterctl"] = version
    if load_release_roster().documents_in_release(version_tuple):
        artifacts["documents"] = version
        artifacts["documentsctl"] = version
    if version_tuple >= (0, 63, 0):
        artifacts.update({"flow": version, "flow-host": version, "flow-runtime": version})
    if load_release_roster().rstack_in_release(version_tuple):
        artifacts["rstack"] = version
        artifacts["rstack-installer"] = version
    if load_release_roster().language_server_in_release(version_tuple):
        artifacts["registry-language-server"] = version
    if load_release_roster().session_in_release(version_tuple):
        artifacts["registry-session"] = version
    if load_release_roster().evidence_oid4vp_in_release(version_tuple):
        artifacts["evidence-oid4vp"] = version
    if load_release_roster().compact_in_release(version_tuple):
        artifacts["registry-compact"] = version
    if load_release_roster().scheduling_installer_in_release(version_tuple):
        artifacts["scheduling-installer"] = version
    roster = load_release_roster()
    artifacts = {roster.release_name(version_tuple, name): value for name, value in artifacts.items()}
    if version_tuple >= (0, 39, 0):
        artifacts = {name: value for name, value in artifacts.items() if not name.startswith("relay")}
    artifacts.update({f"{name}-installer": version for name in load_release_roster().additional_installers(version_tuple)})
    manifest = {
        "stack": {
            "release": "beta-6",
            "version": version,
            "source_repo": "registrystack/registry-stack",
            "source_ref": source_ref,
            "source_tag": source_tag,
            "status": status,
        },
        "artifacts": artifacts,
        "external": {
            "crosswalk": {
                "repo": "PublicSchema/crosswalk",
                "ref": "1d44ec735fdc8a7c719264b339574371e8330337",
                "status": "tested external input",
            },
        },
    }
    if version_tuple >= (0, 19, 1):
        catalog_relative_path = "products/identifiers/generated/catalog.v1.json"
        repository_result = subprocess.run(
            ["git", "-C", str(directory), "rev-parse", "--show-toplevel"],
            check=False,
            capture_output=True,
            text=True,
        )
        if repository_result.returncode == 0:
            repository = Path(repository_result.stdout.strip())
        else:
            repository = ROOT
        catalog_result = subprocess.run(
            ["git", "-C", str(repository), "show", f"{source_ref}:{catalog_relative_path}"],
            check=True,
            capture_output=True,
        )
        catalog_bytes = catalog_result.stdout
        catalog = json.loads(catalog_bytes)
        manifest["identifier_catalog"] = {
            "path": catalog_relative_path,
            "sha256": hashlib.sha256(catalog_bytes).hexdigest(),
            "entry_count": len(catalog["entries"]),
        }
    path = directory / "release-manifest.yaml"
    path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    return path


def thunderid_and_authenticator_pins() -> dict[str, dict]:
    """The two external pins a release carries, with ThunderID read from its tooling pin."""
    thunderid = json.loads(
        (ROOT / "crates/registry-thunderid-tooling/thunderid-version.json").read_text(
            encoding="utf-8"
        )
    )
    return {
        "thunderid": {
            "kind": "image-pin",
            "repo": "thunder-id/thunderid",
            "ref": thunderid["source"]["commit"],
            "version": thunderid["version"],
            "images": {"thunderid": thunderid["image"]},
        },
        "esignet-relay-authenticator": {
            "kind": "image-pin",
            "repo": "registrystack/esignet-relay-authenticator",
            "ref": "9030f38aac2c85b2e7a2980ec23e2f8e72da97ff",
            "version": "0.6.1",
            "images": {
                "authenticator": "ghcr.io/registrystack/esignet-relay-authenticator:0.6.1@sha256:"
                + "826ff864a981379dbbdd9bff0f663cd4c1952a1f1fa7c84a076bccce58931dd4",
                "oidc-ui": "ghcr.io/registrystack/esignet-oidc-ui:0.6.1@sha256:"
                + "2629150e0733ad443d1e563d48790922c88968e93bbf5989a1b9c1974bc109c7",
            },
        },
    }


def write_docset_fixture(root: Path) -> tuple[Path, Path]:
    manifest_dir = root / "manifests"
    manifest_dir.mkdir()
    manifest = write_manifest(manifest_dir, version="0.8.0")
    manifest.rename(manifest_dir / "registry-stack-beta-6.yaml")
    docsets = root / "docsets.yaml"
    docsets.write_text(
        yaml.safe_dump(
            {
                "current": "latest",
                "docsets": [
                    {
                        "id": "v0.8.0",
                        "status": "archived",
                        "source": "registry-stack-v0.8.0",
                        "products": {
                            "registry-stack": {
                                "version": "v0.8.0",
                                "ref": "f30a541df539c2e16de09733c5944c744a60493c",
                            },
                            "crosswalk": {
                                "version": "crosswalk-core-v0.2.0",
                                "ref": "1d44ec735fdc8a7c719264b339574371e8330337",
                            },
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (root / "archive-lock.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": "registry-docs.archive-lock.v1",
                "archives": {
                    "v0.8.0": {
                        "bundle_sha256": "a" * 64,
                        "tree_sha256": "b" * 64,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    (root / "docset-release-artifacts.yaml").write_text(
        yaml.safe_dump(
            {
                "applies_from": "v0.9.0",
                "products": {
                    "registry-stack": "registry-manifest",
                    "registry-coordinator": "coordinator",
                },
            }
        ),
        encoding="utf-8",
    )
    return manifest_dir, docsets


def write_published_releases(root: Path, *tags: str) -> Path:
    """Write GitHub release metadata carrying a docs archive for each tag."""

    releases = []
    for index, tag in enumerate(tags):
        archive = f"registry-docs-{tag}.tar.gz"
        releases.append(
            {
                "tag_name": tag,
                "draft": False,
                "prerelease": False,
                "published_at": f"2026-0{index + 1}-01T00:00:00Z",
                "assets": [
                    {"name": archive, "digest": f"sha256:{'c' * 64}"},
                    {"name": "SHA256SUMS"},
                    {"name": f"registry-stack-{tag}-SHA256SUMS.sigstore.json"},
                ],
            }
        )
    path = root / "published-releases.json"
    path.write_text(json.dumps(releases), encoding="utf-8")
    return path


def write_prepared_next_release(
    root: Path,
    manifest_dir: Path,
    docsets: Path,
    version: str = "0.9.0",
    release_id: str = "beta-7",
) -> None:
    """Add a prepared release note, manifest, and docset to a docset fixture.

    Release preparation writes the note and the manifest before the tag
    exists, so nothing here is published. The released selector must not
    move because of any of it.
    """

    notes_dir = root / "notes"
    notes_dir.mkdir(exist_ok=True)
    (notes_dir / f"v{version}.md").write_text(f"# v{version}\n", encoding="utf-8")
    prepared = write_manifest(manifest_dir, version=version, status="draft")
    prepared.rename(manifest_dir / f"registry-stack-{release_id}.yaml")
    data = yaml.safe_load(docsets.read_text(encoding="utf-8"))
    data["docsets"].append(
        {
            "id": f"v{version}",
            "status": "draft",
            "availability": "candidate",
            "source": f"registry-stack-v{version}",
            "products": {
                "registry-stack": {
                    "version": f"v{version}",
                    "ref": "f30a541df539c2e16de09733c5944c744a60493c",
                },
                "crosswalk": {
                    "version": "crosswalk-core-v0.2.0",
                    "ref": "1d44ec735fdc8a7c719264b339574371e8330337",
                },
            },
        }
    )
    docsets.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
















_WARNINGS_OMITTED = object()
SYNTHETIC_COMPAT_NOTES = (
    "# Registry Stack v0.60.0\n\n"
    "## Compatibility and upgrade\n\n"
    "### Runtime configuration files (breaking)\n\n"
    "Ensure production runtime configuration files are not writable by group or other.\n"
)


def _write_fixture_manifest(
    manifest_dir: Path,
    *,
    version: str,
    release_id: str,
    source_ref: str,
    warnings: object = _WARNINGS_OMITTED,
    record_source_ref: bool = True,
) -> Path:
    """Write one named release manifest inside a synthetic fixture repository."""
    manifest_dir.mkdir(parents=True, exist_ok=True)
    generated = write_manifest(manifest_dir, version=version, source_ref=source_ref)
    data = yaml.safe_load(generated.read_text(encoding="utf-8"))
    data["stack"]["release"] = release_id
    if not record_source_ref:
        data["stack"].pop("source_ref", None)
        data["stack"].pop("status", None)
    data["external"].update(thunderid_and_authenticator_pins())
    if warnings is not _WARNINGS_OMITTED:
        data["warnings"] = warnings
    manifest_path = manifest_dir / f"registry-stack-{release_id}.yaml"
    generated.unlink()
    manifest_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return manifest_path


def _warnings_fixture_repo(
    root: Path,
    *,
    version: str = "0.60.0",
    release_id: str = "beta-74",
    products: tuple[str, ...] = ("breg", "casework", "evidence", "booking", "document-generation", "platform"),
    changelogs: dict[str, str] | None = None,
    notes_body: str | None = None,
    warnings: object = _WARNINGS_OMITTED,
    record_source_ref: bool = True,
) -> tuple[Path, Path, str]:
    """Create a synthetic git repository for manifest warnings validation tests."""
    repo_dir = root / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    repo = init_repo(repo_dir)
    registry_release = load_registry_release()
    catalog_path = registry_release.IDENTIFIER_CATALOG_RELATIVE_PATH
    pin_path = registry_release.THUNDERID_VERSION_PIN_PATH
    (repo / catalog_path).parent.mkdir(parents=True, exist_ok=True)
    (repo / pin_path).parent.mkdir(parents=True, exist_ok=True)
    (repo / catalog_path).write_text(
        json.dumps({"version": 1, "entries": [{"status": "active"}]}) + "\n",
        encoding="utf-8",
    )
    (repo / pin_path).write_text(
        (ROOT / pin_path).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    for product in products:
        product_dir = repo / "products" / product
        product_dir.mkdir(parents=True, exist_ok=True)
        changelog_text = (
            changelogs[product]
            if changelogs is not None and product in changelogs
            else f"# Changelog\n\n## {version}\n\n- Routine change.\n"
        )
        (product_dir / "CHANGELOG.md").write_text(changelog_text, encoding="utf-8")
    if notes_body is not None:
        notes_path = repo / "release" / "notes" / f"v{version}.md"
        notes_path.parent.mkdir(parents=True, exist_ok=True)
        notes_path.write_text(notes_body, encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "fixture snapshot")
    source_sha = git(repo, "rev-parse", "HEAD")

    manifest_path = _write_fixture_manifest(
        repo / "release" / "manifests",
        version=version,
        release_id=release_id,
        source_ref=source_sha,
        warnings=warnings,
        record_source_ref=record_source_ref,
    )
    return repo, manifest_path, source_sha


def _validate_warnings_fixture(**kwargs: object) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as tmp:
        _repo, manifest_path, _sha = _warnings_fixture_repo(Path(tmp), **kwargs)
        return run_tool("validate", str(manifest_path))


def _synthetic_breaking_warning(**overrides: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "code": "runtime-config-file-permissions",
        "classification": "breaking-change",
        "surface": "configuration",
        "products": ["breg", "casework", "evidence", "booking", "document-generation"],
        "detail": (
            "BReg, Casework, Evidence, Scheduling and Render refuse a production "
            "runtime configuration file that another local user can write. "
            "Development postures are unchanged."
        ),
        "action": (
            "Make each runtime configuration file and every parent directory owned by "
            "root or the runtime user, and remove group and other write permission."
        ),
        "notes": "Runtime configuration files (breaking)",
        "example": {
            "file": "BReg runtime file",
            "before": "-rw-rw-r--  registry  staff  runtime.yaml",
            "after": "-rw-r-----  root  registry  runtime.yaml",
        },
        "check": [
            "examplectl check --runtime-config runtime.yaml",
        ],
    }
    entry.update(overrides)
    return entry


class PublicationRecordTest(TestCase):
    def test_reference_chart_app_version_names_the_newest_published_release(self) -> None:
        # Recording a publication moves the chart's appVersion with the
        # manifest status, as release/OPERATIONS.md lists.
        released = []
        for path in (ROOT / "release/manifests").glob("registry-stack-*.yaml"):
            stack = yaml.safe_load(path.read_text(encoding="utf-8"))["stack"]
            if stack.get("status") == "released":
                released.append(tuple(int(part) for part in stack["version"].split(".")))
        newest = ".".join(str(part) for part in max(released))
        chart = yaml.safe_load(
            (ROOT / "deploy/helm/registry-stack/Chart.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(newest, chart["appVersion"])


class PublisherCheckBreakTest(TestCase):
    """Validation of the field that announces a release the previous rstack refuses."""

    def validate(self, field: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            _repo, manifest_path, _sha = _warnings_fixture_repo(Path(tmp))
            with manifest_path.open("a", encoding="utf-8") as manifest:
                manifest.write(field)
            return run_tool("validate", str(manifest_path))

    def test_a_reason_is_accepted(self) -> None:
        result = self.validate(
            "publisher_check_break:\n  reason: The signing job moves to another workflow.\n"
        )
        self.assertEqual(0, result.returncode, result.stderr)

    def test_a_field_without_a_reason_is_refused(self) -> None:
        for field in (
            "publisher_check_break:\n",
            "publisher_check_break: true\n",
            "publisher_check_break: {}\n",
            "publisher_check_break: {reason: ''}\n",
            "publisher_check_break: {reason: '  '}\n",
            "publisher_check_break: {reason: 7}\n",
        ):
            with self.subTest(field=field):
                result = self.validate(field)
                self.assertEqual(1, result.returncode, result.stdout)
                self.assertIn("publisher_check_break", result.stderr)
                self.assertIn("reason", result.stderr)

    def test_another_field_is_refused(self) -> None:
        result = self.validate("publisher_check_break: {reason: Moved., skip: true}\n")
        self.assertEqual(1, result.returncode, result.stdout)
        self.assertIn("unknown field(s) skip", result.stderr)


class WarningsValidationTest(TestCase):
    """Validation coverage for structured release manifest warnings from 0.60.0 onward."""

    def test_warnings_changelog_breaking_without_entry_refused(self) -> None:
        """A versioned - BREAKING: changelog line requires at least one breaking-* warning."""
        breaking_line = "- BREAKING: Remove group write access on production runtime files."
        nonbreaking_entry = [
            {
                "code": "hosted-publication-held",
                "classification": "hosted-gate-held",
                "detail": "Hosted publication remains held pending review.",
            }
        ]
        for label, heading in (
            ("plain", "## 0.60.0"),
            ("bracketed", "## [0.60.0]"),
            ("v-prefixed-dated", "## v0.60.0 - 2026-12-14"),
        ):
            for manifest_label, warnings_value in (
                ("omitted", _WARNINGS_OMITTED),
                ("empty-list", []),
                ("nonbreaking-only", nonbreaking_entry),
            ):
                with self.subTest(heading=label, warnings=manifest_label):
                    result = _validate_warnings_fixture(
                        changelogs={"breg": f"# Changelog\n\n{heading}\n\n{breaking_line}\n"},
                        warnings=warnings_value,
                    )
                    self.assertEqual(1, result.returncode, result.stdout)
                    for fragment in (
                        "release/manifests/registry-stack-beta-74.yaml",
                        "products/breg/CHANGELOG.md:5",
                        breaking_line,
                        "breaking-",
                    ):
                        self.assertIn(fragment, result.stderr)

        # - BREAKING: in other versions or inside fenced code blocks does not require a 0.60.0 entry.
        non_matching = _validate_warnings_fixture(
            changelogs={
                "breg": (
                    "# Changelog\n\n## Unreleased\n\n- BREAKING: Future change.\n\n"
                    "## 0.60.0\n\n- Routine fix.\n\n```markdown\n- BREAKING: Fenced example.\n```\n\n"
                    "## 0.59.0\n\n- BREAKING: Previous release change.\n"
                ),
            },
        )
        self.assertEqual(0, non_matching.returncode, non_matching.stderr)

        # Multiple products with - BREAKING: lines pass with one valid breaking entry overall.
        multi_product = _validate_warnings_fixture(
            changelogs={
                "breg": "# Changelog\n\n## 0.60.0\n\n- BREAKING: First change.\n",
                "platform": "# Changelog\n\n## 0.60.0\n\n- BREAKING: Second change.\n",
            },
            notes_body=SYNTHETIC_COMPAT_NOTES,
            warnings=[_synthetic_breaking_warning()],
        )
        self.assertEqual(0, multi_product.returncode, multi_product.stderr)

    def test_warnings_per_product_unreleased_fallback(self) -> None:
        """Absent version sections fall back to Unreleased per product; present sections suppress it."""
        breaking_line = "- BREAKING: Require strict runtime config ownership."
        for label, heading in (
            ("plain-unreleased", "## Unreleased"),
            ("bracketed-unreleased", "## [Unreleased]"),
        ):
            with self.subTest(unreleased=label):
                # Mixed products: platform has a clean 0.60.0 section, breg has only Unreleased.
                refused = _validate_warnings_fixture(
                    changelogs={
                        "platform": "# Changelog\n\n## [0.60.0]\n\n- Routine change.\n",
                        "breg": f"# Changelog\n\n{heading}\n\n{breaking_line}\n\n## 0.59.0\n\n- Earlier.\n",
                    },
                )
                self.assertEqual(1, refused.returncode, refused.stdout)
                for fragment in (
                    "release/manifests/registry-stack-beta-74.yaml",
                    "products/breg/CHANGELOG.md:5",
                    "from Unreleased",
                    breaking_line,
                    "breaking-",
                ):
                    self.assertIn(fragment, refused.stderr)

                # Adding a valid breaking warning satisfies the Unreleased fallback check.
                accepted = _validate_warnings_fixture(
                    changelogs={
                        "platform": "# Changelog\n\n## [0.60.0]\n\n- Routine change.\n",
                        "breg": f"# Changelog\n\n{heading}\n\n{breaking_line}\n",
                    },
                    notes_body=SYNTHETIC_COMPAT_NOTES,
                    warnings=[_synthetic_breaking_warning()],
                )
                self.assertEqual(0, accepted.returncode, accepted.stderr)

        # Empty requested version section suppresses Unreleased fallback on that product.
        for label, heading in (("plain", "## 0.60.0"), ("bracketed", "## [0.60.0]")):
            with self.subTest(empty_version=label):
                suppressed = _validate_warnings_fixture(
                    changelogs={
                        "breg": (
                            f"# Changelog\n\n## Unreleased\n\n{breaking_line}\n\n"
                            f"{heading}\n\n## 0.59.0\n\n- Earlier.\n"
                        ),
                    },
                )
                self.assertEqual(0, suppressed.returncode, suppressed.stderr)

        # Fenced lines inside Unreleased neither trigger a refusal nor fake a version heading.
        fenced_only = _validate_warnings_fixture(
            changelogs={
                "breg": (
                    "# Changelog\n\n## Unreleased\n\n```markdown\n"
                    "- BREAKING: Fenced example.\n```\n"
                ),
            },
        )
        self.assertEqual(0, fenced_only.returncode, fenced_only.stderr)

        fenced_heading = _validate_warnings_fixture(
            changelogs={
                "breg": (
                    "# Changelog\n\n## Unreleased\n\n```markdown\n"
                    f"## 0.60.0\n```\n\n{breaking_line}\n"
                ),
            },
        )
        self.assertEqual(1, fenced_heading.returncode, fenced_heading.stdout)
        self.assertIn("products/breg/CHANGELOG.md:9", fenced_heading.stderr)
        self.assertIn("from Unreleased", fenced_heading.stderr)

        # Pre-0.60.0 manifests remain unchecked even with Unreleased - BREAKING: lines.
        pre_060 = _validate_warnings_fixture(
            version="0.59.0",
            release_id="beta-73",
            changelogs={"breg": f"# Changelog\n\n## Unreleased\n\n{breaking_line}\n"},
        )
        self.assertEqual(0, pre_060.returncode, pre_060.stderr)

        # Snapshot selection still wins over working-tree edits for Unreleased fallback.
        with tempfile.TemporaryDirectory() as tmp:
            repo, manifest_path, _sha = _warnings_fixture_repo(
                Path(tmp),
                changelogs={"breg": f"# Changelog\n\n## Unreleased\n\n{breaking_line}\n"},
                record_source_ref=True,
            )
            (repo / "products/breg/CHANGELOG.md").write_text(
                "# Changelog\n\n## 0.60.0\n\n- Routine fix.\n",
                encoding="utf-8",
            )
            snapshot = run_tool("validate", str(manifest_path))
            self.assertEqual(1, snapshot.returncode, snapshot.stdout)
            self.assertIn("products/breg/CHANGELOG.md:5", snapshot.stderr)
            self.assertIn("from Unreleased", snapshot.stderr)

    def test_warnings_pre_060_manifest_is_not_checked(self) -> None:
        """Manifests below 0.60.0 skip structured warnings schema and cross-checks."""
        for label, warnings_value in (
            ("free-form", [{"code": "legacy_freeform", "classification": "custom-legacy", "detail": "Old format."}]),
            ("absent", _WARNINGS_OMITTED),
        ):
            with self.subTest(warnings=label):
                result = _validate_warnings_fixture(
                    version="0.59.0",
                    release_id="beta-73",
                    changelogs={"breg": "# Changelog\n\n## 0.59.0\n\n- BREAKING: Historical change.\n"},
                    warnings=warnings_value,
                )
                self.assertEqual(0, result.returncode, result.stderr)

    def test_warnings_unknown_classification_refused(self) -> None:
        """Unknown classifications are refused; closed breaking and nonbreaking sets are accepted."""
        unknown = _validate_warnings_fixture(
            warnings=[{"code": "legacy-notice", "classification": "deprecation", "detail": "Unknown value."}],
        )
        self.assertEqual(1, unknown.returncode, unknown.stdout)
        for fragment in (
            "release/manifests/registry-stack-beta-74.yaml",
            "legacy-notice",
            "classification",
            "breaking-change",
            "hosted-gate-held",
        ):
            self.assertIn(fragment, unknown.stderr)

        # Non-breaking classifications pass with base keys only and refuse breaking-only fields.
        for classification in ("hosted-gate-held", "adopter-gate-pending", "failed-train-recorded"):
            with self.subTest(nonbreaking=classification), tempfile.TemporaryDirectory() as tmp:
                _repo, manifest_path, _sha = _warnings_fixture_repo(
                    Path(tmp),
                    warnings=[
                        {
                            "code": f"gate-{classification}",
                            "classification": classification,
                            "detail": "Gate status recorded for this release.",
                        }
                    ],
                )
                valid = run_tool("validate", str(manifest_path))
                self.assertEqual(0, valid.returncode, valid.stderr)

                data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
                data["warnings"][0]["surface"] = "cli"
                manifest_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
                extra = run_tool("validate", str(manifest_path))
                self.assertEqual(1, extra.returncode, extra.stdout)
                self.assertIn(f"gate-{classification}", extra.stderr)
                self.assertIn("surface", extra.stderr)

        for classification in (
            "breaking-change",
            "breaking-product-replacement",
            "breaking-product-retirement",
        ):
            with self.subTest(breaking=classification):
                valid = _validate_warnings_fixture(
                    changelogs={"breg": "# Changelog\n\n## 0.60.0\n\n- BREAKING: Change.\n"},
                    notes_body=SYNTHETIC_COMPAT_NOTES,
                    warnings=[_synthetic_breaking_warning(classification=classification)],
                )
                self.assertEqual(0, valid.returncode, valid.stderr)

    def test_warnings_breaking_entry_requires_migration_fields(self) -> None:
        """Breaking entries require each migration field and refuse unknown fields."""
        for missing_field in ("surface", "products", "action", "notes", "check"):
            with self.subTest(missing=missing_field):
                entry = _synthetic_breaking_warning()
                del entry[missing_field]
                result = _validate_warnings_fixture(notes_body=SYNTHETIC_COMPAT_NOTES, warnings=[entry])
                self.assertEqual(1, result.returncode, result.stdout)
                for fragment in (
                    "release/manifests/registry-stack-beta-74.yaml",
                    "runtime-config-file-permissions",
                    missing_field,
                ):
                    self.assertIn(fragment, result.stderr)

        extra = _validate_warnings_fixture(
            notes_body=SYNTHETIC_COMPAT_NOTES,
            warnings=[_synthetic_breaking_warning(unexpected="nope")],
        )
        self.assertEqual(1, extra.returncode, extra.stdout)
        self.assertIn("unexpected", extra.stderr)

    def test_warnings_configuration_surface_requires_example(self) -> None:
        """Configuration breaking entries require example; other surfaces accept it optionally."""
        no_example = _synthetic_breaking_warning()
        del no_example["example"]
        missing = _validate_warnings_fixture(notes_body=SYNTHETIC_COMPAT_NOTES, warnings=[no_example])
        self.assertEqual(1, missing.returncode, missing.stdout)
        self.assertIn("runtime-config-file-permissions", missing.stderr)
        self.assertIn("example", missing.stderr)

        # Empty after is permitted when a key is removed without a replacement.
        removed_key = _validate_warnings_fixture(
            notes_body=SYNTHETIC_COMPAT_NOTES,
            warnings=[
                _synthetic_breaking_warning(
                    example={"file": "BReg runtime file", "before": "legacyKey: true", "after": ""}
                )
            ],
        )
        self.assertEqual(0, removed_key.returncode, removed_key.stderr)

        for surface in ("http", "sdk", "cli", "state", "deployment"):
            with self.subTest(surface=surface), tempfile.TemporaryDirectory() as tmp:
                entry = _synthetic_breaking_warning(surface=surface)
                del entry["example"]
                _repo, manifest_path, _sha = _warnings_fixture_repo(
                    Path(tmp),
                    notes_body=SYNTHETIC_COMPAT_NOTES,
                    warnings=[entry],
                )
                valid = run_tool("validate", str(manifest_path))
                self.assertEqual(0, valid.returncode, valid.stderr)

                data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
                data["warnings"][0]["example"] = {"file": "f", "before": "x"}
                manifest_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
                bad_example = run_tool("validate", str(manifest_path))
                self.assertEqual(1, bad_example.returncode, bad_example.stdout)
                self.assertIn("after", bad_example.stderr)

    def test_warnings_unknown_product_refused(self) -> None:
        """Breaking entries refuse unknown and duplicate product directory names."""
        unknown = _validate_warnings_fixture(
            notes_body=SYNTHETIC_COMPAT_NOTES,
            warnings=[_synthetic_breaking_warning(products=["breg", "no-such-product"])],
        )
        self.assertEqual(1, unknown.returncode, unknown.stdout)
        for fragment in (
            "release/manifests/registry-stack-beta-74.yaml",
            "runtime-config-file-permissions",
            "no-such-product",
            "products/",
        ):
            self.assertIn(fragment, unknown.stderr)

        dup = _validate_warnings_fixture(
            notes_body=SYNTHETIC_COMPAT_NOTES,
            warnings=[_synthetic_breaking_warning(products=["breg", "breg"])],
        )
        self.assertEqual(1, dup.returncode, dup.stdout)
        self.assertIn("duplicates", dup.stderr)
        self.assertIn("breg", dup.stderr)

    def test_warnings_notes_heading_must_exist(self) -> None:
        """Breaking notes must match a ### heading under ## Compatibility and upgrade without extra prose rules."""
        ok = _validate_warnings_fixture(
            notes_body=(
                "# Registry Stack v0.60.0\n\n## Compatibility and upgrade\n\n"
                "### Runtime configuration files\n\nProse without any command snippet.\n\n"
                "### Unclaimed section (breaking)\n\nNo manifest entry names this heading.\n"
            ),
            warnings=[
                _synthetic_breaking_warning(
                    notes="Runtime configuration files",
                    check=["examplectl verify --config runtime.yaml"],
                )
            ],
        )
        self.assertEqual(0, ok.returncode, ok.stderr)

        failure_cases = (
            ("missing-notes-file", None),
            ("missing-compat-section", "# Registry Stack v0.60.0\n\n## Highlights\n\n### Runtime configuration files\n"),
            (
                "heading-under-wrong-section",
                "# Registry Stack v0.60.0\n\n## Compatibility and upgrade\n\n### Other heading\n\n"
                "## Highlights\n\n### Runtime configuration files\n",
            ),
            (
                "level-4-heading",
                "# Registry Stack v0.60.0\n\n## Compatibility and upgrade\n\n#### Runtime configuration files\n",
            ),
            (
                "fenced-heading",
                "# Registry Stack v0.60.0\n\n## Compatibility and upgrade\n\n```md\n### Runtime configuration files\n```\n",
            ),
        )
        for label, notes_body in failure_cases:
            with self.subTest(case=label):
                result = _validate_warnings_fixture(
                    notes_body=notes_body,
                    warnings=[_synthetic_breaking_warning(notes="Runtime configuration files")],
                )
                self.assertEqual(1, result.returncode, result.stdout)
                for fragment in (
                    "runtime-config-file-permissions",
                    "release/notes/v0.60.0.md",
                    "Compatibility and upgrade",
                ):
                    self.assertIn(fragment, result.stderr)

    def test_warnings_duplicate_code_refused(self) -> None:
        """Duplicate warning codes and non-kebab-case codes are refused."""
        dup = _validate_warnings_fixture(
            notes_body=SYNTHETIC_COMPAT_NOTES,
            warnings=[
                _synthetic_breaking_warning(code="same-code"),
                _synthetic_breaking_warning(code="same-code"),
            ],
        )
        self.assertEqual(1, dup.returncode, dup.stdout)
        for fragment in ("release/manifests/registry-stack-beta-74.yaml", "same-code", "duplicate"):
            self.assertIn(fragment, dup.stderr)

        for bad_code in ("Upper-Case", "snake_case", "has space", "-leading", "trailing-", "double--dash", ""):
            with self.subTest(code=bad_code):
                result = _validate_warnings_fixture(
                    notes_body=SYNTHETIC_COMPAT_NOTES,
                    warnings=[_synthetic_breaking_warning(code=bad_code)],
                )
                self.assertEqual(1, result.returncode, result.stdout)
                self.assertIn("kebab-case", result.stderr)

    def test_warnings_valid_worked_example_passes_validate_and_validate_current(self) -> None:
        """A complete structured breaking warning passes both validate and validate-current."""
        with tempfile.TemporaryDirectory() as tmp:
            repo, manifest_path, _sha = _warnings_fixture_repo(
                Path(tmp),
                changelogs={
                    "breg": "# Changelog\n\n## 0.60.0\n\n- BREAKING: Tighten runtime config permissions.\n",
                },
                notes_body=SYNTHETIC_COMPAT_NOTES,
                warnings=[_synthetic_breaking_warning()],
            )
            direct = run_tool("validate", str(manifest_path))
            current = run_tool("validate-current", "--manifest-dir", str(repo / "release" / "manifests"))
        self.assertEqual(0, direct.returncode, direct.stderr)
        self.assertEqual(0, current.returncode, current.stderr)

    def test_warnings_optional_when_no_breaking_changelog_or_gate(self) -> None:
        """warnings may be omitted or empty when no breaking changelog line or gate exists."""
        for label, warnings_value in (("omitted", _WARNINGS_OMITTED), ("empty", [])):
            with self.subTest(case=label):
                result = _validate_warnings_fixture(notes_body=None, warnings=warnings_value)
                self.assertEqual(0, result.returncode, result.stderr)

    def test_warnings_honors_source_ref_and_tag_over_working_tree(self) -> None:
        """Recorded source_ref, local tag, and inherited CI source ref win over differing working files."""
        with tempfile.TemporaryDirectory() as tmp:
            repo, manifest_path, source_sha = _warnings_fixture_repo(
                Path(tmp),
                changelogs={"breg": "# Changelog\n\n## 0.60.0\n\n- BREAKING: Change.\n"},
                notes_body=SYNTHETIC_COMPAT_NOTES,
                warnings=[_synthetic_breaking_warning()],
                record_source_ref=True,
            )
            (repo / "release/notes/v0.60.0.md").write_text("# Registry Stack v0.60.0\n", encoding="utf-8")
            shutil.rmtree(repo / "products/document-generation")

            recorded = run_tool("validate", str(manifest_path))
            self.assertEqual(0, recorded.returncode, recorded.stderr)

            # Active manifest (no source_ref, no tag) reads working tree and refuses both drifts.
            data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            data["stack"].pop("source_ref")
            data["stack"].pop("status")
            manifest_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
            working = run_tool("validate", str(manifest_path))
            self.assertEqual(1, working.returncode, working.stdout)
            self.assertIn("document-generation", working.stderr)
            self.assertIn("Compatibility and upgrade", working.stderr)

            # Local tag v0.60.0 binds the active manifest back to source_sha.
            git(repo, "tag", "v0.60.0", source_sha)
            tagged = run_tool("validate", str(manifest_path))
            self.assertEqual(0, tagged.returncode, tagged.stderr)

        # Recorded source_ref has a - BREAKING: line without warning, while working tree removed it.
        with tempfile.TemporaryDirectory() as tmp:
            repo, manifest_path, _source_sha = _warnings_fixture_repo(
                Path(tmp),
                changelogs={"breg": "# Changelog\n\n## 0.60.0\n\n- BREAKING: Snapshot breaking line.\n"},
                record_source_ref=True,
            )
            (repo / "products/breg/CHANGELOG.md").write_text(
                "# Changelog\n\n## 0.60.0\n\n- Clean working tree.\n",
                encoding="utf-8",
            )
            result = run_tool("validate", str(manifest_path))
        self.assertEqual(1, result.returncode, result.stdout)
        self.assertIn("Snapshot breaking line", result.stderr)

        # validate-current-ci honors inherited_source_ref when manifest is unchanged from base_ref.
        with tempfile.TemporaryDirectory() as tmp:
            repo, manifest_path, _source_sha = _warnings_fixture_repo(
                Path(tmp),
                changelogs={"breg": "# Changelog\n\n## 0.60.0\n\n- Routine change.\n"},
                record_source_ref=False,
            )
            git(repo, "add", str(manifest_path.relative_to(repo)))
            git(repo, "commit", "-m", "commit active 0.60.0 manifest")
            base_ref = git(repo, "rev-parse", "HEAD")

            (repo / "products/breg/CHANGELOG.md").write_text(
                "# Changelog\n\n## 0.60.0\n\n- BREAKING: Later commit breaking line.\n",
                encoding="utf-8",
            )
            git(repo, "add", "products/breg/CHANGELOG.md")
            git(repo, "commit", "-m", "add breaking line after manifest commit")

            manifest_dir = str(repo / "release" / "manifests")
            inherited = run_tool("validate-current-ci", "--manifest-dir", manifest_dir, "--base-ref", base_ref)
            strict = run_tool("validate-current", "--manifest-dir", manifest_dir)
        self.assertEqual(0, inherited.returncode, inherited.stderr)
        self.assertEqual(1, strict.returncode, strict.stdout)
        self.assertIn("Later commit breaking line", strict.stderr)

    def test_warnings_malformed_values_refused_without_exceptions(self) -> None:
        """Malformed types and structures return clean refusals with no unhandled exceptions."""
        malformed_payloads = (
            ("null-warnings", None),
            ("string-warnings", "not-a-list"),
            ("int-warnings", 42),
            ("dict-warnings", {"code": "x"}),
            ("bool-warnings", True),
            ("null-entry", [None]),
            ("scalar-entry", ["not-an-object"]),
            ("int-entry", [123]),
            ("list-entry", [[]]),
            ("non-string-code", [_synthetic_breaking_warning(code=123)]),
            ("bool-classification", [_synthetic_breaking_warning(classification=True)]),
            ("non-string-detail", [_synthetic_breaking_warning(detail=["a"])]),
            ("blank-detail", [_synthetic_breaking_warning(detail="   ")]),
            ("multi-paragraph-detail", [_synthetic_breaking_warning(detail="First.\n\nSecond.")]),
            ("non-string-surface", [_synthetic_breaking_warning(surface=1)]),
            ("empty-products", [_synthetic_breaking_warning(products=[])]),
            ("string-products", [_synthetic_breaking_warning(products="breg")]),
            ("non-string-product-item", [_synthetic_breaking_warning(products=[123])]),
            ("blank-action", [_synthetic_breaking_warning(action="   ")]),
            ("non-string-action", [_synthetic_breaking_warning(action=["step"])]),
            ("multiline-notes", [_synthetic_breaking_warning(notes="Line 1\nLine 2")]),
            ("non-string-notes", [_synthetic_breaking_warning(notes=99)]),
            ("empty-check", [_synthetic_breaking_warning(check=[])]),
            ("string-check", [_synthetic_breaking_warning(check="examplectl check")]),
            ("blank-check-item", [_synthetic_breaking_warning(check=["   "])]),
            ("non-string-check-item", [_synthetic_breaking_warning(check=[None])]),
            ("non-dict-example", [_synthetic_breaking_warning(example="before -> after")]),
            ("example-missing-keys", [_synthetic_breaking_warning(example={"file": "f"})]),
            ("example-extra-key", [_synthetic_breaking_warning(example={"file": "f", "before": "a", "after": "b", "extra": "c"})]),
            ("example-blank-file", [_synthetic_breaking_warning(example={"file": " ", "before": "a", "after": "b"})]),
            ("example-blank-before", [_synthetic_breaking_warning(example={"file": "f", "before": "", "after": "b"})]),
            ("example-null-after", [_synthetic_breaking_warning(example={"file": "f", "before": "a", "after": None})]),
            ("example-int-after", [_synthetic_breaking_warning(example={"file": "f", "before": "a", "after": 0})]),
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo, manifest_path, _sha = _warnings_fixture_repo(
                Path(tmp),
                notes_body=SYNTHETIC_COMPAT_NOTES,
                warnings=[_synthetic_breaking_warning()],
            )
            base_data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            for label, payload in malformed_payloads:
                with self.subTest(payload=label):
                    data = dict(base_data)
                    data["warnings"] = payload
                    manifest_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
                    result = run_tool("validate", str(manifest_path))
                    self.assertEqual(1, result.returncode, f"{label}: {result.stdout}")
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertIn("error:", result.stderr)

            # Non-string keys in entry and in example via direct call (no TypeError on sorting).
            registry_release = load_registry_release()
            entry_bad_key = _synthetic_breaking_warning()
            entry_bad_key[1] = "int-key"  # type: ignore[index]
            example_bad_key = _synthetic_breaking_warning(
                example={"file": "f", "before": "a", "after": "b", True: "bool-key"}
            )
            for label, entry in (("entry-key", entry_bad_key), ("example-key", example_bad_key)):
                with self.subTest(non_string_key=label):
                    errors = registry_release.warnings_errors(
                        "0.60.0", [entry], repo, None, manifest_path=manifest_path
                    )
                    self.assertTrue(any("non-string key" in msg for msg in errors))

    def test_warnings_explicit_null_refused_from_060_and_allowed_before_060(self) -> None:
        """Explicit warnings: null is refused from 0.60.0 onward and still allowed before 0.60.0."""
        with tempfile.TemporaryDirectory() as tmp:
            _repo, manifest_path, _sha = _warnings_fixture_repo(Path(tmp), version="0.60.0", warnings=None)
            self.assertIn("warnings: null", manifest_path.read_text(encoding="utf-8"))
            refused = run_tool("validate", str(manifest_path))
        self.assertEqual(1, refused.returncode, refused.stdout)
        self.assertIn("release/manifests/registry-stack-beta-74.yaml", refused.stderr)
        self.assertIn("warnings must be a list", refused.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            _repo, manifest_path, _sha = _warnings_fixture_repo(
                Path(tmp), version="0.59.0", release_id="beta-73", warnings=None
            )
            self.assertIn("warnings: null", manifest_path.read_text(encoding="utf-8"))
            allowed = run_tool("validate", str(manifest_path))
        self.assertEqual(0, allowed.returncode, allowed.stderr)

    def test_warnings_refuses_unreadable_listed_changelog(self) -> None:
        """Listed changelogs and notes that fail git show or disk reads are refused without raw stderr."""
        registry_release = load_registry_release()
        raw_stderr_sentinel = "RAW_GIT_STDERR_SENTINEL"
        with tempfile.TemporaryDirectory() as tmp:
            repo, manifest_path, _sha = _warnings_fixture_repo(
                Path(tmp),
                products=("breg",),
                changelogs={"breg": "# Changelog\n\n## 0.60.0\n\n- BREAKING: Snapshot breaking line.\n"},
                notes_body=SYNTHETIC_COMPAT_NOTES,
                record_source_ref=True,
            )
            # Product directory without a CHANGELOG.md proves absent changelogs stay optional.
            (repo / "products" / "identifiers" / "README.md").write_text("id\n", encoding="utf-8")
            git(repo, "add", "products/identifiers/README.md")
            git(repo, "commit", "-m", "add product dir without changelog")
            source_sha = git(repo, "rev-parse", "HEAD")

            real_run = subprocess.run

            def fail_git_show(target_rel: str):
                def _fake_run(cmd, *args, **kwargs):
                    if (
                        isinstance(cmd, list)
                        and len(cmd) >= 3
                        and cmd[:2] == ["git", "show"]
                        and cmd[2] == f"{source_sha}:{target_rel}"
                    ):
                        return subprocess.CompletedProcess(
                            cmd, 128, stdout=b"", stderr=raw_stderr_sentinel.encode("utf-8")
                        )
                    return real_run(cmd, *args, **kwargs)

                return _fake_run

            with mock.patch.object(
                registry_release.subprocess, "run", side_effect=fail_git_show("products/breg/CHANGELOG.md")
            ):
                changelog_errors = registry_release.warnings_errors(
                    "0.60.0", [], repo, source_sha, manifest_path=manifest_path
                )
            self.assertTrue(changelog_errors, "failed git show on a listed changelog must not be skipped")
            joined = "\n".join(changelog_errors)
            self.assertIn("release/manifests/registry-stack-beta-74.yaml", joined)
            self.assertIn("products/breg/CHANGELOG.md", joined)
            self.assertIn("readable UTF-8", joined)
            self.assertNotIn(raw_stderr_sentinel, joined)
            self.assertNotIn("products/identifiers/CHANGELOG.md", joined)

            with mock.patch.object(
                registry_release.subprocess, "run", side_effect=fail_git_show("release/notes/v0.60.0.md")
            ):
                notes_errors = registry_release.warnings_errors(
                    "0.60.0",
                    [_synthetic_breaking_warning(products=["breg"])],
                    repo,
                    source_sha,
                    manifest_path=manifest_path,
                )
            self.assertTrue(notes_errors, "failed git show on a listed release note must be refused")
            joined_notes = "\n".join(notes_errors)
            self.assertIn("release/notes/v0.60.0.md", joined_notes)
            self.assertIn("cannot read", joined_notes)
            self.assertNotIn(raw_stderr_sentinel, joined_notes)

        # Working tree: unreadable listed changelog is refused without raw OSError details.
        raw_oserror_sentinel = "RAW_OSERROR_SENTINEL"
        with tempfile.TemporaryDirectory() as tmp:
            repo, manifest_path, _sha = _warnings_fixture_repo(
                Path(tmp),
                products=("breg",),
                changelogs={"breg": "# Changelog\n\n## 0.60.0\n\n- Routine change.\n"},
                record_source_ref=False,
            )
            changelog = repo / "products" / "breg" / "CHANGELOG.md"
            real_read_text = Path.read_text

            def fake_read_text(path_self: Path, *args, **kwargs):
                if path_self.resolve() == changelog.resolve():
                    raise PermissionError(raw_oserror_sentinel)
                return real_read_text(path_self, *args, **kwargs)

            with mock.patch.object(Path, "read_text", fake_read_text):
                errors = registry_release.warnings_errors(
                    "0.60.0", [], repo, None, manifest_path=manifest_path
                )
        self.assertTrue(errors, "unreadable working-tree changelog must be refused")
        joined = "\n".join(errors)
        self.assertIn("release/manifests/registry-stack-beta-74.yaml", joined)
        self.assertIn("products/breg/CHANGELOG.md", joined)
        self.assertIn("readable UTF-8", joined)
        self.assertNotIn(raw_oserror_sentinel, joined)

    def test_is_draft_source_keeps_draft_source_ref_reader(self) -> None:
        """The existing draft-source-ref reader stays intact."""
        registry_release = load_registry_release()
        self.assertTrue(
            registry_release.is_draft_source(
                {
                    "stack": {"status": "release-candidate", "source_ref": "a" * 40},
                    "warnings": [
                        {
                            "code": "draft-source-ref",
                            "classification": "hosted-gate-held",
                            "detail": "Draft source ref marker.",
                        }
                    ],
                }
            )
        )
        self.assertFalse(
            registry_release.is_draft_source(
                {
                    "stack": {"status": "released", "source_ref": "a" * 40},
                    "warnings": [
                        {
                            "code": "hosted-publication-held",
                            "classification": "hosted-gate-held",
                            "detail": "Other warning.",
                        }
                    ],
                }
            )
        )


if __name__ == "__main__":
    main()
