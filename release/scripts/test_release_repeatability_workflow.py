#!/usr/bin/env python3
from __future__ import annotations

import json
import subprocess
import sys
import textwrap
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release-repeatability.yml"


class ReleaseRepeatabilityWorkflowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = WORKFLOW.read_text(encoding="utf-8")

    def jq_rows(self, expression: str, document: dict[str, object]) -> list[list[str]]:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "image-metadata.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            completed = subprocess.run(
                ["jq", "-er", expression, str(path)],
                check=True,
                capture_output=True,
                text=True,
            )
        return [line.split("\t") for line in completed.stdout.splitlines()]

    def test_runs_weekly_or_manually_only(self) -> None:
        trigger = self.workflow.split("permissions:", 1)[0]
        self.assertIn("schedule:", trigger)
        self.assertIn("workflow_dispatch:", trigger)
        self.assertNotIn("repository_dispatch:", trigger)
        self.assertNotIn("push:", trigger)
        self.assertNotIn("pull_request:", trigger)

    def test_is_not_a_release_publication_or_issue_write_path(self) -> None:
        self.assertNotIn("contents: write", self.workflow)
        self.assertNotIn("issues: write", self.workflow)
        self.assertNotIn("id-token: write", self.workflow)
        self.assertNotIn("gh release upload", self.workflow)
        self.assertNotIn("gh api --method PATCH", self.workflow)

    def test_records_the_30_day_silver_claim_boundary(self) -> None:
        self.assertIn("silver_claim_valid_through", self.workflow)
        self.assertIn("30 * 24 * 60 * 60", self.workflow)
        self.assertIn("retention-days: 30", self.workflow)

    def test_compare_includes_the_release_specific_product_names(self):
        script = textwrap.dedent(self.workflow.split("""python3 - "source" "${TAG}" <<'PY'\n""", 1)[1]
                                 .split("\n          PY", 1)[0])
        for tag, binaries in [
            ("v0.62.0", ("scheduling", "schedulingctl", "messaging", "messagingctl", "registry-render")),
            ("v0.63.0", ("booking", "bookingctl", "notifications", "notificationsctl",
                         "registry-document-generation")),
        ]:
            with self.subTest(tag=tag), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "verifier").symlink_to(ROOT, target_is_directory=True)
                source = root / "source/release/manifests"
                source.mkdir(parents=True)
                (source / "registry-stack-test.yaml").write_text(json.dumps({
                    "stack": {"version": tag[1:]}, "artifacts": dict.fromkeys(binaries, tag[1:]),
                }))
                result = subprocess.run([sys.executable, "-", "source", tag], cwd=root,
                                        input=script, text=True, capture_output=True, check=True)
                self.assertEqual(result.stdout.splitlines(),
                                 sorted(f"{name}-{tag}-linux-amd64" for name in binaries))

    def test_clean_proof_compares_binaries_and_images(self) -> None:
        self.assertIn("Build canonical Linux payload from clean state", self.workflow)
        self.assertIn("cmp \"published/${asset}\"", self.workflow)
        self.assertIn('"discovery": "discovery"', self.workflow)
        self.assertIn('"discoveryctl": "discoveryctl"', self.workflow)
        self.assertIn("release_roster.scheduling_binary_in_release", self.workflow)
        self.assertIn('binary_names["scheduling"] = "scheduling"', self.workflow)
        self.assertIn('"evidence-oid4vci": "evidence-oid4vci"', self.workflow)
        self.assertIn('"registry-manifest": "registry-manifest"', self.workflow)
        self.assertIn('"registry-render": "registry-render"', self.workflow)
        self.assertIn('"breg": "breg"', self.workflow)
        self.assertIn('"bregctl": "bregctl"', self.workflow)
        self.assertIn('"breg-mcp": "breg-mcp"', self.workflow)
        self.assertIn('"breg-review": "breg-review"', self.workflow)
        self.assertIn('"casework": "casework"', self.workflow)
        self.assertIn('"caseworkctl": "caseworkctl"', self.workflow)
        self.assertIn('"schedulingctl": "schedulingctl"', self.workflow)
        self.assertIn('"messaging": "messaging"', self.workflow)
        self.assertIn('"messagingctl": "messagingctl"', self.workflow)
        self.assertNotIn('"coordinator": "coordinator"', self.workflow)
        self.assertNotIn('"coordinatorctl": "coordinatorctl"', self.workflow)
        # Manifest artifact names gate the map, so a held product adds nothing.
        self.assertIn('"documents": "documents"', self.workflow)
        self.assertIn('"documentsctl": "documentsctl"', self.workflow)
        for binary in ("flow", "flow-host", "flow-runtime"):
            self.assertIn(f'"{binary}": "{binary}"', self.workflow)
        self.assertIn(
            'if release_roster.session_image_in_release(parsed_version):\n'
            '              binary_names["registry-session"] = "registry-session"',
            self.workflow,
        )
        self.assertIn(
            'if release_roster.compact_in_release(parsed_version):\n'
            '              binary_names["registry-compact"] = "registry-compact"',
            self.workflow,
        )
        self.assertIn('"relay": "relay"', self.workflow)
        self.assertIn('"relayctl": "relayctl"', self.workflow)
        self.assertIn(
            'if grep -Fqx -- "${release_manifest}" <<<"${release_assets}"',
            self.workflow,
        )
        self.assertNotIn("image_lock", self.workflow)
        self.assertIn('--pattern "${image_metadata}"', self.workflow)
        self.assertIn(
            "jq -er '.images[] | [.name,.final_ref,.digest] | @tsv'",
            self.workflow,
        )
        self.assertIn(
            'test "$(crane digest "${published_ref}")" = "${published_digest}"',
            self.workflow,
        )
        self.assertIn("compare-release-image-layouts.py", self.workflow)

    def test_compares_the_layout_crane_wrote_bound_to_the_published_digest(
        self,
    ) -> None:
        # crane's index.json names the pulled digest; replacing it with that
        # digest's blob turned a published image manifest into a fake index
        # and failed every scheduled run from 2026-08-03 to 2026-09-28.
        self.assertNotIn('/index.json"', self.workflow)
        self.assertNotIn("index_blob", self.workflow)
        self.assertIn(
            'crane pull "${published_repository}@${published_digest}" \\\n'
            '              "${published_layout}" --format=oci',
            self.workflow,
        )
        self.assertIn(
            '[[ "${published_ref}" == "ghcr.io/registrystack/${name}:${TAG}" ]]',
            self.workflow,
        )
        self.assertIn(
            '--published-digest "${published_digest}"',
            self.workflow,
        )
        self.assertIn(
            "read -r -u 3 name published_ref published_digest", self.workflow
        )
        self.assertIn('done 3< "${image_rows}"', self.workflow)

    def test_pre_v0_19_requests_fail_before_release_discovery(self) -> None:
        diagnostic = (
            "pre-v0.19 releases are immutable historical evidence; use the "
            "corresponding ${tag} Git tag and archived assets"
        )
        self.assertIn(diagnostic, self.workflow)
        self.assertLess(self.workflow.index(diagnostic), self.workflow.index("gh release view"))

    def test_current_release_manifest_fixture_carries_the_public_digest(self) -> None:
        digest = f"sha256:{'2' * 64}"
        rows = self.jq_rows(
            ".images[] | [.name,.final_ref,.digest] | @tsv",
            {
                "images": [
                    {
                        "name": "evidence",
                        "final_ref": "ghcr.io/registrystack/evidence:v0.21.0",
                        "digest": digest,
                    },
                    {
                        "name": "mint",
                        "final_ref": "ghcr.io/registrystack/mint:v0.21.0",
                        "digest": digest,
                    },
                    {
                        "name": "relay",
                        "final_ref": "ghcr.io/registrystack/relay:v0.21.0",
                        "digest": digest,
                    }
                ],
                "release": {"tag": "v0.21.0"},
            },
        )
        self.assertEqual(
            rows,
            [
                ["evidence", "ghcr.io/registrystack/evidence:v0.21.0", digest],
                ["mint", "ghcr.io/registrystack/mint:v0.21.0", digest],
                ["relay", "ghcr.io/registrystack/relay:v0.21.0", digest],
            ],
        )


if __name__ == "__main__":
    unittest.main()
