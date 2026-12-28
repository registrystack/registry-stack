#!/usr/bin/env python3
"""Tests for the check that one pin has one value."""

from __future__ import annotations

import unittest

import check_pins as gate

ONE, TWO = "0123456789abcdef" * 4, "fedcba9876543210" * 4
COMMIT, OTHER = "0123456789" * 4, "9876543210" * 4
WORKFLOW = ".github/workflows/ci.yml"
SECOND = ".github/workflows/release.yml"


def names(files: dict[str, str]) -> list[str]:
    return [problem.splitlines()[0] for problem in gate.problems(files)]


class CheckPinsTest(unittest.TestCase):
    def test_an_image_bump_that_misses_the_gate_constant_is_refused(self) -> None:
        image = "gcr.io/distroless/cc-debian13:nonroot"
        found = gate.problems({
            "release/docker/Dockerfile.evidence": f"FROM {image}@sha256:{TWO} AS runtime\n",
            "release/scripts/check.py": f'BASE = (\n    "{image}@sha256:"\n    "{ONE}"\n)\n',
        })
        self.assertEqual(len(found), 1)
        self.assertIn(f"image {image} has 2 values", found[0])
        self.assertIn("release/docker/Dockerfile.evidence:1", found[0])
        self.assertIn("release/scripts/check.py:2", found[0])

    def test_images_that_may_differ_are_accepted(self) -> None:
        self.assertEqual([], names({
            "a.yaml": f"image: postgres:18.7@sha256:{ONE}\n",
            "b.yaml": f"image: postgres:17.6@sha256:{TWO}\n",
            "c.yaml": f"image: ghcr.io/registrystack/breg:v0.60.0@sha256:{ONE}\n",
            "d.yaml": f"image: ghcr.io/registrystack/breg:v0.60.0@sha256:{TWO}\n",
            "e.yaml": f"image: chrislusf/seaweedfs@sha256:{ONE}\n",
            "f.yaml": f"image: chrislusf/seaweedfs@sha256:{TWO}\n",
            "test_a.py": f"image: postgres:18.7@sha256:{'a' * 64}\n",
            "crates/x/tests/fixtures/old.yaml": f"image: postgres:18.7@sha256:{TWO}\n",
            "release/security/breg-advisory-baseline.json": f'"base": "postgres:18.7@sha256:{TWO}"',
            "products/x/CHANGELOG.md": f"Moved from postgres:18.7@sha256:{TWO}.\n",
        }))

    def test_an_action_has_one_commit_across_its_paths(self) -> None:
        self.assertEqual(["action github/codeql-action has 2 values. Write the intended one everywhere:"], names({
            WORKFLOW: f"      - uses: github/codeql-action/init@{COMMIT} # v4\n",
            SECOND: f"        uses: github/codeql-action/analyze@{OTHER}\n",
        }))
        self.assertEqual([], names({
            WORKFLOW: f"      - uses: actions/checkout@{COMMIT} # v7\n      - uses: ./.github/actions/local\n",
            SECOND: f"        uses: actions/checkout@{COMMIT}\n",
            "docs/guide.md": "        uses: actions/checkout@v7\n",
        }))

    def test_an_action_pinned_to_a_tag_is_refused(self) -> None:
        self.assertEqual(
            [f"{WORKFLOW}:2: pin actions/checkout@v7 to a full commit, with the version in a comment"],
            names({WORKFLOW: "steps:\n  - uses: actions/checkout@v7\n"}),
        )

    def test_a_tool_version_in_two_workflows_has_one_value(self) -> None:
        self.assertEqual(["workflow value CARGO_FUZZ_VERSION has 2 values. Write the intended one everywhere:"], names({
            WORKFLOW: 'env:\n  CARGO_FUZZ_VERSION: "0.13.2"\n', SECOND: "env:\n  CARGO_FUZZ_VERSION: 0.13.1 # old\n",
        }))
        self.assertEqual([], names({
            WORKFLOW: 'env:\n  TOOL_VERSION: "1.2"\n',
            SECOND: "env:\n  TOOL_VERSION: 1.2\n  RELEASE_VERSION: ${{ inputs.version }}\n",
        }))

    def test_a_python_tool_has_one_version(self) -> None:
        # The check reads this file too, so no version stands beside the name.
        workflow = {WORKFLOW: "run: uv run --no-project --with PyYAML==%s python a.py\n" % "6.0.2"}
        old = "uv run --with 'pyyaml==%s' python a.py\n" % "5.4"
        self.assertEqual(
            ["Python tool pyyaml has 2 values. Write the intended one everywhere:"],
            names(workflow | {"products/x/README.md": old}),
        )
        self.assertEqual([], names(workflow | {"release/notes/v0.1.0.md": old}))

    def test_the_repository_is_read(self) -> None:
        files = gate.tracked_files(gate.ROOT)
        kinds = {pin.kind for path, text in files.items() for pin, _ in gate.pins(path, text)}
        self.assertEqual(kinds, {"image", "action", "workflow value", "Python tool"})


if __name__ == "__main__":
    unittest.main()
