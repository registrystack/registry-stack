#!/usr/bin/env python3
"""Tests for reading the features Cargo enables from the manifests."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cargo_features import Crate, enabled_features, read_workspace


def workspace(root: Path, shared: str = "", **crates: str) -> dict[str, Crate]:
    """Write one manifest for each crate, given its tables, and read them."""
    root.joinpath("Cargo.toml").write_text(f"[workspace.dependencies]\n{shared}\n", encoding="utf-8")
    for name, tables in crates.items():
        directory = root / "crates" / name
        directory.mkdir(parents=True)
        (directory / "Cargo.toml").write_text(f'[package]\nname = "{name}"\n{tables}\n', encoding="utf-8")
    return read_workspace(root)


class EnabledFeaturesTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_a_crate_gets_its_defaults_and_what_they_imply(self) -> None:
        crates = workspace(self.root, app='[features]\ndefault = ["a"]\na = ["b"]\nb = []\nc = []')
        self.assertEqual({"default", "a", "b"}, enabled_features(crates, ["app"])["app"])
        self.assertEqual({"c"}, enabled_features(crates, ["app"], ["c"], default_features=False)["app"])
        self.assertEqual({"default", "a", "b", "c"}, enabled_features(crates, ["app"], all_features=True)["app"])

    def test_a_requested_feature_reaches_only_the_crates_that_have_it(self) -> None:
        crates = workspace(self.root, app="[features]\nschema = []", tool="[features]\nschema = []\nother = []")
        both = enabled_features(crates, ["app", "tool"], ["schema", "tool/other"])
        self.assertEqual({"schema"}, both["app"])
        self.assertEqual({"schema", "other"}, both["tool"])
        self.assertEqual(frozenset(), enabled_features(crates, ["app", "tool"], ["tool/schema"])["app"])

    def test_a_crate_in_the_build_turns_on_the_features_it_requests(self) -> None:
        crates = workspace(
            self.root,
            'core = { path = "crates/core", features = ["shared"] }',
            core='[features]\ndefault = ["plain"]\nplain = []\nshared = []\nown = []',
            app='[dependencies]\ncore = { workspace = true, features = ["own"] }',
        )
        self.assertEqual({"default", "plain"}, enabled_features(crates, ["core"])["core"])
        self.assertEqual({"default", "plain", "shared", "own"}, enabled_features(crates, ["core", "app"])["core"])

    def test_default_features_can_be_turned_off_by_the_dependency(self) -> None:
        crates = workspace(
            self.root,
            core='[features]\ndefault = ["plain"]\nplain = []',
            app='[dependencies]\ncore = { path = "../core", default-features = false }',
        )
        self.assertEqual(frozenset(), enabled_features(crates, ["app"])["core"])

    def test_development_dependencies_count_only_for_the_selected_crates(self) -> None:
        crates = workspace(
            self.root,
            core="[features]\nfixtures = []",
            middle='[dependencies]\ncore = "1"\n[dev-dependencies]\ncore = { version = "1", features = ["fixtures"] }',
            app='[dependencies]\nmiddle = "1"',
        )
        self.assertEqual({"fixtures"}, enabled_features(crates, ["middle"])["core"])
        self.assertEqual(frozenset(), enabled_features(crates, ["app"])["core"])

    def test_an_optional_dependency_counts_once_a_feature_turns_it_on(self) -> None:
        crates = workspace(
            self.root,
            core="[features]\nschema = []\nused = []",
            app=(
                '[dependencies]\ncore = { version = "1", optional = true, features = ["used"] }\n'
                '[features]\nnamed = ["dep:core"]\nstrong = ["core/schema"]\nweak = ["core?/schema"]'
            ),
        )
        self.assertNotIn("core", enabled_features(crates, ["app"]))
        self.assertNotIn("core", enabled_features(crates, ["app"], ["weak"]))
        self.assertEqual({"used"}, enabled_features(crates, ["app"], ["named"])["core"])
        self.assertEqual({"used", "schema"}, enabled_features(crates, ["app"], ["strong"])["core"])
        self.assertEqual({"used", "schema"}, enabled_features(crates, ["app"], ["named", "weak"])["core"])

    def test_a_renamed_and_a_target_dependency_are_followed(self) -> None:
        crates = workspace(
            self.root,
            core="[features]\nschema = []\nunix = []",
            app=(
                '[dependencies]\nshort = { package = "core", version = "1" }\n'
                "[target.'cfg(unix)'.dependencies]\ncore = { version = \"1\", features = [\"unix\"] }\n"
                '[features]\nschema = ["short/schema"]'
            ),
        )
        self.assertEqual({"schema", "unix"}, enabled_features(crates, ["app"], ["schema"])["core"])

    def test_a_dependency_from_outside_the_workspace_is_left_out(self) -> None:
        crates = workspace(self.root, app='[dependencies]\nserde = "1"')
        self.assertEqual({"app": frozenset()}, enabled_features(crates, ["app"]))


if __name__ == "__main__":
    unittest.main()
