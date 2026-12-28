#!/usr/bin/env python3
"""Tests for the gate on feature-gated tests that no CI command builds."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import check_gated_test_runs as gate
from cargo_features import read_workspace
from check_test_runs import repository_tests


MANIFEST = """\
[package]
name = "{name}"
[features]
schema = []
db = []
{tables}
"""
LIBRARY = """\
#[test]
fn plain() {}

#[cfg(feature = "schema")]
mod schema {
    #[test]
    fn accepts() {}
}
"""


class GateTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.write("Cargo.toml", "[workspace]\n")

    def write(self, name: str, text: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def crate(self, name: str = "app", library: str = LIBRARY, tables: str = "") -> None:
        self.write(f"crates/{name}/Cargo.toml", MANIFEST.format(name=name, tables=tables))
        self.write(f"crates/{name}/src/lib.rs", library)

    def problems(self, workflow: str = "", shard: tuple[str, ...] = ("app",)) -> list[str]:
        lines = (line if line.startswith("#") else f"      - run: {line}" for line in workflow.splitlines())
        self.write(gate.WORKFLOW, "\n".join(lines) + "\n")
        commands = [*gate.shard_commands({"all": shard}), *gate.ci_commands(self.root)]
        builds = gate.Builds(read_workspace(self.root))
        return gate.violations(repository_tests(self.root), commands, builds)

    def test_a_gated_test_without_a_run_is_named_with_its_feature(self) -> None:
        self.crate()
        self.assertEqual(
            ['crates/app/src/lib.rs: no CI command builds app with feature = "schema", '
             "so these never run: schema::accepts"],
            self.problems(),
        )

    def test_a_command_counts_only_when_it_builds_and_selects_the_test(self) -> None:
        self.crate()
        for command in (
            "cargo test -p app --features schema",
            "cargo test -p app --all-features --lib",
            "cargo test -p app --features app/schema --lib schema::",
            "cargo test --workspace --features schema",
        ):
            with self.subTest(command=command):
                self.assertEqual([], self.problems(command))
        for command in (
            "cargo test -p app --features db",
            "cargo test -p app --features schema --lib plain",
            "cargo test -p app --features schema --bins",
            "cargo test -p app --features schema --no-run",
            "cargo test -p app --features schema -- --ignored",
            "cargo clippy -p app --features schema",
            "# cargo test -p app --features schema",
        ):
            with self.subTest(command=command):
                self.assertEqual(1, len(self.problems(command)))

    def test_every_feature_a_test_needs_must_be_on_in_one_command(self) -> None:
        self.crate(library='#[cfg(all(feature = "schema", feature = "db"))]\n#[test]\nfn both() {}\n')
        self.assertEqual(1, len(self.problems("cargo test -p app --features schema\ncargo test -p app --features db")))
        self.assertEqual([], self.problems("cargo test -p app --features schema,db"))

    def test_a_target_with_required_features_needs_a_run(self) -> None:
        self.crate(library="", tables='[[test]]\nname = "journey"\nrequired-features = ["db"]')
        self.write("crates/app/tests/journey.rs", "#[test]\nfn works() {}\n")
        [problem] = self.problems("cargo test -p app --test journey")
        self.assertIn("builds app with db, so these never run: works", problem)
        self.assertEqual([], self.problems("cargo test -p app --features db --test journey"))

    def test_a_crate_of_the_same_shard_can_turn_the_feature_on(self) -> None:
        self.crate()
        self.crate("tool", library="", tables='[dependencies]\napp = { path = "../app", features = ["schema"] }')
        self.assertEqual(1, len(self.problems(shard=("app",))))
        self.assertEqual([], self.problems(shard=("app", "tool")))
        # Cargo builds the feature for `tool` alone, but runs no test of `app`.
        self.assertEqual(1, len(self.problems("cargo test -p tool")))

    def test_a_test_that_another_crate_of_the_shard_removes_needs_a_run(self) -> None:
        self.crate(library='#[cfg(not(feature = "schema"))]\n#[test]\nfn without() {}\n')
        self.crate("tool", library="", tables='[dependencies]\napp = { path = "../app", features = ["schema"] }')
        self.assertEqual([], self.problems())
        self.assertEqual(1, len(self.problems(shard=("app", "tool"))))
        self.assertEqual([], self.problems("cargo test -p app", shard=("app", "tool")))

    def test_a_test_that_a_default_feature_removes_needs_a_run(self) -> None:
        self.crate(library='#[cfg(not(feature = "db"))]\n#[test]\nfn without() {}\n')
        manifest = self.root / "crates/app/Cargo.toml"
        manifest.write_text(manifest.read_text().replace("[features]", '[features]\ndefault = ["db"]'))
        self.assertEqual(1, len(self.problems()))
        self.assertEqual([], self.problems("cargo test -p app --no-default-features"))

    def test_ignored_and_unbuildable_tests_are_left_to_others(self) -> None:
        self.crate(
            library='#[cfg(feature = "schema")]\n#[test]\n#[ignore = "manual"]\nfn manual() {}\n\n'
            '#[cfg(all(feature = "schema", windows))]\n#[test]\nfn elsewhere() {}\n'
        )
        self.assertEqual([], self.problems())

    def test_a_script_counts_only_when_the_workflow_reaches_it(self) -> None:
        self.crate()
        self.write("products/app/scripts/inner.sh", "cargo test -p app --features schema\n")
        self.write("products/app/scripts/outer.sh", '"$script_dir/inner.sh"\n')
        self.assertEqual(1, len(self.problems()))
        self.assertEqual([], self.problems("products/app/scripts/inner.sh"))
        self.assertEqual([], self.problems("products/app/scripts/outer.sh"))
        self.write("products/app/scripts/outer.sh", '# "$script_dir/inner.sh" ran here\n')
        self.assertEqual(1, len(self.problems("products/app/scripts/outer.sh")))

    def test_a_variable_with_one_literal_value_is_read(self) -> None:
        self.crate()
        script = "products/app/scripts/run.sh"
        for run in (
            'tools=(\n  -p app\n  --features "app/schema"\n)\ncargo test --locked "${tools[@]}" --lib',
            'features=app/schema\ncargo test -p app --features "$features"',
            "export features='schema'\ncargo test -p app --features ${features}",
        ):
            self.write(script, run + "\n")
            with self.subTest(run=run):
                self.assertEqual([], self.problems(script))
        for run in (
            'cargo test -p app --features "$features"',
            'features=other\nfeatures=schema\ncargo test -p app --features "$features"',
            'features=schema\nfor features in a b; do :; done\ncargo test -p app --features "$features"',
            'features="$1"\ncargo test -p app --features "$features"',
        ):
            self.write(script, run + "\n")
            with self.subTest(run=run):
                self.assertEqual(1, len(self.problems(script)))

    def test_a_filter_that_matches_no_test_is_refused(self) -> None:
        self.crate()
        [problem] = self.problems("cargo test -p app --features schema --lib schema:: renamed")
        self.assertIn("renamed` matches no test, so it runs nothing", problem)
        self.assertEqual([], self.problems('cargo test -p app --features schema --lib\ncargo test -p app "$name"'))

    def test_the_repository_runs_every_gated_test(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            code = gate.main()
        self.assertEqual(0, code, output.getvalue())


if __name__ == "__main__":
    unittest.main()
