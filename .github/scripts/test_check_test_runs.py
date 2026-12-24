#!/usr/bin/env python3
"""Tests for the check that ignored and cited tests have a run."""

from __future__ import annotations

import unittest

import check_test_runs as gate
from rust_tests import RustTest, SourceError


def ignored(
    name: str, *, kind: str = "test", target: str = "journey", module: tuple[str, ...] = (),
    required: tuple[str, ...] = (), conditions: tuple[str, ...] = (),
) -> RustTest:
    return RustTest(
        "example", kind, target, f"crates/example/tests/{target}.rs", module, name, required, conditions,
        "a reason", {"default": [], "db": [], "all": ["db"]},
    )


class ReadCommandsTest(unittest.TestCase):
    def runs(self, text: str, test: RustTest, source: str = "run.sh") -> bool:
        return any(command.runs(test) for command in gate.read_commands(source, text))

    def test_a_command_runs_ignored_tests_only_when_it_asks_for_them(self) -> None:
        case = ignored("case")
        self.assertFalse(self.runs("cargo test -p example --test journey\n", case))
        self.assertTrue(self.runs("cargo test -p example --test journey -- --ignored\n", case))
        self.assertTrue(self.runs("cargo test --locked -p example -- --include-ignored --nocapture\n", case))
        self.assertFalse(self.runs("# cargo test -p example -- --ignored\n", case))

    def test_the_package_and_target_must_match(self) -> None:
        case = ignored("case")
        self.assertFalse(self.runs("cargo test -p other --test journey -- --ignored", case))
        self.assertFalse(self.runs("cargo test -p example --test another -- --ignored", case))
        self.assertFalse(self.runs("cargo test -p example --lib -- --ignored", case))
        self.assertTrue(self.runs("cargo test -p example --lib -- --ignored", ignored("case", kind="lib")))

    def test_filters_and_skips_select_by_test_path(self) -> None:
        case = ignored("case_one", module=("inner",))
        run = "cargo test -p example --test journey"
        self.assertTrue(self.runs(f"{run} case_ -- --ignored", case))
        self.assertFalse(self.runs(f"{run} other -- --ignored", case))
        self.assertFalse(self.runs(f"{run} -- --ignored --exact case_one", case))
        self.assertTrue(self.runs(f"{run} -- --ignored --exact inner::case_one", case))
        self.assertFalse(self.runs(f"{run} -- --ignored --skip case_one", case))

    def test_a_flag_and_its_value_may_be_one_word(self) -> None:
        case = ignored("case")
        self.assertTrue(self.runs("cargo test --package=example --test=journey -- --ignored", case))
        for flag in ("--package=other", "--test=another", "-- --skip=case"):
            with self.subTest(flag=flag):
                self.assertFalse(self.runs(f"cargo test {flag} {'--ignored' if '-- ' in flag else '-- --ignored'}", case))

    def test_a_command_that_runs_no_such_test_is_no_run(self) -> None:
        case = ignored("case", kind="lib")
        for flag in ("--no-run", "--doc", "--bins", "--workspace --exclude example", "--manifest-path crates/other/Cargo.toml"):
            with self.subTest(flag=flag):
                self.assertFalse(self.runs(f"cargo test {flag} -- --ignored", case))
        for flag in ("--tests", "--workspace --exclude other", "--manifest-path crates/example/Cargo.toml"):
            with self.subTest(flag=flag):
                self.assertTrue(self.runs(f"cargo test {flag} -- --ignored", case))
        self.assertFalse(self.runs("cargo test -p example -- --ignored --list", case))
        self.assertTrue(self.runs("cargo +stable test --profile ci -p example -- --ignored", case))

    def test_an_unknown_flag_is_refused(self) -> None:
        with self.assertRaisesRegex(SourceError, "run.sh: unknown cargo test flag --surprise"):
            self.runs("cargo test -p example --surprise -- --ignored", ignored("case"))

    def test_the_command_must_enable_the_features_of_the_test(self) -> None:
        run = "cargo test -p example --test journey"
        for case in (ignored("case", required=("db",)), ignored("case", conditions=('feature = "db"',))):
            self.assertFalse(self.runs(f"{run} -- --ignored", case))
            for features in ("--features db", "--features=other,db$more", "-F example/db", "--features all", "--all-features"):
                with self.subTest(features=features):
                    self.assertTrue(self.runs(f"{run} {features} -- --ignored", case))

    def test_text_that_only_mentions_a_command_is_no_run(self) -> None:
        self.assertFalse(self.runs('echo "::error::cargo test failed"\n', ignored("case")))
        self.assertFalse(self.runs("bash -c 'cargo test -p example -- --ignored'\n", ignored("case")))

    def test_continued_and_folded_commands_are_joined(self) -> None:
        case = ignored("case")
        self.assertTrue(self.runs("cargo test -p example \\\n  --test journey -- \\\n  --ignored | tee log\n", case))
        workflow = "      - run: >-\n          cargo test -p example\n          --test journey -- --ignored\n      - run: ls\n"
        self.assertTrue(self.runs(workflow, case, "ci.yml"))

    def test_a_python_runner_lists_its_words(self) -> None:
        text = 'run(["cargo", "test", "-p", "example",\n     "--test", "journey", "--", "--ignored"], cwd=REPO)\n'
        self.assertTrue(self.runs(text, ignored("case"), "run.py"))

    def test_a_shell_variable_matches_only_a_name_the_file_spells(self) -> None:
        text = 'for name in case_one; do\n  cargo test -p example --test journey "${name}" -- --ignored --exact\ndone\n'
        self.assertTrue(self.runs(text, ignored("case_one")))
        self.assertFalse(self.runs(text, ignored("case_two")))
        self.assertFalse(self.runs(text, ignored("case_one", module=("inner",))))
        self.assertFalse(self.runs(f"# case_two\n{text}", ignored("case_two")))

    def test_a_disabled_job_or_step_is_refused(self) -> None:
        for condition in ("if: false", "if: ${{ false }}"):
            with self.subTest(condition=condition), self.assertRaisesRegex(SourceError, "disabled"):
                self.runs(f"    {condition}\n    run: cargo test -p example -- --ignored\n", ignored("case"), gate.WORKFLOW)


class ViolationsTest(unittest.TestCase):
    CASE = ("crates/example/tests/journey.rs", "case")
    TESTS = (ignored("case"),)
    COMMANDS = tuple(gate.read_commands("run.sh", "cargo test -p example --test journey -- --ignored"))

    def violations(self, tests=TESTS, commands=(), manual=None, contracts=None, documents=None) -> list[str]:
        return gate.violations(tests, commands, manual or {}, contracts or {}, documents or {})

    def test_an_ignored_test_needs_a_command_or_a_reason(self) -> None:
        self.assertIn("no CI command runs it", self.violations()[0])
        self.assertEqual([], self.violations(commands=self.COMMANDS))
        self.assertEqual([], self.violations(manual={self.CASE: "a benchmark"}))

    def test_a_stale_manual_entry_is_refused(self) -> None:
        manual = {self.CASE: "a benchmark"}
        self.assertIn("a CI command runs it", self.violations(commands=self.COMMANDS, manual=manual)[0])
        self.assertIn("is no ignored test", self.violations(tests=(), manual=manual)[0])

    def test_evidence_must_be_a_test_that_runs(self) -> None:
        manual = {self.CASE: "a benchmark"}
        for sources in ({"contracts": {"matrix.yaml": [self.CASE]}}, {"documents": {"page.mdx": [self.CASE]}}):
            with self.subTest(sources=sources):
                [problem] = self.violations(manual=manual, **sources)
                self.assertIn("no CI job runs it", problem)
                self.assertEqual([], self.violations(commands=self.COMMANDS, **sources))

    def test_a_contract_cites_only_tests_and_a_page_may_cite_code(self) -> None:
        helper = ("crates/example/src/lib.rs", "helper")
        self.assertIn("is no test in that file", self.violations(tests=(), contracts={"matrix.yaml": [helper]})[0])
        self.assertEqual([], self.violations(tests=(), documents={"page.mdx": [helper]}))


class SourcesTest(unittest.TestCase):
    def test_contract_citations_use_either_path_key(self) -> None:
        contract = {"rows": [{"id": 1, "test": {"path": "a.rs", "name": "one"}}, {"tests": [{"file": "b.rs", "name": "two"}]}]}
        self.assertEqual([("a.rs", "one"), ("b.rs", "two")], list(gate.contract_citations(contract)))

    def test_a_page_cites_every_name_that_follows_a_file(self) -> None:
        text = "{/* Evidence: crates/x/tests/a.rs one(),\n    two; crates/x/src/b.rs, three. */}"
        self.assertEqual(
            [("crates/x/tests/a.rs", "one"), ("crates/x/tests/a.rs", "two"), ("crates/x/src/b.rs", "three")],
            list(gate.document_citations(text)),
        )

    def test_a_manual_entry_needs_a_reason_and_is_listed_once(self) -> None:
        entry = {"file": "a.rs", "tests": ["one"], "reason": "a benchmark"}
        self.assertEqual({("a.rs", "one"): "a benchmark"}, gate.read_manual([entry]))
        with self.assertRaisesRegex(SourceError, "listed twice"):
            gate.read_manual([entry, entry])
        with self.assertRaisesRegex(SourceError, "no reason"):
            gate.read_manual([{**entry, "reason": " "}])

    def test_every_listed_runner_is_called_by_ci(self) -> None:
        self.assertTrue(gate.runner_commands(gate.ROOT))


if __name__ == "__main__":
    unittest.main()
