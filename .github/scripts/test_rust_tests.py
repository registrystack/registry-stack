#!/usr/bin/env python3
"""Tests for the reader that finds Rust tests without compiling them."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rust_tests import RustTest, SourceError, cfg_holds, read_crate


MANIFEST = '[package]\nname = "example-crate"\n'


class ReadCrateTest(unittest.TestCase):
    def read(self, files: dict[str, str], manifest: str = MANIFEST) -> list[RustTest]:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        crate = root / "crates/example-crate"
        for name, text in {"Cargo.toml": manifest, **files}.items():
            path = crate / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return read_crate(root, crate)

    def paths(self, files: dict[str, str], manifest: str = MANIFEST) -> list[str]:
        return [f"{test.kind} {test.target} {test.path}" for test in self.read(files, manifest)]

    def test_modules_are_followed_from_each_target(self) -> None:
        self.assertEqual(
            [
                "lib example_crate outer::inner::deep",
                "lib example_crate tests::shallow",
                "bin example-crate from_main",
                "bin tool from_tool",
                "test journey step::first",
            ],
            self.paths({
                "src/lib.rs": "mod outer;\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn shallow() {}\n}\n",
                "src/outer.rs": "pub(crate) mod inner;\n",
                "src/outer/inner/mod.rs": "#[tokio::test(start_paused = true)]\nasync fn deep() {}\n",
                "src/main.rs": "#[test]\nfn from_main() {}\n",
                "src/bin/tool.rs": "#[test]\nfn from_tool() {}\n",
                "tests/journey/main.rs": "mod step;\n",
                "tests/journey/step.rs": "#[test]\nfn first() {}\n",
            }),
        )

    def test_a_file_that_no_target_loads_has_no_tests(self) -> None:
        self.assertEqual([], self.paths({"src/lib.rs": "\n", "src/orphan.rs": "#[test]\nfn lost() {}\n"}))

    def test_a_path_attribute_and_an_include_load_their_file(self) -> None:
        self.assertEqual(
            ["lib example_crate cases::one", "lib example_crate tests::two"],
            self.paths({
                "src/lib.rs": '#[cfg(test)]\n#[path = "elsewhere/cases.rs"]\nmod cases;\n'
                '#[cfg(test)]\nmod tests {\n    include!("included.rs");\n}\n',
                "src/elsewhere/cases.rs": "#[test]\nfn one() {}\n",
                "src/included.rs": "#[test]\nfn two() {}\n",
            }),
        )

    def test_conditions_of_the_target_file_module_and_test_are_kept(self) -> None:
        [test] = self.read(
            {
                "tests/gated.rs": '#![cfg(unix)]\n#[cfg(feature = "a")]\nmod inner {\n'
                '    #[test]\n    #[cfg(\n        feature = "b"\n    )]\n'
                '    #[ignore = "needs [a] server"]\n    fn guarded() {}\n}\n#[test]\n',
            },
            MANIFEST + '[[test]]\nname = "gated"\nrequired-features = ["c"]\n',
        )
        self.assertEqual(("c",), test.required_features)
        self.assertEqual(("unix", 'feature = "a"', 'feature = "b"'), test.conditions)
        self.assertEqual("needs [a] server", test.ignored)

    def test_an_ordinary_function_a_comment_and_a_string_are_no_tests(self) -> None:
        self.assertEqual(
            ["lib example_crate real"],
            self.paths({
                "src/lib.rs": '#[inline]\nfn helper() {}\n// #[test]\nfn noted() {}\n/*\n#[test]\nfn old() {}\n*/\n'
                'const SOURCE: &str = r#"\n#[test]\nfn quoted() {}\n"#;\n#[test]\nfn real() {}\n',
            }),
        )

    def test_a_joined_program_owns_its_files(self) -> None:
        manifest = (
            '[package]\nname = "example-crate"\nautotests = false\n'
            '[[test]]\nname = "joined"\npath = "tests/joined/main.rs"\n'
        )
        files = {
            "tests/joined/main.rs": '#[path = "../member.rs"]\nmod member;\n',
            "tests/member.rs": "#[test]\nfn case() {}\n",
            "tests/unowned.rs": "#[test]\nfn never_built() {}\n",
        }
        self.assertEqual(["test joined member::case"], self.paths(files, manifest))

    def test_a_target_whose_tests_never_run_has_none(self) -> None:
        case = "#[test]\nfn case() {}\n"
        self.assertEqual([], self.paths({"examples/demo.rs": case}))
        manifest = MANIFEST + '[[test]]\nname = "bench"\nharness = false\n[lib]\ntest = false\n'
        self.assertEqual([], self.paths({"tests/bench.rs": case, "src/lib.rs": case}, manifest))

    def test_a_macro_template_is_no_test(self) -> None:
        source = (
            "macro_rules! cases {\n    ($name:ident) => {\n        #[test]\n        fn template() {}\n    };\n}\n"
            "#[test]\nfn real() {}\n"
        )
        self.assertEqual(["lib example_crate real"], self.paths({"src/lib.rs": source}))

    def test_every_spelling_of_ignore_is_seen(self) -> None:
        for attribute in ("#[ignore]", '#[ignore = "why"]', '#[ignore = r"why"]', '#[ignore = "why \\\n    more"]'):
            with self.subTest(attribute=attribute):
                [test] = self.read({"src/lib.rs": f"#[test]\n{attribute}\nfn case() {{}}\n"})
                self.assertIsNotNone(test.ignored)

    def test_an_attribute_that_could_hide_a_test_is_refused(self) -> None:
        for source in (
            '#[test]\n#[cfg_attr(unix, ignore = "slow")]\nfn case() {}\n',
            "#[test] #[ignore] fn case() {}\n",
            "#[rstest]\nfn case() {}\n",
            "#[sqlx::test]\nasync fn case() {}\n",
        ):
            with self.subTest(source=source), self.assertRaisesRegex(SourceError, "src/lib.rs: cannot read"):
                self.read({"src/lib.rs": source})
        harmless = "#[cfg_attr(not(test), allow(dead_code))]\n#[cfg_attr(all(unix, test), derive(Debug))]\nstruct A;\n"
        self.assertEqual([], self.read({"src/lib.rs": harmless}))

    def test_a_missing_module_file_is_refused(self) -> None:
        with self.assertRaisesRegex(SourceError, "module gone has no source file"):
            self.read({"src/lib.rs": "mod gone;\n"})

    def test_cfg_predicates_answer_for_the_linux_test_build(self) -> None:
        features = frozenset({"a"})
        self.assertTrue(cfg_holds('all(test, unix, feature = "a", not(windows))', features))
        self.assertFalse(cfg_holds('any(feature = "b", target_os = "macos")', features))
        with self.assertRaisesRegex(SourceError, "unsupported"):
            cfg_holds("debug_assertions", features)


if __name__ == "__main__":
    unittest.main()
