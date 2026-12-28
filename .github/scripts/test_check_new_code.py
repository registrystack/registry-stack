#!/usr/bin/env python3
"""Tests for the gate on bug shapes in added lines."""

from __future__ import annotations

import re
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import check_new_code as gate


SOURCE = "crates/registry-example/src/lib.rs"
TEST = "crates/registry-example/tests/journey.rs"


def names(path: str, text: str) -> list[str]:
    return [finding.rule.name for finding in gate.findings(path, text)]


class RuleTest(unittest.TestCase):
    """Each refused text is the line a past fix removed, or its shape."""

    def test_a_discarded_cause_is_refused(self) -> None:
        self.assertEqual(["discarded-cause"], names(SOURCE, "    load(root).map_err(|_| StartupError::PackageRefused)?;\n"))
        self.assertEqual(["discarded-cause"], names(SOURCE, "    load(root).map_err(|_| {\n        refused()\n    })?;\n"))

    def test_a_carried_named_or_empty_cause_is_accepted(self) -> None:
        for line in (
            "load(root).map_err(StartupError::PackageRefused)?;",
            "load(root).map_err(|_may_quote_input| StartupError::PackageRefused)?;",
            "u32::try_from(length).map_err(|_| Error::TooLong)?;",
        ):
            with self.subTest(line=line):
                self.assertEqual([], names(SOURCE, line))

    def test_a_catch_all_error_arm_is_refused(self) -> None:
        self.assertEqual(["discarded-cause-arm"], names(SOURCE, "        Err(_) => return Err(refused()),\n"))
        self.assertEqual([], names(SOURCE, "        Err(PoolError::Timeout(_)) => busy(),\n"))
        self.assertEqual([], names(SOURCE, "        Err(_reason) => return Err(refused()),\n"))

    def test_a_dropped_await_is_refused(self) -> None:
        self.assertEqual(["discarded-await"], names(SOURCE, "    let _ = self.record_terminal(entry).await;\n"))
        self.assertEqual(["discarded-await"], names(SOURCE, "    let _ = self\n        .audit\n        .append(entry)\n        .await;\n"))
        self.assertEqual([], names(SOURCE, "    let _ = sender.send(());\n    next().await;\n"))

    def test_a_decision_on_error_text_is_refused(self) -> None:
        self.assertEqual(["error-text-match"], names(SOURCE, 'if error.to_string().contains("length limit") {'))
        self.assertEqual([], names(TEST, 'assert!(error.to_string().contains("length limit"));'))

    def test_the_lenient_json_extractor_is_refused(self) -> None:
        self.assertEqual(["open-json-body"], names(SOURCE, "    Json(request): Json<DecideRequest>,\n"))
        self.assertEqual([], names(SOURCE, "    StrictJson(request): StrictJson<DecideRequest>,\n"))

    def test_only_a_client_response_must_stay_open(self) -> None:
        text = '#[serde(rename_all = "camelCase", deny_unknown_fields)]\nstruct Receipt {}\n'
        self.assertEqual(["closed-client-response"], names("crates/registry-example-client/src/model.rs", text))
        self.assertEqual([], names("crates/registry-example-client/src/profile_file.rs", text))
        self.assertEqual([], names(SOURCE, text))

    def test_a_port_without_its_listener_is_refused(self) -> None:
        released = (
            "fn free_port() -> u16 {\n"
            '    let listener = TcpListener::bind("127.0.0.1:0").unwrap();\n'
            "    listener.local_addr().unwrap().port()\n}\n"
        )
        self.assertEqual(["released-port"], names(TEST, released))
        self.assertEqual([], names(TEST, released.replace("-> u16", "-> (TcpListener, u16)")))
        other = 'fn report_port() -> u16 {\n    self.port\n}\n\nfn serve() {\n    TcpListener::bind("127.0.0.1:0");\n}\n'
        self.assertEqual([], names(TEST, other))

    def test_a_shared_temporary_path_is_refused(self) -> None:
        self.assertEqual(["shared-temp-path"], names(TEST, 'let root = std::env::temp_dir().join(format!("breg-{nanos}"));'))
        self.assertEqual(["shared-temp-path"], names(TEST, 'let root = "/private/tmp/breg";'))
        self.assertEqual([], names(TEST, "tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();"))

    def test_only_a_short_deadline_that_must_be_met_is_refused(self) -> None:
        wait = "tokio::time::timeout(Duration::from_secs({}), ready)\n    .await\n    .{};"
        self.assertEqual(["short-test-deadline"], names(TEST, wait.format(10, 'expect("ready")')))
        self.assertEqual([], names(TEST, wait.format(30, 'expect("ready")')))
        # A test that nothing arrives has to wait its deadline out.
        self.assertEqual([], names(TEST, wait.format(1, "is_err()")))

    def test_a_port_closed_in_the_statement_that_picks_it_is_refused(self) -> None:
        pick = 'let {} = std::net::TcpListener::bind("127.0.0.1:0")\n    .unwrap()\n    .local_addr()\n    .unwrap();\n'
        self.assertEqual(["released-port"], names(TEST, pick.format("address")))
        self.assertEqual([], names(TEST, pick.format("closed_port")))
        kept = 'let listener = TcpListener::bind("127.0.0.1:0").unwrap();\nlet address = listener.local_addr().unwrap();\n'
        self.assertEqual([], names(TEST, kept))

    def test_a_poll_with_a_short_deadline_is_refused(self) -> None:
        for wait in ("while !path.exists() {", "loop {", "let state = loop {"):
            with self.subTest(wait=wait):
                text = f"    let deadline = Instant::now() + Duration::from_secs(10);\n    {wait}\n"
                self.assertEqual(["short-poll-deadline"], names(TEST, text))
                self.assertEqual([], names(TEST, text.replace("10", "30")))
                # A product may give up when it must.
                self.assertEqual([], names(SOURCE, text))
        # The deadline is an input here, not a wait.
        self.assertEqual([], names(TEST, "let until = Instant::now() + Duration::from_secs(2);\nlet table = map();\n"))

    def test_a_usage_error_that_echoes_its_value_is_refused(self) -> None:
        parse = "fn run() {\n    let cli = match Cli::try_parse_from(args) {\n        Err(error) => {\n            "
        self.assertEqual(["echoed-usage-error"], names(SOURCE, parse + 'write!(stderr, "{error}");\n'))
        self.assertEqual(["echoed-usage-error"], names(SOURCE, parse + "usage(error.to_string());\n"))
        self.assertEqual([], names(SOURCE, parse + 'write!(stdout, "{error}");\n'))
        self.assertEqual([], names(SOURCE, parse + "usage(error.kind());\n        }\n    }\n}\nfn other() { error.to_string() }\n"))
        [finding] = gate.findings(SOURCE, parse + "usage(error.to_string());\n")
        self.assertEqual(4, finding.line)

    def test_a_secret_field_with_a_derived_debug_is_refused(self) -> None:
        struct = "#[derive(Clone, Debug)]\n#[serde(tag = \"x\")]\npub struct Grant {\n    pub id: String,\n    pub %s,\n}\n"
        for field in ("access_token: String", "client_secret: Option<String>", "bearer: Vec<u8>"):
            with self.subTest(field=field):
                self.assertEqual(["printable-secret"], names(SOURCE, struct % field))
        for field in ("access_token: SecretString", "token_file: String", "token: TokenRef"):
            with self.subTest(field=field):
                self.assertEqual([], names(SOURCE, struct % field))
        self.assertEqual([], names(SOURCE, (struct % "token: String").replace("Clone, Debug", "Clone")))
        self.assertEqual([], names(SOURCE, "#[derive(Debug)]\nstruct A {\n    id: u8,\n}\nstruct B {\n    token: String,\n}\n"))

    def test_an_empty_parent_is_refused(self) -> None:
        self.assertEqual(["empty-parent-directory"], names(SOURCE, 'path.parent().unwrap_or_else(|| Path::new("."))'))
        self.assertEqual(
            [], names(SOURCE, 'path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))')
        )

    def test_a_fixed_target_directory_is_refused(self) -> None:
        self.assertEqual(["fixed-target-directory"], names("products/x/scripts/a.sh", 'bin="$root/target/debug/breg"'))
        self.assertEqual([], names("products/x/scripts/a.sh", 'bin="$target_directory/debug/breg"'))
        self.assertEqual([], names("release/scripts/a.sh", "cp target/release/breg dist/"))

    def test_unit_test_modules_and_comments_are_exempt(self) -> None:
        module = (
            "#[cfg(test)]\n#[allow(dead_code)]\nmod tests {\n    fn a() {\n        b().map_err(|_| ())\n    }\n}\n"
        )
        self.assertEqual([], names(SOURCE, module))
        self.assertEqual(["discarded-cause"], names(SOURCE, module + "fn c() {\n    b().map_err(|_| ())\n}\n"))
        self.assertEqual([], names(SOURCE, "// was `b().map_err(|_| ())`\n"))

    def test_an_exception_names_its_rule_and_reason(self) -> None:
        line = "b().map_err(|_| X)"
        self.assertEqual([], names(SOURCE, f"// new-code: allow(discarded-cause): the caller logs it\n{line}"))
        self.assertEqual([], names(SOURCE, f"{line} // new-code: allow(discarded-cause): the caller logs it"))
        for comment in ("// new-code: allow(discarded-cause):", "// new-code: allow(shared-temp-path): no"):
            with self.subTest(comment=comment):
                self.assertEqual(["discarded-cause"], names(SOURCE, f"{comment}\n{line}"))

    def test_every_rule_has_a_refused_case_above(self) -> None:
        cited = set(re.findall(r'assertEqual\(\["([\w-]+)"\]', Path(__file__).read_text(encoding="utf-8")))
        self.assertEqual({rule.name for rule in gate.RULES}, cited)


class AddedLinesTest(unittest.TestCase):
    def test_a_moved_or_indented_line_is_not_added(self) -> None:
        diff = (
            "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -3 +0,0 @@\n-moved();\n"
            "diff --git a/b.rs b/b.rs\n--- a/b.rs\n+++ b/b.rs\n@@ -0,0 +7,3 @@\n+    moved();\n+moved();\n+++ odd\n"
        )
        self.assertEqual({"b.rs": {8, 9}}, gate.added_lines(diff))

    def test_the_gate_reads_a_change_and_not_the_older_lines(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            file = root / SOURCE
            file.parent.mkdir(parents=True)

            def git(*arguments: str) -> None:
                identity = ("-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false")
                subprocess.run(("git", *identity, *arguments), cwd=root, check=True, capture_output=True)

            git("init", "-b", "main")
            file.write_text("old().map_err(|_| X)?;\n")
            git("add", ".")
            git("commit", "-m", "base")
            file.write_text("new().map_err(|_| Y)?;\nold().map_err(|_| X)?;\n")
            (root / TEST).parent.mkdir()
            (root / TEST).write_text("std::env::temp_dir();\n")
            with unittest.mock.patch.object(gate, "ROOT", root):
                added = gate.changed("main")
                found = gate.check(sorted(added), added)
        self.assertEqual([(SOURCE, 1), (TEST, 1)], [(f.path, f.line) for f in found])


if __name__ == "__main__":
    unittest.main()
