#!/usr/bin/env python3
"""Tests for the gate on written commands."""

from __future__ import annotations

import json
import unittest

import check_cli_references as gate


def command(name: str, *children: dict, options: tuple = (), arguments: tuple = (), above: str = "") -> dict:
    return {
        "name": name,
        "invocation": f"{above}{name}",
        "options": [{"display": display, "possible_values": list(values)} for display, *values in options],
        "arguments": list(arguments),
        "subcommands": list(children),
    }


CATALOG = gate.read_catalog(
    json.dumps({"binaries": [
        command("bregctl",
                command("apply", options=(("--package <DIR>",), ("-y, --yes",)), above="bregctl "),
                command("check", options=(("--transport <T>", "sqlite", "http"),), arguments=("DIR",), above="bregctl ")),
        command("evidencectl", command("init", arguments=("DIR",), above="evidencectl ")),
        command("evidence", command("serve", above="evidence "), options=(("--config <FILE>",),)),
        command("flow", command("check", arguments=("PROJECT",), above="flow ")),
        command("rstack", command("up", above="rstack ")),
    ]}),
    {"breg": "bregctl", "flow": "flow"},
    [
        command("flow-host", command("serve", above="flow-host "), options=(("--installation <FILE>",),)),
        command("flow-runtime",
                command("check", above="flow-runtime ", options=(("--format <FORMAT>", "text", "json"),)),
                options=(("--runtime <FILE>",),)),
    ],
)


class ProblemTest(unittest.TestCase):
    def assert_accepted(self, *texts: str, **kwargs: object) -> None:
        for text in texts:
            with self.subTest(text=text):
                self.assertIsNone(gate.problem(text, CATALOG, **kwargs))

    def test_a_removed_command_or_flag_is_refused(self) -> None:
        for text, wrong in (
            ("bregctl migrate --package ./out", "`bregctl` has no command `migrate`"),
            ("bregctl apply --packages ./out", "`bregctl apply` has no flag `--packages`"),
            ("rstack breg migrate", "`bregctl` has no command `migrate`"),
            ("evidencectl runtime check", "`evidence` has no command `check`"),
            ("flow host", "`flow` has no command `host`"),
            ("rstack flow hoste serve", "`flow` has no command `hoste`"),
            ("rstack flow host serving", "`flow-host` has no command `serving`"),
            ("rstack flow runtime --installation file check", "`flow-runtime` has no flag `--installation`"),
            ("flow-runtime check --runtime file", "`flow-runtime check` has no flag `--runtime`"),
            ("flow-runtime --runtime file check --format human", "`flow-runtime check --format` does not take `human`"),
            ("rstack flow runtime check --format csv", "`flow-runtime check --format` does not take `csv`"),
            ("bregctl check . --transport ftp", "`bregctl check --transport` does not take `ftp`"),
            ("bregctl check --transport=ftp .", "`bregctl check --transport` does not take `ftp`"),
        ):
            with self.subTest(text=text):
                self.assertEqual(wrong, gate.problem(text, CATALOG))

    def test_a_current_command_is_accepted(self) -> None:
        self.assert_accepted(
            "$ bregctl apply --package ./out --yes  # activate",
            "PATH=x rstack breg apply --package ./out",
            "bregctl check ./project --transport sqlite",
            "bregctl check ./project --transport=http | jq .",
            "bregctl check --transport TRANSPORT .",
            "bregctl help apply",
            "evidencectl runtime --config evidence.yaml serve",
            "rstack flow check project",
            "rstack flow host --installation file serve",
            "rstack flow runtime --runtime file check",
            "rstack flow runtime --runtime file check --format human",
            "rstack flow host --format json --installation file serve",
            "flow-runtime --runtime file check --format text",
        )

    def test_a_placeholder_ends_the_reading(self) -> None:
        self.assert_accepted("bregctl <COMMAND> --unknown", "bregctl …", "bregctl apply --package <a directory>", "other migrate")

    def test_a_list_of_binaries_is_not_a_command(self) -> None:
        self.assert_accepted("tools=(bregctl evidencectl)", "tools=(bregctl")

    def test_a_hidden_command_or_flag_is_accepted(self) -> None:
        self.assert_accepted("bregctl secret-tool", "bregctl apply --rehearse", hidden=frozenset({"secret-tool", "--rehearse"}))

    def test_prose_may_name_a_flag_without_its_command(self) -> None:
        self.assert_accepted("bregctl --package", "evidence assertions", is_prose=True)
        self.assertEqual("`bregctl` has no flag `--package`", gate.problem("bregctl --package", CATALOG))
        self.assertEqual("`bregctl` has no flag `--gone`", gate.problem("bregctl --gone", CATALOG, is_prose=True))


class ReaderTest(unittest.TestCase):
    def test_delegated_product_names_include_hyphenated_ids(self) -> None:
        source = (
            '"booking" => "bookingctl",\n'
            '"document-generation" => "registry-document-generation",\n'
            '"document--generation" => "invalid",\n'
        )
        self.assertEqual(
            {"booking": "bookingctl", "document-generation": "registry-document-generation"},
            dict(gate.DELEGATED.findall(source)),
        )

    def violations(self, path: str, text: str) -> list[str]:
        return [found.split(": ")[0] for found in gate.violations(path, text, CATALOG)]

    def test_markdown_spans_and_shell_blocks_are_read(self) -> None:
        text = "Run `bregctl migrate`.\n\n```bash\nbregctl apply \\\n  --gone\n```\n\n```yaml\nbregctl migrate\n```\n"
        self.assertEqual(["a.md:1", "a.md:4"], self.violations("a.md", text))

    def test_rust_text_is_read_over_continued_lines(self) -> None:
        text = '//! Run `bregctl\n//! migrate`.\nconst A: &str = "Run `bregctl apply \\\n    --gone` now";\n'
        self.assertEqual(["a.rs:1", "a.rs:3"], self.violations("a.rs", text))

    def test_a_script_is_read_without_its_documents(self) -> None:
        text = "bregctl migrate\ncat <<EOF\nbregctl migrate\nEOF\nbregctl apply\n"
        self.assertEqual(["a.sh:1"], self.violations("a.sh", text))

    def test_a_marked_line_is_accepted(self) -> None:
        for text in (
            "`bregctl migrate` was renamed. <!-- cli-reference: allow renamed -->\n",
            "<!-- cli-reference: allow renamed -->\n`bregctl migrate` was renamed.\n",
        ):
            self.assertEqual([], self.violations("a.md", text))
        self.assertEqual(["a.md:1"], self.violations("a.md", "`bregctl migrate` <!-- cli-reference: allow -->\n"))

    def test_text_about_older_releases_is_left_out(self) -> None:
        for path in ("products/breg/CHANGELOG.md", "release/notes/v0.1.0.md"):
            self.assertEqual([], self.violations(path, "`bregctl migrate`\n"))

    def test_hidden_names_are_read_from_the_sources(self) -> None:
        source = (
            "#[command(hide = true)]\nSecretTool,\n#[arg(long, hide = true)]\npub dry_run: bool,\n"
            '#[command(name = "other", hide = true)]\nThing,\n#[arg(long)]\nshown: bool,\n'
        )
        self.assertEqual({"secret-tool", "--dry-run", "other"}, gate.hidden_names([source]))


class RepositoryTest(unittest.TestCase):
    def test_every_written_command_exists(self) -> None:
        self.assertEqual(0, gate.main())


if __name__ == "__main__":
    unittest.main()
