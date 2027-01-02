#!/usr/bin/env python3
"""Tests for the check that CI runs every test script."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import check_script_runs as gate

CI = ".github/workflows/ci.yml"


def unrun(**files: str) -> list[str]:
    """Paths are keyword arguments, so each test names them in a dict."""
    return gate.unrun(files)


class CheckScriptRunsTest(unittest.TestCase):
    def test_a_flow_journey_needs_a_run_or_a_reason_even_without_a_test_name(self) -> None:
        path = "products/flow/integration/another_journey.py"
        self.assertEqual([path], gate.unrun({CI: "run: python3 unrelated.py", path: "main()"}))

    def test_flow_schedule_accounts_for_each_case_and_script_once(self) -> None:
        import flow_journeys as flow

        cases, scripts = flow.inventory()
        self.assertEqual(74, len(cases))
        self.assertIn("authoring", cases)
        self.assertIn("permits", cases)
        self.assertIn("issuance-wrong-policy", cases)
        self.assertTrue({"expiry", "inspection", "owner-deadline", "independent"}.isdisjoint(cases))
        self.assertIn("direct_booking.py", scripts)
        self.assertIn("hosted.py", scripts)
        workflow = (gate.ROOT / ".github/workflows/flow-journeys.yml").read_text()
        self.assertIn("  schedule:", workflow)
        self.assertIn(".github/scripts/flow_journeys.py", workflow)
        self.assertNotIn("pull_request", workflow)
        self.assertNotIn("continue-on-error", workflow)

    def test_flow_reasons_are_explicit_current_and_unique(self) -> None:
        import flow_journeys as flow

        for entry in (
            {"checks": ["unlisted-check"]}, {"checks": ["expiry", "expiry"]},
            {"scripts": ["absent.py"]}, {"scripts": ["direct_booking.py"] * 2},
            {"scripts": ["hosted.py"]}, {"reason": "", "checks": ["independent"]},
        ):
            manual = {"flow": [{"reason": "Gap: needs a fixture", **entry}]}
            with self.subTest(entry=entry), patch.object(flow.tomllib, "loads", return_value=manual):
                with self.assertRaises(ValueError):
                    flow.inventory()

    def test_a_partial_duplicate_failed_or_skipped_journey_fails_the_schedule(self) -> None:
        import flow_journeys as flow

        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            ledger = evidence / "checks.jsonl"
            log = evidence / "authoring.log"
            row = json.dumps({"name": "authoring", "exitCode": 0}) + "\n"
            log.write_text("Ran 10 tests in 1.1s\n\nOK\n")
            ledger.write_text(row)
            flow.verify(evidence, ["authoring"])
            for invalid in ("", row + row, row.replace(": 0", ": 1"),
                            json.dumps({"name": "authoring", "exitCode": 0, "skipped": True})):
                ledger.write_text(invalid)
                with self.assertRaises(RuntimeError):
                    flow.verify(evidence, ["authoring"])
            ledger.write_text(row)
            for skipped in ("Ran 10 tests in 1.1s\n\nOK (skipped=1)\n", "Ran 0 tests in 0.0s\n\nOK\n"):
                log.write_text(skipped)
                with self.assertRaises(RuntimeError):
                    flow.verify(evidence, ["authoring"])

    def test_a_script_that_nothing_names_is_refused(self) -> None:
        self.assertEqual(["products/breg/scripts/test-change-request-examples.sh"], unrun(**{
            CI: "run: products/breg/scripts/test-postgres.sh\n",
            "products/breg/scripts/test-postgres.sh": "true\n",
            "products/breg/scripts/test-change-request-examples.sh": "true\n",
        }))

    def test_a_script_named_through_another_script_is_run(self) -> None:
        self.assertEqual([], unrun(**{
            CI: "run: products/casework/scripts/check-checkpoint.sh\n",
            "products/casework/scripts/check-checkpoint.sh": '"$repo_root/products/casework/scripts/test-journey.sh"\n',
            "products/casework/scripts/test-journey.sh": "true\n",
        }))

    def test_a_comment_or_a_routing_table_is_not_a_run(self) -> None:
        self.assertEqual(["products/x/test_a.py", "products/x/test_b.py"], unrun(**{
            CI: "# products/x/test_a.py is slow\nrun: python3 .github/scripts/ci_changes.py\n",
            ".github/scripts/ci_changes.py": 'INPUTS = ("products/x/test_b.py",)\n',
            "products/x/test_a.py": "",
            "products/x/test_b.py": "",
        }))

    def test_discover_runs_the_matching_names_of_its_directory(self) -> None:
        files = {
            "products/x/scripts/test_a.py": "",
            "products/x/scripts/test-b.py": "",
            "products/y/scripts/test_a.py": "",
        }
        self.assertEqual(["products/x/scripts/test-b.py", "products/y/scripts/test_a.py"], unrun(**files, **{
            CI: "run: python3 -m unittest discover -s products/x/scripts -p 'test_*.py'\n",
        }))
        self.assertEqual(["products/x/scripts/test-b.py", "products/y/scripts/test_a.py"], unrun(**files, **{
            CI: "run: |\n  python3 -m unittest discover \\\n    -s products/x \\\n    -p 'test_*.py'\n",
        }))

        self.assertEqual(["products/x/scripts/test-b.py", "products/x/scripts/test_a.py", "products/y/scripts/test_a.py"], unrun(**files, **{
            CI: "run: python3 -m unittest discover\n",
        }))

    def test_a_name_that_two_products_share_means_the_written_path(self) -> None:
        files = {"products/x/tests/test_client.py": "", "products/y/tests/test_client.py": ""}
        self.assertEqual(["products/y/tests/test_client.py"], unrun(**files, **{
            CI: 'run: python3 "$GITHUB_WORKSPACE/products/x/tests/test_client.py"\n',
        }))
        self.assertEqual(["products/x/tests/test_client.py"], unrun(**files, **{
            CI: "run: products/y/tests/run.sh\n", "products/y/tests/run.sh": 'python3 "$here/test_client.py"\n',
        }))

    def test_an_npm_command_runs_the_globs_of_its_own_package(self) -> None:
        files = {
            "docs/site/package.json": json.dumps({"scripts": {
                "test": "npm run test:unit", "test:unit": 'node --test "scripts/**/*.test.mjs"',
                "check:upstream": "node scripts/test-upstream.mjs",
            }}),
            "docs/site/scripts/a.test.mjs": "",
            "docs/site/scripts/deep/b.test.mjs": "",
            "docs/site/scripts/test-upstream.mjs": "",
            "scripts/c.test.mjs": "",
        }
        self.assertEqual(
            ["docs/site/scripts/test-upstream.mjs", "scripts/c.test.mjs"],
            unrun(**files, **{CI: "working-directory: docs/site\nrun: npm --prefix docs/site test\n"}),
        )
        self.assertEqual(
            ["docs/site/scripts/a.test.mjs", "docs/site/scripts/deep/b.test.mjs", "scripts/c.test.mjs"],
            unrun(**files, **{CI: "run: npm run check:upstream -- --quiet\n"}),
        )

    def test_a_star_stays_in_one_directory(self) -> None:
        self.assertEqual(["clients/tests/deno/b.test.ts"], unrun(**{
            CI: "run: (cd clients && node --test tests/*.test.ts)\n",
            "clients/tests/a.test.ts": "",
            "clients/tests/deno/b.test.ts": "",
        }))

    def test_a_manual_script_needs_a_kind_and_a_reason(self) -> None:
        for line, accepted in {
            "# manual-test: Gap: no job builds the fixture issuer.": True,
            "// manual-test: By design: it measures a real host.": True,
            "# manual-test: slow": False,
            "# manual-test: Gap:": False,
            "print('manual-test: Gap: not a comment')": False,
        }.items():
            with self.subTest(line=line):
                found = unrun(**{CI: "", "products/x/test-live.py": f"#!/usr/bin/env python3\n{line}\n"})
                self.assertEqual(found, [] if accepted else ["products/x/test-live.py"])

    def test_a_fixture_is_not_a_test(self) -> None:
        self.assertEqual([], unrun(**{CI: "", "tools/tests/fixtures/test_target.py": ""}))


if __name__ == "__main__":
    unittest.main()
