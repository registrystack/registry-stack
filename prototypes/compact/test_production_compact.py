# SPDX-License-Identifier: Apache-2.0

import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace
from unittest.mock import patch

import production_compact as production
from bench import PRODUCTS, PreparedService


class ProductionCompact(unittest.TestCase):
    def setUp(self):
        self.fixtures = PreparedService(
            Path("/service.yaml"),
            {
                name: SimpleNamespace(config=Path(f"/{name}/runtime.yaml"))
                for name in PRODUCTS
            },
        )

    def test_neither_layout_asks_for_development(self):
        for layout, count in (("compact", 1), ("standalone", 5)):
            commands = production.commands(Path("/bins"), self.fixtures, layout)
            self.assertEqual(len(commands), count)
            for command in commands:
                self.assertNotIn("--development", command)
                self.assertNotIn("--posture", command)
                self.assertNotIn("development", command)

    def test_every_product_has_an_anonymous_call_and_a_refused_setting(self):
        self.assertEqual(set(production.PROTECTED), set(PRODUCTS))
        self.assertEqual(set(production.DEVELOPMENT_ONLY), set(PRODUCTS))

    def test_a_refusal_must_name_the_product_and_the_setting(self):
        text = "registry-compact stopped: casework: the.code\n  next line\n"
        production.check_refusal(
            CompletedProcess([], 1, "", text), "casework", "the.code"
        )
        for code, out, err in (
            (0, "", text),
            (1, "report", text),
            (1, "", text.replace("casework", "breg")),
            (1, "", text.replace("the.code", "another")),
            (1, "", "casework: the.code"),
        ):
            with self.assertRaises(RuntimeError):
                production.check_refusal(
                    CompletedProcess([], code, out, err), "casework", "the.code"
                )

    def test_a_refused_setting_leaves_the_runtime_file_as_it_was(self):
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "runtime.yaml"
            original = b"audit: {path: /audit}  # reviewed\n"
            config.write_bytes(original)
            config.chmod(0o400)
            seen = []

            def host(*_, **__):
                seen.append(config.read_text())
                return CompletedProcess([], 0, "", "")

            code = "platform.posture.generated-audit-key"
            settings = {"evidence": (code, "audit", "hashKeyCustody", "generated")}
            with (
                patch.object(production, "DEVELOPMENT_ONLY", settings),
                patch("production_compact.subprocess.run", side_effect=host),
                self.assertRaises(RuntimeError),
            ):
                production.refuse_development_settings(
                    ["host"], {"evidence": SimpleNamespace(config=config)}
                )
            self.assertIn("hashKeyCustody: generated", seen[0])
            self.assertEqual(config.read_bytes(), original)
            self.assertEqual(config.stat().st_mode & 0o777, 0o400)

    def test_an_outage_must_not_produce_an_answer(self):
        production.check_outage(503, b'{"code":"evidence.unavailable"}')
        for status, raw in (
            (200, b'{"payload":"signed"}'),
            (503, b'{"supportedValues":[]}'),
            (500, b"{}"),
        ):
            with self.assertRaises(RuntimeError):
                production.check_outage(status, raw)

    def test_every_journal_has_records_without_protected_values(self):
        good = {"breg": '{"a":1}\n', "evidence": '{"b":2}\n{"c":3}\n'}
        production.check_journals(good, ["secret-canary"])
        for bad in ("", "\n", '"text"\n', '{"a":"secret-canary"}\n'):
            with self.assertRaises(RuntimeError) as error:
                production.check_journals(good | {"casework": bad}, ["secret-canary"])
            self.assertIn("casework", str(error.exception))
            self.assertNotIn("secret-canary", str(error.exception))


if __name__ == "__main__":
    unittest.main()
