# SPDX-License-Identifier: Apache-2.0

import json
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace
from unittest.mock import Mock, patch

import production_compact as production
from bench import PRODUCTS, PreparedService, launches


class ProductionCompact(unittest.TestCase):
    def setUp(self):
        self.fixtures = PreparedService(
            Path("/service.yaml"),
            {
                name: SimpleNamespace(config=Path(f"/{name}/runtime.yaml"))
                for name in PRODUCTS
            },
            posture="production",
        )

    def test_neither_layout_asks_for_development(self):
        for layout, count in (("compact", 1), ("standalone", 5)):
            commands = launches(Path("/bins"), self.fixtures, layout)
            self.assertEqual(len(commands), count)
            for command in commands:
                self.assertNotIn("--development", command)
                self.assertNotIn("--posture", command)
                self.assertNotIn("development", command)

    def test_every_product_has_an_anonymous_call(self):
        self.assertEqual(set(production.PROTECTED), set(PRODUCTS))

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

    def test_each_product_is_refused_once_and_its_input_restored(self):
        with tempfile.TemporaryDirectory() as folder:
            original = b"database: {transport: verified-tls}  # reviewed\n"
            prepared = {}
            for name in PRODUCTS:
                config = Path(folder) / name
                config.write_bytes(original)
                prepared[name] = SimpleNamespace(config=config)
            command = ["host", *(fixture.config for fixture in prepared.values())]
            local = SimpleNamespace(config=Path("/local/runtime.yaml"))
            refused = {}

            def start(started, _, product, code):
                changed = [
                    name
                    for name, fixture in prepared.items()
                    if fixture.config.read_bytes() != original
                ]
                refused[product] = (code, changed, local.config in started)

            with (
                patch.object(production, "start_refused", start),
                patch.object(
                    production, "evidence_fixture", lambda *_: nullcontext(local)
                ),
            ):
                production.refuse_development_settings(
                    command, prepared, Path(folder), Path("/bins")
                )
            self.assertEqual(set(refused), set(PRODUCTS))
            self.assertEqual(
                refused.pop("evidence"), (production.LOCAL_PACKAGE, [], True)
            )
            for name, seen in refused.items():
                self.assertEqual(seen, (production.PLAINTEXT, [name], False))
            for fixture in prepared.values():
                self.assertEqual(fixture.config.read_bytes(), original)

    def test_an_outage_must_not_produce_an_answer(self):
        production.check_outage(503, b'{"code":"evidence.unavailable"}')
        for status, raw in (
            (200, b'{"payload":"signed"}'),
            (503, b'{"supportedValues":[]}'),
            (500, b"{}"),
        ):
            with self.assertRaises(RuntimeError):
                production.check_outage(status, raw)

    def test_the_log_must_name_evidence_and_its_signer(self):
        fields = {"product": "evidence", "reason": "runtime signing failed"}
        ready = json.dumps({"level": "INFO", "fields": {"message": "listening"}})

        def line(level="WARN", **changes):
            return json.dumps({"level": level, "fields": fields | changes})

        production.check_reported(f"{ready}\nplain text\n{line()}\n")
        for log in (
            "",
            "evidence: runtime signing failed",
            line("INFO"),
            line(product="breg"),
            line(reason="database"),
        ):
            with self.subTest(log=log), self.assertRaises(RuntimeError):
                production.check_reported(log)

    def test_evidence_must_not_serve_while_its_signer_is_absent(self):
        prepared = {name: Mock() for name in PRODUCTS}
        with (
            patch.object(production, "wait_ready") as wait,
            patch.object(production, "check_peers"),
            patch.object(production, "check_reported"),
            patch.object(production, "check"),
            patch.object(production, "probe", return_value=False) as ready,
        ):
            with self.assertRaisesRegex(RuntimeError, "answered"):
                production.start_without_signer([], prepared, Mock())
            prepared["evidence"].request.side_effect = ConnectionRefusedError
            production.start_without_signer([], prepared, Mock())
            self.assertNotIn("evidence", wait.call_args.args[1])
            ready.return_value = True
            with self.assertRaisesRegex(RuntimeError, "ready"):
                production.start_without_signer([], prepared, Mock())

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
