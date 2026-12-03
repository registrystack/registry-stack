#!/usr/bin/env python3
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("run_managed_task_authority_journey.py")
SPEC = importlib.util.spec_from_file_location("scheduling_managed_journey", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

STEPS = MODULE.journey_steps()


def write_run(out: Path, **changes) -> None:
    """Write the record a passing managed run leaves, with CHANGES applied."""
    record = {
        "schema": "registry.journey-run/v1",
        "journey": "own-provider-thunderid",
        "strict": True,
        "products": ["scheduling"],
        "containerPrefix": "journey-test-prefix",
        "exitStatus": 0,
        "harnessFailure": None,
        "cleanup": {"failures": []},
        "leftovers": [],
    }
    record.update(changes)
    (out / "run.json").write_text(json.dumps(record), encoding="utf-8")


def write_cells(out: Path, outcomes: dict[str, str] | None = None, product: str = "scheduling") -> None:
    rows = ["product\tstep\toutcome\tcode\tseconds"]
    for step in STEPS:
        outcome = (outcomes or {}).get(step, "pass")
        if outcome is not None:
            rows.append(f"{product}\t{step}\t{outcome}\t-\t1.000")
    (out / "cells.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")


def write_evidence(out: Path, skip: str | None = None) -> None:
    composed = out / "work/scheduling/composed"
    composed.mkdir(parents=True)
    for name in MODULE.MANAGED_EVIDENCE:
        if name != skip:
            (composed / name).write_text("{}", encoding="utf-8")


def passing_run(out: Path) -> None:
    write_run(out)
    write_cells(out)
    write_evidence(out)
    (out / "containers.txt").write_text("rsj-own-provider-thunderid-run-pg\n", encoding="utf-8")


class VerifyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.out = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_steps_come_from_the_thunderid_table_and_include_the_hook(self) -> None:
        self.assertIn("hook", STEPS)
        self.assertEqual("prepare", STEPS[0])

    def test_a_complete_managed_run_passes(self) -> None:
        passing_run(self.out)
        self.assertEqual([], MODULE.verify(self.out, containers=lambda names: []))

    def test_a_missing_run_record_fails(self) -> None:
        self.assertNotEqual([], MODULE.verify(self.out, containers=lambda names: []))

    def test_the_run_record_must_be_a_clean_strict_managed_scheduling_run(self) -> None:
        cases = {
            "keycloak journey": {"journey": "own-provider"},
            "ratchet without strict": {"strict": False},
            "another product": {"products": ["scheduling", "breg"]},
            "failed exit": {"exitStatus": 3},
            "unfinished exit": {"exitStatus": None},
            "harness failure": {"harnessFailure": "managed Scheduling did not refuse at token-assertion-issuer"},
            "cleanup failure": {"cleanup": {"failures": ["managed Scheduling recovery state retained"]}},
            "leftover container": {"leftovers": ["journey-test-prefix-postgres"]},
        }
        for name, change in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temporary:
                out = Path(temporary)
                passing_run(out)
                write_run(out, **change)
                self.assertNotEqual([], MODULE.verify(out, containers=lambda names: []))

    def test_every_step_must_pass_including_the_hook(self) -> None:
        for step in STEPS:
            for outcome in ("fail", "unexercised", "unreached", "assisted", None):
                with self.subTest(step=step, outcome=outcome), tempfile.TemporaryDirectory() as temporary:
                    out = Path(temporary)
                    passing_run(out)
                    write_cells(out, {step: outcome})
                    problems = MODULE.verify(out, containers=lambda names: [])
                    self.assertTrue(any(step in problem for problem in problems), problems)

    def test_rows_for_another_product_do_not_count(self) -> None:
        passing_run(self.out)
        write_cells(self.out, product="breg")
        self.assertNotEqual([], MODULE.verify(self.out, containers=lambda names: []))

    def test_each_managed_control_must_leave_its_evidence(self) -> None:
        # A standalone run passes the same steps but starts no managed runtime.
        for name in MODULE.MANAGED_EVIDENCE:
            with self.subTest(name), tempfile.TemporaryDirectory() as temporary:
                out = Path(temporary)
                write_run(out)
                write_cells(out)
                write_evidence(out, skip=name)
                problems = MODULE.verify(out, containers=lambda names: [])
                self.assertTrue(any(name in problem for problem in problems), problems)

    def test_a_recorded_container_that_remains_fails_even_when_the_record_lists_none(self) -> None:
        passing_run(self.out)
        seen = []

        def containers(names: list[str]) -> list[str]:
            seen.append(names)
            return names

        problems = MODULE.verify(self.out, containers=containers)
        # Only this run's recorded containers are checked: the name prefix is
        # shared by every journey run on the host.
        self.assertEqual([["rsj-own-provider-thunderid-run-pg"]], seen)
        self.assertTrue(any("rsj-own-provider-thunderid-run-pg" in problem for problem in problems))

    def test_a_run_that_recorded_no_containers_fails(self) -> None:
        passing_run(self.out)
        (self.out / "containers.txt").unlink()
        self.assertNotEqual([], MODULE.verify(self.out, containers=lambda names: []))


class MainTest(unittest.TestCase):
    def test_the_journey_runs_strict_and_managed_against_the_thunderid_table(self) -> None:
        command = MODULE.journey_command(Path("/bins"), Path("/out"))
        self.assertEqual(str(MODULE.JOURNEYS / "own-provider.sh"), command[0])
        joined = " ".join(command)
        for fragment in (
            "--issuer thunderid",
            "--product scheduling",
            "--scheduling-runtime managed",
            f"--expected {MODULE.TABLE}",
            "--strict",
            "--bin-dir /bins",
            "--out /out",
        ):
            self.assertIn(fragment, joined)
        self.assertNotIn("--keep", command)

    def test_a_zero_journey_exit_without_the_evidence_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "run"

            def run(command, check):
                out.mkdir()
                write_run(out)
                write_cells(out, {"hook": "unexercised"})
                return subprocess.CompletedProcess(command, 0)

            status = MODULE.main(["--bin-dir", "/bins", "--out", str(out)], run=run, containers=lambda names: [])
            self.assertEqual(1, status)

    def test_a_failing_journey_fails_even_with_complete_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "run"

            def run(command, check):
                out.mkdir()
                passing_run(out)
                return subprocess.CompletedProcess(command, 1)

            status = MODULE.main(["--bin-dir", "/bins", "--out", str(out)], run=run, containers=lambda names: [])
            self.assertEqual(1, status)

    def test_a_complete_run_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "run"

            def run(command, check):
                out.mkdir()
                passing_run(out)
                return subprocess.CompletedProcess(command, 0)

            status = MODULE.main(["--bin-dir", "/bins", "--out", str(out)], run=run, containers=lambda names: [])
            self.assertEqual(0, status)


if __name__ == "__main__":
    unittest.main()
