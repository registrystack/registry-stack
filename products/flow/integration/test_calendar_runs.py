# SPDX-License-Identifier: Apache-2.0
"""Native authoring and refusal checks. Run calendar_runs.py separately for live owner evidence."""

from datetime import datetime, timedelta
import os
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from zoneinfo import ZoneInfo

import calendar_runs as calendar
from control_runs import flow
from projects import project, read, write
from services import STACK


class CalendarSources(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="calendar-source-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.flow = Path(os.environ.get("FLOW_BIN_DIR", STACK / "target/debug"))
        self.args = SimpleNamespace(flow_bin_dir=self.flow,
                                    bin_dir=Path(os.environ.get("FLOW_OWNER_BIN_DIR", self.flow)))

    def build(self, site):
        target = self.root / site.outcome
        target.mkdir()
        source = project(target, "stocktaking")
        pins = calendar.author(target, source, self.args, site)
        return target / "checked", pins

    def test_native_export_and_child_are_identical_across_independent_projects(self):
        first, (package, pin, raw) = self.build(calendar.TOKYO)
        second, (other_package, other_pin, other_raw) = self.build(calendar.NEW_YORK)
        self.assertNotEqual(package, other_package)
        self.assertEqual((pin, raw), (other_pin, other_raw))
        for path, site, local in ((first, calendar.TOKYO, "09:00:59"), (second, calendar.NEW_YORK, "09:01:00")):
            schedule = read(path / "flow.yaml")["processes"]["weekly"]["callers"]["schedule"]
            zone = ZoneInfo(schedule["timezone"])
            due = datetime.fromisoformat(site.scheduled).astimezone(zone)
            observed = datetime.fromisoformat(site.observed).astimezone(zone)
            self.assertEqual((due.date(), due.weekday(), due.strftime("%H:%M")), (calendar.MONDAY, 0, "08:00"))
            self.assertEqual(due.utcoffset(), timedelta(seconds=site.offset))
            self.assertEqual((observed.date(), observed.strftime("%H:%M:%S")), (calendar.MONDAY, local))
            self.assertEqual(schedule["lateStartMinutes"], 60)

    def test_each_start_requires_its_own_grant_for_the_import(self):
        checked, _ = self.build(calendar.TOKYO)
        for process, reason in (("weekly", "flow.schedule.entry"), ("manual", "flow.call.grant")):
            with self.subTest(process=process):
                draft = shutil.copytree(checked, self.root / process)
                manifest = read(draft / "flow.yaml")
                del manifest["processes"][process]["asService"]
                write(draft / "flow.yaml", manifest)
                flow(self.flow, "check", draft, error=reason)

    def test_machine_access_cannot_be_added_to_a_calendar_entry(self):
        checked, _ = self.build(calendar.NEW_YORK)
        source = read(checked / "flow.yaml")
        source["processes"]["weekly"]["callers"] |= source["processes"]["manual"]["callers"]
        write(checked / "flow.yaml", source)
        flow(self.flow, "check", checked, error="flow.callers.not-alone")

    def test_a_changed_procedure_fails_the_import_pin(self):
        checked, _ = self.build(calendar.TOKYO)
        supplier = checked / "vendor/stock_check.flowpkg"
        supplier.write_bytes(supplier.read_bytes() + b" ")
        flow(self.flow, "check", checked, error="flow.import.digest")


if __name__ == "__main__":
    unittest.main()
