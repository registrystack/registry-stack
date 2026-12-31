# SPDX-License-Identifier: Apache-2.0
"""Check the project of the limited letters and the reading of its status, without any program."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree

from message_limit_runs import (ADDRESS, OWNER, PLACE_FREE_AFTER, RECOVERY, TEMPLATES, WORDS, build_project,
                                check_wait, contracts, installation, owner_projects, settings)
from projects import read, write

BPMN = "{http://www.omg.org/spec/BPMN/20100524/MODEL}"
FLOW = "{urn:registry:flow:1}"


class LimitedLetters(unittest.TestCase):
    def project(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        root = Path(private.name)
        build_project(root / "flow")
        return root

    def test_each_process_sends_its_own_template_and_routes_both_answers(self):
        root = self.project() / "flow"
        manifest = read(root / "flow.yaml")
        sends = read(root / "contracts/providers" / (OWNER + ".json"))["operations"]["send"]
        for process, contract in zip(TEMPLATES, sends, strict=True):
            tree = ElementTree.parse(root / manifest["processes"][process]["file"])
            [call] = tree.iter(FLOW + "call")
            self.assertEqual({key: call.get(key) for key in contract["settings"]}, settings(process))
            self.assertEqual({port.get("name") for port in call}, set(contract["inputs"]))
            conditions = [node.text for node in tree.iter(BPMN + "conditionExpression")]
            self.assertEqual(conditions, ['notify.status = "accepted"', 'notify.status = "no-recipient"'])
            ids = {node.get("id") for node in tree.iter() if node.get("id")}
            for edge in tree.iter(BPMN + "sequenceFlow"):
                self.assertLessEqual({edge.get("sourceRef"), edge.get("targetRef")}, ids)
        self.assertEqual(len({process["template"] for process in TEMPLATES.values()}), 2)

    def test_the_wait_is_longer_than_the_recovery_time(self):
        self.assertGreater(PLACE_FREE_AFTER, RECOVERY["windowSeconds"])
        self.assertTrue(all(send["recovery"] == RECOVERY for send in contracts()[OWNER]["operations"]["send"]))

    def test_the_owner_allows_one_message_a_day_and_the_templates_have_their_own_words(self):
        def render(root, _bin_dir, **_options):
            """Stand in for the program that writes a new Document Generation project."""
            source = root / "document-generation"
            write(source / "document-generation.yaml", {})
            write(source / "labels/en.yaml", dict(labels={}))
            for name in ("schemas", "templates"):
                (source / name).mkdir()

        with tempfile.TemporaryDirectory() as private, patch("projects.render", render):
            notifications = owner_projects(Path(private), Path("unused")) / "notifications"
            model = read(notifications / "notifications.yaml")
            profile = model["accessProfiles"]["case-notices"]
            self.assertEqual(profile["maximumMessagesPerRecipientPerDay"], 1)
            for process, word in WORDS.items():
                chosen = settings(process)
                template = dict(id=chosen["template"], version=chosen["version"])
                self.assertIn(template, model["templates"])
                self.assertIn(template["id"], profile["templates"])
                letter = notifications / "templates" / template["id"] / template["version"] / chosen["locale"]
                self.assertEqual((letter / "text.j2").read_text(), word + " {{ title }} {{ copies }}")

    def test_the_installation_names_no_address(self):
        root = self.project()
        write(root / "dev.yaml", dict(audiences=dict(notifications="urn:example:notifications")))
        service = Mock(source=root, origins=dict(notifications="http://127.0.0.1:1"))
        service.token.return_value = {"Authorization": "Bearer example"}
        env = {}
        config, _ = installation(service, root / "flow", env)
        self.assertNotIn("capabilityVersion", config.keys())
        variants = config["providers"]["outbox"]["operations"]["send"]["variants"]
        self.assertEqual([variant["settings"] for variant in variants], [settings(p) for p in TEMPLATES])
        self.assertTrue(all(v["delivery"]["data"] == dict(title="title", copies="copies") for v in variants))
        self.assertNotIn(ADDRESS, repr(config) + repr(env))

    def test_a_status_must_name_the_limit_and_the_time_and_no_address(self):
        free_at = datetime(2030, 1, 2, tzinfo=timezone.utc)

        def status(until=free_at + timedelta(seconds=9), limit="recipient-limit", **changed):
            return dict(dict(state="waiting", reason="owner-busy", checkExpectedAt=until.isoformat(),
                             nextAction="await-owner", occurrences=dict(details=dict(one=dict(
                                 step="notify", state="unsent", nextAction="await-dispatch",
                                 limit=dict(name=limit, until=until.isoformat()))))), **changed)

        check_wait(status(), free_at)
        for wrong in (status(state="blocked"), status(reason="unknown"), status(limit="daily-limit"),
                      status(until=free_at - timedelta(seconds=9)), status(until=free_at + timedelta(hours=1)),
                      status(nextAction="operator-reconcile"), status(note=ADDRESS)):
            with self.assertRaises(AssertionError):
                check_wait(wrong, free_at)


if __name__ == "__main__":
    unittest.main()
