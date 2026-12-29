# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml

from casework_fixture import PROJECT
from inventory import prepare_service
from notifications_fixture import STARTER


class ServiceInventory(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.work / "run"
        self.root.mkdir()

    def project(self, file, name):
        path = self.root / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump({"project": {"id": name}}))

    def test_one_root_inventory_uses_only_native_source_projects(self):
        self.project("breg/directory/registry.yaml", "local-directory")
        self.project("evidence/run-a/project/evidence.yaml", "standalone-evidence")
        evidence = SimpleNamespace(
            config=self.root / "evidence/run-a/candidate/runtime.yaml"
        )
        fixtures = dict(
            notifications=None,
            evidence=evidence,
            breg=None,
            casework=None,
        )
        service = prepare_service(self.root, fixtures)
        self.assertEqual(service, self.root / "service.yaml")
        original = service.read_bytes()
        self.assertEqual(list(self.root.rglob("service.yaml")), [service])
        self.assertFalse(list(self.root.rglob("dev.yaml")))
        self.assertEqual(
            yaml.safe_load(original),
            {
                "apiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
                "kind": "RStackService",
                "products": {
                    "breg": {
                        "projects": {"local-directory": {"path": "breg/directory"}}
                    },
                    "evidence": {
                        "projects": {
                            "standalone-evidence": {"path": "evidence/run-a/project"}
                        }
                    },
                    "casework": {"path": "casework/project"},
                    "notifications": {"path": "notifications/project"},
                },
            },
        )
        for product, source, allowed in [
            ("casework", PROJECT, {"casework.yaml", "fixtures"}),
            ("notifications", STARTER, {"notifications.yaml", "templates", "providers"}),
        ]:
            destination = self.root / product / "project"
            self.assertEqual({item.name for item in destination.iterdir()}, allowed)
            for path in source.rglob("*"):
                relative = path.relative_to(source)
                if relative.parts[0] in allowed and path.is_file():
                    self.assertEqual(
                        (destination / relative).read_bytes(), path.read_bytes()
                    )
        prepare_service(
            self.root, dict(reversed(fixtures.items()))
        )
        self.assertEqual(service.read_bytes(), original)

    def test_breg_only_omits_all_other_projects_and_caller_policies(self):
        self.project("breg/directory/registry.yaml", "local-directory")
        service = prepare_service(self.root, {"breg": None})
        declaration = yaml.safe_load(service.read_text())
        self.assertEqual(set(declaration), {"apiVersion", "kind", "products"})
        self.assertEqual(
            declaration["products"],
            {
                "breg": {
                    "projects": {"local-directory": {"path": "breg/directory"}}
                }
            },
        )
        self.assertEqual(
            {p.name for p in self.root.iterdir()}, {"service.yaml", "breg"}
        )

    def test_refuses_unknown_or_incomplete_selections(self):
        for products, options in [
            ({}, {}),
            ({"unknown": None}, {}),
            ({"coordinator": None}, {}),
        ]:
            with self.assertRaises(ValueError):
                prepare_service(self.root, products, **options)
        self.assertFalse(list(self.root.iterdir()))

    def test_missing_native_sources_do_not_publish_an_inventory(self):
        with patch("inventory.PROJECT", self.work / "absent"):
            with self.assertRaises(FileNotFoundError):
                prepare_service(self.root, {"casework": None})
        self.assertFalse((self.root / "service.yaml").exists())

    def test_never_references_or_writes_outside_the_service_root(self):
        self.project(self.work / "project/evidence.yaml", "standalone-evidence")
        evidence = SimpleNamespace(config=self.work / "candidate/runtime.yaml")
        with self.assertRaises(ValueError):
            prepare_service(self.root, {"evidence": evidence})
        (self.root / "notifications").symlink_to(self.work, target_is_directory=True)
        with self.assertRaises(ValueError):
            prepare_service(self.root, {"notifications": None})
        self.assertFalse((self.work / "project/notifications.yaml").exists())
        self.assertFalse((self.root / "service.yaml").exists())
