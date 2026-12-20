"""Keep product examples on the same service inventory as new projects."""

from pathlib import Path
import unittest

import yaml


PRODUCTS = Path(__file__).resolve().parents[2]


class ServiceInventoryTests(unittest.TestCase):
    def test_examples_declare_products_only_in_the_service(self):
        plans = sorted(PRODUCTS.glob("*/examples/**/dev.yaml"))
        self.assertTrue(plans)
        for path in plans:
            with self.subTest(example=path.parent.relative_to(PRODUCTS)):
                dev = yaml.safe_load(path.read_text(encoding="utf-8"))
                service = yaml.safe_load(
                    path.with_name("service.yaml").read_text(encoding="utf-8")
                )
                self.assertNotIn("products", dev)
                self.assertTrue(service["products"])
                projects = {}
                for product, entry in service["products"].items():
                    projects.update(entry.get("projects", {product: entry}))
                self.assertEqual(set(projects), set(dev["audiences"]))
                for project in projects.values():
                    self.assertTrue((path.parent / project["path"]).is_dir())


if __name__ == "__main__":
    unittest.main()
