"""Keep product examples on the same service inventory as new projects."""

from pathlib import Path
import unittest

import yaml


PRODUCTS = Path(__file__).resolve().parents[2]


class ServiceInventoryTests(unittest.TestCase):
    def test_document_generation_starter_uses_product_id_outside_service_products(self):
        starter = PRODUCTS / "document-generation/examples/starter"
        service = yaml.safe_load((starter / "service.yaml").read_text(encoding="utf-8"))
        dev = yaml.safe_load((starter / "dev.yaml").read_text(encoding="utf-8"))
        self.assertEqual(set(service["products"]), {"documentGeneration"})
        self.assertEqual(set(dev["audiences"]), {"document-generation"})
        self.assertEqual(
            service["roles"]["reader"]["accessProfiles"], {"document-generation": ["render"]}
        )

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
                self.assertNotIn("document-generation", service["products"])
                for product, entry in service["products"].items():
                    # A single project uses the product ID as its audience key.
                    product_id = "document-generation" if product == "documentGeneration" else product
                    projects.update(entry.get("projects", {product_id: entry}))
                self.assertEqual(set(projects), set(dev["audiences"]))
                for project in projects.values():
                    self.assertTrue((path.parent / project["path"]).is_dir())


if __name__ == "__main__":
    unittest.main()
