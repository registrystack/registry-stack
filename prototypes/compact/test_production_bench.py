# SPDX-License-Identifier: Apache-2.0

import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import production_bench as production
from bench import PRODUCTS, PreparedService


class ProductionBench(unittest.TestCase):
    def test_refuses_a_part_of_the_products_before_preparing_anything(self):
        with patch.object(production.evidence, "activated") as activated:
            with self.assertRaises(ValueError):
                with production.environment(Path("/bins"), ("breg",), source_ip="ip"):
                    self.fail("a partial selection started")
        activated.assert_not_called()

    def test_seeds_once_in_production_before_the_first_trial(self):
        prepared = PreparedService(
            Path("/service.yaml"),
            {
                name: SimpleNamespace(config=Path(f"/{name}"), verify=Mock())
                for name in PRODUCTS
            },
            posture="production",
        )
        with (
            patch.object(
                production.evidence, "activated", return_value=nullcontext(["/work"])
            ),
            patch.object(production.evidence, "transit", return_value=nullcontext()),
            patch.object(
                production, "fixtures", return_value=nullcontext((prepared, "db"))
            ),
            patch.object(production, "servers", return_value=nullcontext()) as servers,
            production.environment(Path("/bins"), PRODUCTS, source_ip="ip") as (
                ready,
                database,
            ),
        ):
            self.assertIs(ready, prepared)
            self.assertEqual(database, "db")
            for fixture in prepared.values():
                fixture.verify.assert_called_once_with()
        (commands, _), _ = servers.call_args
        self.assertEqual(len(commands), 5)
        self.assertFalse(any("development" in command for command in commands))


if __name__ == "__main__":
    unittest.main()
