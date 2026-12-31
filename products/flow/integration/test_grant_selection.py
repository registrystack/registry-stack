# SPDX-License-Identifier: Apache-2.0
"""Check installed operation selection with python3 -m unittest -v test_grant_selection."""

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import unittest

import grant_selection
from services import STACK


class GrantSelection(unittest.TestCase):
    def test_register_and_office_operations(self):
        self.check_selection("renewal-findings", "renewal_findings", {
            "read": ("register.read", "read-record"),
            "verify": ("offices.ask", "ask-an-office"),
            "inspect": ("offices.ask", "ask-an-office"),
            "decide": ("offices.review", "request-decision"),
            "renew": ("register.action", "run-registry-action"),
        })

    def test_independent_notification_operations(self):
        self.check_selection("notify-pair", "notify", {
            "advise": ("library.advise", "notify-a-system"),
            "forward": ("transit.forward", "notify-a-system"),
        })

    def test_delivery_operations(self):
        self.check_selection("combined", "membership_combined", {
            "compose": ("press.compose", "render-document"),
            "summarize": ("press.compose", "render-document"),
            "keep": ("custody.archive", "store-document"),
            "preserve": ("custody.archive", "store-document"),
            "allow": ("custody.release", "grant-document-access"),
            "represent": ("custody.release", "grant-document-access"),
            "notify": ("outbox.deliver", "send-message"),
        })

    def check_selection(self, fixture, process, expected):
        binaries = Path(os.environ.get("FLOW_BIN_DIR", STACK / "target/debug"))
        pg = Path(os.environ["FLOW_PG_BIN"])
        with grant_selection.installation(fixture, binaries, pg) as (host, config, digest):
            complete = grant_selection.catalogue(host, host.command[-1])
            capabilities = host.cli("capabilities")
            self.assertEqual(capabilities["capabilityVersion"], 2)
            self.assertEqual(capabilities["packageDigest"], digest)
            self.assertEqual(list(capabilities["processes"]), [process])
            steps = capabilities["processes"][process]["steps"]
            self.assertEqual({name: (step["operation"], step["activity"])
                              for name, step in steps.items()}, expected)
            operations = sorted({operation for operation, _ in expected.values()})
            self.assertEqual(capabilities["operations"], operations)
            for step in steps.values():
                alias, name = step["operation"].split(".")
                provider = config["providers"][alias]
                grant = provider["operations"][name]
                self.assertEqual(step["availability"], "installed")
                self.assertEqual(step["destination"], provider["provider"])
                self.assertEqual(step["providerDigest"], provider["expectedDigest"])
                self.assertEqual(step["profile"], grant["profile"])
                self.assertEqual(step["serviceRole"], grant["role"])
                self.assertIn(step["settings"], [v["settings"] for v in grant["variants"]])

            self.assertTrue(host.cli("migrate")["migrated"])
            plan = host.cli("plan")
            self.assertEqual(plan["processes"], capabilities["processes"])
            self.assertEqual(plan["operations"], operations)
            self.assertEqual(plan["packageDigest"], digest)
            self.assertIsNone(plan["inventory"]["active"])
            self.assertEqual(plan["inventory"]["open"], [])
            print("Operations", json.dumps(operations), "plan", plan["planDigest"], flush=True)
            for operation in operations:
                with self.subTest(operation=operation):
                    self.check_refusal(host, config, complete, operation)
                alias, name = operation.split(".")
                variants = config["providers"][alias]["operations"][name]["variants"]
                if len(variants) > 1:
                    for index, variant in enumerate(variants):
                        selected = [name for name, step in steps.items()
                                    if step["operation"] == operation and step["settings"] == variant["settings"]]
                        with self.subTest(operation=operation, steps=selected):
                            self.assertTrue(selected)
                            self.check_refusal(host, config, complete, operation, index, selected)
            # The complete installation still plans against the same empty ledger.
            unchanged = host.cli("plan")
            self.assertEqual(unchanged["inventory"], plan["inventory"])
            self.assertEqual(unchanged["planDigest"], plan["planDigest"])

    def check_refusal(self, host, config, complete, operation, variant=None, selected=()):
        command = grant_selection.omit(host, config, operation, variant)
        # A reduced catalogue remains valid for projects that do not use
        # the missing grant. Only this package must now be incompatible.
        reduced = deepcopy(complete)
        alias, name = operation.split(".")
        grants = reduced["providers"][alias]["operations"]
        label = operation.replace(".", "-")
        expected = {"code": "flow.deployment.incompatible"}
        if variant is None:
            del grants[name]
        else:
            del grants[name]["variants"][variant]
            label += "-variant-" + "-".join(selected)
            # When the operation exists the host names the first step missing its variant.
            expected["diagnostic"] = {
                "artifact": "FlowInstallation",
                "code": expected["code"],
                "message": f'No operation is installed for the step "{min(selected)}".',
                "path": f"/providers/{alias}/operations/{name}",
                "severity": "error",
                "suggestedAction": "Add the operation with a variant that has the settings of the step.",
            }
        self.assertEqual(grant_selection.catalogue(host, command[-1]), reduced)
        for phase in ("capabilities", "plan"):
            result = subprocess.run([*command, phase], env=host.env, capture_output=True,
                                    timeout=60, check=False)
            self.assertEqual(result.returncode, 1, (operation, phase))
            self.assertFalse(result.stdout)
            error = json.loads(result.stderr)
            self.assertEqual(error, expected)
        print("Rejected", label, error["code"], flush=True)
