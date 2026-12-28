#!/usr/bin/env python3
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("check_dependency_direction.py")
SPEC = importlib.util.spec_from_file_location("coordinator_dependency_direction", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

NAMES = {
    "runtime": "registry-coordinator",
    "client": "registry-coordinator-client",
    "client-node": "registry-coordinator-client-node",
    "client-py": "registry-coordinator-client-py",
    "stack-client": "registry-stack-client",
    "cli-docs": "registry-cli-docs",
    "compact": "registry-compact",
    "cli-api": "registry-cli-api",
    "cli-report": "registry-cli-report",
    "identity-tooling": "registry-thunderid-tooling",
    "rstack-dev": "registry-rstack-dev",
    "breg": "registry-breg",
    "breg-client": "registry-breg-client",
    "bregctl": "registry-bregctl",
    "breg-mcp": "registry-breg-mcp",
    "casework-client": "registry-casework-client",
    "casework-core": "registry-casework-core",
    "caseworkctl": "registry-caseworkctl",
    "review-client": "registry-review-client",
    "review-protocol": "registry-review-protocol",
    "messaging": "registry-messaging",
    "messaging-client": "registry-messaging-client",
    "messaging-client-node": "registry-messaging-client-node",
    "messaging-core": "registry-messaging-core",
    "payment-client": "registry-payment-client",
    "payment-protocol": "registry-payment-protocol",
    "other-protocol": "registry-other-protocol",
    "scheduling": "registry-scheduling",
    "scheduling-client": "registry-scheduling-client",
    "scheduling-core": "registry-scheduling-core",
    "schedulingctl": "registry-schedulingctl",
    "evidence": "registry-evidence",
    "evidence-client": "registry-evidence-client",
    "evidence-verifier": "registry-evidence-verifier",
    "record": "registry-record",
    "platform": "registry-platform-httputil",
    "platform-testing": "registry-platform-testing",
    "serde": "serde",
}

INTENDED = {
    "runtime": [
        "breg-client",
        "casework-client",
        "messaging-client",
        "messaging-core",
        "payment-client",
        "scheduling-client",
        "scheduling-core",
        "platform",
        "serde",
        ("platform-testing", "dev"),
    ],
    "client": ["platform", "serde"],
    "client-node": ["client", "serde"],
    "client-py": ["client", "serde"],
    "stack-client": ["breg-client", "messaging-client", "scheduling-client", "client"],
    "cli-docs": ["runtime", "breg", "bregctl", "messaging", "scheduling", "schedulingctl"],
    "compact": ["runtime"],
    "cli-api": ["platform"],
    "cli-report": ["serde"],
    "rstack-dev": ["platform", "cli-report"],
    "breg": ["record", "platform"],
    "breg-client": ["record", "platform"],
    "bregctl": ["breg"],
    "breg-mcp": ["breg-client", ("breg", "dev")],
    "casework-client": ["casework-core", "review-client", "platform"],
    "casework-core": ["serde"],
    "caseworkctl": ["casework-core", ("casework-client", "dev")],
    "review-client": ["review-protocol", "platform"],
    "review-protocol": ["serde"],
    "messaging": ["messaging-core", "platform"],
    "messaging-client": ["messaging-core", "platform"],
    "messaging-client-node": ["messaging-client"],
    "messaging-core": ["serde"],
    "payment-client": ["payment-protocol", "platform"],
    "payment-protocol": ["serde"],
    "other-protocol": ["serde"],
    "scheduling": ["scheduling-core", "platform"],
    "scheduling-client": ["scheduling-core", "platform"],
    "scheduling-core": ["serde"],
    "schedulingctl": ["scheduling"],
    "evidence": ["platform"],
    "evidence-client": ["evidence-verifier", "platform"],
    "evidence-verifier": ["platform"],
    "record": ["serde"],
    "platform": ["serde"],
    "platform-testing": ["platform"],
    "serde": [],
}


def dependency(entry) -> dict:
    package_id, kind = entry if isinstance(entry, tuple) else (entry, None)
    return {
        "pkg": package_id,
        "name": NAMES[package_id],
        "dep_kinds": [{"kind": kind, "target": None}],
    }


def metadata(**changes: list) -> dict:
    edges = {**INTENDED, **{name.replace("_", "-"): deps for name, deps in changes.items()}}
    return {
        "packages": [{"id": package_id, "name": name} for package_id, name in NAMES.items()],
        "resolve": {
            "nodes": [
                {"id": package_id, "deps": [dependency(entry) for entry in entries]}
                for package_id, entries in edges.items()
            ]
        },
    }


def failures(**changes: list) -> str:
    return "\n".join(MODULE.violations(metadata(**changes)))


class RuntimeTests(unittest.TestCase):
    def test_runtime_can_link_the_development_run_host(self):
        self.assertEqual(failures(runtime=[*INTENDED["runtime"], "rstack-dev"]), "")

    def test_runtime_cannot_reach_a_product_through_the_development_run_host(self):
        found = failures(
            runtime=[*INTENDED["runtime"], "rstack-dev"],
            rstack_dev=[*INTENDED["rstack-dev"], "breg"],
        )
        self.assertIn("registry-breg", found)
        self.assertNotIn("registry-rstack-dev", found)

    def test_shared_cli_support_is_accepted_without_product_authority(self):
        self.assertEqual(failures(runtime=[*INTENDED["runtime"], "cli-api"]), "")
        found = failures(
            runtime=[*INTENDED["runtime"], "cli-api"],
            cli_api=["bregctl"],
        )
        self.assertIn("registry-bregctl", found)

    def test_the_shared_cli_report_is_accepted_without_product_authority(self):
        self.assertEqual(failures(runtime=[*INTENDED["runtime"], "cli-report"]), "")
        found = failures(
            runtime=[*INTENDED["runtime"], "cli-report"],
            cli_report=["bregctl"],
        )
        self.assertIn("registry-bregctl", found)

    def test_identity_facts_tooling_may_reach_only_permitted_crates(self):
        runtime = [*INTENDED["runtime"], "identity-tooling"]
        self.assertEqual(failures(runtime=runtime), "")
        self.assertIn("registry-bregctl", failures(runtime=runtime, identity_tooling=["bregctl"]))

    def test_intended_direction_is_accepted(self):
        self.assertEqual(MODULE.violations(metadata()), [])

    def test_the_runtime_reaching_a_product_runtime_is_refused(self):
        for product in ("breg", "messaging", "scheduling", "evidence"):
            with self.subTest(product=product):
                self.assertIn(
                    f"registry-coordinator reaches package(s) outside product clients, "
                    f"named client support, product cores, registry-record and "
                    f"registry-platform-*: "
                    f"{NAMES[product]}",
                    failures(runtime=[*INTENDED["runtime"], product]),
                )

    def test_the_runtime_reaching_adopter_tooling_is_refused(self):
        found = failures(runtime=[*INTENDED["runtime"], "bregctl", "schedulingctl"])
        self.assertIn("registry-bregctl", found)
        self.assertIn("registry-schedulingctl", found)

    def test_the_runtime_reaching_a_supporting_service_or_binding_is_refused(self):
        found = failures(runtime=["breg-mcp", "messaging-client-node"])
        self.assertIn("registry-breg-mcp", found)
        self.assertIn("registry-messaging-client-node", found)

    def test_the_runtime_reaching_the_unified_facade_is_refused(self):
        self.assertIn(
            "registry-stack-client",
            failures(runtime=[*INTENDED["runtime"], "stack-client"]),
        )

    def test_a_product_runtime_behind_a_client_is_refused(self):
        found = failures(breg_client=["record", "platform", "breg"])
        self.assertIn("registry-coordinator reaches", found)
        self.assertIn("registry-breg", found)

    def test_a_dev_dependency_of_the_runtime_counts(self):
        self.assertIn(
            "registry-coordinator reaches package(s) outside product clients, "
            "named client support, product cores, registry-record and "
            "registry-platform-*: registry-messaging",
            failures(runtime=[*INTENDED["runtime"], ("messaging", "dev")]),
        )

    def test_a_dev_dependency_of_a_reached_client_is_not_followed(self):
        self.assertEqual(
            MODULE.violations(
                metadata(scheduling_client=["scheduling-core", "platform", ("scheduling", "dev")])
            ),
            [],
        )

    def test_a_build_dependency_is_followed(self):
        self.assertIn(
            "registry-evidence",
            failures(scheduling_client=["scheduling-core", "platform", ("evidence", "build")]),
        )

    def test_client_support_is_admitted_only_by_name(self):
        self.assertEqual(
            MODULE.CLIENT_SUPPORT.keys(),
            {"registry-review-protocol"},
        )
        self.assertEqual(MODULE.violations(metadata()), [])

    def test_payment_protocol_is_admitted_only_through_its_client(self):
        self.assertEqual(
            MODULE.CLIENT_ONLY_SUPPORT,
            {
                "registry-payment-protocol": "registry-payment-client",
                "registry-evidence-verifier": "registry-evidence-client",
            },
        )
        self.assertEqual(MODULE.violations(metadata()), [])
        for kind in (None, "dev", "build"):
            with self.subTest(kind=kind):
                self.assertIn(
                    "registry-coordinator depends on registry-payment-protocol directly; "
                    "reach it through registry-payment-client",
                    failures(
                        runtime=[
                            *INTENDED["runtime"],
                            ("payment-protocol", kind),
                        ]
                    ),
                )

    def test_payment_protocol_through_another_client_is_refused(self):
        without_payment_client = [
            dependency
            for dependency in INTENDED["runtime"]
            if dependency != "payment-client"
        ]
        for runtime in (without_payment_client, INTENDED["runtime"]):
            with self.subTest(payment_client_reached="payment-client" in runtime):
                self.assertIn(
                    "registry-coordinator reaches registry-payment-protocol by a path "
                    "outside registry-payment-client; reach it only through "
                    "registry-payment-client",
                    failures(
                        runtime=runtime,
                        scheduling_client=[
                            "scheduling-core",
                            "platform",
                            "payment-protocol",
                        ],
                    ),
                )

    def test_verifier_requires_the_evidence_client_on_every_path(self):
        runtime = [*INTENDED["runtime"], "evidence-client"]
        self.assertEqual(failures(runtime=runtime), "")
        for kind in (None, "dev", "build"):
            self.assertIn(
                "depends on registry-evidence-verifier directly",
                failures(runtime=[*runtime, ("evidence-verifier", kind)]),
            )
        for reached in (runtime, INTENDED["runtime"]):
            self.assertIn(
                "outside registry-evidence-client",
                failures(runtime=reached, breg_client=["evidence-verifier"]),
            )

    def test_an_unlisted_protocol_is_refused(self):
        self.assertIn(
            "registry-other-protocol",
            failures(runtime=[*INTENDED["runtime"], "other-protocol"]),
        )

    def test_a_direct_casework_core_dependency_is_refused(self):
        for kind in (None, "dev", "build"):
            with self.subTest(kind=kind):
                self.assertIn(
                    "registry-coordinator depends on registry-casework-core directly; "
                    "reach it through registry-casework-client",
                    failures(runtime=[*INTENDED["runtime"], ("casework-core", kind)]),
                )

    def test_casework_core_through_its_client_is_accepted(self):
        self.assertIn("casework-core", INTENDED["casework-client"])
        self.assertEqual(MODULE.violations(metadata()), [])

    def test_client_only_cores_are_named_with_their_client(self):
        self.assertEqual(
            MODULE.CLIENT_ONLY_CORES,
            {"registry-casework-core": "registry-casework-client"},
        )


class ClientTests(unittest.TestCase):
    def test_client_reaches_only_shared_platform_primitives(self):
        self.assertEqual(MODULE.violations(metadata()), [])
        for dependency in ("review-protocol", "review-client", "casework-core", "breg-client"):
            with self.subTest(dependency=dependency):
                self.assertIn("registry-coordinator-client reaches", failures(client=["platform", dependency]))

    def test_the_client_reaching_the_runtime_is_refused(self):
        refused = [
            failure
            for failure in MODULE.violations(metadata(client=["platform", "runtime"]))
            if failure.startswith("registry-coordinator-client reaches")
        ]
        self.assertEqual(len(refused), 1)
        self.assertIn("registry-coordinator,", refused[0])

    def test_a_binding_reaching_the_runtime_through_its_client_is_refused(self):
        found = failures(client=["platform", "runtime"])
        for binding in ("registry-coordinator-client-node", "registry-coordinator-client-py"):
            self.assertIn(f"{binding} reaches", found)

    def test_the_client_reaching_another_product_client_is_refused(self):
        self.assertIn(
            "registry-coordinator-client reaches package(s) other than the Coordinator "
            "client and registry-platform-*: registry-messaging-client, registry-messaging-core",
            failures(client=["platform", "messaging-client"]),
        )

    def test_an_unknown_coordinator_crate_needs_a_rule(self):
        names = {**NAMES, "coordinator-core": "registry-coordinator-core"}
        document = metadata()
        document["packages"] = [
            {"id": package_id, "name": name} for package_id, name in names.items()
        ]
        document["resolve"]["nodes"].append({"id": "coordinator-core", "deps": []})
        self.assertEqual(
            MODULE.violations(document),
            [
                "registry-coordinator-core is a Coordinator crate this gate does not know; "
                "name its rule here"
            ],
        )


class DependentTests(unittest.TestCase):
    def test_each_product_runtime_reaching_the_coordinator_is_refused(self):
        for product in ("breg", "messaging", "scheduling", "evidence"):
            with self.subTest(product=product):
                self.assertIn(
                    f"{NAMES[product]} depends on Coordinator package(s) it is not listed for: "
                    "registry-coordinator",
                    failures(**{product: [*INTENDED[product], "runtime"]}),
                )

    def test_a_product_client_reaching_the_coordinator_client_is_refused(self):
        self.assertIn(
            "registry-scheduling-client depends on Coordinator package(s) it is not listed "
            "for: registry-coordinator-client",
            failures(scheduling_client=["scheduling-core", "platform", "client"]),
        )

    def test_a_product_test_depending_on_the_coordinator_is_refused(self):
        self.assertIn(
            "registry-breg-mcp depends on Coordinator package(s) it is not listed for: "
            "registry-coordinator",
            failures(breg_mcp=["breg-client", ("runtime", "dev")]),
        )

    def test_reaching_the_coordinator_through_an_allowed_dependent_is_refused(self):
        for dependency in ["cli-docs", "compact"]:
            with self.subTest(dependency=dependency):
                found = failures(evidence=["platform", dependency], bregctl=["breg", dependency])
                self.assertIn(
                    "registry-evidence depends on Coordinator package(s) it is not listed for: "
                    "registry-coordinator",
                    found,
                )
                self.assertIn(
                    "registry-bregctl depends on Coordinator package(s) it is not listed for: "
                    "registry-coordinator",
                    found,
                )

    def test_the_facade_carries_only_the_public_coordinator_client(self):
        self.assertEqual(failures(stack_client=["client"]), "")
        for dependency in ("runtime", "client-node", "client-py"):
            with self.subTest(dependency=dependency):
                self.assertIn(
                    "registry-stack-client depends on Coordinator package(s) it is not listed for: "
                    + NAMES[dependency], failures(stack_client=[dependency]),
                )

    def test_allowed_dependents_include_only_the_named_servers_beside_existing_consumers(self):
        self.assertEqual(
            MODULE.ALLOWED_DEPENDENTS,
            {"registry-compact": frozenset({"registry-coordinator"}),
             "registry-service-runtime": frozenset({"registry-coordinator"}),
             "registry-cli-docs": frozenset({"registry-coordinator"}),
             "registry-stack-client": frozenset({"registry-coordinator-client"})},
        )

    def test_casework_tooling_cannot_reach_coordinator_through_any_dependency_kind(self):
        self.assertEqual(MODULE.violations(metadata()), [])
        for dependency in ["client", "cli-docs", "compact", "runtime"]:
            for kind in [None, "dev", "build"]:
                with self.subTest(dependency=dependency, kind=kind):
                    self.assertIn(
                        "registry-caseworkctl depends on Coordinator",
                        failures(caseworkctl=["casework-core", (dependency, kind)]),
                    )

    def test_catalogue_cannot_depend_on_the_coordinator_client(self):
        self.assertIn("registry-cli-docs depends on Coordinator", failures(cli_docs=["client"]))


class CommandTests(unittest.TestCase):
    def run_gate(self, document: dict) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "metadata.json"
            fixture.write_text(json.dumps(document), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(SCRIPT), "--metadata", str(fixture)],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_an_accepted_graph_exits_zero(self):
        completed = self.run_gate(metadata())
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, "")

    def test_a_violation_exits_one_and_names_it(self):
        completed = self.run_gate(metadata(client=["platform", "runtime"]))
        self.assertEqual(completed.returncode, 1)
        self.assertIn("dependency-direction violation: registry-coordinator-client", completed.stderr)

    def test_a_graph_without_a_resolve_exits_two(self):
        completed = self.run_gate({"packages": []})
        self.assertEqual(completed.returncode, 2)
        self.assertIn("did not include a resolved dependency graph", completed.stderr)


if __name__ == "__main__":
    unittest.main()
