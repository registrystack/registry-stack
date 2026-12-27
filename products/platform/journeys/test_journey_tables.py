"""Static check of the acceptance journey tables.

It reads the data files in this folder and the journey scripts if present. It
starts no container and builds no binary. Run it with PyYAML available:

    uv run --no-project --with PyYAML==6.0.2 python3 -m unittest products/platform/journeys/test_journey_tables.py

The JOURNEY_TABLES_DIR environment variable points the test at another folder
with the same layout, which is how the test is shown to fail on a broken copy.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import importlib.util
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

HERE = Path(__file__).resolve().parent
TABLES = Path(os.environ.get("JOURNEY_TABLES_DIR", HERE)).resolve()
REPO = HERE.parents[2]

JOURNEYS = ("own-provider", "rstack-dev", "promote")
BASES = ("predicted", "observed")
TIERS = ("primary", "supporting")
HARD_CONDITIONS = (
    "certificate",
    "token-hook-or-mapper",
    "provisioning-sql",
    "image-build",
    "signature-verifier",
    "no-refusal",
)
# A journey script may call only product binaries, docker (run, rm, port,
# inspect, logs), curl, jq and perl. Each of these is something the pass rule
# forbids a reader to do, so only lib-assists.sh may use it.
FORBIDDEN_TOOLS = ("openssl", "mkcert", "keytool", "psql")
FORBIDDEN_DOCKER = re.compile(r"\bdocker\s+(build|exec)\b")
FORBIDDEN_IN_SCRIPTS = re.compile(r"(?<![\w./-])(%s)(?![\w-])" % "|".join(FORBIDDEN_TOOLS))
ASSIST_SCRIPT = "lib-assists.sh"


def load(name: str):
    with (TABLES / name).open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def cell(row) -> tuple[str, str]:
    return (row["journey"], row["product"])


class ProductsTable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load("products.yaml")
        cls.products = cls.data["products"]

    def test_schema_and_row_keys(self):
        self.assertEqual(self.data["schema"], "registry.journey-products/v1")
        keys = {
            "id", "tier", "binary", "crate", "ctl", "cargoPackages", "cargoFeatures",
            "usesPostgres", "verifiesTokens", "rstackDevPlan",
        }
        for product in self.products:
            allowed = keys | ({"parent"} if product["tier"] == "supporting" else {"t2"})
            if product["tier"] == "primary" and product["verifiesTokens"]:
                allowed.add("verifiedIsolatedDiagnostics")
            self.assertEqual(set(product), allowed, product["id"])
            self.assertIn(product["tier"], TIERS, product["id"])
            for flag in ("usesPostgres", "verifiesTokens", "rstackDevPlan"):
                self.assertIsInstance(product[flag], bool, f"{product['id']}.{flag}")

    def test_t2_recipe_scope_by_path(self):
        for product in self.products:
            if product["tier"] != "primary":
                continue
            product_id = product["id"]
            special = {"render": "inapplicable-stateless", "discovery": "inapplicable-public-index"}
            managed = "recipe" if product_id in {"breg", "coordinator", "documents", "messaging"} else "recipe-gap"
            self.assertEqual(product["t2"], {
                "rstackDev": special.get(product_id, managed),
                "ownProvider": special.get(product_id, "recipe-gap"),
            }, product_id)

    def test_verified_isolated_diagnostics_name_existing_scoped_checks(self):
        for product in self.products:
            checks = product.get("verifiedIsolatedDiagnostics", {})
            controls = []
            for source, verified in checks.items():
                filename, test = source.split("#", 1)
                self.assertTrue(filename.startswith(f'crates/{product["crate"]}/'), source)
                self.assertRegex((REPO / filename).read_text(encoding="utf-8"), rf"fn {re.escape(test)}\(")
                controls.extend(verified)
            expected = ["expired-token", "missing-scope", "wrong-audience"]
            self.assertEqual(sorted(controls), expected if checks else [])
            self.assertEqual(bool(checks), product["tier"] == "primary" and product["verifiesTokens"])

    def test_sixteen_unique_runtimes(self):
        ids = [p["id"] for p in self.products]
        self.assertEqual(len(ids), len(set(ids)), "duplicate product id")
        self.assertEqual(len(ids), 16)

    def test_supporting_runtimes_name_a_primary_parent(self):
        primary = {p["id"] for p in self.products if p["tier"] == "primary"}
        for product in self.products:
            if product["tier"] == "supporting":
                self.assertIn(product["parent"], primary, product["id"])

    def test_crates_and_binaries_exist_in_the_repository(self):
        for product in self.products:
            manifest = REPO / "crates" / product["crate"] / "Cargo.toml"
            self.assertTrue(manifest.is_file(), f"{product['id']}: no {manifest}")
            text = manifest.read_text(encoding="utf-8")
            self.assertRegex(text, r'(?m)^name = "%s"$' % re.escape(product["binary"]),
                             f"{product['id']}: binary {product['binary']} not in {manifest.name}")
            for package in product["cargoPackages"]:
                self.assertTrue((REPO / "crates" / package / "Cargo.toml").is_file(),
                                f"{product['id']}: package {package}")
            if product["ctl"] is not None:
                self.assertTrue((REPO / "crates" / product["ctl"] / "Cargo.toml").is_file(),
                                f"{product['id']}: ctl {product['ctl']}")

    def test_rstack_dev_plan_flag_matches_the_plan_product_type(self):
        plan = (REPO / "crates/registry-rstack-dev/src/plan.rs").read_text(encoding="utf-8")
        match = re.search(r"pub\(super\) enum Product \{(.*?)\}", plan, re.S)
        self.assertIsNotNone(match, "plan.rs no longer has the Product enum")
        members = {m.lower() for m in re.findall(r"\b([A-Z][a-z]+)\b,", match.group(1))}
        flagged = {p["id"] for p in self.products if p["rstackDevPlan"]}
        self.assertEqual(flagged, members)

    def test_own_provider_image_matches_the_repository_pin(self):
        script = (REPO / "products/breg/scripts/test-issuer-portability.py").read_text(encoding="utf-8")
        match = re.search(r'^KEYCLOAK = "([^"]+)"', script, re.M)
        self.assertIsNotNone(match, "the portability journey no longer pins KEYCLOAK")
        issuer = self.data["ownProviderIssuer"]
        self.assertEqual(issuer["name"], "keycloak")
        self.assertEqual(issuer["image"], match.group(1))


class SchedulingAcceptance(unittest.TestCase):
    def test_stock_table_stops_at_hook_and_thunderid_requires_pass(self):
        stock = load("expected-failures.yaml")
        self.assertFalse(any(cell(row) == ("own-provider", "scheduling")
                             for row in stock["expectedFailures"]))
        self.assertEqual(
            ["hook"],
            [row["step"] for row in stock["unreached"]
             if cell(row) == ("own-provider", "scheduling")],
        )
        self.assertTrue(any(cell(row) == ("own-provider-thunderid", "scheduling")
                            for row in load("expected-failures-thunderid.yaml")["passes"]))

    def test_scheduling_rejects_missing_proof_even_when_stop_passes(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        functions = []
        for name in ("step_hook", "walk_product"):
            match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.M | re.S)
            self.assertIsNotNone(match, name)
            functions.append(match.group(0))
        driver = r"""
ISSUER_KIND=$1
catalogue=$2 hook=$3
field() {
    case "$2" in
    tier) printf '%s\n' primary ;;
    verifiesTokens|usesPostgres) printf '%s\n' true ;;
    esac
}
recipe() { :; }
journey_workdir() { WORK=/unused; }
journey_cell_begin() { :; }
journey_read_recipe() { :; }
journey_cell_end() { printf '%s\n' 'cell ended'; }
journey_harness_failure() { printf '%s\n' "$1" >&2; exit 3; }
journey_unreached() { printf '%s\n' "$1 unreached"; }
journey_pass() { printf '%s\n' "$1 passed"; }
stop_server_after_failure() { :; }
step_prepare() { :; }
step_issuer() { :; }
step_database() { :; }
step_start() { :; }
step_token() { :; }
step_call() { scheduling_catalogue_ok=$catalogue; }
step_stop() { journey_pass stop; }
composed_scheduling_hook() { scheduling_hook_verified=$hook; }
walk_product scheduling
"""
        # The fake steps deliver only the selected witnesses. They start no
        # service. The real walk decides whether the cell may finish.
        for issuer, catalogue, hook, code, diagnostic in (
            ("keycloak", 0, 0, 3, "Scheduling catalogue"),
            ("keycloak", 1, 0, 0, "hook unreached"),
            ("thunderid", 1, 0, 3, "Scheduling signed hook"),
            ("thunderid", 0, 1, 3, "Scheduling catalogue"),
            ("thunderid", 1, 1, 0, "stop passed"),
        ):
            with self.subTest(issuer=issuer, catalogue=catalogue, hook=hook):
                result = subprocess.run(
                    ["bash", "-eu", "-c", "\n".join(functions) + driver,
                     "scheduling-proof", issuer, str(catalogue), str(hook)],
                    capture_output=True, text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertIn(diagnostic, result.stdout + result.stderr)
                self.assertEqual("cell ended" in result.stdout, code == 0)

    def test_book_and_confirm_use_the_same_named_grant(self):
        driver = r"""
source "$1/lib.sh"
scratch=$2 mode=$3
appointment=''
printf '%s\n' '{"offering":"application-review"}' >"$scratch/hold-request.json"
journey_harness_failure() { printf '%s\n' "$1" >&2; exit 3; }
journey_http() {
    [[ "$1 $2 $3 $4 $5" == 'hook --expect-status 201 --bearer approved_booking' ]]
    local request_file capture
    while [[ $# -gt 2 ]]; do
        case "$1" in
        --data-file) request_file=$2; shift 2 ;;
        --capture) capture=$3; shift 3 ;;
        *) shift ;;
        esac
    done
    [[ "$1" == POST ]]
    case "$2" in
    http://127.0.0.1:49192/v1/holds)
        [[ "$request_file" == "$scratch/hold-request.json" ]]
        printf '%s\n' 'hold requested'
        if [[ "$mode" == refuse ]]; then
            JOURNEY_HTTP_STATUS=403 JOURNEY_HTTP_PROBLEM_CODE=operation.not-authorized
            return 1
        fi
        printf -v "$capture" '%s' held-id
        ;;
    http://127.0.0.1:49192/v1/appointments)
        jq -e '. == {hold:"held-id",admission:null}' "$request_file" >/dev/null
        printf '%s\n' 'appointment confirmed'
        printf -v "$capture" '%s' confirmed-id
        ;;
    *) return 1 ;;
    esac
}
journey_scheduling_appointment http://127.0.0.1:49192 "$scratch" "$scratch/hold-request.json" approved_booking appointment
printf '%s\n' "$appointment"
"""
        for mode, code, steps in (
            ("approve", 0, ["hold requested", "appointment confirmed", "confirmed-id"]),
            ("refuse", 3, ["hold requested"]),
        ):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", driver, "scheduling-booking", str(TABLES), directory, mode],
                    capture_output=True, text=True, timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(result.stdout.splitlines(), steps)
                if mode == "refuse":
                    self.assertIn("HTTP 403, operation.not-authorized", result.stderr)


class PassRule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rule = load("first-hour-pass-rule.yaml")

    def test_end_points_and_exclusions(self):
        self.assertEqual(set(self.rule["endPoints"]), {"t1", "t2"})
        self.assertTrue(self.rule["notCounted"])

    def test_hard_conditions_are_the_six(self):
        self.assertEqual(tuple(c["id"] for c in self.rule["hardConditions"]), HARD_CONDITIONS)
        for condition in self.rule["hardConditions"]:
            self.assertTrue(condition["text"].strip())

    def test_ten_counters_with_both_thresholds(self):
        counters = self.rule["counters"]
        self.assertEqual([c["id"] for c in counters], list(range(1, 11)))
        self.assertEqual(len({c["name"] for c in counters}), 10)
        for counter in counters:
            for path in ("rstackDev", "ownProvider"):
                value = counter[path]
                self.assertIs(type(value), int, f"counter {counter['id']} {path}")
                self.assertGreaterEqual(value, 0)
            self.assertTrue(counter["how"].strip())
        planted = counters[9]
        self.assertEqual(planted["direction"], "at-least")
        self.assertEqual((planted["rstackDev"], planted["ownProvider"]), (3, 3))

    def test_the_rstack_dev_path_is_never_looser_than_own_provider(self):
        for counter in self.rule["counters"]:
            if counter.get("direction") == "at-least":
                continue
            self.assertLessEqual(counter["rstackDev"], counter["ownProvider"],
                                 f"counter {counter['id']}")

    def test_each_path_has_its_first_hour_time_budget(self):
        counters = {rule["name"]: rule for rule in self.rule["counters"]}
        for endpoint, managed, own_provider in (("t1", 10, 30), ("t2", 30, 60)):
            rule = counters[f"reader-time-to-{endpoint}-modelled"]
            self.assertEqual((rule["rstackDev"], rule["ownProvider"]), (managed, own_provider))

    def test_reader_time_model_constants(self):
        model = self.rule["readerTimeModel"]
        self.assertEqual(
            set(model),
            {
                "typingCharactersPerMinute", "readingWordsPerMinute", "secondsPerHandWrittenLine",
                "secondsPerConceptFirstMet", "minutesPerRefusalMet", "minutesPerAssistUsed",
            },
        )
        for name, value in model.items():
            self.assertIs(type(value), int, name)
            self.assertGreater(value, 0, name)

    def test_pass_definition(self):
        self.assertEqual(self.rule["pass"], "all-hard-conditions-and-all-counters")


class Concepts(unittest.TestCase):
    def test_closed_list_is_well_formed(self):
        data = load("concepts.yaml")
        ids = [c["id"] for c in data["concepts"]]
        self.assertEqual(len(ids), len(set(ids)), "duplicate concept id")
        self.assertGreaterEqual(len(ids), 24)
        for concept in data["concepts"]:
            self.assertEqual(set(concept), {"id", "meaning"})
            self.assertRegex(concept["id"], r"^[a-z0-9]+(-[a-z0-9]+)*$")
            self.assertTrue(concept["meaning"].strip(), concept["id"])


class ExpectedFailures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load("expected-failures.yaml")
        products = load("products.yaml")["products"]
        cls.product_ids = [p["id"] for p in products]
        cls.rows = (
            [("failure", r) for r in cls.data["expectedFailures"]]
            + [("unreached", r) for r in cls.data["unreached"]]
        )

    def test_schema_and_journeys(self):
        self.assertEqual(self.data["schema"], "registry.journey-expected-failures/v1")
        self.assertEqual(tuple(self.data["journeys"]), JOURNEYS)
        for journey, body in self.data["journeys"].items():
            self.assertEqual(len(body["steps"]), len(set(body["steps"])), journey)

    def test_every_cell_has_exactly_one_disposition(self):
        seen: dict[tuple[str, str], list[str]] = {}
        for kind, row in self.rows:
            seen.setdefault(cell(row), []).append(kind)
        for product in self.data["passes"]:
            seen.setdefault(cell(product), []).append("pass")
        for journey in JOURNEYS:
            for product in self.product_ids:
                self.assertEqual(len(seen.get((journey, product), [])), 1,
                                 f"{journey} x {product}: {seen.get((journey, product))}")
        self.assertEqual(set(seen), {(j, p) for j in JOURNEYS for p in self.product_ids},
                         "a row names an unknown journey or product")

    def test_steps_belong_to_their_journey(self):
        for kind, row in self.rows:
            steps = self.data["journeys"][row["journey"]]["steps"]
            self.assertIn(row["step"], steps, f"{kind} {cell(row)}")

    def test_basis_is_recorded_on_every_row(self):
        for kind, row in self.rows:
            self.assertIn(row["basis"], BASES, f"{kind} {cell(row)}")
            if row["basis"] == "observed":
                self.assertTrue(str(row.get("observedOn", "")).strip(), f"observed row needs observedOn {cell(row)}")

    def test_every_row_says_why(self):
        for kind, row in self.rows:
            self.assertTrue(row["reason"].strip(), f"{kind} {cell(row)}")

    def test_failure_rows_name_a_code_and_the_change_that_removes_them(self):
        changes = set(self.data["changes"])
        for row in self.data["expectedFailures"]:
            self.assertEqual(
                set(row) - {"observedOn"},
                {"journey", "product", "step", "code", "removedBy", "basis", "reason"},
                cell(row),
            )
            self.assertIn(row["removedBy"], changes, cell(row))
            self.assertTrue(self.code_is_valid(row["code"]), f"{cell(row)}: {row['code']}")

    def test_unreached_rows_have_no_code(self):
        for row in self.data["unreached"]:
            self.assertEqual(set(row) - {"observedOn"},
                             {"journey", "product", "step", "basis", "reason"}, cell(row))

    def test_passes_are_listed_by_cell_only(self):
        for row in self.data["passes"]:
            self.assertEqual(set(row) - {"observedOn"}, {"journey", "product", "basis"}, cell(row))

    def test_supporting_runtimes_are_never_listed_as_failures(self):
        supporting = {p["id"] for p in load("products.yaml")["products"] if p["tier"] == "supporting"}
        for row in self.data["expectedFailures"]:
            self.assertNotIn(row["product"], supporting, cell(row))

    def code_is_valid(self, code: str) -> bool:
        suffixes = self.data["journeyCodeSuffixes"]
        parts = code.split(".")
        if parts[0] == "journey" and len(parts) == 3:
            return parts[1] in suffixes and parts[2] in suffixes[parts[1]]
        if parts[0] == "http" and len(parts) == 3:
            return bool(re.fullmatch(r"[1-5][0-9]{2}", parts[1])) and parts[2] in self.data["authenticationStages"]
        if parts[0] == "product" and len(parts) >= 2:
            return all(re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", part) for part in parts[1:])
        return False


class JourneyFiles(unittest.TestCase):
    """Checks that apply to files the journey scripts add. They pass when the files are absent."""

    def test_scripts_stay_inside_the_allowed_tools(self):
        for script in sorted(TABLES.glob("*.sh")):
            if script.name == ASSIST_SCRIPT:
                continue
            for number, line in enumerate(script.read_text(encoding="utf-8").splitlines(), 1):
                code = line.split("#", 1)[0]
                self.assertIsNone(FORBIDDEN_IN_SCRIPTS.search(code), f"{script.name}:{number}: {line.strip()}")
                self.assertIsNone(FORBIDDEN_DOCKER.search(code), f"{script.name}:{number}: {line.strip()}")

    def test_first_hour_recipe_reading_covers_every_supported_product(self):
        recipe = (TABLES / "first-hour-reading.md").read_text(encoding="utf-8")
        sections = re.findall(r"^## ([a-z0-9-]+)\n+([^#]+?)(?=^## |\Z)", recipe, re.M | re.S)
        by_id = dict(sections)
        self.assertEqual(len(sections), len(by_id))
        expected = {
            "rstack-dev", "own-provider", "keycloak", "thunderid",
            "breg-keep", "coordinator-keep", "documents-keep", "messaging-keep",
        } | {
            row["id"] for row in load("products.yaml")["products"] if row["tier"] == "primary"
        }
        self.assertEqual(set(by_id), expected)
        for key, prose in sections:
            self.assertGreater(len(prose.split()), 5, key)
        for driver, function in [
            ("rstack-dev.sh", "documents_ready_hook"),
            ("own-provider.sh", "documents_hook"),
        ]:
            script = (TABLES / driver).read_text(encoding="utf-8")
            self.assertIn("journey_read_recipe", script)
            hook = script.split(f"{function}() {{", 1)[1].split("\n}", 1)[0]
            self.assertNotIn("journey_write_file", hook, driver)

    def test_audience_remedy_requires_the_rejected_requests_trace(self):
        script = (TABLES / "lib.sh").read_text(encoding="utf-8")
        function = "journey_audience_remedies"
        definition = function + "() {" + script.split(function + "() {", 1)[1].split("\n}", 1)[0] + "\n}"
        remedy = "The token's aud claim does not name the audience this issuer entry declares."
        trace = "a" * 32
        good = {"trace_id": trace, "decision": "refused", "failed_check": "token-audience", "remedy": remedy}
        for format_name in ("json", "text"):
            for change in ({}, {"trace_id": "b" * 32}, {"remedy": ""}, {"failed_check": "token-time"}):
                fields = good | change
                if format_name == "json":
                    log = json.dumps({"fields": fields}) + "\n"
                else:
                    log = (
                        '\x1b[32mINFO\x1b[0m scheduling: request refused decision="refused" '
                        f'failed_check="{fields["failed_check"]}" suppressed=0 '
                        f'remedy="{fields["remedy"]}" trace_id={fields["trace_id"]}\n'
                    )
                result = subprocess.run(
                    ["bash", "-c", definition + '\n' + function + ' "$1" /dev/stdin', "test", trace],
                    input=log, text=True, capture_output=True, check=False,
                )
                self.assertEqual(result.returncode, 0, (format_name, change, result.stderr))
                self.assertEqual(int(result.stdout), int(not change), (format_name, change))

    def test_realm_import_has_no_protocol_mappers(self):
        realm = TABLES / "keycloak" / "realm.json"
        if realm.is_file():
            self.assertNotIn("protocolMappers", realm.read_text(encoding="utf-8"))


class KeycloakRecipe(unittest.TestCase):
    def test_breg_refusal_requires_the_control_trace(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        function = re.search(r"^breg_claims_refused_at_trace\(\) \{\n.*?^\}\n", script, re.S | re.M)
        self.assertIsNotNone(function)
        trace = "01a2329737512fef4af31980675d47a2"
        other = "01a23294626136512634d9f00f1cf6ee"
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "server.log"
            for second_check, accepted in (("token-time", False), ("token-claims", True)):
                records = [{"fields": {"trace_id": id_, "decision": "refused", "failed_check": check}}
                           for id_, check in ((other, "token-claims"), (trace, second_check))]
                log.write_text("non-JSON output\n" + "\n".join(map(json.dumps, records)) + "\n", encoding="utf-8")
                result = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", function.group(0) + '\nbreg_claims_refused_at_trace "$@"',
                     "breg-control-trace", trace, str(log)], capture_output=True, text=True, timeout=5,
                     check=False,
                )
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_breg_mappers_are_static_and_only_set_authored_claims(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        match = re.search(r"^breg_keycloak_mappers\(\) \{\n.*?^\}\n", script, re.S | re.M)
        self.assertIsNotNone(match)
        for principal, zone in (("synthetic-directory-editor", "zone-a"),
                                ("synthetic-foreign-editor", "zone-b")):
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", match.group(0) + '\nbreg_keycloak_mappers "$1" "$2"',
                 "breg-keycloak-mappers", principal, zone], capture_output=True, text=True, timeout=5,
                 check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            mappings = json.loads(result.stdout)
            self.assertEqual({m["config"]["claim.name"]: m["config"]["claim.value"] for m in mappings},
                             {"registry_principal": principal, "registry_purpose": "directory-administration",
                              "jurisdiction": zone})
            self.assertEqual(len(mappings), 3)
            for mapper in mappings:
                self.assertEqual(mapper["protocolMapper"], "oidc-hardcoded-claim-mapper")
                self.assertEqual(mapper["config"]["access.token.claim"], "true")
                self.assertEqual(mapper["config"]["jsonType.label"], "String")

    def test_documents_realm_provisions_custodian_and_wrong_kind_service_clients(self):
        realm = json.loads((TABLES / "keycloak" / "realm.json").read_text(encoding="utf-8"))
        clients = {client["clientId"]: client for client in realm["clients"]}
        accounts = {user["serviceAccountClientId"]: user for user in realm["users"]}
        for name in ("civil-registry-app", "case-portal"):
            self.assertTrue(clients[name]["serviceAccountsEnabled"])
            self.assertFalse(clients[name]["directAccessGrantsEnabled"])
            self.assertEqual(accounts[name]["clientRoles"]["urn:example:documents"], ["access"])

    def test_own_provider_writes_only_the_documented_recipe(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        match = re.search(r"^write_keycloak_recipe\(\) \{\n.*?^\}\n", script, re.S | re.M)
        self.assertIsNotNone(match, "own-provider must write the stock Keycloak recipe")
        cases = (
            ("breg", "directory-client", ["directory-client"]),
            ("casework", "casework-client", ["casework-client"]),
            ("messaging", "case-system", ["case-system", "operations-console"]),
            ("scheduling", "scheduling-booking-agent", ["scheduling-booking-agent"]),
            ("documents", "civil-registry-app", ["civil-registry-app", "citizen-portal", "case-portal", "partner-portal"]),
            ("coordinator", "coordinator-producer", "from-access-profiles"),
            ("adapter", "registry-adapter-example-client", ["registry-adapter-example-client"]),
            ("evidence", "evidence-client", None),
            ("render", "portal", ["portal"]),
        )
        for product, client, clients in cases:
            with self.subTest(product=product), tempfile.TemporaryDirectory() as directory:
                original = {
                    "issuer": "https://identity.example.test",
                    "audience": "urn:example:api",
                    "jwksSource": {"type": "discovery"},
                }
                entry = {**original, "scopeClaim": "scp", "accessTokenType": "at+jwt"}
                if clients is not None:
                    entry["allowedClients"] = clients
                oidc = {"issuers": {"main": entry}}
                if product == "adapter":
                    runtime = {"oidc": oidc}
                elif product == "coordinator":
                    oidc["accessProfiles"] = {"journey-producer": {
                        "actsAs": "requester",
                        "requesterClients": [client],
                        "subjects": ["service-account"],
                        "requiredScopes": ["coordinator:start"],
                    }}
                    runtime = {"deployment": {"authentication": oidc}}
                else:
                    runtime = {"authentication": {"oidc": oidc}}
                runtime_file = Path(directory) / "runtime.yaml"
                runtime_file.write_text(yaml.safe_dump(runtime, sort_keys=False), encoding="utf-8")
                edit = """edit() {
                    perl -0777 -i -pe 'BEGIN { ($from, $to) = splice @ARGV, 0, 2 }
                        die "missing edit" unless s/\\Q$from\\E/$to/;' "$2" "$3" "$1"
                }
                journey_harness_failure() { printf '%s\\n' "$*" >&2; exit 1; }
                """
                subprocess.run(
                    ["bash", "-eu", "-c",
                     match.group(0) + edit +
                     'RUNTIME_FILE=$1 CLIENT=$2 CELL=$4 KC_ISSUER=https://keycloak.example.test; write_keycloak_recipe "$3"',
                     "bash", str(runtime_file), client, original["issuer"], product],
                    check=True,
                )
                entry.clear()
                entry.update(original, accessTokenType="JWT", scopeClaim="scope",
                             allowedClients=clients or [client], clientActorKinds={client: "service"})
                if product == "documents":
                    entry["clientActorKinds"]["case-portal"] = "service"
                entry["issuer"] = "https://keycloak.example.test"
                self.assertEqual(yaml.safe_load(runtime_file.read_text(encoding="utf-8")), runtime)


class ServerStderrTail(unittest.TestCase):
    """A server that does not start leaves its redacted stderr in the journey's own output."""

    def run_composed_start(self, server: str, timeout: str = "90"):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        functions = ""
        for name in ("report_server_stderr", "start_composed_scheduling"):
            match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.M | re.S)
            self.assertIsNotNone(match, name)
            functions += match.group(0)
        functions = functions.replace("--timeout 90", f"--timeout {timeout}")
        driver = r"""
source "$1/lib.sh"
journey_init own-provider -- --product scheduling --out "$2/run"
journey_cell_begin scheduling
SECRETS=$JOURNEY_OUT/secrets SERVER_BIN=$2/scheduling
journey_secret_new scheduling-fixture-secret 32
export FIXTURE_SECRET=$SECRETS/scheduling-fixture-secret
start_composed_scheduling "$2/runtime.yaml" http://127.0.0.1:9
"""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "scheduling"
            binary.write_text("#!/usr/bin/env bash\n" + server, encoding="utf-8")
            binary.chmod(0o755)
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", functions + driver,
                 "composed-scheduling-start", str(TABLES), directory],
                env={**os.environ, "JOURNEY_TABLES_DIR": str(TABLES)},
                capture_output=True, text=True, timeout=30,
                check=False,
            )
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertFalse(re.search(r"[0-9a-f]{64}", result.stderr), "stderr exposed a synthetic credential")
        return result.stderr

    def test_an_exited_server_reports_a_bounded_redacted_tail(self):
        stderr = self.run_composed_start(
            "echo early >&2; printf 'x%.0s' {1..8192} >&2\n"
            'cat "$FIXTURE_SECRET" >&2; echo "cannot reach the issuer" >&2; exit 7\n'
        )
        heading = "comp-scheduling stderr tail (exit 7):\n"
        self.assertIn(heading, stderr)
        tail = stderr.split(heading, 1)[1].split("journey: harness failure:", 1)[0]
        self.assertLessEqual(len(tail.encode()), 4097)
        self.assertNotIn("early", tail)
        self.assertIn("[redacted:scheduling-fixture-secret]", tail)
        self.assertIn("cannot reach the issuer", tail)
        self.assertIn("harness failure: composed Scheduling failed to start", stderr)

    def test_a_server_that_never_becomes_ready_reports_its_log_and_not_the_probe(self):
        stderr = self.run_composed_start('echo "waiting for the issuer" >&2; exec sleep 20\n', timeout="2")
        self.assertIn("comp-scheduling stderr tail (still running):\nwaiting for the issuer\n", stderr)
        self.assertNotIn("curl:", stderr)
        self.assertIn("harness failure: composed Scheduling did not become ready", stderr)


class DocumentsReceiver(unittest.TestCase):
    def test_failed_receiver_start_reports_only_a_bounded_redacted_stderr_tail(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        hook = re.search(r"^documents_hook\(\) \{\n.*?^\}\n", script, re.M | re.S)
        self.assertIsNotNone(hook)
        driver = r"""
source "$1/lib.sh"
journey_init own-provider -- --product documents --out "$2/run"
journey_cell_begin documents
WORK=$JOURNEY_OUT/work/documents SECRETS=$JOURNEY_OUT/secrets PROJECTS_DIR=$2
mkdir -p "$WORK"
PORT=8116 DOCUMENTS_RECEIVER_PORT=8117 DOCUMENTS_SUBJECT=fixture-custodian
journey_secret_new documents-content-verifier-authorization 32
journey_secret_new documents-owning-system-events-hmac 32
documents_hook
"""
        failing_receiver = """
import sys
from pathlib import Path

print("receiver stdout")
print("early receiver stderr", file=sys.stderr)
print("x" * 8192, file=sys.stderr)
for input_file in sys.argv[3:5]:
    print(Path(input_file).read_text(), file=sys.stderr)
print("OSError: cannot bind the receiver", file=sys.stderr)
sys.exit(1)
"""
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "documents-receiver.py").write_text(failing_receiver, encoding="utf-8")
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", hook.group(0) + driver,
                 "documents-hook-start", str(TABLES), directory],
                env={**os.environ, "JOURNEY_TABLES_DIR": str(TABLES)},
                capture_output=True, text=True, timeout=15,
                check=False,
            )
        self.assertEqual(result.returncode, 3)
        self.assertNotIn("receiver stdout", result.stdout + result.stderr)
        self.assertFalse(re.search(r"[0-9a-f]{64}", result.stderr), "receiver stderr exposed a synthetic credential")
        self.assertNotIn("cleanup failure", result.stderr)
        heading = "Documents verifier and hook receiver stderr tail (exit 1):\n"
        self.assertIn(heading, result.stderr)
        diagnostic = result.stderr.split(heading, 1)[1].split("journey: harness failure:", 1)[0]
        self.assertLessEqual(len(diagnostic.encode()), 4097)
        self.assertNotIn("early receiver stderr", diagnostic)
        self.assertIn("[redacted:documents-content-verifier-authorization]", diagnostic)
        self.assertIn("[redacted:documents-owning-system-events-hmac]", diagnostic)
        self.assertIn("OSError: cannot bind the receiver", diagnostic)
        self.assertIn("harness failure: the Documents verifier and hook receiver exited", result.stderr)

    def test_signature_binds_the_event_id_timestamp_and_exact_request_bytes(self):
        spec = importlib.util.spec_from_file_location(
            "documents_receiver", TABLES / "projects" / "documents-receiver.py",
        )
        receiver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(receiver)
        key = b"disposable test verifier key only"
        body = b'{"id":"journey-document"}'
        timestamp = str(int(time.time()))
        signed = f"journey-document.{timestamp}.".encode() + body
        signature = base64.b64encode(hmac.digest(key, signed, "sha256")).decode()
        headers = {"webhook-id": "journey-document", "webhook-timestamp": timestamp,
                   "webhook-signature": f"v1,{signature}"}
        self.assertTrue(receiver.valid_signature(headers, body, key))
        self.assertFalse(receiver.valid_signature(headers, body + b" ", key))
        self.assertFalse(receiver.valid_signature({**headers, "webhook-id": "substitute"}, body, key))
        self.assertFalse(receiver.valid_signature({**headers, "webhook-timestamp": "0"}, body, key))

    def test_signed_event_requires_hmac_authority_and_refuses_inbound_credentials(self):
        spec = importlib.util.spec_from_file_location(
            "documents_receiver", TABLES / "projects" / "documents-receiver.py",
        )
        receiver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(receiver)
        key = b"disposable test verifier key only"
        body = b'{"id":"journey-document","type":"document-version-rejected"}'
        timestamp = str(int(time.time()))
        signed = f"journey-document.{timestamp}.".encode() + body
        signature = base64.b64encode(hmac.digest(key, signed, "sha256")).decode()
        headers = {
            "Content-Type": "application/json",
            "webhook-id": "journey-document",
            "webhook-timestamp": timestamp,
            "webhook-signature": f"v1,{signature}",
        }
        status, record = receiver.verify_signed_event("/document-events", headers, body, key)
        self.assertEqual(status, 204)
        self.assertEqual(record["signatureVerified"], True)
        self.assertEqual(record["receiverAuthority"], "standard-webhooks-hmac-sha256")
        self.assertEqual(record["inboundCredentialHeaders"], False)
        self.assertNotIn("authorization", record["headerNames"])
        for header_name in ("Authorization", "Registry-Source-Authorization", "Proxy-Authorization", "Cookie"):
            with self.subTest(header=header_name):
                bad_status, bad_record = receiver.verify_signed_event(
                    "/document-events", {**headers, header_name: "Bearer test-only"}, body, key
                )
                self.assertEqual(bad_status, 403)
                self.assertIsNone(bad_record)


class RequestContract(unittest.TestCase):
    def test_change_in_request_bytes_changes_contract_without_exposing_body(self):
        script = (TABLES / "lib.sh").read_text(encoding="utf-8")
        function = re.search(r"^journey_request_contract\(\) \{\n.*?^\}\n", script, re.S | re.M)
        self.assertIsNotNone(function)
        with tempfile.TemporaryDirectory() as directory:
            for name, body in (("dev", b'{"k":1}'), ("prod", b'{"k":2}')):
                path = Path(directory) / name
                path.write_bytes(body)
                contract = subprocess.check_output(
                    ["bash", "-eu", "-c", function.group(0) + 'journey_request_contract "$@"',
                     "bash", "POST", "/v1/messages", "--header", "Idempotency-Key: journey",
                     "--data-file", str(path)], text=True,
                )
                self.assertEqual(contract.splitlines(), [
                    "POST /v1/messages",
                    "Idempotency-Key: journey",
                    f"Body SHA-256 {hashlib.sha256(body).hexdigest()}",
                ])


class ProductionOutcome(unittest.TestCase):
    def test_scoped_fixture_input_cannot_be_promoted(self):
        script = (TABLES / "promote.sh").read_text(encoding="utf-8")
        function = re.search(r"^input_outcome\(\) \{\n.*?^\}\n", script, re.S | re.M)
        self.assertIsNotNone(function)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "summary.json").write_text(json.dumps({"cells": [
                {"product": product, "outcome": "pass"} for product in ("breg", "adapter")
            ]}), encoding="utf-8")
            provider = path / "own-provider.json"
            cases = (
                (None, "legacy-unmarked"),
                ({}, "legacy-unmarked"),
                ({"fixtureOnlyProducts": ["breg"]}, "fixture-only"),
                ({"fixtureOnlyProducts": []}, "invalid-fixture-marker"),
                ({"fixtureOnlyProducts": "breg"}, "invalid-fixture-marker"),
                ({"fixtureOnlyProducts": ["breg", 1]}, "invalid-fixture-marker"),
                ({"fixtureOnlyProducts": None}, "invalid-fixture-marker"),
            )
            for metadata, expected_breg in cases:
                if metadata is not None:
                    provider.write_text(json.dumps(metadata), encoding="utf-8")
                result = subprocess.check_output(
                    ["bash", "-euo", "pipefail", "-c", function.group(0) + '\nFROM=$1\n'
                     'input_outcome breg breg; input_outcome adapter adapter; printf "%s\\n" "$breg" "$adapter"',
                     "promote-input", str(path)], text=True, timeout=5,
                )
                self.assertEqual(result.splitlines(), [expected_breg, "finished"])

    def test_zero_diagnostics_requires_a_successful_check_and_an_explicit_case(self):
        script = (TABLES / "promote.sh").read_text(encoding="utf-8")
        function = re.search(r"^production_outcome\(\) \{\n.*?^\}\n", script, re.S | re.M)
        self.assertIsNotNone(function)
        cases = (
            ("casework", "started", 0, "", "compatible"),
            ("documents", "started", 0, "", "compatible"),
            ("messaging", "started", 0, "", "compatible"),
            ("scheduling", "started", 0, "", "compatible"),
            ("coordinator", "started", 0, "", "compatible"),
            ("render", "started", 0, "", "compatible"),
            ("adapter", "started", 0, "", "compatible"),
            ("adapter", "refused", 1, "config.refused", "remediate"),
            ("adapter", "started", 1, "", "invalid"),
            ("render", "refused", 1, "render.config.refused", "remediate"),
            ("breg", "started", 0, "", "missing-refusal"),
            ("messaging", "started", 1, "", "invalid"),
            ("scheduling", "refused", 1, "", "invalid"),
            ("coordinator", "refused", 1, "config.dev-only", "remediate"),
            ("messaging", "refused", 0, "config.dev-only", "invalid"),
            ("messaging", "started", 1, "config.dev-only", "invalid"),
        )
        for product, state, status, codes, expected in cases:
            with self.subTest(product=product, state=state, status=status, codes=codes):
                result = subprocess.check_output(
                    ["bash", "-eu", "-c", function.group(0) + 'production_outcome "$@"',
                     "bash", product, state, str(status), codes], text=True,
                )
                self.assertEqual(result.strip(), expected)


class AdapterPromotion(unittest.TestCase):
    def run_promotion(self, mode, check_report="", check_exit=0, stubborn=False):
        source = (TABLES / "promote.sh").read_text(encoding="utf-8")
        start = source[source.index("# diagnostic_codes FILE"):
                       source.index("# FIX_TABLE:")]
        walk = re.search(r"^walk_product\(\) \{\n.*?^\}\n", source, re.M | re.S)
        self.assertIsNotNone(walk)
        driver = r"""
source "$1/lib.sh"
journey_init promote -- --product adapter --out "$FIXTURE/run"
FROM=$FIXTURE/input
recorded=$FROM/work/adapter
mkdir -p "$recorded"
printf 'fixture response\n' >"$recorded/call.response"
printf 'fixture contract\n' >"$recorded/call.contract"
printf 'aud\n' >"$recorded/call.claims"
input_outcome() { printf -v "$2" finished; }
locate_input() { PORT=12345; READY_PATH=/ready; }
recipe() { SERVE_COMMAND=("$FIXTURE/adapter"); CHECK_COMMAND=(fixture_check); }
call_recipe() { CALL_METHOD=POST; CALL_PATH=/v1/records/person; CALL_OPTIONS=(); }
take_over_input() { :; }
curl() { [[ "$MODE" == check && -f "$FIXTURE/pid" ]]; }
fixture_check() { printf '%s' "$CHECK_REPORT"; return "$CHECK_EXIT"; }
fetch_token() { printf -v "$2" fixture; }
apply_fix() { [[ "$1" == adapter.config.invalid-fixture ]]; }
journey_claim_names() { printf 'aud\n'; }
journey_request_contract() { printf 'fixture contract\n'; }
journey_start() { :; }
journey_ready() { :; }
journey_http() { JOURNEY_HTTP_STATUS=201; JOURNEY_STEP_STDOUT=$recorded/call.response; }
journey_stop() { :; }
if [[ "$MODE" == timeout ]]; then
    eval "$(declare -f journey__watchdog | sed '1s/journey__watchdog/fixture_watchdog/')"
    journey__watchdog() {
        [[ "$2" != 90 ]] || set -- "$1" 2 "$3" "$4"
        fixture_watchdog "$@"
    }
fi
""" + start + "\nport_is_free() { :; }\n" + walk.group(0) + "\nwalk_product adapter\njourney_finish\n"
        adapter = r"""#!/usr/bin/env python3
import os
import signal
import sys
import time
from pathlib import Path

if os.environ["MODE"] == "refusal":
    print("error[adapter.config.invalid-fixture] synthetic refusal", file=sys.stderr)
    sys.exit(1)

fixture = Path(os.environ["FIXTURE"])

def terminate(_signal, _frame):
    (fixture / "term").touch()
    if os.environ["STUBBORN"] != "1":
        sys.exit(143)

signal.signal(signal.SIGTERM, terminate)
(fixture / "pid.tmp").write_text(str(os.getpid()))
(fixture / "pid.tmp").rename(fixture / "pid")
time.sleep(8)
"""
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            executable = fixture / "adapter"
            executable.write_text(adapter, encoding="utf-8")
            executable.chmod(0o700)
            with subprocess.Popen(
                ["bash", "-euo", "pipefail", "-c", driver, "promote-adapter", str(TABLES)],
                env={**os.environ, "JOURNEY_TABLES_DIR": str(TABLES),
                     "JOURNEY_KILL_GRACE": "1", "FIXTURE": directory, "MODE": mode,
                     "CHECK_REPORT": check_report, "CHECK_EXIT": str(check_exit),
                     "STUBBORN": str(int(stubborn))},
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
            ) as process:
                try:
                    pid_file = fixture / "pid"
                    if mode == "cancel":
                        deadline = time.monotonic() + 8
                        while not pid_file.exists() and process.poll() is None and time.monotonic() < deadline:
                            time.sleep(0.02)
                        self.assertTrue(pid_file.exists(), "Adapter never reached startup")
                        process.terminate()
                    _, errors = process.communicate(timeout=14)
                    run = fixture / "run"
                    report = json.loads((run / "run.json").read_text(encoding="utf-8"))
                    if mode in ("timeout", "cancel"):
                        self.assertTrue(pid_file.exists(), errors)
                        status = subprocess.run(
                            ["ps", "-o", "stat=", "-p", pid_file.read_text()],
                            capture_output=True, text=True,
                            check=False,
                        ).stdout.strip()
                        self.assertEqual(
                            ((fixture / "term").exists(), bool(status and not status.startswith("Z"))),
                            (True, False), errors,
                        )
                        self.assertFalse((run / "adapter/production-start.state").exists())
                        self.assertEqual(report["cleanup"]["failures"], [], errors)
                    summary = run / "summary.json"
                    return report, json.loads(summary.read_text()) if summary.exists() else None
                finally:
                    # The group contains only the fixture, including an escaped
                    # fake Adapter when the runner under test is broken.
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        self.assertIsNotNone(process.poll())

    def test_startup_watchdog_stops_the_server(self):
        report, _ = self.run_promotion("timeout")
        self.assertEqual(report["exitStatus"], 3)
        self.assertIn("did not finish within 90 seconds", report["harnessFailure"])

    def test_cancellation_reaps_the_server_even_if_term_is_ignored(self):
        report, _ = self.run_promotion("cancel", stubborn=True)
        self.assertEqual(report["exitStatus"], 143)

    @staticmethod
    def envelope(**fields):
        return json.dumps({
            "apiVersion": "id.registrystack.org/formats/adapter/ctl-report/v1alpha1",
            "kind": "AdapterCtlReport", "command": "check", "status": "complete",
            "ok": True, "diagnostics": [], **fields,
        })

    def test_unmatched_check_envelope_fails_before_refusal_count(self):
        valid = self.envelope()
        cases = {
            "blank": "", "malformed": '{"ok":', "two objects": valid + "\n" + valid,
            "wrong command": self.envelope(command="provision"),
            "wrong outcome": self.envelope(ok=False),
            "wrong diagnostics": self.envelope(diagnostics={}),
            "malformed diagnostic": self.envelope(diagnostics=[{"code": "bad", "message": 1}]),
        }
        for label, output in cases.items():
            with self.subTest(label=label):
                report, summary = self.run_promotion("check", output)
                self.assertEqual(report["exitStatus"], 3)
                self.assertIn("Adapter production check report", report["harnessFailure"])
                self.assertIsNone(summary)

    def test_valid_check_counts_distinct_matched_refusals(self):
        refusal = {"code": "adapter.config.invalid-fixture", "message": "synthetic refusal",
                   "suggestedAction": "Correct the fixture."}
        cases = (
            ("check", self.envelope(), 0, 0),
            ("refusal", self.envelope(ok=False, status="domain-refusal",
                                      diagnostics=[refusal, refusal]), 1, 1),
        )
        for mode, output, exit_status, count in cases:
            with self.subTest(mode=mode):
                report, summary = self.run_promotion(mode, output, check_exit=exit_status)
                self.assertEqual(report["exitStatus"], 0, report["harnessFailure"])
                cell, = summary["cells"]
                self.assertEqual(cell["productionRefusals"], count)
                self.assertEqual(cell["total"]["refusalsMet"], count)


class AdapterCheckCallers(unittest.TestCase):
    """Offline argv regressions for the three platform `adapterctl check` callers."""

    def test_own_provider_step_issuer_uses_runtime_config_for_adapter_check(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        match = re.search(r"^step_issuer\(\) \{\n.*?^\}\n", script, re.S | re.M)
        self.assertIsNotNone(match, "own-provider.sh has no step_issuer")
        driver = (
            match.group(0)
            + "\njourney_count() { :; }\n"
            + "write_keycloak_recipe() { :; }\n"
            + "journey_pass() { :; }\n"
            + 'reader_command() { while [[ $# -gt 0 && "$1" != -- ]]; do shift; done; shift; printf "%s\\0" "$@"; }\n'
            + 'ISSUER_KIND=keycloak CELL_OVER=0 TOOL_BIN="$1" PROJECT="$2" JOURNEY_ROOT="$3" RUNTIME_FILE="$4"\n'
            + "step_issuer adapter\n"
        )
        result = subprocess.run(
            [
                "bash", "-euo", "pipefail", "-c", driver, "own-provider-adapter",
                "/fixture/bin/adapterctl", "/fixture/project", "/fixture/repo", "/fixture/runtime.yaml",
            ],
            capture_output=True, text=True, check=True, timeout=5,
        )
        argv = result.stdout.split("\0")[:-1]
        self.assertEqual(argv[0], "/fixture/bin/adapterctl")
        check_index = argv.index("check")
        self.assertEqual(argv[check_index + 1], "/fixture/project/project.yaml")
        self.assertNotIn("--runtime", argv)
        self.assertNotIn("--project", argv)
        runtime_index = argv.index("--runtime-config")
        self.assertEqual(argv[runtime_index + 1], "/fixture/runtime.yaml")
        self.assertEqual(argv[argv.index("--pack") + 1], "/fixture/project/pack.yaml")
        self.assertEqual(
            argv[argv.index("--profile") + 1],
            "/fixture/repo/products/adapter/profiles/breg-records/profile.yaml",
        )

    def test_promote_recipe_uses_runtime_config_for_adapter_check(self):
        script = (TABLES / "promote.sh").read_text(encoding="utf-8")
        match = re.search(r"^recipe\(\) \{\n.*?^\}\n", script, re.S | re.M)
        self.assertIsNotNone(match, "promote.sh has no recipe")
        with tempfile.TemporaryDirectory() as directory:
            fake_bin = Path(directory)
            fake_ctl = fake_bin / "adapterctl"
            fake_ctl.write_text("#!/usr/bin/env bash\nprintf 'Usage: adapterctl check [OPTIONS] <PROJECT>\\n'\n", encoding="utf-8")
            fake_ctl.chmod(0o700)
            driver = (
                match.group(0)
                + '\nfield() { [[ "$1" == adapter && "$2" == binary ]] && printf "adapter\\n"; }\n'
                + 'journey_bin() { printf -v "$2" "%s/%s" "$FAKE_BIN" "$1"; }\n'
                + 'journey_harness_failure() { printf "%s\\n" "$*" >&2; exit 1; }\n'
                + 'PROJECT="$1" JOURNEY_ROOT="$2" RUNTIME_FILE="$3"\n'
                + "recipe adapter\n"
                + 'printf "CHECK\\0"; printf "%s\\0" "${CHECK_COMMAND[@]}"\n'
                + 'printf "SERVE\\0"; printf "%s\\0" "${SERVE_COMMAND[@]}"\n'
            )
            result = subprocess.run(
                [
                    "bash", "-euo", "pipefail", "-c", driver, "promote-adapter-recipe",
                    "/fixture/project", "/fixture/repo", "/fixture/runtime.yaml",
                ],
                env={**os.environ, "FAKE_BIN": str(fake_bin)},
                capture_output=True, text=True, check=True, timeout=5,
            )
            tokens = result.stdout.split("\0")[:-1]
            serve_marker = tokens.index("SERVE")
            check_argv = tokens[1:serve_marker]
            serve_argv = tokens[serve_marker + 1:]
            self.assertEqual(check_argv[0], str(fake_ctl))
            check_index = check_argv.index("check")
            self.assertEqual(check_argv[check_index + 1], "/fixture/project/project.yaml")
            self.assertNotIn("--runtime", check_argv)
            self.assertNotIn("--project", check_argv)
            self.assertEqual(check_argv[check_argv.index("--runtime-config") + 1], "/fixture/runtime.yaml")
            # Server runtime flags stay intact on `adapter serve`.
            self.assertEqual(serve_argv[0], str(fake_bin / "adapter"))
            self.assertEqual(serve_argv[1], "serve")
            self.assertEqual(serve_argv[serve_argv.index("--runtime-config") + 1], "/fixture/runtime.yaml")
            self.assertEqual(serve_argv[serve_argv.index("--project") + 1], "/fixture/project")

    def test_rstack_dev_production_refusal_uses_runtime_config_for_adapter_check(self):
        script_path = REPO / "products/platform/scripts/test-rstack-dev.py"
        spec = importlib.util.spec_from_file_location("test_rstack_dev_adapter_argv", script_path)
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bin_dir = root / "bin"
            checkout = root / "project"
            runtime = root / "runs" / "run-1" / "adapter-runtime.yaml"
            captured: list[tuple] = []

            def fake_command(*args, **_kwargs):
                captured.append(args)
                if "--posture" in args:
                    return subprocess.CompletedProcess(args, 0, stdout=b"{}", stderr=b"")
                payload = json.dumps({
                    "diagnostics": [{
                        "code": "platform.posture.test-issuer",
                        "path": "/oidc/issuers/main/jwksSource",
                        "severity": "error",
                    }],
                }).encode("utf-8")
                return subprocess.CompletedProcess(args, 1, stdout=payload, stderr=b"")

            stdout = io.StringIO()
            with (
                mock.patch.object(module, "checked", return_value=b""),
                mock.patch.object(module, "dev", return_value={"runtimeConfigs": {"adapter": str(runtime)}}),
                mock.patch.object(module, "command", side_effect=fake_command),
                mock.patch.object(module, "verify_package_posture"),
                mock.patch.object(module, "live_runs", return_value=[]),
                mock.patch.object(module, "remove_project_volume"),
                contextlib.redirect_stdout(stdout),
            ):
                module.verify_production_refusal(root, bin_dir, "adapter")

            self.assertEqual(len(captured), 2)
            prod_argv, dev_argv = captured
            self.assertEqual(prod_argv[0], bin_dir / "adapterctl")
            self.assertEqual(prod_argv[1], "check")
            self.assertEqual(prod_argv[2], checkout)
            self.assertNotIn("--runtime", prod_argv)
            self.assertNotIn("--project", prod_argv)
            self.assertEqual(prod_argv[prod_argv.index("--runtime-config") + 1], runtime)
            self.assertEqual(prod_argv[prod_argv.index("--format") + 1], "json")
            self.assertEqual(dev_argv, (*prod_argv, "--posture", "development"))
            self.assertIn(
                "adapter refused platform.posture.test-issuer at /oidc/issuers/main/jwksSource",
                stdout.getvalue(),
            )


class LoggedStage(unittest.TestCase):
    """`logged_stage` maps the last refusal line's `failed_check` label onto a stage word."""

    CASES = (
        ('{"stage":"token-type","msg":"refused"}', ""),
        ("WARN refused stage=audience", ""),
        ('failed_check="token-time"\n{"stage":"extract"}', "time"),
        ('INFO request refused decision="refused" failed_check="token-type" suppressed=0', "token-type"),
        ('{"fields":{"decision":"refused","failed_check":"credential-malformed"}}', "header"),
        ('failed_check="token-client"', "client"),
        ('failed_check="token-assertion-issuer"', "client"),
        ('failed_check="key-source-unavailable"', "unavailable"),
        ('failed_check="token-key"\nfailed_check="token-time"', "time"),
        ('failed_check="credential-missing"', ""),
        ('failed_check="token-time"\nfailed_check="operation"', ""),
        ('failed_check="token-type"\nfailed_check="access-profile"', ""),
        ("no refusal here", ""),
    )

    @staticmethod
    def function(script: str) -> str:
        text = (TABLES / script).read_text(encoding="utf-8")
        match = re.search(r"^logged_stage\(\) \{\n.*?^\}\n", text, re.S | re.M)
        assert match, f"{script} has no logged_stage"
        return match.group(0)

    def test_the_last_refusal_label_decides_the_stage(self):
        for script in ("own-provider.sh", "promote.sh"):
            function = self.function(script)
            for log, expected in self.CASES:
                with self.subTest(script=script, log=log):
                    with tempfile.TemporaryDirectory() as directory:
                        path = Path(directory) / "server.log"
                        path.write_text(log + "\n", encoding="utf-8")
                        result = subprocess.run(
                            ["bash", "-c", function + '\nlogged_stage "$1"', "bash", str(path)],
                            capture_output=True,
                            text=True,
                            check=True,
                        )
                    self.assertEqual(result.stdout, expected)


class ThunderIdExpectedFailures(unittest.TestCase):
    """Same-schema closed validation of expected-failures-thunderid.yaml."""

    JOURNEY = "own-provider-thunderid"

    @classmethod
    def setUpClass(cls):
        cls.data = load("expected-failures-thunderid.yaml")
        products = load("products.yaml")["products"]
        cls.products = products
        cls.product_ids = [p["id"] for p in products]
        cls.rows = (
            [("failure", r) for r in cls.data["expectedFailures"]]
            + [("unreached", r) for r in cls.data["unreached"]]
        )

    def test_schema_and_journey_definition(self):
        self.assertEqual(self.data["schema"], "registry.journey-expected-failures/v1")
        self.assertEqual(tuple(self.data["journeys"]), (self.JOURNEY,))
        steps = self.data["journeys"][self.JOURNEY]["steps"]
        self.assertEqual(len(steps), len(set(steps)))
        keycloak_steps = load("expected-failures.yaml")["journeys"]["own-provider"]["steps"]
        self.assertEqual(steps, keycloak_steps)

    def test_every_product_has_exactly_one_disposition(self):
        seen: dict[tuple[str, str], list[str]] = {}
        for kind, row in self.rows:
            seen.setdefault(cell(row), []).append(kind)
        for row in self.data["passes"]:
            seen.setdefault(cell(row), []).append("pass")
        for product in self.product_ids:
            self.assertEqual(len(seen.get((self.JOURNEY, product), [])), 1,
                             f"{self.JOURNEY} x {product}: {seen.get((self.JOURNEY, product))}")
        self.assertEqual(set(seen), {(self.JOURNEY, p) for p in self.product_ids})

    def test_primary_token_verifying_products_are_not_unreached(self):
        unreached = {row["product"] for row in self.data["unreached"]}
        for product in self.products:
            if product["tier"] == "primary" and product["verifiesTokens"]:
                self.assertNotIn(product["id"], unreached, product["id"])

    def test_steps_basis_reasons_and_closed_codes(self):
        steps = self.data["journeys"][self.JOURNEY]["steps"]
        changes = set(self.data["changes"])
        suffixes = self.data["journeyCodeSuffixes"]
        stages = set(self.data["authenticationStages"])
        supporting = {p["id"] for p in self.products if p["tier"] == "supporting"}
        for kind, row in self.rows:
            self.assertIn(row["step"], steps, f"{kind} {cell(row)}")
            self.assertIn(row["basis"], BASES, f"{kind} {cell(row)}")
            if row["basis"] == "observed":
                self.assertTrue(str(row.get("observedOn", "")).strip(), cell(row))
            self.assertTrue(row["reason"].strip(), f"{kind} {cell(row)}")
        for row in self.data["expectedFailures"]:
            self.assertEqual(
                set(row) - {"observedOn"},
                {"journey", "product", "step", "code", "removedBy", "basis", "reason"},
                cell(row),
            )
            self.assertIn(row["removedBy"], changes, cell(row))
            self.assertNotIn(row["product"], supporting, cell(row))
            parts = row["code"].split(".")
            valid = (
                (parts[0] == "journey" and len(parts) == 3 and parts[1] in suffixes and parts[2] in suffixes[parts[1]])
                or (parts[0] == "http" and len(parts) == 3 and bool(re.fullmatch(r"[1-5][0-9]{2}", parts[1])) and parts[2] in stages)
                or (parts[0] == "product" and len(parts) >= 2 and all(re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", part) for part in parts[1:]))
            )
            self.assertTrue(valid, f"{cell(row)}: {row['code']}")
        for row in self.data["unreached"]:
            self.assertEqual(set(row) - {"observedOn"}, {"journey", "product", "step", "basis", "reason"}, cell(row))
        for row in self.data["passes"]:
            self.assertEqual(set(row) - {"observedOn"}, {"journey", "product", "basis"}, cell(row))
            self.assertIn(row["basis"], BASES, cell(row))
            if row["basis"] == "observed":
                self.assertTrue(str(row.get("observedOn", "")).strip(), cell(row))


class CoordinatorJourneyDeployment(unittest.TestCase):
    def test_prepare_replaces_the_starter_deployment(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        starter = REPO / "products/coordinator/examples/delayed-follow-up"
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            runtime = project / "runtime.yaml"
            original = (starter / "runtime.yaml").read_text(encoding="utf-8")
            runtime.write_text(original.replace(
                "/run/registry-coordinator/secrets", f"{project}/.coordinator/secrets"
            ), encoding="utf-8")
            (project / "workflow.yaml").write_bytes((starter / "workflow.yaml").read_bytes())
            (project / "report.json").write_text('{"packageDigest":"sha256:example"}', encoding="utf-8")
            helpers = "\n".join(
                re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.S | re.M).group()
                for name in ("fill_template", "harness_edit", "step_prepare")
            )
            shell = helpers + """
            reader_command() { :; }
            field() { printf '%s\n' true; }
            harness_places_secrets() { return 1; }
            journey_pass() { :; }
            journey_harness_failure() { printf '%s\n' "$*" >&2; exit 1; }
            edit() { harness_edit "$1" "$2" "$3"; }
            PROJECT=$1 PROJECTS_DIR=$2 CELL_OVER=0 TOOL_BIN=unused
            SECRETS=$PROJECT/secrets WORK=$PROJECT
            JOURNEY_STEP_STDOUT=$PROJECT/report.json PORT=48108 COORDINATOR_SUBJECT=service-account
            step_prepare coordinator
            """
            subprocess.run(
                ["bash", "-eu", "-c", shell, "bash", str(project), str(TABLES / "projects")],
                check=True,
            )
            document = runtime.read_text(encoding="utf-8")
            keys = [key.value for key, _ in yaml.compose(document).value]
            self.assertEqual(keys.count("deployment"), 1)
            actual = yaml.safe_load(document)
            self.assertEqual(actual["connections"], yaml.safe_load(original)["connections"])
            deployment = actual["deployment"]
            self.assertNotIn("packages", deployment)
            self.assertEqual(deployment["operatorProfiles"], ["coordinator-operator"])
            self.assertEqual(deployment["recoveryProfiles"], ["coordinator-operator"])
            self.assertEqual(
                deployment["workflows"]["delayed-follow-up"]["startingProfiles"],
                ["coordinator-producer"],
            )
            self.assertEqual(deployment["workflows"]["delayed-follow-up"]["operatorProfiles"], ["coordinator-operator"])
            self.assertEqual(deployment["workflows"]["delayed-follow-up"]["recoveryProfiles"], ["coordinator-operator"])
            auth = deployment["authentication"]
            self.assertEqual(auth["issuers"]["main"]["allowedClients"], "from-access-profiles")
            self.assertEqual(auth["accessProfiles"]["coordinator-producer"]["actsAs"], "requester")
            self.assertEqual(auth["accessProfiles"]["coordinator-producer"]["subjects"], ["service-account"])


class AdapterJourneyPrepare(unittest.TestCase):
    def test_prepare_leaves_no_environment_reference_and_a_writable_audit_path(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        helpers = "\n".join(
            re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.S | re.M).group()
            for name in ("harness_edit", "step_prepare")
        )
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "project"
            work = Path(directory) / "work"
            project.mkdir()
            work.mkdir()
            shell = helpers + """
            reader_command() { shift; while [[ $1 != -- ]]; do shift; done; shift; "$@"; }
            copy_files() { local target=$1; shift; cp -- "$@" "$target"; }
            copy_file() { cp -- "$1" "$2"; }
            free_port() { printf -v "$1" '%s' 49100; }
            field() { printf '%s\n' true; }
            harness_places_secrets() { return 1; }
            journey_pass() { :; }
            journey_harness_failure() { printf '%s\n' "$*" >&2; exit 1; }
            edit() { harness_edit "$1" "$2" "$3"; }
            PROJECT=$1 WORK=$2 JOURNEY_ROOT=$3 CELL_OVER=0 ISSUER_KIND=keycloak
            SECRETS=$WORK/secrets PORT=48108 TOOL_BIN=unused
            step_prepare adapter
            """
            result = subprocess.run(
                ["bash", "-eu", "-c", shell, "bash", str(project), str(work), str(REPO)],
                capture_output=True, text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            document = (project / "runtime.yaml").read_text(encoding="utf-8")
        self.assertNotIn("secret:env/", document)
        audit = yaml.safe_load(document)["audit"]
        self.assertEqual(audit["hashKeyRef"], "secret:file/audit-hash-key")
        self.assertEqual(audit["path"], f"{work}/audit/audit.jsonl")

    def test_a_start_refusal_after_the_binary_name_gives_its_code(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        helper = re.search(r"^diagnostic_code\(\) \{\n.*?^\}\n", script, re.S | re.M).group()
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "start.stderr"
            log.write_text(
                '{"level":"INFO","fields":{"message":"posture declared"}}\n'
                "adapter: the configuration was refused: error[adapter.runtime.invalid-audit] /audit/path\n"
                "  the audit file could not be opened\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                ["bash", "-eu", "-c", helper + 'diagnostic_code "$1"', "bash", str(log)],
                capture_output=True, text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "adapter.runtime.invalid-audit")


class ThunderIdRecipe(unittest.TestCase):
    @staticmethod
    def recipe_function() -> str:
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        match = re.search(r"^write_thunderid_recipe\(\) \{\n.*?^\}\n", script, re.S | re.M)
        assert match, "own-provider must define write_thunderid_recipe"
        return match.group(0)

    def test_writes_at_jwt_and_scope_without_client_actor_kinds(self):
        function = self.recipe_function()
        cases = (
            ("breg", "directory-client", ["directory-client"]),
            ("casework", "casework-client", ["casework-client"]),
            ("messaging", "case-system", ["case-system", "operations-console"]),
            ("scheduling", "scheduling-booking-agent", ["scheduling-booking-agent"]),
            ("documents", "civil-registry-app", ["civil-registry-app", "citizen-portal", "case-portal", "partner-portal"]),
            ("coordinator", "coordinator-producer", "from-access-profiles"),
            ("adapter", "registry-adapter-example-client", ["registry-adapter-example-client"]),
            ("evidence", "evidence-client", None),
            ("render", "portal", ["portal"]),
        )
        edit = """edit() {
            perl -0777 -i -pe 'BEGIN { ($from, $to) = splice @ARGV, 0, 2 }
                die "missing edit" unless s/\\Q$from\\E/$to/;' "$2" "$3" "$1"
        }
        journey_harness_failure() { printf '%s\\n' "$*" >&2; exit 1; }
        """
        for product, client, clients in cases:
            with self.subTest(product=product), tempfile.TemporaryDirectory() as directory:
                original = {
                    "issuer": "https://identity.example.test",
                    "audience": "urn:example:api",
                    "jwksSource": {"type": "discovery"},
                }
                entry = {**original, "scopeClaim": "scp", "accessTokenType": "JWT"}
                if clients is not None:
                    entry["allowedClients"] = clients
                oidc = {"issuers": {"main": entry}}
                if product == "adapter":
                    runtime = {"oidc": oidc}
                elif product == "coordinator":
                    oidc["accessProfiles"] = {"journey-producer": {
                        "actsAs": "requester",
                        "requesterClients": [client],
                        "subjects": ["service-account"],
                        "requiredScopes": ["coordinator:start"],
                    }}
                    runtime = {"deployment": {"authentication": oidc}}
                else:
                    runtime = {"authentication": {"oidc": oidc}}
                runtime_file = Path(directory) / "runtime.yaml"
                runtime_file.write_text(yaml.safe_dump(runtime, sort_keys=False), encoding="utf-8")
                subprocess.run(
                    ["bash", "-eu", "-c",
                     function + edit +
                     'RUNTIME_FILE=$1 CLIENT=$2 CELL=$4 TID_ISSUER=http://127.0.0.1:41234; write_thunderid_recipe "$3"',
                     "bash", str(runtime_file), client, original["issuer"], product],
                    check=True,
                )
                entry.clear()
                entry.update(original, accessTokenType="at+jwt", scopeClaim="scope",
                             allowedClients=clients or [client])
                entry["issuer"] = "http://127.0.0.1:41234"
                loaded = yaml.safe_load(runtime_file.read_text(encoding="utf-8"))
                self.assertEqual(loaded, runtime)
                self.assertNotIn("clientActorKinds", str(loaded))

    def test_refuses_missing_issuer_or_missing_audience(self):
        function = self.recipe_function()
        edit = """edit() { :; }
        journey_harness_failure() { printf '%s\\n' "$*" >&2; exit 1; }
        """
        bad_docs = (
            ("missing-issuer", {"authentication": {"oidc": {"issuers": {"main": {
                "issuer": "https://other.example.test", "audience": "urn:example:api",
            }}}}}),
            ("missing-audience", {"authentication": {"oidc": {"issuers": {"main": {
                "issuer": "https://identity.example.test",
            }}}}}),
        )
        for label, doc in bad_docs:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                runtime_file = Path(directory) / "runtime.yaml"
                runtime_file.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
                result = subprocess.run(
                    ["bash", "-eu", "-c",
                     function + edit +
                     'RUNTIME_FILE=$1 CLIENT=client CELL=casework TID_ISSUER=http://127.0.0.1:41234; write_thunderid_recipe https://identity.example.test',
                     "bash", str(runtime_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0, f"{label} should have failed closed")


class ProviderSelectionAndPromoteGuard(unittest.TestCase):
    def test_own_provider_rejects_unknown_and_empty_issuer_values(self):
        script = TABLES / "own-provider.sh"
        for args in (["--issuer", "unknown"], ["--issuer", ""]):
            with self.subTest(args=args), tempfile.TemporaryDirectory() as directory:
                out = Path(directory) / "out"
                result = subprocess.run(
                    ["bash", str(script), "--out", str(out), *args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_own_provider_rejects_mismatched_expected_table(self):
        script = TABLES / "own-provider.sh"
        cases = (
            ("thunderid-with-keycloak-table", ["--issuer", "thunderid", "--expected", str(TABLES / "expected-failures.yaml")]),
            ("keycloak-with-thunderid-table", ["--issuer", "keycloak", "--expected", str(TABLES / "expected-failures-thunderid.yaml")]),
        )
        for label, args in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                out = Path(directory) / "out"
                result = subprocess.run(
                    ["bash", str(script), "--out", str(out), *args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_promote_refuses_thunderid_run_directory(self):
        script = TABLES / "promote.sh"
        with tempfile.TemporaryDirectory() as directory:
            prev = Path(directory) / "prev-run"
            prev.mkdir()
            (prev / "run.json").write_text(json.dumps({"journey": "own-provider-thunderid"}) + "\n", encoding="utf-8")
            (prev / "summary.json").write_text(json.dumps({"cells": []}) + "\n", encoding="utf-8")
            (prev / "own-provider.json").write_text(json.dumps({"issuer": "thunderid"}) + "\n", encoding="utf-8")
            out = Path(directory) / "promote-out"
            result = subprocess.run(
                ["bash", str(script), "--from", str(prev), "--out", str(out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("keycloak", result.stderr)


class CaseworkProducerFixture(unittest.TestCase):
    def test_planted_scope_counts_only_the_correlated_actionable_diagnostic(self):
        source = (TABLES / "rstack-dev.sh").read_text(encoding="utf-8")
        probe = re.search(r"^record_casework_scope_probe\(\) \{\n.*?^\}\n", source, re.M | re.S)
        self.assertIsNotNone(probe)
        driver = r"""
STATE_DIR=$1
JOURNEY_STEP_STDOUT=$1/response.json
issue_token() { :; }
journey_http() { [[ "$1" == call && "$2" == --typed && -z "$3" && "$4" == --expect-status && "$5" == 403 && "$6" == --bearer && "$7" == control && "$8" == GET && "$9" == http://localhost/read ]]; }
journey_harness_failure() { printf '%s\n' "$1" >&2; exit 3; }
journey_poll() { shift 2; "$@"; }
journey_diagnostic() { printf '%s %s\n' "$1" "$2"; }
record_casework_scope_probe sample http://localhost /read "$1"
"""
        trace = "01a2333e0412314aaf6d6dbbe6fd98c0"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "response.json").write_text(json.dumps({
                "code": "profile.not-authorized", "failedCheck": "scope", "traceId": trace,
            }), encoding="utf-8")
            logs = root / "sample/logs"
            logs.mkdir(parents=True)
            for label, overrides, status in (
                ("matching", {}, "verified"),
                ("other trace", {"trace_id": "other"}, "unverified"),
                ("missing remedy", {"required_scope": ""}, "unverified"),
            ):
                with self.subTest(label=label):
                    (logs / "casework-runtime.log").write_text(json.dumps({"fields": {
                        "trace_id": trace, "failed_check": "scope", "scope_claim": "scope",
                        "required_scope": "casework:staff", **overrides,
                    }}), encoding="utf-8")
                    result = subprocess.check_output(
                        ["bash", "-eu", "-c", probe.group(0) + driver, "casework-scope-count", directory],
                        text=True, timeout=5,
                    )
                    self.assertEqual(result.strip(), f"missing-scope {status}")

    def test_planted_scope_fixture_preserves_staff_authority_and_only_omits_required_scope(self):
        source = (TABLES / "rstack-dev.sh").read_text(encoding="utf-8")
        prepare = re.search(r"^prepare_casework_scope_probe\(\) \{\n.*?^\}\n", source, re.M | re.S)
        self.assertIsNotNone(prepare)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dev.yaml"
            original = {"client": "staff", "subject": "staff", "grants": {"casework": {
                "claims": {"registry_actor_kind": "human"}, "profile": "staff", "scopes": ["casework:staff"],
            }}}
            path.write_text(yaml.safe_dump({"people": {"staff": original, "supervisor": {"client": "supervisor"}},
                                           "products": [{"product": "casework"}]}), encoding="utf-8")
            subprocess.run(
                ["bash", "-eu", "-c", prepare.group(0) + '\nprepare_casework_scope_probe "$1"',
                 "casework-scope-probe", str(path)], check=True, timeout=5,
            )
            people = yaml.safe_load(path.read_text(encoding="utf-8"))["people"]
            staff, control = people["staff"], people["staff-missing-scope"]
            scopes = staff["grants"]["casework"].pop("scopes")
            control_scopes = control["grants"]["casework"].pop("scopes")
            self.assertEqual(staff, control)
            self.assertEqual(set(scopes) - set(control_scopes), {"casework:staff"})
            self.assertTrue(control_scopes and set(control_scopes) < set(scopes))
            self.assertEqual(people["supervisor"], {"client": "supervisor"})

    def test_planted_scope_fixture_uses_the_generated_staff_role(self):
        source = (TABLES / "rstack-dev.sh").read_text(encoding="utf-8")
        prepare = re.search(r"^prepare_casework_scope_probe\(\) \{\n.*?^\}\n", source, re.M | re.S)
        self.assertIsNotNone(prepare)
        staff = {"client": "staff", "roles": ["staff"], "subject": "staff"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dev.yaml"
            path.write_text(yaml.safe_dump({"people": {"staff": staff}}), encoding="utf-8")
            runtime = path.with_name("casework.yaml")
            runtime.write_text("accessProfiles:\n  staff:\n    requiredScopes: [casework:staff]\n", encoding="utf-8")
            subprocess.run(
                ["bash", "-eu", "-c", prepare.group(0) + '\nprepare_casework_scope_probe "$1" "$2"',
                 "casework-scope-probe", str(path), str(runtime)], check=True, timeout=5,
            )
            people = yaml.safe_load(path.read_text(encoding="utf-8"))["people"]
            self.assertEqual(people["staff"], staff)
            control = people["staff-missing-scope"]
            self.assertEqual(control.pop("tokenFixtures"), {"casework": {"scopes": ["casework:diagnostic-control"]}})
            self.assertEqual(control, staff)
            profile = yaml.safe_load(runtime.read_text(encoding="utf-8"))["accessProfiles"]["staff"]
            self.assertEqual(profile["requiredScopes"], ["casework:staff", "casework:diagnostic-control"])

    def test_managed_starter_only_rewrites_the_released_issuer(self):
        source = (TABLES / "rstack-dev.sh").read_text(encoding="utf-8")
        start = source[source.index("# start: one command"):source.index("start_run start")]
        case = re.search(r"^\tcasework\)\n(.*?)^\t\t;;", start, re.M | re.S)
        self.assertIsNotNone(case)
        legacy = "http://127.0.0.1:8093"
        aligned = "https://identity.casework.example.test"
        for issuer in (legacy, aligned):
            with self.subTest(issuer=issuer), tempfile.TemporaryDirectory() as directory:
                project = Path(directory)
                policy = project / "casework.yaml"
                policy.write_text(f"    issuer: {issuer}\n    subject: fixture-subject\n", encoding="utf-8")
                inode = policy.stat().st_ino
                subprocess.run(
                    ["bash", "-eu", "-c", 'project=$1\n' + case.group(1), "casework-starter", directory],
                    check=True, timeout=5,
                )
                self.assertEqual(policy.read_text(), f"    issuer: {aligned}\n    subject: fixture-subject\n")
                if issuer == aligned:
                    self.assertEqual(policy.stat().st_ino, inode)

    def test_binds_either_standalone_starter_issuer(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        functions = []
        for name in ("harness_edit", "bind_casework_producer"):
            match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.M | re.S)
            self.assertIsNotNone(match, name)
            functions.append(match.group(0))
        driver = r"""
journey_harness_failure() { printf '%s\n' "$1" >&2; exit 3; }
edit() { harness_edit "$1" "$2" "$3"; }
bind_casework_producer "$1" http://127.0.0.1:19000/realms/registry fixture-subject
"""
        for issuer in ("http://127.0.0.1:8093", "https://identity.casework.example.test"):
            with self.subTest(issuer=issuer), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "casework.yaml"
                path.write_text(
                    "trustedProducers:\n  requester:\n    profile: requester\n"
                    f"    issuer: {issuer}\n    subject: b75315b2-5854-70f3-8867-511dd771a6da\n"
                    "    sourceNamespaces: [standalone]\n", encoding="utf-8",
                )
                result = subprocess.run(
                    ["bash", "-eu", "-c", "\n".join(functions) + driver, "casework-producer", str(path)],
                    capture_output=True, text=True, timeout=10,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(yaml.safe_load(path.read_text(encoding="utf-8"))["trustedProducers"]["requester"], {
                    "profile": "requester", "issuer": "http://127.0.0.1:19000/realms/registry",
                    "subject": "fixture-subject", "sourceNamespaces": ["standalone"],
                })


class LocalHookWalk(unittest.TestCase):
    def functions(self, *names):
        script = (TABLES / "rstack-dev.sh").read_text(encoding="utf-8")
        functions = []
        for name in names:
            match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.M | re.S)
            self.assertIsNotNone(match, name)
            functions.append(match.group(0))
        return "\n".join(functions)

    def walk(self, product, delivered):
        functions = self.functions(
            "walk_product", "recipe", "write_keep", "hook_received", "breg_hook_matches",
            "managed_hook_url", "check_managed_hook",
            "documents_ready_hook", "documents_ready_matches",
        )
        driver = r"""
source "$1/lib.sh"
scratch=$2 product=$3 delivered=$4
trace=$scratch/trace
LIVE_RUNS=''
RSTACK_ATTACHMENTS=loopback
[[ "$delivered" != sibling-attachments ]] || RSTACK_ATTACHMENTS=compose
printf '{"authentication":{"oidc":{"issuers":{"fixture":{}}}},"audit":{"path":"%s/audit.jsonl", "retentionDays": 90}}\n' \
    "$scratch" >"$scratch/runtime.json"
: >"$scratch/audit.jsonl"
: >"$scratch/audit.schedulingctl.jsonl"
write_starter() { mkdir -p "$1"; : >"$1/dev.yaml"; }
init_command() { INIT_COMMAND=(write_starter "$2"); }
add_contact_hook() { :; }
add_documents_hooks() { :; }
prepare_compose_attachments() { printf '%s\n' 'prepare Compose attachments' >>"$trace"; }
verify_sibling_hook() { printf 'check sibling hook %s\n' "$1" >>"$trace"; }
verify_compose_services_running() { printf '%s\n' 'Compose services outlive rstack' >>"$trace"; }
start_evidence_source() { printf '%s\n' 'start separate source' >>"$trace"; }
stop_evidence_source() { printf '%s\n' 'stop separate source' >>"$trace"; }
measure_reader_action() {
    if [[ "$delivered" == first-hour ]]; then
        journey_step "$1" -- true
    fi
}
start_run() {
    local result=passed
    measure_reader_action "$1"
    [[ "$1" != keep ]] || result=skipped
    RUN=$1-run
    START_FILE=$scratch/$1.json
    jq -n --arg product "$CELL" --arg runtime "$scratch/runtime.json" --arg result "$result" \
        --arg delivered "$delivered" '
        {runtimeConfigs: {($product): $runtime}, scenarios: [{id: "starter", result: $result}],
         bregHookSink: {receivedUrl: "http://127.0.0.1:49191/received"}} +
        if $delivered == "no-sink" then {} else
            {hookSinks: {documents: {receivedUrl: "http://127.0.0.1:49191/received"}}}
        end' >"$START_FILE"
    LIVE_RUNS+="$RUN"$'\n'
}
run_url() { printf '%s\n' 'http://127.0.0.1:49192'; }
issue_token() { measure_reader_action "$1"; }
fake_write_keep() {
    KEEP_PERSON=$PERSON
    KEEP_PATH=/retained
    KEEP_EXPECT=retained-id
    printf 'write %s\n' "$1" >>"$trace"
}
sink_response() {
    local record
    if [[ "$CELL" == documents ]]; then
        jq -nc --arg digest "$(<"$scratch/digest")" --arg mode "$delivered" '
            {id: "evt-1", source: "urn:registrystack:documents:civil-registry-documents",
             type: "document-version-ready", data: {documentId: "retained-id",
              versionId: (if $mode == "other-version" then "other" else "version-id" end),
              versionDigest: $digest, policyId: "institutional-custody", policyVersion: "1"}} as $event |
            [{body: ($event | tojson), headers: ([
                {name: "webhook-id", value: "evt-1"},
                {name: "webhook-timestamp", value: "1"},
                {name: "webhook-signature", value: "v1,fixture"}
            ] + (if $mode == "forwarded-auth" then [{name: "authorization", value: "fixture"}] else [] end))}]'
        return
    fi
    case "$delivered" in
    yes | missing-on-read | measure-keep) record=retained-id ;;
    wrong-record) record=other-id ;;
    *) printf '%s\n' '[]'; return ;;
    esac
    jq -nc --arg record "$record" '[{body: ({type: "contact-created", data: {
        recordId: $record, values: {name: "A retained contact"}}} | tojson)}]'
}
curl() {
    [[ "${!#}" == http://127.0.0.1:49191/received ]]
    printf '%s\n' 'poll sink' >>"$trace"
    sink_response
}
journey_poll() {
    # One deterministic poll attempt runs the real predicate and models a timeout on failure.
    shift 2
    "$@"
}
document_view() {
    jq -nc --arg digest "$(<"$scratch/digest")" --arg version "$1" \
        '{id:"retained-id", version:{id:$version, status:"ready", expectedDigest:$digest}}'
}
documents_http() {
    local request=${@: -2:1} url=${!#}
    case "$request $url" in
    'POST http://127.0.0.1:49192/v1/documents')
        local expected actual
        expected=$(jq -er '.expectedDigest' "$work/document-reserve.json")
        actual=$(perl -MDigest::SHA -e 'print "sha256:", Digest::SHA->new(256)->addfile($ARGV[0], "b")->hexdigest' "$work/retained.pdf")
        [[ "$expected" == "$actual" ]]
        printf '%s' "$expected" >"$scratch/digest"
        document=retained-id version=version-id upload=/v1/uploads/abcd/content
        printf '%s\n' 'reserve document' >>"$trace"
        ;;
    'PUT http://127.0.0.1:49192/v1/uploads/abcd/content')
        printf '%s\n' 'upload document' >>"$trace"
        ;;
    'GET http://127.0.0.1:49192/v1/documents/retained-id')
        printf '%s\n' 'read ready document' >>"$trace"
        if [[ "$1" == keep && "$delivered" == changed-after-restart ]]; then
            document_view other-version >"$JOURNEY_STEP_STDOUT"
        else
            document_view version-id >"$JOURNEY_STEP_STDOUT"
        fi
        ;;
    *) return 1 ;;
    esac
}
journey_http() {
    if [[ "$delivered" == measure-keep ]]; then
        local typed="curl -X ${@: -2:1} ${!#}"
        local -a arguments=("$@")
        local i
        for ((i=1; i < ${#arguments[@]}-2; i++)); do
            case "${arguments[i]}" in
            --typed) typed=${arguments[i+1]}; break ;;
            esac
        done
        journey_step "$1" --typed "$typed" -- true
        printf 'typed: %s\n' "$typed" >>"$trace"
    fi
    JOURNEY_STEP_STDOUT=$scratch/response.json
    if [[ "$CELL" == documents ]]; then
        case "${!#}" in
        http://127.0.0.1:49192/v1/documents* | http://127.0.0.1:49192/v1/uploads/*)
            documents_http "$@"
            return
            ;;
        esac
    fi
    case "$1" in
    call)
        measure_reader_action "$1"
        JOURNEY_STEP_STDOUT=$scratch/response.json
        if [[ "$CELL" == messaging ]]; then
            case "${@: -2:1} ${!#}" in
            'POST http://127.0.0.1:49192/v1/messages/receipt')
                [[ " $* " == *' Idempotency-Key: send-a-reminder-sms '* ]]
                [[ " $* " == *' --concepts idempotency-key '* ]]
                message_id=starter-message
                printf '%s\n' 'read starter message receipt' >>"$trace"
                jq -c . "$work/call-body.json" >>"$trace"
                ;;
            *) return 1 ;;
            esac
            printf '%s\n' '{"id":"starter-message","links":{"self":"/v1/messages/starter-message"}}' >"$JOURNEY_STEP_STDOUT"
        else
            printf '%s\n' '{}' >"$JOURNEY_STEP_STDOUT"
        fi
        ;;
    hook)
        if [[ "${@: -2:1} ${!#}" == 'POST http://127.0.0.1:49192/v1/records/contacts' ]]; then
            [[ -f "$work/keep-body.json" ]]
            saved_id=retained-id
            printf 'write %s\n' "$CELL" >>"$trace"
            return
        fi
        [[ "${!#}" == http://127.0.0.1:49191/received ]]
        printf '%s\n' 'read sink' >>"$trace"
        if [[ "$delivered" == missing-on-read ]]; then
            printf '%s\n' '[]' >"$JOURNEY_STEP_STDOUT"
        else
            sink_response >"$JOURNEY_STEP_STDOUT"
        fi
        ;;
    keep)
        printf '%s\n' 'read retained record' >>"$trace"
        if [[ "$CELL" == messaging ]]; then
            printf '%s\n' '{"id":"retained-id"}' >"$JOURNEY_STEP_STDOUT"
        else
            printf '%s\n' '{"recordId":"retained-id"}' >"$JOURNEY_STEP_STDOUT"
        fi
        ;;
    *) return 1 ;;
    esac
}
rstack_dev() { :; }
state_is_empty() { :; }
edit_for_restart() { :; }
audit_was_appended() { :; }
attach_database() { journey_pass attach; }
attach_compose_database() { printf '%s\n' 'attach private Compose database' >>"$trace"; journey_pass attach; }
run_containers() { printf '%s\n' 'fake-container'; }
journey_check_absent() { :; }

options=()
[[ "$delivered" != first-hour ]] || options+=(--timed)
if [[ "$delivered" != measure-keep ]]; then
    write_keep() { fake_write_keep "$@"; }
fi
journey_init rstack-dev -- --product "$product" --out "$scratch/run" "${options[@]}"
JOURNEY_BIN_DIR=$scratch
printf '%s\n' '#!/usr/bin/env bash' 'exit 0' >"$scratch/evidence"
chmod +x "$scratch/evidence"
if [[ "$delivered" == terminal-step ]]; then
    journey_cell_begin "$product"
    journey_unexercised stop
else
    walk_product "$product"
fi
if [[ "$delivered" == first-hour ]]; then
    jq -r '.toT1.steps' "$scratch/run/$product/cell.json" >>"$trace"
fi
if [[ "$delivered" == measure-keep ]]; then
    jq -c '[.toT2.linesWritten, .toT2.filesTouched, .toT2.steps, .toT2.charactersTyped]' \
        "$scratch/run/$product/cell.json" >>"$trace"
fi
journey_finish
"""
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", functions + driver,
                 "local-hook-walk", str(TABLES), directory, product, delivered],
                env={**os.environ, "JOURNEY_TABLES_DIR": str(TABLES)},
                capture_output=True, text=True, timeout=15,
                check=False,
            )
            cells = (scratch / "run" / "cells.tsv").read_text(encoding="utf-8")
            outcomes = [tuple(row.split("\t")[1:3]) for row in cells.splitlines()[1:]]
            trace_file = scratch / "trace"
            trace = trace_file.read_text(encoding="utf-8").splitlines() if trace_file.exists() else []
            return result, outcomes, trace

    def test_starter_first_read_uses_four_reader_commands(self):
        result, outcomes, trace = self.walk("scheduling", "first-hour")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(trace[-1], "4")
        self.assertIn(("plan", "pass"), outcomes)
        self.assertIn(("issuer", "pass"), outcomes)

    def test_breg_compose_attachments_requires_the_sibling_hook_and_private_database(self):
        result, outcomes, trace = self.walk("breg", "sibling-attachments")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(("hook", "pass"), outcomes)
        self.assertIn(("attach", "pass"), outcomes)
        self.assertEqual(trace, ["prepare Compose attachments", "write breg", "check sibling hook retained-id",
                                 "read retained record", "attach private Compose database",
                                 "Compose services outlive rstack"])

    def test_messaging_reads_the_starter_receipt_in_four_reader_commands(self):
        result, _, trace = self.walk("messaging", "first-hour")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(trace[0], "read starter message receipt")
        example = REPO / "products/messaging/examples/starter/dev-journeys.yaml"
        starter = yaml.safe_load(example.read_text(encoding="utf-8"))
        journey = next(journey for journey in starter["journeys"] if journey["id"] == "send-a-reminder-sms")
        self.assertEqual(json.loads(trace[1]), journey["steps"][0]["body"])
        self.assertEqual(trace[2], "write messaging")
        self.assertEqual(trace[-1], "4")

    def test_evidence_first_read_uses_the_checked_start(self):
        result, outcomes, trace = self.walk("evidence", "first-hour")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(trace, ["4"])
        self.assertIn(("issuer", "pass"), outcomes)

    def test_failed_ask_preserves_the_error_and_stops_the_ready_run(self):
        functions = self.functions("start_run", "diagnostic_code", "stop_live_runs")
        driver = r"""
LIVE_RUNS='' CELL=evidence JOURNEY_STEP_STDOUT=$1
journey_step() { return 1; }
stop_run() { printf 'stop %s\n' "$1"; }
status=0
start_run start "$2/project" || status=$?
printf 'diagnostic %s\n' "$(diagnostic_code "$START_FILE")"
stop_live_runs
exit "$status"
"""
        run = "a" * 32
        report = {
            "status": "ready", "run_id": run,
            "askOnStart": {"ok": False, "diagnostics": [{"code": "evidencectl.domain-refusal"}]},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "start.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", functions + driver, "failed-ask", str(path), directory],
                capture_output=True, text=True, timeout=10,
                check=False,
            )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout.splitlines(), ["diagnostic evidencectl.domain-refusal", f"stop {run}"])

    def test_scheduling_reports_unexercised_and_keeps_walking(self):
        result, outcomes, trace = self.walk("scheduling", "no")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("needs a verified task grant and its assertion issuer binding", result.stdout)
        self.assertEqual([row for row in outcomes if row[0] == "hook"], [("hook", "unexercised")])
        self.assertIn("scheduling hook: unexercised", result.stderr)
        self.assertEqual(outcomes[-3:], [("keep", "pass"), ("attach", "pass"), ("stop", "pass")])
        self.assertEqual(trace, ["write scheduling", "read retained record"])

    def test_breg_passes_hook_after_payload_arrives(self):
        result, outcomes, trace = self.walk("breg", "yes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([row for row in outcomes if row[0] == "hook"], [("hook", "pass")])
        self.assertEqual(outcomes[-3:], [("keep", "pass"), ("attach", "pass"), ("stop", "pass")])
        self.assertEqual(trace, ["write breg", "poll sink", "read sink", "read retained record"])

    def test_breg_retention_charges_the_authored_body_and_write_but_not_the_sink(self):
        result, _, trace = self.walk("breg", "measure-keep")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("read sink", trace)
        self.assert_retention_counters(trace, lines=1, files=1, body_bytes=95)
        self.assertEqual([line.removeprefix("typed: ") for line in trace if line.startswith("typed: ")][1:3], [
            (
                "curl -H @HEADER_FILE -H 'Idempotency-Key:journey-keep' --json @keep-body.json "
                "http://127.0.0.1:49192/v1/records/contacts"
            ),
            "",
        ])

    def assert_retention_counters(self, trace, *, lines, files, body_bytes):
        commands = [line.removeprefix("typed: ") for line in trace if line.startswith("typed: ") and line != "typed: "]
        commands.extend(("write_starter ./project", "rstack dev stop start-run"))
        self.assertEqual(json.loads(trace[-1]), [lines, files, len(commands), sum(map(len, commands)) + body_bytes])

    def test_breg_does_not_pass_hook_without_payload(self):
        for delivered in ("no", "wrong-record", "missing-on-read"):
            with self.subTest(delivered=delivered):
                result, outcomes, trace = self.walk("breg", delivered)
                self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                self.assertFalse(any(step in {"hook", "keep", "stop"} for step, _ in outcomes))
                expected = ["write breg", "poll sink"]
                if delivered == "missing-on-read":
                    expected.append("read sink")
                self.assertEqual(trace, expected)

    def test_final_step_cannot_be_unexercised(self):
        result, outcomes, _ = self.walk("scheduling", "terminal-step")
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn("the final step of scheduling cannot be marked unexercised", result.stderr)
        self.assertEqual(outcomes, [])

    def test_documents_keeps_the_same_ready_version_after_one_upload(self):
        result, outcomes, trace = self.walk("documents", "yes")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outcomes[-4:], [("hook", "pass"), ("keep", "pass"), ("attach", "pass"), ("stop", "pass")])
        self.assertEqual(trace, ["reserve document", "upload document", "poll sink", "read sink",
                                 "read ready document", "read ready document"])

    def test_documents_retention_charges_the_reservation_and_upload_syntax(self):
        result, _, trace = self.walk("documents", "measure-keep")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("read sink", trace)
        self.assertEqual([line.removeprefix("typed: ") for line in trace if line.startswith("typed: ")][1:4], [
            (
                "curl -H @HEADER_FILE -H 'Idempotency-Key:journey-document-reservation' --json @document-reserve.json "
                "http://127.0.0.1:49192/v1/documents"
            ),
            (
                "curl -X PUT -H @HEADER_FILE -H 'Content-Type: application/pdf' --data-binary @retained.pdf "
                "http://127.0.0.1:49192/v1/uploads/abcd/content"
            ),
            "",
        ])
        self.assert_retention_counters(trace, lines=0, files=0, body_bytes=0)

    def test_documents_refuses_unmatched_capture_or_readback(self):
        for delivered, diagnostic in (
            ("no-sink", "did not report its hook sink"),
            ("other-version", "did not receive the expected event"),
            ("forwarded-auth", "did not receive the expected event"),
            ("changed-after-restart", "no longer identifies the ready version"),
        ):
            with self.subTest(delivered=delivered):
                result, outcomes, trace = self.walk("documents", delivered)
                self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                self.assertIn(diagnostic, result.stderr)
                self.assertNotIn(("keep", "pass"), outcomes)
                if delivered == "no-sink":
                    self.assertEqual(trace, [])


class OwnProviderFirstRead(unittest.TestCase):
    def test_t1_stops_at_the_read_and_total_retains_control_time_and_credit(self):
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        match = re.search(r"^step_call\(\) \{\n.*?^\}\n", script, re.M | re.S)
        self.assertIsNotNone(match)
        driver = r"""
source "$1/lib.sh"
CELL=breg ISSUER_KIND=thunderid CALL_METHOD=GET
REACHED_AUTH_PRODUCTS=()
call_request() {
    journey__count_command 'curl reader-route'
    journey__add_step_time call 0 2
}
check_thunderid_negative_auth() {
    journey__add_step_time call 0 3
    journey_diagnostic wrong-audience verified
}
check_wrong_kind() { :; }
journey_init own-provider-thunderid --default-expected "$1/expected-failures-thunderid.yaml" -- --product breg --out "$2/run"
journey_cell_begin breg
step_call
journey_pass stop
journey_cell_end
journey_finish
"""
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", match.group(0) + driver,
                 "own-provider-t1", str(TABLES), directory],
                env={**os.environ, "JOURNEY_TABLES_DIR": str(TABLES)},
                capture_output=True, text=True, timeout=15,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            cell = json.loads((Path(directory) / "run/breg/cell.json").read_text())
            self.assertEqual(cell["toT1"]["machineSeconds"], 2)
            self.assertEqual(cell["total"]["machineSeconds"], 5)
            self.assertEqual(cell["toT1"]["steps"], cell["total"]["steps"])
            self.assertEqual(cell["toT1"]["charactersTyped"], cell["total"]["charactersTyped"])
            self.assertIsNone(cell["toT1"]["errorsThatSayWhatToChange"])
            self.assertEqual(cell["passRule"]["errors-that-say-what-to-change"], 1)


class DevelopmentAttachments(unittest.TestCase):
    def test_compose_keeps_postgres_unpublished_and_receiver_loopback_only(self):
        fixture = yaml.safe_load((TABLES / "projects/rstack-attachments.compose.yaml").read_text())
        database = fixture["services"]["db"]
        receiver = fixture["services"]["receiver"]
        self.assertNotIn("ports", database)
        self.assertNotIn("network_mode", database)
        self.assertNotIn("network_mode", receiver)
        self.assertEqual(receiver["ports"], ["127.0.0.1::8109"])
        self.assertEqual(database["secrets"], ["db-password"])
        self.assertEqual(receiver["secrets"], ["hook-key"])
        for service in (database, receiver):
            self.assertRegex(service["image"], r"@sha256:[0-9a-f]{64}$")
            self.assertEqual(service["pull_policy"], "never")

    def test_private_postgres_check_requires_the_exact_endpoint_for_both_roles(self):
        script = TABLES / "projects/check-private-postgres.py"
        address = "172.20.0.4"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "runtime.yaml"
            for role in ("runtime", "migration"):
                (root / role).write_text(f"postgresql://test:test@{address}:5432/fixture?sslmode=disable")
            config.write_text(yaml.safe_dump({
                "secretProviders": {"file": {"root": str(root)}},
                "database": {"transport": "private-network-plaintext", "runtimeUrlRef": "secret:file/runtime",
                             "migrationUrlRef": "secret:file/migration"},
            }))
            command = [sys.executable, str(script), str(config), address]
            accepted = subprocess.run(command, check=True, capture_output=True, text=True)
            self.assertEqual(json.loads(accepted.stdout)["rolesPinned"], ["runtime", "migration"])
            (root / "migration").write_text("postgresql://test:test@172.20.0.5:5432/fixture?sslmode=disable")
            refused = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertNotEqual(refused.returncode, 0)
            self.assertNotIn("postgresql://", refused.stderr)


class ManagedSchedulingStartup(unittest.TestCase):
    def run_interrupted_start(self, mode, stop_failure=False):
        source = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        managed = source[source.index("COMPOSED_MANAGED_RUN=''\n"):
                         source.index("composed_scheduling_url() {")]
        driver = r"""
source "$1/lib.sh"
journey_init own-provider -- --product scheduling --out "$FIXTURE/run"
journey_cell_begin scheduling
SECRETS=$JOURNEY_OUT/secrets
ADMIN_URL_FILE=$FIXTURE/admin-url
COMPOSED_RSTACK_BIN=$FIXTURE/launcher
SERVER_BIN=$COMPOSED_RSTACK_BIN TOOL_BIN=$COMPOSED_RSTACK_BIN
if [[ "$2" == timeout ]]; then
    eval "$(declare -f journey__watchdog | sed '1s/journey__watchdog/fixture_watchdog/')"
    journey__watchdog() {
        [[ "$2" != 120 ]] || set -- "$1" 2 "$3" "$4"
        fixture_watchdog "$@"
    }
fi
""" + managed + r"""
start_composed_managed_scheduling "$FIXTURE" "$FIXTURE/start.json"
journey_finish
"""
        launcher = r"""#!/usr/bin/env python3
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

fixture = Path(os.environ["FIXTURE"])
run = Path(os.environ["RSTACK_DEV_STATE_DIR"]) / ("a" * 32)
if sys.argv[6] == "stop":
    if os.environ.get("RSTACK_SCHEDULINGCTL_BIN") != sys.argv[0]:
        sys.exit(6)
    if sys.argv[7] != run.name or not (run / "recovery").exists():
        sys.exit(7)
    if not (fixture / "term").exists() or not (fixture / "child-stopped").exists():
        sys.exit(8)
    (fixture / "stop").touch()
    if os.environ["STOP_FAILURE"] == "1":
        sys.exit(9)
    shutil.rmtree(run)
    sys.exit(0)

child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(8)"])

def terminate(_signal, _frame):
    (fixture / "term").touch()
    sys.exit(143)

signal.signal(signal.SIGTERM, terminate)
try:
    run.mkdir(parents=True)
    (run / "recovery").write_text("owned recovery fixture", encoding="utf-8")
    (fixture / "pids.tmp").write_text(f"{os.getpid()} {child.pid}", encoding="utf-8")
    (fixture / "pids.tmp").rename(fixture / "pids")
    time.sleep(7)
finally:
    child.terminate()
    child.wait(timeout=2)
    (fixture / "child-stopped").touch()
"""
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            (fixture / "admin-url").write_text("postgresql://fixture@127.0.0.1/test")
            executable = fixture / "launcher"
            executable.write_text(launcher, encoding="utf-8")
            executable.chmod(0o700)
            pids = fixture / "pids"
            with subprocess.Popen(
                ["bash", "-euo", "pipefail", "-c", driver,
                 "managed-scheduling-start", str(TABLES), mode],
                env={**os.environ, "JOURNEY_TABLES_DIR": str(TABLES),
                     "FIXTURE": directory, "STOP_FAILURE": str(int(stop_failure))},
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                start_new_session=True,
            ) as process:
                try:
                    deadline = time.monotonic() + 8
                    while not pids.exists() and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.02)
                    if not pids.exists():
                        _, errors = process.communicate(timeout=10)
                        self.fail(f"managed launcher never reached startup: {errors}")
                    if mode == "cancel":
                        process.terminate()
                    _, errors = process.communicate(timeout=10)
                    term_seen = (fixture / "term").exists()
                    stop_seen = (fixture / "stop").exists()
                    managed_root = fixture / "run/secrets/scheduling-managed"
                    retained = (managed_root / "state" / ("a" * 32) / "recovery").is_file()
                    live = []
                    for pid in pids.read_text(encoding="utf-8").split():
                        status = subprocess.run(
                            ["ps", "-o", "stat=", "-p", pid], capture_output=True, text=True,
                            check=False,
                        ).stdout.strip()
                        if status and not status.startswith("Z"):
                            live.append(pid)
                    report = json.loads((fixture / "run/run.json").read_text(encoding="utf-8"))
                    self.assertEqual(process.returncode, 143 if mode == "cancel" else 3, errors)
                    if mode == "timeout":
                        self.assertIn("did not finish within 120 seconds", report["harnessFailure"])
                    self.assertFalse((fixture / "start.json").exists(), "unexpected start report")
                    self.assertEqual(
                        (term_seen, stop_seen, live, retained),
                        (True, True, [], stop_failure), errors,
                    )
                    self.assertEqual(managed_root.exists(), stop_failure)
                    failures = report["cleanup"]["failures"]
                    self.assertEqual(
                        "cleanup hook cleanup_composed_managed_scheduling failed" in failures,
                        stop_failure, failures,
                    )
                    if not stop_failure:
                        self.assertEqual(failures, [], errors)
                    else:
                        self.assertIn(f"managed Scheduling recovery state retained at {managed_root}", failures)
                finally:
                    # The group contains only the fixture. Reap any escaped
                    # fake launcher and child when running against a broken runner.
                    subprocess.run(
                        ["kill", "-TERM", "--", f"-{process.pid}"], capture_output=True,
                        check=False,
                    )

    def test_startup_timeout_reaches_launcher_and_waits_for_child(self):
        self.run_interrupted_start("timeout")

    def test_cancellation_before_run_id_stops_owned_state_after_launcher(self):
        self.run_interrupted_start("cancel")

    def test_failed_shutdown_keeps_owned_recovery_state(self):
        self.run_interrupted_start("cancel", stop_failure=True)


class HookReceiverAndAdapterSource(unittest.TestCase):
    def test_hook_receiver_signature_verification(self):
        spec = importlib.util.spec_from_file_location(
            "hook_receiver", TABLES / "projects" / "hook-receiver.py",
        )
        receiver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(receiver)
        key = b"disposable test webhook key 32b!"
        body = b'{"id":"evt-1","type":"contact-created"}'
        ts = str(int(time.time()))
        sig = base64.b64encode(hmac.digest(key, f"evt-1.{ts}.".encode() + body, "sha256")).decode()
        headers = {"webhook-id": "evt-1", "webhook-timestamp": ts, "webhook-signature": f"v1,{sig}"}
        self.assertTrue(receiver.valid_signature(headers, body, key))
        self.assertFalse(receiver.valid_signature(headers, body + b"x", key))
        self.assertFalse(receiver.valid_signature({**headers, "webhook-id": "other"}, body, key))
        self.assertFalse(receiver.valid_signature({**headers, "webhook-timestamp": "1"}, body, key))

        status, record = receiver.verify_signed_delivery("/events", "/events", headers, body, key, "contact-created")
        self.assertEqual(status, 204)
        self.assertEqual(record["event"], "signed-hook-accepted")
        self.assertEqual(record["signatureVerified"], True)
        self.assertEqual(record["receiverAuthority"], "standard-webhooks-hmac-sha256")
        self.assertEqual(record["inboundCredentialHeaders"], False)
        self.assertIn("webhook-signature", record["headerNames"])
        self.assertNotIn("authorization", record["headerNames"])
        for header_name in ("Authorization", "Registry-Source-Authorization", "Proxy-Authorization", "Cookie"):
            with self.subTest(header=header_name):
                bad_status, bad_record = receiver.verify_signed_delivery(
                    "/events", "/events", {**headers, header_name: "Bearer test-only"}, body, key, "contact-created"
                )
                self.assertEqual(bad_status, 403)
                self.assertIsNone(bad_record)
        wrong_key_status, _ = receiver.verify_signed_delivery(
            "/events", "/events", headers, body, b"other key material for mismatch!", "contact-created"
        )
        self.assertEqual(wrong_key_status, 403)

    def test_assert_signed_hook_acceptance_validates_value_free_record(self):
        script = (TABLES / "lib.sh").read_text(encoding="utf-8")
        match = re.search(r"^assert_signed_hook_acceptance\(\) \{\n.*?^\}\n", script, re.S | re.M)
        self.assertIsNotNone(match, "lib must define assert_signed_hook_acceptance")
        good = {
            "event": "signed-hook-accepted",
            "path": "/scheduling-events",
            "eventType": "appointment-observer",
            "eventId": "evt-1",
            "signatureVerified": True,
            "receiverAuthority": "standard-webhooks-hmac-sha256",
            "inboundCredentialHeaders": False,
            "headerNames": ["content-length", "content-type", "host", "webhook-id", "webhook-signature", "webhook-timestamp"],
        }
        cases = (
            ("valid", json.dumps(good) + "\n", 0),
            ("empty", "", 1),
            ("inbound-auth", json.dumps({**good, "headerNames": [*good["headerNames"], "authorization"]}) + "\n", 1),
            ("inbound-flag", json.dumps({**good, "inboundCredentialHeaders": True}) + "\n", 1),
            ("unverified", json.dumps({**good, "signatureVerified": False}) + "\n", 1),
            ("wrong-type", json.dumps({**good, "eventType": "other"}) + "\n", 1),
        )
        for label, content, expected_rc in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                log_path = Path(directory) / "receiver.stdout"
                log_path.write_text(content, encoding="utf-8")
                result = subprocess.run(
                    ["bash", "-eu", "-c",
                     match.group(0) + 'assert_signed_hook_acceptance "$1" /scheduling-events appointment-observer',
                     "bash", str(log_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if expected_rc == 0:
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0, f"{label} should have failed")

    def test_adapter_source_basic_auth_check(self):
        spec = importlib.util.spec_from_file_location(
            "adapter_source", TABLES / "projects" / "adapter-source.py",
        )
        source = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(source)
        with tempfile.TemporaryDirectory() as directory:
            u = Path(directory) / "u"
            p = Path(directory) / "p"
            u.write_text("user1", encoding="utf-8")
            p.write_text("pass1", encoding="utf-8")
            expected = source.expected_authorization(u, p)
            self.assertTrue(source.authorized(expected, expected))
            self.assertFalse(source.authorized("Basic wrong", expected))
            self.assertFalse(source.authorized("", expected))

    def test_composed_fixtures_writes_valid_registration_and_runtimes(self):
        script = TABLES / "projects" / "composed_fixtures.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reg_path = root / "reg.json"
            subprocess.run(
                ["python3", str(script), "issuer-registration", str(reg_path), "--casework-port", "18100"],
                check=True,
            )
            reg = json.loads(reg_path.read_text(encoding="utf-8"))
            self.assertLessEqual(len(reg["issuer"]["resources"]) + 1, 8)
            self.assertEqual(
                reg["issuer"]["exchangeIssuers"][0]["jwksEndpoint"],
                "http://host.docker.internal:18100/.well-known/jwks.json",
            )
            cw_rt_path = root / "cw-rt.yaml"
            subprocess.run(
                ["python3", str(script), "casework-runtime", str(cw_rt_path),
                 "--port", "18100", "--secrets", "/tmp/s", "--package", "/tmp/p",
                 "--audit", "/tmp/a.ndjson", "--issuer", "http://127.0.0.1:18080", "--breg-port", "18081"],
                check=True,
            )
            cw_rt = json.loads(cw_rt_path.read_text(encoding="utf-8"))
            self.assertEqual(cw_rt["listener"]["bind"], "0.0.0.0:18100")
            self.assertEqual(cw_rt["listener"]["networkExposure"], "container-private")

    def test_managed_scheduling_fixture_names_one_grant_and_live_status_client(self):
        script = TABLES / "projects" / "composed_fixtures.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "status-input"
            key.write_bytes(b"fixture status key\n")
            key.chmod(0o600)
            issuer = "http://127.0.0.1:18080"
            jwks = issuer + "/oauth2/jwks"
            project = root / "managed"
            project.mkdir()
            example = project / "runtime.example.yaml"
            example.write_text("kind: SchedulingRuntimeConfig\ndestinations: {}\n", encoding="utf-8")
            command = ["python3", str(script), "scheduling-managed-plan", str(project),
                       "--issuer", issuer, "--jwks", jwks, "--casework-port", "18100",
                       "--agent-subject", "fixture-agent", "--status-key", str(key)]
            rejected = command.copy()
            rejected[rejected.index(jwks)] = "http://127.0.0.1:18009/oauth2/jwks"
            result = subprocess.run(rejected, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("same-origin JWKS", result.stderr)
            key.chmod(0o640)
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("owner-only fixture status key", result.stderr)
            self.assertFalse((project / "fixture").exists())
            self.assertFalse((project / "dev.yaml").exists())
            key.chmod(0o600)
            subprocess.run(command, check=True, capture_output=True)
            plan = json.loads((project / "dev.yaml").read_text(encoding="utf-8"))
            self.assertEqual(plan["externalJwksUri"], jwks)
            self.assertEqual(plan["products"], {"scheduling": {"path": "."}})
            self.assertEqual(plan["audiences"], {"scheduling": "urn:example:journey:scheduling"})
            # The task agent holds only the reader role, which the service
            # inventory declares as Scheduling's read profile.
            self.assertEqual(plan["people"], {"task-agent": {
                "subject": "fixture-agent", "client": "task-agent", "roles": ["reader"],
            }})
            service = json.loads((project / "service.yaml").read_text(encoding="utf-8"))
            self.assertEqual(service["kind"], "RStackService")
            self.assertEqual(service["roles"], {"reader": {
                "actorKind": "service", "accessProfiles": {"scheduling": ["reads"]},
            }})
            self.assertEqual(plan["externalScheduling"], {"taskGrant": {
                "sourceIssuer": "https://casework.journey.example", "assertionClient": "task-agent",
                "statusUrl": "http://127.0.0.1:18100", "tokenEndpoint": issuer + "/oauth2/token",
                "statusClient": "scheduling-status", "statusKeyRef": "secret:file/scheduling-status.jwk",
                "statusResource": "urn:example:journey:casework",
            }})
            self.assertEqual(json.loads((project / plan["journeyFile"]).read_text())["journeys"], [])
            copied = project / "fixture/scheduling-status.jwk"
            self.assertEqual(copied.read_bytes(), key.read_bytes())
            self.assertEqual(copied.stat().st_mode & 0o777, 0o600)
            self.assertEqual(copied.parent.stat().st_mode & 0o777, 0o700)
            destinations = yaml.safe_load(example.read_text())["destinations"]
            self.assertEqual(set(destinations["hooks"]), {"appointment-events"})


class TokenAudienceAndWrongAgentChecks(unittest.TestCase):
    @staticmethod
    def _extract_functions(*names: str) -> str:
        script = (TABLES / "own-provider.sh").read_text(encoding="utf-8")
        parts = []
        for name in names:
            match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", script, re.S | re.M)
            assert match, f"own-provider must define {name}"
            parts.append(match.group(0))
        return "\n".join(parts)

    @staticmethod
    def _encode_payload_for_parser_test(claims: dict) -> str:
        header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"at+jwt"}').rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        return f"{header}.{payload}.sig"

    def test_token_has_scalar_audience_requires_json_string(self):
        fn = self._extract_functions("token_has_scalar_audience")
        cases = (
            ("string-match", {"aud": "urn:example:api"}, True),
            ("single-element-array-rejected", {"aud": ["urn:example:api"]}, False),
            ("multi-element-array-rejected", {"aud": ["urn:example:api", "account"]}, False),
            ("wrong-string", {"aud": "urn:example:other"}, False),
            ("number-rejected", {"aud": 123}, False),
            ("boolean-rejected", {"aud": True}, False),
            ("null-rejected", {"aud": None}, False),
            ("object-rejected", {"aud": {"id": "urn:example:api"}}, False),
            ("missing-aud", {}, False),
        )
        for label, claims, should_pass in cases:
            with self.subTest(case=label):
                sample = self._encode_payload_for_parser_test(claims)
                result = subprocess.run(
                    ["bash", "-eu", "-c",
                     fn + '\nTOKEN=$1\ntoken_has_scalar_audience TOKEN "urn:example:api"',
                     "bash", sample],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, should_pass, f"{label}: {result.stderr}")

    def test_token_has_audience_and_scope_handles_keycloak_array_and_string_shapes(self):
        fn = self._extract_functions("token_has_audience_and_scope")
        cases = (
            ("string-aud", {"aud": "urn:example:api", "scope": "read write"}, True),
            ("keycloak-array-aud", {"aud": ["urn:example:api", "account"], "scope": "read write"}, True),
            ("wrong-aud-array", {"aud": ["account"], "scope": "read write"}, False),
            ("non-string-aud-element", {"aud": [123, {"aud": "urn:example:api"}], "scope": "read write"}, False),
            ("missing-scope", {"aud": ["urn:example:api", "account"], "scope": "other"}, False),
            ("non-string-scope", {"aud": "urn:example:api", "scope": ["read"]}, False),
        )
        for label, claims, should_pass in cases:
            with self.subTest(case=label):
                sample = self._encode_payload_for_parser_test(claims)
                result = subprocess.run(
                    ["bash", "-eu", "-c",
                     fn + '\nTOKEN=$1\ntoken_has_audience_and_scope TOKEN "urn:example:api" "read"',
                     "bash", sample],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, should_pass, f"{label}: {result.stderr}")

    def test_breg_keycloak_checks_exact_scope_and_distinguishes_the_unmapped_control(self):
        fn = self._extract_functions("breg_keycloak_token_matches")
        claims = {"iss": "https://keycloak.example.test", "aud": "urn:example:api",
                  "azp": "directory-client", "sub": "keycloak-service-account",
                  "scope": "registry:directory:write"}
        mapped = dict(claims, registry_principal="synthetic-directory-editor",
                      registry_purpose="directory-administration", jurisdiction="zone-a")
        for label, payload, control, accepted in (
            ("exact", mapped, False, True),
            ("extra scope", {**mapped, "scope": "registry:directory:write profile"}, False, False),
            ("wrong zone", {**mapped, "jurisdiction": "zone-b"}, False, False),
            ("wrong client", {**mapped, "azp": "foreign-directory-client"}, False, False),
            ("unmapped control", claims, True, True),
            ("mapped control", mapped, True, False),
        ):
            with self.subTest(case=label):
                result = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", fn + '\n' +
                     'TOKEN=$1 KC_ISSUER=https://keycloak.example.test SCOPE=registry:directory:write AUDIENCE=urn:example:api\n'
                     'breg_keycloak_token_matches TOKEN directory-client keycloak-service-account "$2" "$3"',
                     "bash", self._encode_payload_for_parser_test(payload),
                     "" if control else "synthetic-directory-editor", "" if control else "zone-a"],
                    capture_output=True, text=True, timeout=5,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_assert_wrong_agent_grant_refused_distinguishes_setup_and_credential_errors(self):
        fn = self._extract_functions("assert_wrong_agent_grant_refused")
        exact = "Casework refused the grant; check its approval, client, expiry and revocation"
        cases = (
            ("exact-casework-refusal", 1, "", f'Error: GrantAcquisition {{ reason: "{exact}" }}\n', False, True),
            ("unexpected-success", 0, "/tmp/header\n", "", False, False),
            ("broken-bootstrap-credential", 1, "", 'Error: GrantAcquisition { reason: "the configured issuer refused the bootstrap credential" }\n', False, False),
            ("missing-fixture-client-setup", 1, "", 'Error: "use a client registered in the fixture connection"\n', False, False),
            ("casework-unreachable", 1, "", 'Error: GrantAcquisition { reason: "the configured Casework authority is unavailable" }\n', False, False),
            ("non-empty-stdout", 1, "/tmp/unexpected\n", f'Error: GrantAcquisition {{ reason: "{exact}" }}\n', False, False),
            ("header-file-created", 1, "", f'Error: GrantAcquisition {{ reason: "{exact}" }}\n', True, False),
        )
        for label, rc, out_text, err_text, touch_header, should_pass in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                tid_root = root / "tid"
                (tid_root / "grants").mkdir(parents=True)
                fake_bin = root / "fake-journey-issuer"
                body = ["#!/usr/bin/env bash", "set -euo pipefail"]
                if touch_header:
                    body.append(f'printf "x" >"{tid_root}/grants/other-agent-grant-1.header"')
                if out_text:
                    body.append(f"printf '%s' {json.dumps(out_text)}")
                if err_text:
                    body.append(f"printf '%s' {json.dumps(err_text)} >&2")
                body.append(f"exit {rc}")
                fake_bin.write_text("\n".join(body) + "\n", encoding="utf-8")
                fake_bin.chmod(0o755)
                result = subprocess.run(
                    ["bash", "-eu", "-c",
                     fn + '\nWORK=$1\nassert_wrong_agent_grant_refused "$2" "$3" "$4" other-agent grant-1',
                     "bash", str(root), str(fake_bin), str(tid_root), str(root / "conn.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, should_pass, f"{label}: stdout={result.stdout!r} stderr={result.stderr!r}")

    def test_assert_casework_task_grant_binding_refusal_checks_exact_failed_check(self):
        fn = self._extract_functions("casework_refusal_counts", "assert_casework_task_grant_binding_refusal")
        baseline = '{"level":"INFO","fields":{"message":"request refused","decision":"refused","failed_check":"visibility","suppressed":0}}\n'
        cases = (
            ("exact-binding-refusal", baseline + '{"level":"INFO","fields":{"message":"request refused","decision":"refused","failed_check":"task-grant-binding","suppressed":0}}\n', True),
            ("no-new-refusal", baseline, False),
            ("wrong-client-authn-refusal", baseline + '{"level":"INFO","fields":{"message":"request refused","decision":"refused","failed_check":"token-client","suppressed":0}}\n', False),
            ("wrong-scope-refusal", baseline + '{"level":"INFO","fields":{"message":"request refused","decision":"refused","failed_check":"scope","suppressed":0}}\n', False),
            ("extra-unrelated-refusal", baseline + '{"level":"INFO","fields":{"message":"request refused","decision":"refused","failed_check":"task-grant-binding","suppressed":0}}\n{"level":"INFO","fields":{"message":"request refused","decision":"refused","failed_check":"visibility","suppressed":0}}\n', False),
        )
        for label, log_text, should_pass in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                log_path = Path(directory) / "casework.stdout"
                log_path.write_text(log_text, encoding="utf-8")
                result = subprocess.run(
                    ["bash", "-eu", "-c",
                     fn + '\nassert_casework_task_grant_binding_refusal "$1" 1 0',
                     "bash", str(log_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, should_pass, f"{label}: {result.stderr}")


class FirstHourReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = load("first-hour-pass-rule.yaml")["counters"]

    def project(self, receipt, path, tables=TABLES):
        return subprocess.run(
            ["bash", "-eu", "-c",
             'source "$1/lib.sh"; journey__first_hour_rule "$1/first-hour-pass-rule.yaml"; '
             + 'journey__first_hour_receipt "$2" /dev/stdin',
             "bash", str(HERE), path],
            input=receipt, capture_output=True, text=True,
            env={**os.environ, "JOURNEY_TABLES_DIR": str(tables)},
            check=False,
        )

    def cell(self, column="rstackDev", **fields):
        # Shape of receipts written before per-control provenance was recorded.
        return {
            "product": "breg", "outcome": "pass", "blockers": [],
            "total": {"assistsUsed": 0, "certificatesMade": 0, "refusalsMet": 0},
            "passRule": {row["name"]: row[column] for row in self.rows},
            **fields,
        }

    def report(self, receipt, path="rstack-dev"):
        result = self.project(json.dumps(receipt), path)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_effort_counters_and_units(self):
        for row in self.rows[:8]:
            name, limit = row["name"], row["rstackDev"]
            for value, status, verdict in ((limit, "within-threshold", "MET"),
                                           (None, "missing", "UNAVAILABLE"),
                                           ("1", "invalid", "UNAVAILABLE"),
                                           (True, "invalid", "UNAVAILABLE"),
                                           (-1, "invalid", "UNAVAILABLE"),
                                           (limit + 1, "outside-threshold", "NOT MET")):
                with self.subTest(name=name, value=value):
                    receipt = self.cell()
                    receipt["passRule"][name] = value
                    report = self.report(receipt)
                    self.assertEqual(report["verdicts"]["effort"], verdict)
                    self.assertEqual(report["counters"][name], {
                        "actual": value if status in {"within-threshold", "outside-threshold"} else None,
                        "threshold": limit, "direction": "at-most", "unit": row["unit"], "status": status,
                    })

    def test_provider_time_budgets_and_t2_recipe_gap(self):
        name = "reader-time-to-t1-modelled"
        for path in ("own-provider", "own-provider-thunderid"):
            with self.subTest(path=path):
                receipt = self.cell("ownProvider")
                receipt["passRule"][name] = 30
                receipt["passRule"]["reader-time-to-t2-modelled"] = None
                report = self.report(receipt, path)
                self.assertEqual(report["counters"][name]["status"], "within-threshold")
                self.assertEqual(report["counters"]["reader-time-to-t2-modelled"], {
                    "actual": None, "threshold": 60, "direction": "at-most",
                    "status": "recipe-gap", "unit": "minutes",
                })
                self.assertEqual(report["t2Recipe"], "recipe-gap")
                self.assertEqual(report["verdicts"]["effort"], "UNAVAILABLE")
                receipt["passRule"][name] = 30.01
                report = self.report(receipt, path)
                self.assertEqual(report["verdicts"]["effort"], "NOT MET")
                self.assertEqual(report["t2Recipe"], "recipe-gap")

    def test_t2_recipe_gap_missing_snapshot_and_inapplicability_are_distinct(self):
        for product, scope, status, verdict in (
            ("breg", "recipe", "missing", "UNAVAILABLE"),
            ("casework", "recipe-gap", "recipe-gap", "UNAVAILABLE"),
            ("render", "inapplicable-stateless", "inapplicable", "MET"),
            ("discovery", "inapplicable-public-index", "inapplicable", "INAPPLICABLE"),
            ("adapter-job", "inapplicable-supporting", "inapplicable", "INAPPLICABLE"),
        ):
            with self.subTest(product=product):
                receipt = self.cell(product=product)
                receipt["passRule"]["reader-time-to-t2-modelled"] = None
                report = self.report(receipt)
                self.assertEqual(report["verdicts"]["effort"], verdict)
                self.assertEqual(report["t2Recipe"], scope)
                self.assertEqual(report["counters"]["reader-time-to-t2-modelled"]["status"], status)

    def test_all_six_hard_conditions_can_block_effort(self):
        for condition, data in (
            ("certificate", {"total": {"assistsUsed": 0, "certificatesMade": 1, "refusalsMet": 0}}),
            ("token-hook-or-mapper", {"outcome": "assisted", "blockers": [{"assist": "mapper"}],
                                     "total": {"assistsUsed": 1, "certificatesMade": 0, "refusalsMet": 0}}),
            ("provisioning-sql", {"outcome": "fail", "code": "journey.needs.hand-written-sql"}),
            ("image-build", {"outcome": "fail", "code": "journey.needs.image-build"}),
            ("signature-verifier", {"outcome": "fail", "code": "journey.needs.signature-verifier"}),
            ("no-refusal", {"outcome": "fail", "code": "http.403.scope",
                            "total": {"assistsUsed": 0, "certificatesMade": 0, "refusalsMet": 1}}),
        ):
            with self.subTest(condition=condition):
                report = self.report(self.cell(**data))
                self.assertEqual(set(report["hardConditions"]), set(HARD_CONDITIONS))
                self.assertEqual(report["hardConditions"][condition], "violated")
                self.assertEqual(report["verdicts"]["effort"], "NOT MET")

    def test_missing_hard_condition_evidence_cannot_pass(self):
        for fields in ({"outcome": "unreached"}, {"outcome": "fail", "code": "journey.keep.lost-record"},
                       {"total": {}}, {"blockers": None}, {"outcome": "assisted"}):
            with self.subTest(fields=fields):
                report = self.report(self.cell(**fields))
                self.assertEqual(report["verdicts"]["effort"], "UNAVAILABLE")
                self.assertIn("unavailable", report["hardConditions"].values())

    def test_machine_time_and_diagnostics_are_independent_from_effort(self):
        name = "machine-time-to-t1"
        receipt = self.cell()
        receipt["passRule"][name] = 7.25
        report = self.report(receipt)
        self.assertEqual(report["verdicts"], {
            "effort": "MET", "diagnostics": "MET", "machineTime": "INFORMATIONAL",
        })
        self.assertEqual(report["counters"][name]["actual"], 7.25)
        self.assertEqual(report["counters"][name]["unit"], "minutes")
        self.assertEqual(report["counters"][name]["status"], "informational")
        receipt["passRule"][name] = None
        report = self.report(receipt)
        self.assertEqual(report["verdicts"]["effort"], "MET")
        self.assertEqual(report["verdicts"]["machineTime"], "UNAVAILABLE")

    def test_legacy_aggregate_does_not_invent_per_control_provenance(self):
        receipt = self.cell()
        receipt["passRule"]["errors-that-say-what-to-change"] = 1
        report = self.report(receipt)
        self.assertEqual(report["diagnosticEvidence"]["unattributedLiveCount"], 1)
        self.assertEqual(report["diagnosticEvidence"]["liveChecks"], {})
        self.assertEqual(report["counters"]["errors-that-say-what-to-change"]["actual"], 3)
        sources = [source["kind"] for row in report["diagnosticEvidence"]["credits"].values()
                   for source in row]
        self.assertEqual(sources, ["isolated-test"] * 3)

    def test_live_and_isolated_credits_are_deduplicated_by_named_control(self):
        receipt = self.cell("ownProvider", diagnosticChecks={
            "wrong-audience": "verified", "missing-scope": "unverified",
            "expired-token": "verified", "other-control": "verified",
        })
        report = self.report(receipt, "own-provider-thunderid")
        evidence = report["diagnosticEvidence"]
        self.assertEqual(set(evidence["credits"]), {"wrong-audience", "missing-scope", "expired-token"})
        self.assertEqual(evidence["liveChecks"], {
            "wrong-audience": "verified", "missing-scope": "unverified", "expired-token": "verified",
        })
        for control in ("wrong-audience", "expired-token"):
            self.assertEqual(evidence["credits"][control][0], {"kind": "live-issuer", "issuer": "thunderid"})
            self.assertEqual(evidence["credits"][control][1]["kind"], "isolated-test")
        self.assertEqual([source["kind"] for source in evidence["credits"]["missing-scope"]], ["isolated-test"])
        self.assertEqual(report["counters"]["errors-that-say-what-to-change"]["actual"], 3)
        self.assertEqual(report["verdicts"]["diagnostics"], "MET")

    def test_unavailable_zero_and_partial_diagnostics_keep_their_own_verdict(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "products.yaml").write_text(
                "schema: registry.journey-products/v1\n"
                "products:\n"
                "  - id: breg\n"
                "    tier: primary\n"
                "    verifiesTokens: true\n"
                "    t2:\n"
                "      rstackDev: recipe\n"
                "      ownProvider: recipe-gap\n",
                encoding="utf-8",
            )
            for observations, count, status, verdict in (
                ({}, None, "missing", "UNAVAILABLE"),
                ({"wrong-audience": "unverified"}, 0, "outside-threshold", "NOT MET"),
                ({"wrong-audience": "verified"}, 1, "outside-threshold", "NOT MET"),
            ):
                with self.subTest(observations=observations):
                    receipt = self.cell(diagnosticChecks=observations)
                    result = self.project(json.dumps(receipt), "rstack-dev", tables=temp)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertEqual(report["verdicts"]["effort"], "MET")
                    self.assertEqual(report["verdicts"]["diagnostics"], verdict)
                    self.assertEqual(report["counters"]["errors-that-say-what-to-change"], {
                        "actual": count, "threshold": 3, "direction": "at-least",
                        "status": status, "unit": "of-three",
                    })

    def test_diagnostics_inapplicable_for_public_index_and_supporting_runtimes(self):
        for product in ("discovery", "breg-mcp"):
            with self.subTest(product=product):
                report = self.report(self.cell(product=product))
                self.assertEqual(report["verdicts"]["diagnostics"], "INAPPLICABLE")
                self.assertEqual(report["verdicts"]["machineTime"], "INAPPLICABLE")
                self.assertEqual(report["diagnosticEvidence"]["credits"], {})

    def test_unreadable_inputs_are_reported(self):
        for contents, outcome, status in (
            ("", "unknown", "invalid"),
            ("garbled", "unknown", "invalid"),
            ("{} {}", "unknown", "invalid"),
            ('{"outcome":["pass"],"product":"breg"}', "unknown", "invalid"),
            ('{"outcome":"pass","passRule":[]}', "pass", "invalid"),
            ('{"outcome":"pass"}', "pass", "missing"),
        ):
            with self.subTest(contents=contents):
                result = self.project(contents, "own-provider")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                report = json.loads(result.stdout)
                self.assertEqual(report["outcome"], outcome)
                self.assertEqual(report["verdicts"]["effort"], "UNAVAILABLE")
                self.assertEqual(len(report["counters"]), 10)
                self.assertTrue(all(counter["actual"] is None and counter["status"] == status
                                    for counter in report["counters"].values()))

    def test_comparison_code_error_is_visible(self):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "first-hour-receipt.jq").write_text('error("comparison failure")')
            result = subprocess.run(
                ["bash", "-eu", "-c",
                 'source "$1/lib.sh"; journey__first_hour_rule "$1/first-hour-pass-rule.yaml"; '
                 + 'JOURNEY_LIB_DIR="$2"; journey__first_hour_receipt own-provider /dev/stdin',
                 "bash", str(HERE), temp],
                input="{}", capture_output=True, text=True,
                check=False,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("comparison failure", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_projection_contains_only_public_measurements(self):
        limits = {row["name"]: row["ownProvider"] for row in self.rows}
        private_values = ("sentinel-secret", "Bearer fixture-credential", "/private/runner/file")
        result = self.project(json.dumps({
            "outcome": "fail", "reason": private_values[0], "blockers": [private_values[1]],
            "toT1": {"files": [private_values[2]]},
            "passRule": dict(limits, surprise=private_values[0]),
        }), "own-provider")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all(value not in result.stdout for value in private_values))
        report = json.loads(result.stdout)
        self.assertEqual(set(report), {
            "outcome", "verdicts", "counters", "t2Recipe", "hardConditions", "diagnosticEvidence",
        })
        self.assertEqual(set(report["counters"]), set(limits))
        self.assertEqual(report["outcome"], "fail")
        self.assertEqual(report["verdicts"]["effort"], "UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
