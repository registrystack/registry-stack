# SPDX-License-Identifier: Apache-2.0
"""Exercise the author and operator CLIs against copies of the v2 examples.

Set FLOW_BIN_DIR to the directory containing flow and flow-host. The operator
test uses FLOW_PG_BIN to create a private TLS cluster, never an existing DB.
"""

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from hosted import grant, operator, role, runtime
from projects import read, response, write
from services import launch, STACK

PRODUCT = Path(os.getenv("FLOW_PRODUCT_DIR", STACK / "products/flow"))
BIN = Path(os.getenv("FLOW_BIN_DIR", STACK / "target/debug"))


class Variations(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="flow-variations-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
                    if k in os.environ}

    def copy(self, name):
        return shutil.copytree(PRODUCT / "examples" / name, self.root / name)

    def author(self, *args, error=None):
        run = subprocess.run([BIN / "flow", "--format", "json", *args], env=self.env,
                             capture_output=True, timeout=30, check=False)
        report = json.loads(run.stdout)
        self.assertEqual(run.returncode, int(error is not None), report.get("diagnostics"))
        self.assertEqual(report["ok"], error is None)
        if error:
            self.assertIn(error, [d["code"] for d in report["diagnostics"]])
        return report

    def test_required_native_action_input_must_have_a_source_at_export(self):
        definition = PRODUCT / "owners/licensing/breg"
        report = json.loads(subprocess.check_output(
            [BIN / "bregctl", "explain", "model", definition, "--format", "json"], env=self.env))
        action, = [a for a in report["explanation"]["actions"] if a["id"] == "renew_licence"]
        owner = self.root / "model.json"
        mapping = PRODUCT / "mappings/renewal/breg.json"
        owner.write_text(json.dumps(report))
        self.author("export", mapping, "--owner-report", owner, "--output", self.root / "first.json")
        extra = deepcopy(next(i for i in action["inputs"] if i["apiName"] == "newExpiry"))
        extra.update(id="new-term", apiName="newTerm", required=True)
        action["inputs"].append(extra)
        owner.write_text(json.dumps(report))
        invalid = self.root / "missing.json"
        self.author("export", mapping, "--owner-report", owner, "--output", invalid,
                    error="flow.export.incompatible")
        self.assertFalse(invalid.exists())

    def test_select_the_declared_source_of_equal_facts(self):
        project = self.copy("assessment")
        process = project / "processes/service.bpmn"
        original = process.read_text()
        # Two reads of the same type with distinct record IDs and identical dates.
        path = project / "contracts/providers/breg.licensing.json"
        provider = read(path)
        fields = provider["events"]["renewal_filed"]["fields"]
        fields["otherId"] = fields["recordId"]
        choices = provider["operations"]["read"]
        linked = deepcopy(choices[0])
        linked["origins"]["recordId"]["field"] = "otherId"
        linked["settings"]["projection"] = "linked"
        choices.append(linked)
        write(path, provider)
        policy = project / "contracts/providers/casework.licensing.json"
        office = read(policy)
        decision = office["operations"]["review"][0]
        proof = next(p for p in decision["requires"] if p["group"] == "support")
        proof["settings"]["projection"] = "linked"
        # Either projection can supply the date, but it must be from the filing.
        decision["origins"]["currentExpiry"]["alternativeSettings"] = [{"projection": "linked"}]
        write(policy, office)
        before, after = original.split('<serviceTask id="related">')
        after = after.replace('projection="renewal"', 'projection="linked"', 1)
        after = after.replace('from="start.recordId"', 'from="start.otherId"', 1)
        xml = before + '<serviceTask id="related">' + after
        process.write_text(xml)
        other = "00000000-0000-4000-8000-000000000033"
        for path in (project / "examples").glob("*.json"):
            scenario = read(path)
            scenario["input"]["otherId"] = other
            response(scenario, "related")["licence"] = other
            scenario["expect"]["calls"][1]["values"]["recordId"] = other
            write(path, scenario)
        self.author("test", project)
        for old, new in (("read.currentExpiry", "related.currentExpiry"),
                         ('step="related"', 'step="read"'),
                         ('role="support"', 'role="approval"')):
            with self.subTest(change=new):
                self.assertIn(old, xml)
                process.write_text(xml.replace(old, new))
                self.author("check", project, error="flow.mapping.origin")

    def test_optional_field_is_omitted_and_never_null(self):
        project = self.copy("assessment")
        for provider, op, member in [("breg", "read", "outputs"), ("casework", "review", "inputs")]:
            path = project / f"contracts/providers/{provider}.licensing.json"
            content = read(path)
            content["operations"][op][0][member]["registrationNumber"]["optional"] = True
            write(path, content)
        path = project / "examples/success.json"
        scenario = read(path)
        del response(scenario, "read")["registrationNumber"]
        del scenario["expect"]["calls"][-1]["values"]["registrationNumber"]
        write(path, scenario)
        report = self.author("test", project)
        call = report["examples"]["examples/success.json"]["calls"][-1]
        self.assertNotIn("registrationNumber", call["values"])
        response(scenario, "read")["registrationNumber"] = None
        write(path, scenario)
        self.author("test", project, error="config.null-value")

    def test_collection_canonical_byte_limit(self):
        project = self.copy("classify")
        source = project / "contracts/providers/breg.inventory.json"
        provider = read(source)
        rows = read(project / "examples/two.json")["input"]["visits"]
        size = len(json.dumps(rows, separators=(",", ":"), ensure_ascii=False).encode())
        for bound in (size, size - 1):
            with self.subTest(maximumBytes=bound):
                provider["events"]["list_ready"]["fields"]["visits"]["maximumBytes"] = bound
                write(source, provider)
                self.author("test", project, error="flow.value.invalid" if bound < size else None)

    def test_collection_order_and_limits(self):
        project = self.copy("classify")
        path = project / "examples/two.json"
        scenario = read(path)
        for size in (0, 100, 101):
            with self.subTest(rows=size):
                rows = [dict(id=str(i), finding="blocked" if i % 2 else "clear") for i in range(size)]
                scenario["input"]["visits"] = rows
                scenario["expect"]["rule"] = {f"classes[{i}]": f"rule_{i % 2}" for i in range(size)}
                scenario["expect"]["values"] = {
                    "classes.items": [{"route": "hold" if i % 2 else "allow"} for i in range(size)],
                    "summary.problems": [{"finding": "blocked"}] * (size // 2),
                    "summary.blockedCount": size // 2, "summary.anyBlocked": size >= 2,
                }
                write(path, scenario)
                self.author("test", project, error="flow.value.invalid" if size > 100 else None)

    def test_distinct_resource_references_cannot_be_substituted(self):
        project = self.copy("enquiry")
        resource = dict(source="breg.licensing", kind="record", name="licence")
        path = project / "contracts/providers/breg.licensing.json"
        content = read(path)
        content["operations"]["read"][0]["outputs"]["subject"]["resource"] = resource
        write(path, content)
        policy = project / "contracts/providers/casework.licensing.json"
        content = read(policy)
        ask = content["operations"]["ask"][0]
        for group in ("inputs", "outputs"):
            ask[group]["subject"]["resource"] = resource
        write(policy, content)
        self.author("test", project)
        for group in ("inputs", "outputs"):
            ask[group]["subject"]["resource"] = dict(resource, name="premises")
        write(policy, content)
        self.author("check", project, error="flow.mapping.invalid")

        # A correlated result echoes the original value and cannot change its
        # resource type merely by returning the same primitive reference.
        ask["inputs"]["subject"]["resource"] = resource
        ask["outputs"]["subject"]["resource"] = dict(resource, name="premises")
        write(policy, content)
        self.author("check", project, error="flow.operation.unavailable")

    def providers(self, project):
        providers = {}
        for alias, identity in read(project / "flow.yaml")["connections"].items():
            path = project / f"contracts/providers/{identity}.json"
            key = alias.upper() + "_EXPORT"
            self.env[key] = path.read_text()
            providers[alias] = dict(provider=identity, contractRef="secret:env/" + key,
                                    expectedDigest="sha256:" + hashlib.sha256(path.read_bytes()).hexdigest())
        return providers

    def prepare(self, project, providers, hooks, roles, suffix=""):
        self.config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha2",
                           kind="FlowInstallation", capabilityVersion=2, secretProviders={"environment": {}},
                           providers=providers, hooks=hooks)
        service = dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                       kind="RStackService", roles={"flow-operator": role(flow=["inspect"]), **roles})
        write(self.root / "service.yaml", service)
        self.author("test", project)
        package = self.root / ("package" + suffix)
        digest = self.author("build", project, "--output", package)["digest"]
        self.author("verify", package, "--digest", digest)
        settings = runtime(self.root, digest, "127.0.0.1:8103")
        settings["package"]["root"] = str(package)
        write(self.root / "runtime.yaml", settings)
        self.env.update(operator(), AUDIT_KEY=secrets.token_hex(32), EVENT_KEY=secrets.token_hex(32))

    def host(self, *args, denied=False):
        write(self.root / "installation.yaml", self.config)
        command = [BIN / "flow-host", "--posture", "development", "--installation",
                   self.root / "installation.yaml"]
        if args[0] != "catalogue":
            command.extend(["--runtime", self.root / "runtime.yaml"])
        result = subprocess.run([*command, *args], env=self.env, capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, int(denied), (args, result.stderr))
        if denied:
            self.assertEqual(result.stdout, b"")
            return json.loads(result.stderr)["code"]
        return json.loads(result.stdout)

    def test_operator_uses_checked_aliases_and_current_plan(self):
        project = self.copy("enquiry")
        # Rename the read step, its connection and the event field while
        # retaining the two native operations and independent provider IDs.
        path = project / "flow.yaml"
        manifest = read(path)
        manifest["connections"]["records"] = manifest["connections"].pop("register")
        manifest["processes"]["enquiry"]["asService"]["products"] = ["records", "offices"]
        write(path, manifest)
        path = project / "processes/service.bpmn"
        text = path.read_text().replace('ref="register.', 'ref="records.')
        text = text.replace('"read"', '"lookup"').replace('"read.', '"lookup.')
        path.write_text(text.replace("start.recordId", "start.filingId"))
        path = project / "contracts/providers/breg.licensing.json"
        registry = read(path)
        registry["version"] = "7"
        fields = registry["events"]["renewal_filed"]["fields"]
        fields["filingId"] = fields.pop("recordId")
        registry["operations"]["read"][0]["origins"]["recordId"]["field"] = "filingId"
        write(path, registry)
        for path in (project / "examples").glob("*.json"):
            scenario = read(path)
            scenario["input"]["filingId"] = scenario["input"].pop("recordId")
            scenario["events"][0]["step"] = "lookup"
            scenario["expect"]["calls"][0].update(step="lookup", operation="records.read")
            write(path, scenario)

        self.licensing(project, "", alias="records", field="filingId")
        providers = self.config["providers"]
        report = self.host("catalogue", "--service", self.root / "service.yaml")
        offer = report["providers"]["records"]["operations"]["read"]
        self.assertEqual(offer["variants"][0]["installation"], "register")
        # Planning checks the offered policy at the live office before approval.
        from human_runs import WORKER
        owners = self.enterContext(launch("enquiry", BIN, Path(os.environ["FLOW_PG_BIN"])))
        audiences = read(owners.source / "dev.yaml")["audiences"]
        for alias, product, person in (("records", "breg", "read-worker"), ("offices", "casework", WORKER)):
            providers[alias].update(endpoint=owners.origins[product], audience=audiences[product])
            self.env[alias.upper() + "_TOKEN"] = owners.token(person)["Authorization"].split(" ", 1)[1]
        self.env.update(DATABASE=owners.env["RSTACK_DEV_DATABASE_URL"],
                        CA=Path(owners.env["RSTACK_DEV_DATABASE_CA"]).read_text())
        steps = self.host("capabilities")["processes"]["enquiry"]["steps"]
        offer = steps["lookup"]
        self.assertEqual(offer["operation"], "records.read")
        self.assertEqual(offer["destination"], "breg.licensing")
        self.assertEqual(offer["profile"], "licensing_read")
        self.assertEqual(offer["providerVersion"], "7")
        self.assertEqual(offer["inputBindings"]["recordId"], {"from": "start.filingId"})
        self.assertEqual(offer["inputFields"]["recordId"]["type"], "reference")
        self.assertEqual(steps["inspect"]["outputFields"]["finding"]["on"], ["answered"])
        self.assertEqual(steps["inspect"]["correlates"], {"subject": "subject"})
        self.assertEqual(offer["availability"], "installed")
        self.assertNotIn("RECORDS_TOKEN", json.dumps(steps))
        self.assertNotIn("127.0.0.1", json.dumps(steps))
        self.assertEqual(steps["inspect"]["destination"], "casework.licensing")
        grant_config = providers["records"]["operations"]["read"]
        choices = grant_config["variants"]
        for invalid in [[], choices * 2, [dict(choices[0], settings={"projection": "other"})]]:
            grant_config["variants"] = invalid
            self.host("capabilities", denied=True)
        grant_config["variants"] = choices
        for _ in range(2):
            self.assertTrue(self.host("migrate")["migrated"])
        installed = self.host("plan")
        self.assertEqual(installed["processes"]["enquiry"]["steps"], steps)
        old = installed["planDigest"]
        grant_config["attemptTimeoutMilliseconds"] = 4000
        new = self.host("plan")["planDigest"]
        self.assertNotEqual(old, new)
        refusal = self.host("apply", "--operator", "supervisor", "--approved-plan", old, denied=True)
        self.assertEqual(refusal, "flow.request.conflict")
        self.assertEqual(self.host("plan")["planDigest"], new)
        self.assertIn("activation", self.host("apply", "--operator", "supervisor", "--approved-plan", new))

    def licensing(self, project, suffix, *, alias="register", field="recordId"):
        from human_runs import human_variant, ISSUER, WORKER
        from register_runs import variants

        providers = self.providers(project)
        human = json.loads(self.env["OFFICES_EXPORT"])["operations"]
        register = json.loads(self.env[alias.upper() + "_EXPORT"])["operations"]
        operation, = human
        step = human[operation][0]
        read_pin = register["read"][0]["native"]
        review = dict(id=step["settings"]["policy"], version=step["settings"]["version"],
                      digest=step["native"]["revision"])
        # The sibling read/action fixture builder needs the action revision
        # even on the enquiry path, where only its read is installed.
        renewal = read(PRODUCT / "examples/renewal/contracts/providers/breg.licensing.json")
        action = renewal["operations"]["action"][0]
        info = dict(id=read_pin["project"], revision=read_pin["revision"],
                    actions=[dict(id=action["settings"]["action"], revision=action["native"]["actionRevision"])])
        lookup, apply = variants(info, ISSUER, review["digest"])
        profiles = ["licensing_read"]
        for connection, op, profile, selection, port in [
            (alias, "read", "licensing_read", lookup, 8104),
            ("offices", operation, "licensing_producer", human_variant(review), 8105),
        ]:
            pin = grant(profile, WORKER, connection.upper() + "_TOKEN")
            pin["variants"] = [selection]
            providers[connection].update(operations={op: pin}, endpoint=f"http://127.0.0.1:{port}",
                                        audience=f"urn:example:{connection}")
        if "action" in register:
            profiles.append("licensing_write")
            providers[alias]["operations"]["action"] = dict(
                grant("licensing_write", WORKER, "ACTION_TOKEN"), variants=[apply])
        hook = dict(provider=alias, source="urn:registrystack:registry:licensing:instance:dev-test-breg",
                    eventType="renewal_filed", objectType="licence",
                    schema="urn:breg:event-schema:licensing:licence:renewal_filed:" + read_pin["revision"],
                    projection={field: "data.recordId", "revision": "revision"},
                    hmacSha256KeyRef="secret:env/EVENT_KEY", replaySeconds=86400)
        roles = {WORKER: role(breg=profiles, casework=["licensing_producer"])}
        self.prepare(project, providers, {project.name: hook}, roles, suffix)
        self.config["workLimits"] = dict(rows=100, predicates=1000, tables=4, bytes=1048576)

    def test_typed_register_target(self):
        project = self.copy("renewal")
        path = project / "contracts/providers/breg.licensing.json"
        provider = read(path)
        fields = provider["operations"]
        for name in (None, "licence", "premises"):
            with self.subTest(target=name):
                if name:
                    resource = dict(source="breg.licensing", kind="record", name=name)
                    fields["read"][0]["outputs"]["licence"]["resource"] = resource
                    fields["action"][0]["inputs"]["licence"]["resource"] = resource
                    write(path, provider)
                self.licensing(project, "-" + str(name))
                self.host("capabilities", denied=name == "premises")

    def test_local_projection_preserves_the_owner_of_a_review_fact(self):
        project = self.copy("enquiry")
        for suffix in ("", "-projected"):
            if suffix:
                path = project / "processes/service.bpmn"
                text = path.read_text().replace('from="read.registrationNumber"', 'from="format.serial"')
                text = text.replace('sourceRef="read" targetRef="inspect"/>', '''sourceRef="read" targetRef="format"/>
    <task id="format">
      <extensionElements><flow:prepare>
        <flow:input name="number" from="read.registrationNumber"/>
        <flow:project name="serial" from="number"/>
      </flow:prepare></extensionElements>
    </task>
    <sequenceFlow id="formatted" sourceRef="format" targetRef="inspect"/>''')
                path.write_text(text)
            with self.subTest(projection=bool(suffix)):
                self.licensing(project, suffix)
                steps = self.host("capabilities")["processes"]["enquiry"]["steps"]
                self.assertEqual(steps["inspect"]["evidenceRoles"]["filing"].split(".")[0], "read")

    def test_equal_but_unreviewed_reread_cannot_replace_the_business(self):
        project = self.copy("renewal-business")
        self.author("test", project)
        path = project / "processes/service.bpmn"
        original = path.read_text()
        before, after = original.rsplit('from="company.businessName"', 1)
        path.write_text(before + 'from="later.businessName"' + after)
        self.author("check", project, error="flow.mapping.origin")

    def test_preliminary_receipt_cannot_replace_the_final_decision(self):
        project = self.copy("renewal-visits")
        self.author("test", project)
        path = project / "processes/service.bpmn"
        original = path.read_text()
        path.write_text(original.replace('from="decide.receipt"', 'from="clearance.receipt"'))
        self.author("check", project, error="flow.mapping.origin")

    def test_owner_refuses_writable_terms_missing_from_review(self):
        from projects import project
        root = project(self.root, "renewal-business", "http://127.0.0.1:41415", BIN)
        path = root / "breg/registry.yaml"
        source = read(path)
        for field in ("new-expiry", "business-name"):
            with self.subTest(field=field):
                model = deepcopy(source)
                action = model["actions"]["renew_licence"]
                action["commitGuards"]["approval"]["contextInputs"].remove(field)
                self.assertIn(field, [item["id"] for item in action["inputs"]])
                write(path, model)
                result = subprocess.run([BIN / "bregctl", "check", path.parent, "--format", "json"],
                                        capture_output=True, timeout=30, check=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn("breg.action.approval-invalid",
                              [item["code"] for item in json.loads(result.stdout)["diagnostics"]])
