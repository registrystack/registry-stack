# SPDX-License-Identifier: Apache-2.0
"""Keep the guarded read, both custody policies and the applicant's notice inseparable."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree

from projects import PRODUCTS, read, response

BINARY = Path(os.getenv("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug")) / "flow"
PROJECT = PRODUCTS / "flow/examples/issuance"


class IssuanceTests(unittest.TestCase):
    def test_linux_host_keeps_its_port_while_the_owners_start(self):
        import errno
        import socket
        from contextlib import ExitStack, nullcontext
        from types import SimpleNamespace
        from unittest.mock import patch
        import issuance_runs

        with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
            root = Path(work)
            ca = root / "ca"
            ca.write_text("test")
            db = {"RSTACK_DEV_DATABASE_URL": "unused", "RSTACK_DEV_DATABASE_CA": str(ca)}
            args = SimpleNamespace(postgres_bin_dir=root)
            with patch("sys.platform", "linux"), patch.object(issuance_runs, "database", return_value=nullcontext(db)):
                address, origin, _ = issuance_runs.host_environment(args, root, stack)
            self.assertEqual(origin, "http://" + address)
            ip, port = address.split(":")
            self.assertEqual(ip, "127.0.0.1")
            with socket.socket() as other:
                with self.assertRaises(OSError) as caught:
                    other.bind(("127.0.0.1", int(port)))
                self.assertEqual(caught.exception.errno, errno.EADDRINUSE)

    def test_issuance_observer_preserves_delivery_checks(self):
        from unittest.mock import MagicMock, patch
        from issuance_evidence import Observations

        providers = {name: dict(endpoint="local") for name in ("register", "press", "custody", "outbox")}
        with patch("issuance_evidence.transport"):
            trace = Observations(MagicMock(), dict(providers=providers), loss=False)
        with self.assertRaises(AssertionError):
            trace.verify("archive")

    def test_receipt_observation_is_separate_from_a_second_commit(self):
        from issuance_evidence import Observations
        body = b'{"input":{"name":"East"}}'
        self.assertEqual(Observations.classify("commit", body), ("commit", body))
        for field in (b"observeReceipt", b"lookupReceipt"):
            observation = b'{"' + field + b'":' + body + b'}'
            self.assertEqual(Observations.classify("commit", observation), ("commit-read", body))
            self.assertEqual(Observations.classify("grant", observation), ("grant", observation))
            mixed = observation[:-1] + b',"input":{}}'
            self.assertEqual(Observations.classify("commit", mixed), ("commit", mixed))

    def test_application_comes_from_confirmed_commit(self):
        ops = read(PROJECT / "contracts/providers/breg.licensing.json")["operations"]
        readback, = ops["issued"]
        self.assertEqual(readback["native"]["recordType"], "licence")
        self.assertEqual(readback["native"]["outputs"]["mandate"], "mandateId")
        for field in ("mandate", "issuedAt", "currentExpiry", "holder", "registrationNumber"):
            self.assertEqual(readback["outputs"][field]["basis"], "confirmed")
        for name, effect in [("recordId", "licence"), ("revision", "revision")]:
            origin = readback["origins"][name]
            self.assertEqual((origin["group"], origin["operation"], origin["field"]),
                             ("commit", "action", effect))
        model = ElementTree.parse(PROJECT / "processes/service.bpmn")
        for node in model.findall(".//{*}input"):
            if node.attrib["name"] in ("application", "issuedAt"):
                field = "mandate" if node.attrib["name"] == "application" else "issuedAt"
                self.assertEqual(node.attrib["from"], "confirmed." + field)

    def test_access_does_not_confer_contact(self):
        from issuance_runs import directories
        hook = dict(source="urn:test:licensing", objectType="licence")
        env = {}
        pins = directories(env, hook, "https://people.example.test")
        self.assertEqual(set(pins), {"applicant", "representative", "sms"})
        representative, applicant = [json.loads(env[pins[key]["entriesRef"].split("/")[-1]])[0]
                                     for key in ("representative", "applicant")]
        sms = json.loads(env["ENTRY_SMS"])
        self.assertNotIn("address", representative)
        self.assertNotIn("address", applicant)
        self.assertNotEqual(representative["recipient"], applicant["recipient"])
        self.assertEqual(set(sms), {"applicant", "representative"})
        self.assertEqual(sms["applicant"], sms["representative"])
        self.assertEqual(applicant["application"], representative["application"])
        self.assertEqual(applicant["source"], hook["source"])
        self.assertEqual(applicant["recipientSignInIssuer"], "https://people.example.test")

    def test_origins_refuse_substitution_before_install(self):
        original = (PROJECT / "processes/service.bpmn").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            copy = shutil.copytree(PROJECT, Path(tmp) / "flow")

            def check(text):
                (copy / "processes/service.bpmn").write_text(text)
                result = subprocess.run([BINARY, "check", copy, "--format", "json"],
                                        capture_output=True, timeout=30, check=False)
                self.assertEqual(result.returncode, int(text != original))
                return json.loads(result.stdout)

            self.assertTrue(check(original)["ok"])
            for before, after in (("renew.licence", "read.licence"), ("renew.revision", "start.revision"),
                                  ("confirmed.issuedAt", "review.completedAt"),
                                  ("confirmed.mandate", "read.mandate"),
                                  ("confirmed.currentExpiry", "read.proposedExpiry"),
                                  ("letter.content", "licence_pdf.content"),
                                  ("licence_pdf.content", "letter.content"),
                                  ("licence_copy.version", "letter_copy.version"),
                                  ('step="applicant"', 'step="representative"'),
                                  ("licence_copy.document", "letter_copy.document")):
                with self.subTest(wrong=after):
                    self.assertIn(before, original)
                    report = check(original.replace(before, after, 1))
                    self.assertIn("flow.mapping.origin", [d["code"] for d in report["diagnostics"]])
                    self.assertFalse(report["ok"])

    def test_grant_failures_change_only_the_applicant_binding(self):
        from issuance_runs import directories
        hook = dict(source="urn:test:licensing", objectType="licence")
        reference = {}
        pins = directories(reference, hook, "https://people.example.test")
        for scenario, changed in (("no-contact", "application"), ("wrong-source", "source")):
            with self.subTest(scenario=scenario):
                env = {}
                entries = directories(env, hook, "https://people.example.test", scenario)
                for key in ("sms", "representative"):
                    self.assertEqual(pins[key], entries[key])
                self.assertNotEqual(pins["applicant"], entries["applicant"])
                actual, = json.loads(env["ENTRY_APPLICANT"])
                wanted, = json.loads(reference["ENTRY_APPLICANT"])
                self.assertNotEqual(actual.pop(changed), wanted.pop(changed))
                self.assertEqual(actual, wanted)

    def test_every_wrong_grant_differs_from_the_installation(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        import issuance_runs as runs

        def variant(policy, selector=None):
            settings = dict(policy=policy) if selector is None else dict(policy=policy, selector=selector)
            return dict(settings=settings, delivery=dict(policy=dict(id=policy, version="1", digest=policy),
                                                         custodian="office", documentRole="archived"))

        for wrong_policy in (False, True):
            archive = [variant(runs.LETTER), variant(runs.LICENCE)]
            if wrong_policy:
                archive[0]["delivery"]["policy"]["digest"] = runs.LICENCE
            release = [variant(runs.LETTER, "representative"), variant(runs.LICENCE, "applicant")]
            effects = dict(register=dict(action=dict(effects=dict(licence="licence"))))
            config = dict(providers=dict(
                register=dict(operations=dict(action=dict(variants=[effects]))),
                custody=dict(operations=dict(archive=dict(variants=archive), release=dict(variants=release))),
                outbox=dict(operations=dict(deliver=dict(variants=[dict(delivery=dict(directory="names"))])))))
            original = json.dumps(config, sort_keys=True)
            host = SimpleNamespace(command=["flow-host", "installation.yaml"], env=dict(ENTRY_SMS="{}"))
            with tempfile.TemporaryDirectory() as work, patch.object(runs.hosted, "run") as run:
                seen = []
                run.side_effect = lambda command, *_, denied: seen.append(
                    read(Path(work) / "invalid.yaml") if command[-1] == "capabilities" else None) or denied
                runs.negative_installations(host, config, Path(work))
            refused = [bad for bad in seen if bad]
            self.assertEqual(len(refused), 5)
            self.assertNotIn(original, [json.dumps(bad, sort_keys=True) for bad in refused])
            self.assertEqual(json.dumps(config, sort_keys=True), original)

    def test_a_shared_phone_does_not_determine_the_sign_in_issuer(self):
        import issuance_runs as runs
        hook = dict(source="urn:test:licensing", objectType="licence")
        home = "https://home.example.test"
        env = {}
        runs.directories(env, hook, home, "outside-reader")
        rows = {key: json.loads(env["ENTRY_" + key])[0] for key in ("REPRESENTATIVE", "APPLICANT")}
        self.assertEqual(rows["REPRESENTATIVE"]["recipientSignInIssuer"], home)
        self.assertEqual(rows["APPLICANT"].pop("recipientSignInIssuer"), runs.OUTSIDE)
        self.assertNotEqual(runs.OUTSIDE, home)
        sms = json.loads(env["ENTRY_SMS"])
        self.assertEqual(sms["applicant"], sms["representative"])

    def test_native_mapping_requires_timestamp_only_after_commit(self):
        import issuance_owners as definitions
        import licensing
        from projects import write

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = definitions.owners(root, BINARY.parent, "http://127.0.0.1:8899")
            register = read(source / "breg/registry.yaml")
            action = register["actions"]["renew_licence"]
            set_fields = action["plan"]["effects"][0]["set"]
            self.assertEqual(set_fields["issued-at"], dict(fromSystem="request-time"))
            self.assertTrue({"holder", "mandate"}.issubset(action["commitGuards"]["approval"]["subjectFields"]))
            permission, = register["accessProfiles"]["licensing_issued"]["permissions"]["records"]
            self.assertEqual(set(permission["readableFields"]), {
                "registration-number", "current-expiry", "holder", "issued-at", "mandate"})
            self.assertTrue(permission["revisionAccess"])
            policies = read(source / "documents/documents.yaml")["documentPolicies"]
            self.assertEqual(set(policies), {definitions.LETTER, definitions.LICENCE})
            for alias, hours, grace in ((definitions.LETTER, 12, 24), (definitions.LICENCE, 48, 168)):
                restrictions = policies[alias]["mandatoryRestrictions"]
                self.assertEqual(restrictions["allowedContentTypes"], ["application/pdf"])
                self.assertEqual(restrictions["maximumGrantExpiryHours"], hours)
                self.assertEqual(restrictions["cleanupGraceHours"], grace)
            model = licensing.report(BINARY.parent / "bregctl", "explain", "model", source / "breg")
            report = root / "report.json"
            write(report, model)
            field, = [f for f in model["explanation"]["recordTypes"][0]["fields"]
                      if f["apiName"] == "issuedAt"]
            self.assertFalse(field["required"])
            mapping = read(definitions.MAPPINGS / "breg.json")
            selection = mapping["operations"]["issued"][0]
            self.assertEqual(selection["requiredOutputs"], ["issuedAt"])

            def export(n, success):
                path = root / f"export-{n}.json"
                write(root / "mapping.json", mapping)
                result = subprocess.run([BINARY, "export", root / "mapping.json",
                                         "--owner-report", report, "--output", path, "--format", "json"],
                                        capture_output=True, timeout=30, check=False)
                self.assertEqual(result.returncode, int(not success))
                self.assertEqual(json.loads(result.stdout)["ok"], success)
                if success:
                    return read(path)["operations"]["issued"][0]["outputs"]["issuedAt"]
                self.assertFalse(path.exists())
                return None

            field = export(1, True)
            self.assertEqual((field["type"], field["basis"], field["optional"]), ("instant", "confirmed", False))
            del selection["requiredOutputs"]
            self.assertTrue(export(2, True)["optional"])
            selection["requiredOutputs"] = ["unknown"]
            export(3, False)
            selection["requiredOutputs"] = ["issuedAt"]
            selection["proposed"] = ["issuedAt"]
            export(4, False)

    def test_offline_examples_reject_missing_issue_time(self):
        from projects import write

        with tempfile.TemporaryDirectory() as tmp:
            project = shutil.copytree(PROJECT, Path(tmp) / "flow")
            path = project / "examples/delivered.json"
            scenario = read(path)
            for result in (0, 1):
                if result:
                    del response(scenario, "confirmed")["issuedAt"]
                    write(path, scenario)
                command = subprocess.run([BINARY, "test", project, "--format", "json"],
                                         capture_output=True, timeout=30, check=False)
                self.assertEqual(command.returncode, result)
                if result:
                    self.assertIn("flow.value.invalid",
                                  [d["code"] for d in json.loads(command.stdout)["diagnostics"]])

    def test_archive_uses_signed_report_without_render(self):
        import issuance_archive as archive
        from delivery import NAME, check_pdf
        first, second = archive.report(1), archive.report(2)
        self.assertNotEqual(first, second)
        check_pdf(first, NAME, "Licence review", "Schedule 1")
        check_pdf(second, NAME, "Licence review", "Schedule 2")
        operation, = archive.archive_contract()["operations"]["archive"]
        self.assertEqual(operation["origins"]["content"], dict(
            field="reportVersion", group="signed", provider="casework.licensing",
            operation="review", settings=dict(policy="licence_renewal", version="1", office="licensing")))
        self.assertNotIn("render", json.dumps(operation))

    def test_native_renders_disclose_only_their_approved_fields(self):
        import delivery_runs as delivery
        import issuance_owners as definitions
        from delivery import NAME, check_pdf, digest
        from projects import write

        issued = "2026-03-19T13:12:07.345678Z"
        number = "L-121"
        expiry = "2028-01-31"
        hashes = set()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = delivery.owner_projects(root, BINARY.parent)
            definitions.delivery_projects(source)
            for template, title in (("letter", "Licence renewal letter"), ("licence-pdf", "Licence certificate")):
                fields = dict(registrationNumber=number, holder=NAME)
                if template == "licence-pdf":
                    fields["currentExpiry"] = expiry
                write(root / "fields.json", fields)
                output, envelope = root / (template + ".pdf"), root / (template + ".json")
                subprocess.run([BINARY.parent / "registry-document-generation", "compile", "--strict",
                                "--bundle", source / "document-generation", "--type", template, "--locale", "en",
                                "--issued-at", issued, "--data", root / "fields.json", "--output", output,
                                "--emit-envelope", envelope], check=True, capture_output=True, timeout=45)
                payload = read(envelope)
                self.assertEqual(payload["data"], fields)
                # The Document Generation template clock has UTC second precision. The live transport
                # observer separately checks the original full-precision issue time.
                displayed = "2026-03-19T13:12:07Z"
                self.assertEqual(payload["issuedAt"], displayed)
                content = output.read_bytes()
                check_pdf(content, title, displayed, *fields.values())
                hashes.add(digest(content))
        self.assertEqual(len(hashes), 2)

    def test_gateway_failure_requires_a_final_delivery_report(self):
        from issuance_runs import verify_report
        verify_report(dict(status="failed", dispatch="submitted", report="undelivered"), "failed")
        verify_report(dict(status="delivered", dispatch="submitted", report="delivered"), "delivered")
        for dispatch, report in (("submitted", "none"), ("failed", "none"), ("submitted", "failed")):
            with self.subTest(dispatch=dispatch, report=report), self.assertRaises(AssertionError):
                verify_report(dict(status="failed", dispatch=dispatch, report=report), "failed")

    def test_only_transient_file_storage_retries_the_exact_attachment(self):
        from unittest.mock import Mock, patch
        from human_runs import ReviewClient
        from delivery import digest

        service = Mock()
        actor = ReviewClient(service)
        file = ("casework", "/v1/review-tasks/task-a/file", "staff")
        data = b"%PDF-1.7\nSynthetic form"
        headers = {"Registry-Review-File-Index": "0", "Registry-Review-File-Field": "report",
                   "Registry-Content-Digest": digest(data)}
        request = dict(method="PUT", body=data, headers=headers)
        success = (200, {"file": "synthetic"}, {})
        service.request.side_effect = [(503, {"code": "review.file-store-unavailable"}, {}), success]
        with patch("human_runs.time.sleep"):
            self.assertEqual(actor.request(*file, **request), success)
        first, retry = service.request.call_args_list
        self.assertEqual(first, retry)
        self.assertEqual(first.args, file)
        self.assertEqual(first.kwargs, dict(request, expected=(200, 503)))
        service.request.reset_mock()
        service.request.side_effect = [(503, {"code": "different"}, {})]
        with self.assertRaises(AssertionError):
            actor.request(*file, **request)
        service.request.assert_called_once()
        service.request.reset_mock()
        service.request.side_effect = [success]
        route = ("casework", "/v1/review-tasks/task-a/decisions", "staff")
        actor.request(*route, method="POST")
        service.request.assert_called_once_with(*route, method="POST")
