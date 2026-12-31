# SPDX-License-Identifier: Apache-2.0
"""Inspection policy, disclosure boundary and file-proof regressions."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import licensing
import rich_projects as project
import rich_reviews as reviews
import rich_runs as hosted
import signed_runs
from delivery import digest, reject_leaks
from projects import PRODUCTS, read, response, write

BINARIES = Path(os.environ.get("FLOW_BIN_DIR", PRODUCTS.parent / "target/debug"))


class InspectionTests(unittest.TestCase):
    def test_owner_collects_a_bounded_form(self):
        schema = project.result_schema()
        fields = schema["properties"]
        self.assertEqual(set(schema["required"]), {"report", "inspectedOn", "capacity", "finding"})
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(fields["report"]["x-registry-file"]["mediaTypes"], ["application/pdf"])
        self.assertEqual(fields["report"]["x-registry-file"]["maximumBytes"], 5 * 1024 * 1024)
        photos = fields["photos"]
        self.assertEqual((photos["minItems"], photos["maxItems"]), (0, 10))
        self.assertEqual(photos["items"]["x-registry-file"]["mediaTypes"], ["image/jpeg"])
        self.assertEqual(photos["items"]["x-registry-file"]["maximumBytes"], 2 * 1024 * 1024)
        self.assertEqual(fields["inspectedOn"]["format"], "date")
        self.assertEqual(fields["capacity"], dict(type="integer", minimum=0, maximum=10000))
        self.assertEqual(fields["finding"]["enum"], ["clear", "blocked"])
        self.assertEqual(fields["observations"]["type"], "string")

    def test_no_hidden_attachment_identifier_may_escape(self):
        def file(name):
            return dict(versionId=name + "-version", documentId=name + "-document",
                        digest=digest(name.encode()))

        report = file("pdf")
        picture = file("image")
        answer = dict(result=dict(report=report, photos=[picture]))
        for shown in (False, True):
            with self.subTest(shown=shown):
                private = reviews.confidential(answer, shown=shown)
                for value in [*picture.values(), reviews.NOTES, reviews.VISIT]:
                    with self.assertRaises(AssertionError):
                        reject_leaks(dict(leak=value), *private)
                if shown:
                    reject_leaks(dict(report=report), *private)
                else:
                    for value in report.values():
                        with self.assertRaises(AssertionError):
                            reject_leaks(dict(leak=value), *private)

    def test_static_project_shares_only_the_finding(self):
        office = read(project.MAPPINGS / "casework.json")["operations"]
        self.assertEqual(office["ask"][0]["outputs"], {"finding": "finding"})
        self.assertEqual(set(office["review"][0]["inputs"]),
                         {"registrationNumber", "currentExpiry", "newExpiry", "finding"})
        for operation in (office["review"][0], read(project.MAPPINGS / "breg.json")["operations"]["action"][0]):
            evidence = operation["contract"]["requires"]
            self.assertEqual([link["group"] for link in evidence], ["filing", "inspect"])
            self.assertEqual(evidence[1]["inputs"]["subject"], evidence[0])
        example = read(project.PROJECT / "examples/unable.json")
        self.assertNotIn("finding", response(example, "inspect"))
        self.assertEqual(example["expect"]["end"], "inspect_unable")
        self.assertEqual([step["step"] for step in example["expect"]["calls"]], ["read", "inspect"])

    def test_only_selected_fields_have_a_route_to_the_decision(self):
        for shown in (False, True):
            with self.subTest(shown=shown):
                question, decision = project.human_bindings({
                    name: dict(id=name, version="1", digest="sha256:" + "a"*64)
                    for name in ("licence_renewal", "site_visit")}, shown)
                self.assertEqual(question["human"]["results"], {"finding": "finding"})
                self.assertEqual(question["human"]["outcomes"]["no-visit"]["code"], "unable")
                self.assertEqual(decision["human"]["answers"], {"inspection": "inspect"})
                self.assertEqual(set(decision["human"]["display"]),
                                 {"registrationNumber", "currentExpiry", "newExpiry", "finding"})
                self.assertEqual(question["human"].get("fileVersions", {}),
                                 {"reportVersion": {"field": "report"}} if shown else {})
                self.assertEqual(decision["human"].get("shownFiles", {}),
                                 {"report": dict(input="report", role="inspection",
                                                 source=dict(field="report"))} if shown else {})

    def test_report_reference_comes_from_one_required_answer(self):
        with tempfile.TemporaryDirectory() as private:
            revised = project.with_report(Path(private))
            mappings = revised.parents[1] / "mappings" / revised.name
            review = read(mappings / "casework.json")["operations"]
            self.assertEqual(review["ask"][0]["contract"]["outputs"]["reportVersion"],
                             dict(type="reference", basis="confirmed", on=["answered"]))
            origin = review["review"][0]["contract"]["origins"]["report"]
            self.assertEqual((origin["group"], origin["field"], origin["operation"]),
                             ("inspect", "reportVersion", "ask"))
            self.assertEqual(review["review"][0]["inputs"]["report"], "report")
            action = read(mappings / "breg.json")["operations"]["action"][0]
            self.assertEqual(action["contract"]["origins"]["approval"]["inputs"]["report"], origin)
            self.assertNotIn("report", action["inputs"])
            self.assertEqual(read(revised / "flow.yaml")["project"]["version"], "2")
            self.assertEqual(read(project.PROJECT / "flow.yaml")["project"]["version"], "1")

    @unittest.skipUnless((BINARIES / "caseworkctl").is_file() and (BINARIES / "flow").is_file(),
                         "requires native owner and Flow commands")
    def test_native_export_requires_a_selected_report_reference(self):
        with tempfile.TemporaryDirectory() as private:
            root = Path(private)
            source = project.owners(root, BINARIES, "http://127.0.0.1:49162", True)
            definition = read(source / "breg/registry.yaml")["actions"]["renew_licence"]
            proof = definition["commitGuards"]["approval"]
            self.assertEqual(proof["contextFiles"], ["report"])
            self.assertNotIn("report", proof["contextInputs"])
            self.assertEqual(proof["requiredAnswers"], ["inspection"])
            file, = [v for v in definition["inputs"] if v["id"] == "report"]
            self.assertTrue(file["required"])
            self.assertEqual((file["type"], file["classification"]), ("string", "restricted"))
            revised = project.with_report(root)
            mapping = revised.parents[1] / "mappings" / revised.name / "casework.json"
            explanation = licensing.report(BINARIES / "caseworkctl", "explain", source / "casework")
            native = root / "casework.json"
            write(native, explanation)
            report = root / "office.json"
            licensing.report(BINARIES / "flow", "export", mapping, "--owner-report", native, "--output", report)
            review = read(report)["operations"]["review"][0]
            slot = review["inputs"]["report"]
            self.assertEqual((slot["type"], slot["basis"], slot["optional"]), ("reference", "confirmed", False))
            self.assertFalse(slot["publish"])
            self.assertEqual(review["native"]["inputs"]["report"], "report")
            changed = read(mapping)
            selection = changed["operations"]["review"][0]

            def refused(code, path, message):
                write(mapping, changed)
                output = root / "unbound.json"
                invalid = subprocess.run([BINARIES / "flow", "export", mapping, "--owner-report", native,
                                          "--output", output, "--format", "json"],
                                         capture_output=True, timeout=60, check=False)
                self.assertEqual(invalid.returncode, 1)
                self.assertFalse(output.exists())
                result = json.loads(invalid.stdout)
                self.assertFalse(result["ok"])
                problem, = result["diagnostics"]
                self.assertEqual(problem["severity"], "error")
                self.assertEqual(problem["code"], code)
                self.assertEqual(problem["path"], path)
                self.assertEqual(problem["message"], message)

            del selection["inputs"]["report"]
            refused("flow.export.incompatible", "/operations/review/0/inputs",
                    "The review shows the field report, which the selection leaves out.")

            # A second contract input cannot stand in for the missing selection.
            selection["contract"]["inputs"]["report"] = dict(type="reference", basis="confirmed")
            refused("flow.review.case", "/operations/review/0/contract/initiator",
                    "The step names who filed the record, but not exactly one input for that record.")

    @unittest.skipUnless(all((BINARIES / name).is_file() for name in ("bregctl", "caseworkctl", "flow")),
                         "requires native owner and Flow commands")
    def test_hosted_projects_rebuild_from_native_definitions(self):
        for shown in (False, True):
            with self.subTest(shown=shown), tempfile.TemporaryDirectory() as private:
                root = Path(private)
                owners = project.owners(root, BINARIES, "http://127.0.0.1:49162", shown)
                local = SimpleNamespace(bin_dir=BINARIES, source=owners)
                original = project.with_report(root) if shown else project.PROJECT
                authored = licensing.authored(root, original, local, BINARIES / "flow")
                if not shown:
                    for exported in (authored / "contracts/providers").iterdir():
                        checked = original / "contracts/providers" / exported.name
                        self.assertEqual(exported.read_bytes(), checked.read_bytes())
                examples = licensing.report(BINARIES / "flow", "test", authored)["examples"]
                expected = {"registrationNumber", "subject", "currentExpiry", "newExpiry", "finding"}
                if shown:
                    expected.add("report")
                for scenario in ("success", "declined"):
                    actions = examples["examples/" + scenario + ".json"]["disclosures"]
                    self.assertEqual(set(actions["decide"]["fields"]), expected)
                self.assertNotIn("decide", examples["examples/unable.json"]["disclosures"])
                if shown:
                    process = authored / "processes/service.bpmn"
                    source = process.read_text()
                    self.assertEqual(source.count('from="inspect.reportVersion"'), 1)
                    # Another confirmed reference must never stand in for the selected PDF.
                    process.write_text(source.replace('from="inspect.reportVersion"', 'from="read.subject"'))
                    result = subprocess.run([BINARIES / "flow", "check", authored, "--format", "json"],
                                            capture_output=True, timeout=60, check=False)
                    self.assertEqual(result.returncode, 1)
                    self.assertFalse(json.loads(result.stdout)["ok"])

    def test_uncommitted_record_has_no_receipt_identifier(self):
        for row in ({}, dict(approvalResultId=None, approvalRequestId=None)):
            hosted.check_approval(row, None)
        for key in ("approvalRequestId", "approvalResultId"):
            with self.assertRaises(AssertionError):
                hosted.check_approval({key: "another-receipt"}, None)
        receipt = dict(requestId="request", resultId="result")
        hosted.check_approval(dict(approvalRequestId="request", approvalResultId="result"), receipt)
        with self.assertRaises(AssertionError):
            hosted.check_approval(dict(approvalRequestId="unrelated", approvalResultId="result"), receipt)

    def test_private_store_supports_the_whole_question(self):
        with tempfile.TemporaryDirectory() as private:
            base = signed_runs.custody_fixture()
            original = base.EXAMPLE
            project.custody(Path(private), base)
            location = "document-store/documents.yaml"
            policy = "case-files"
            limits = read(base.EXAMPLE / location)["documentPolicies"][policy]["mandatoryRestrictions"]
            source = read(original / location)["documentPolicies"][policy]["mandatoryRestrictions"]
            self.assertEqual(source["allowedContentTypes"], ["application/pdf"])
            self.assertEqual(limits["allowedContentTypes"], ["application/pdf", "image/jpeg"])
            self.assertGreaterEqual(limits["maximumDocumentBytes"], 5 * 1024 * 1024)
            self.assertGreaterEqual(base.CUSTODY_BYTES, 4 * (5 + 2 * 10) * 1024 * 1024)

    def test_mismatched_metadata_keeps_the_version_and_changes_only_the_digest(self):
        original = dict(documentId="fixture:document", versionId="fixture:version", digest=digest(b"body"),
                        mediaType="application/pdf", byteSize=4)
        other = reviews.changed_digest(original)
        self.assertNotEqual(other["digest"], original["digest"])
        self.assertEqual(original, dict(other, digest=digest(b"body")))

    def test_attachment_slot_and_digest_are_both_explicit(self):
        blob = b"stand-in"
        headers = reviews.upload_headers("photos", 9, "image/jpeg", blob)
        self.assertEqual(headers["Registry-Review-File-Field"], "photos")
        self.assertEqual(headers["Registry-Review-File-Index"], "9")
        self.assertEqual(headers["Content-Type"], "image/jpeg")
        self.assertEqual(headers["Registry-Content-Digest"], digest(blob))

    def test_guard_preserves_the_answer_and_distinguishes_file_inputs(self):
        for shown in (False, True):
            action = dict(inputs={}, approval=dict(contextInputs=["newExpiry"]))
            project.bind_action(action, shown)
            self.assertEqual(action["approval"]["answers"], {"inspection": "inspect"})
            self.assertEqual(action["approval"]["contextInputs"], ["newExpiry", "finding"])
            self.assertEqual(action["approval"].get("contextFiles", []), ["report"] if shown else [])
            self.assertNotIn("report", action["inputs"])


if __name__ == "__main__":
    unittest.main()
