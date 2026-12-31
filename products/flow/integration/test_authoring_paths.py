# SPDX-License-Identifier: Apache-2.0
"""Use only the installed CLI and the approved exports to extend a blank project."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from authoring import document, edit, inventory


@unittest.skipUnless(os.environ.get("FLOW_BIN_DIR"), "Set FLOW_BIN_DIR to run the installed CLI")
class InstalledAuthoringPaths(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.flow = (Path(os.environ["FLOW_BIN_DIR"]) / "flow").resolve()
        self.draft = self.home / "draft"

    def command(self, *args):
        result = subprocess.run([self.flow, *args, "--format", "json"], cwd=self.home,
                                env={"HOME": str(self.home)}, capture_output=True, timeout=30, check=False)
        self.assertEqual(result.stderr, b"")
        report = document(result.stdout)
        self.assertEqual(result.returncode, 0, report["diagnostics"])
        return report

    def preview(self, point, reference):
        before = inventory(self.draft)
        report = self.command("inspect", "draft", "--at", "request", point, "--scaffold", reference)
        self.assertEqual(inventory(self.draft), before)
        [draft] = report["authoring"]["drafts"]
        self.assertEqual(draft["reference"], reference)
        return draft

    def insertion(self, point, reference, expected):
        proposal = self.preview(point, reference)
        self.assertFalse(proposal["complete"])
        self.assertFalse(proposal.get("diff"))
        self.assertTrue(any("asService" in q for q in proposal["questions"]))
        namespaces, task, edge, after = [f["text"] for f in proposal["fragments"]]
        # Until the assigned role and task are added together, these are candidates.
        self.assertEqual({i["name"]: i.get("potential") for i in proposal["inputs"]}, expected)
        for name, [source] in expected.items():
            task = task.replace(f'name="{name}"/>', f'name="{name}" from="{source}"/>')
        return proposal, namespaces, task, edge, after

    def test_blank_to_review_then_apply_a_checked_change_on_the_refusal_edge(self):
        self.command("init", "draft", "--template", "blank")
        exports = Path(__file__).resolve().parents[1] / "examples/renewal/contracts/providers"
        shutil.copytree(exports, self.draft / "contracts/providers")
        manifest = self.draft / "flow.yaml"
        xml = self.draft / "processes/request.bpmn"
        example = self.draft / "examples/received.json"
        with manifest.open("a") as stream:
            stream.write("\nconnections: {register: breg.licensing, offices: casework.licensing}\n")
        event = self.preview("start", "register.renewal_filed")
        self.assertFalse(event["complete"])
        _, message, start = [f["text"] for f in event["fragments"]]
        edit(xml, "  <process ", f"  {message}\n  <process ")
        original = xml.read_text()
        edit(xml, original[original.index("<startEvent "):original.index("</startEvent>") + len("</startEvent>")],
             start.replace('id="start"', 'id="start" name="Request received"'))
        edit(manifest, "    callers: {page: {}}\n", "")
        (self.draft / "contracts/requests/request.schema.json").unlink()
        case = document(example.read_bytes())
        case["input"] = dict(recordId="fixture:abc", revision=3)
        example.write_text(json.dumps(case))
        self.assertEqual(self.command("test", "draft")["simulation"]["passed"], 1)

        _, _, task, edge, after = self.insertion("finish", "register.read", {
            "recordId": ["start.recordId"], "revision": ["start.revision"]})
        edit(manifest, "    file: processes/request.bpmn",
             "    file: processes/request.bpmn\n    asService: {role: licensing-worker, products: [register]}")
        edit(xml, '<sequenceFlow id="finish" sourceRef="start" targetRef="received"/>',
             "\n    ".join([task, edge, after]))
        reading = dict(status="current", licence="fixture:abc", subject="fixture:file",
                       initiator="fixture:clerk", category="retail", registrationNumber="L-1",
                       currentExpiry="2027-02-01", proposedExpiry="2028-02-01")
        case["events"].append(dict(step="read", response=reading))
        case["expect"].update(route=["start", "read", "received"],
                              calls=[dict(step="read", operation="register.read", values=case["input"])])
        example.write_text(json.dumps(case))
        self.assertEqual(self.command("test", "draft")["simulation"]["passed"], 1)

        review, ns, task, edge, split = self.insertion("continue_flow", "offices.review", {
            "subject": ["read.subject"], "registrationNumber": ["read.registrationNumber"],
            "currentExpiry": ["read.currentExpiry"], "newExpiry": ["read.proposedExpiry"]})
        self.assertTrue(review["impact"]["requiresInitiator"])
        self.assertFalse(review["impact"]["verifiedInitiator"])
        edit(manifest, "[register]", "[register, offices]")
        missing = " ".join(attr for attr in ns.split() if attr not in xml.read_text())
        edit(xml, "<definitions ", f"<definitions {missing} ")
        routes = {route["code"]: route["sequenceFlow"] for route in review["routes"]}
        self.assertEqual(set(routes), {"approved", "rejected", "cancelled", "superseded"})
        for status, link in routes.items():
            target = "received" if status == "approved" else "end_" + status
            split = split.replace(f'id="{link}"', f'id="{link}" targetRef="{target}"')
            if status != "approved":
                split += f'\n    <endEvent id="{target}"/>'
        edit(xml, '<sequenceFlow id="continue_flow" sourceRef="read" targetRef="received"/>',
             "\n    ".join([task, edge, split]))
        approval = dict(status="approved", outcome="renew",
                        completedAt="2027-01-01T12:00:00Z", receipt="fixture:yes")
        case["events"].append(dict(step="review", response=approval))
        case["expect"]["calls"].append(dict(
            step="review", operation="offices.review", policy="licence_renewal", initiator="fixture:clerk",
            values=dict(subject="fixture:file", currentExpiry="2027-02-01", newExpiry="2028-02-01",
                        registrationNumber="L-1")))
        case["expect"]["route"] = ["start", "read", "review", "result", "received"]
        example.write_text(json.dumps(case))
        self.assertEqual(self.command("test", "draft")["simulation"]["passed"], 1)
        self.assertTrue(self.preview("review", "offices.review")["impact"]["verifiedInitiator"])

        # A second read on approval breaks the original assertion. The refusal edge is independent.
        before = inventory(self.draft)
        blocked = self.preview(routes["approved"], "register.read")
        self.assertEqual(blocked["blocker"]["code"], "flow.scaffold.verification")
        self.assertFalse(blocked.get("diff"))
        proposal = self.preview(routes["rejected"], "register.read")
        self.assertTrue(proposal["complete"])
        self.assertNotIn("examples/", proposal["diff"])
        copy = self.home / "proposed"
        shutil.copytree(self.draft, copy)
        subprocess.run(["git", "apply", "-"], input=proposal["diff"], text=True, cwd=copy, check=True)
        self.command("check", "proposed")
        self.assertEqual(self.command("test", "proposed")["simulation"]["passed"], 1)
        case["events"][-1]["response"] = dict(status="rejected", outcome="decline", completedAt="2027-01-01T12:00:00Z")
        case["events"].append(dict(step="read_2", response=reading))
        case["expect"]["calls"].append(dict(step="read_2", operation="register.read", values=case["input"]))
        case["expect"].update(route=["start", "read", "review", "result", "read_2", "end_rejected"],
                              end="end_rejected")
        (copy / "examples/decline.json").write_text(json.dumps(case))
        self.assertEqual(self.command("test", "proposed")["simulation"]["passed"], 2)
        self.assertEqual(inventory(self.draft), before)
