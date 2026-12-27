# SPDX-License-Identifier: Apache-2.0
"""Operator pins, renamed renewal paths and independent owner observations."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import hosted
import licensing
from projects import project


NAMES = ("licences", "reviewers", "licence_application")


def candidate():
    def step(kind, reference="", settings=None, **inputs):
        return dict(kind=kind, reference=reference, settings=settings or {}, outgoing=[],
                    inputs={k: {"from": v} for k, v in inputs.items()})

    steps = dict(
        notice=step("event", "licences.renewal_filed", dict(version="1")),
        lookup=step("service", "licences.read", dict(projection="renewal"),
                    recordId="notice.recordId", revision="notice.revision"),
        decide=step("user", "reviewers.review", dict(policy="licence_renewal", office="licensing", version="1"),
                    subject="lookup.subject", registrationNumber="lookup.registrationNumber",
                    currentExpiry="lookup.currentExpiry", newExpiry="lookup.proposedExpiry"),
        choose=step("split"),
        update=step("service", "licences.action", dict(action="renew_licence"),
                    licence="lookup.licence", subject="lookup.subject",
                    approval="decide.receipt", newExpiry="lookup.proposedExpiry"),
        renewed=step("end"), done=step("end"), stopped=step("end"), replaced=step("end"))
    steps["decide"]["initiator"] = "lookup.initiator"
    routes = {}
    for name, item in steps.items():
        item["id"] = name
    for source, target, code in (("notice", "lookup", None), ("lookup", "decide", None),
                                 ("decide", "choose", None), ("choose", "done", "rejected"),
                                 ("choose", "stopped", "cancelled"), ("choose", "update", "approved"),
                                 ("choose", "replaced", "superseded"), ("update", "renewed", None)):
        edge = "to_" + target
        steps[source]["outgoing"].append(edge)
        routes[edge] = dict(id=edge, source=source, target=target)
        if code:
            routes[edge]["condition"] = dict(field="decide.status", code=code)
    grant = dict(role="licensing-worker", products=["reviewers", "licences"])
    process = dict(id=NAMES[2], definition=dict(asService=grant), start="notice", steps=steps, routes=routes)
    return dict(processes={NAMES[2]: process}, contracts=dict(licences=dict(provider="breg.licensing"),
                                                             reviewers=dict(provider="casework.licensing")))


class RenewalCandidateTests(unittest.TestCase):
    def test_filer_uses_only_the_credential_for_each_product(self):
        from services import Owners
        owner = object.__new__(Owners)
        owner.run, owner.roles = "registration", {}
        with tempfile.TemporaryDirectory() as directory:
            credentials = []
            for product in ("casework", "breg"):
                path = Path(directory) / product
                path.write_text("Example: " + product + "\n")
                path.chmod(0o600)
                credentials.append(dict(product=product, header_file=path))
            owner.dev = lambda *_: dict(credentials=credentials)
            for product in ("breg", "casework", "breg"):
                self.assertEqual(owner.token("clerk", product), {"Example": product})
            with self.assertRaises(ValueError):
                owner.token("clerk")

    def test_operator_retains_roles_native_exports_and_hook_path(self):
        examples = Path(__file__).resolve().parents[1] / "examples/renewal"
        pin = "sha256:" + "1" * 64
        policy = dict(id="licence_renewal", version="1", digest=pin)
        event = dict(destinationId="submissions", eventId="renewal_filed", dataSchema="owner")
        reports = [dict(explanation=dict(deliveries=[event])), dict(registryRevision=pin),
                   dict(explanation=dict(actions=[dict(id="renew_licence", revision=pin)]))]
        with (tempfile.TemporaryDirectory() as root, licensing.renewal_bindings(*NAMES),
              patch.object(licensing, "policies", return_value={"licence_renewal": policy}),
              patch.object(licensing, "report", side_effect=reports)):
            origin = "http://127.0.0.1:4141"
            source = project(Path(root), "renewal", origin, Path("."))
            path = hosted.read(source / "dev.yaml")["externalBreg"]["hooks"]["submissions"]["path"]
            self.assertEqual(path, "/v1/triggers/licence_application/hooks")
            service = SimpleNamespace(source=source, run="example", bin_dir=Path("."),
                                      origins=dict(casework=origin, breg=origin),
                                      token=lambda who: dict(Authorization="Bearer synthetic"))
            env = {}
            config, roles, hook = hosted.installation("renewal", service, examples, env, None)
            self.assertEqual(config["hooks"], {NAMES[2]: hook})
            self.assertNotIn("permit", config)
            self.assertEqual(set(roles), {"licensing-worker", "flow-operator"})
            self.assertEqual(set(config["providers"]), set(NAMES[:2]))
            for name, owner, operations in (("licences", "breg", {"read", "action"}),
                                            ("reviewers", "casework", {"review"})):
                entry = config["providers"][name]
                self.assertEqual(entry["provider"], owner + ".licensing")
                export = examples / "contracts/providers" / (entry["provider"] + ".json")
                self.assertTrue(env[entry["contractRef"].removeprefix("secret:env/")].encode() == export.read_bytes())
                self.assertEqual(set(entry["operations"]), operations)
                self.assertTrue(all(op["role"] == "licensing-worker" for op in entry["operations"].values()))

    def test_only_the_operator_supplies_aliases_and_hook(self):
        service = SimpleNamespace(bin_dir=Path("."), source=Path("."), run="example")
        delivery = dict(destinationId="submissions", eventId="renewal_filed", dataSchema="owner")
        with patch.object(licensing, "report", return_value=dict(explanation=dict(deliveries=[delivery]))):
            with licensing.renewal_bindings(*NAMES):
                trigger, hook = licensing.hook_binding("renewal", service)
                self.assertEqual((trigger, hook["provider"]), (NAMES[2], NAMES[0]))
                self.assertEqual(hook["projection"], dict(recordId="data.recordId", revision="revision"))
                self.assertEqual(hook["hmacSha256KeyRef"], "secret:env/EVENT_KEY")
                self.assertEqual(licensing.hook_binding("renewal-class", service)[0], "renewal_class")
            trigger, hook = licensing.hook_binding("renewal", service)
            self.assertEqual((trigger, hook["provider"]), ("renewal", "register"))
        with self.assertRaises(ValueError):
            licensing.renewal_route(candidate())
        for names in [("only-one",), ("same", "same", "filing"), ("office", "licences", "../other")]:
            with self.assertRaises(ValueError), licensing.renewal_bindings(*names):
                self.fail("unsafe binding accepted")

    def test_routes_follow_the_decision_even_if_declined_end_is_named_done(self):
        with licensing.renewal_bindings(*NAMES):
            route = licensing.renewal_route(candidate())
            self.assertEqual((route.read, route.review, route.action), ("lookup", "decide", "update"))
            self.assertEqual((route.approved, route.rejected), ("renewed", "done"))
            plan = candidate()
            process = plan["processes"][NAMES[2]]
            process["steps"]["choose"]["default"] = "to_done"
            del process["routes"]["to_done"]["condition"]
            self.assertEqual(licensing.renewal_route(plan), route)

    def test_approved_route_may_recheck_its_matching_outcome(self):
        plan = candidate()
        process = plan["processes"][NAMES[2]]
        steps, routes = process["steps"], process["routes"]
        routes["to_update"]["target"] = "verify"
        steps["verify"] = dict(id="verify", kind="split", reference="", outgoing=["yes", "no"])
        for edge, code, target in (("yes", "renew", "update"), ("no", "decline", "stopped")):
            routes[edge] = dict(id=edge, source="verify", target=target,
                                condition=dict(field="decide.outcome", code=code))
        with licensing.renewal_bindings(*NAMES):
            self.assertEqual(licensing.renewal_route(plan), licensing.renewal_route(candidate()))
            for edge, field, value in (("yes", "field", "lookup.outcome"),
                                       ("yes", "code", "other"), ("no", "code", "renew")):
                with patch.dict(routes[edge]["condition"], {field: value}), self.assertRaises(ValueError):
                    licensing.renewal_route(plan)
            with patch.dict(routes["no"], target="update"), self.assertRaises(ValueError):
                licensing.renewal_route(plan)

    def test_installed_plan_must_use_the_pinned_profiles_and_files(self):
        with licensing.renewal_bindings(*NAMES) as names:
            route = licensing.renewal_route(candidate())
        config = dict(providers=dict(licences=dict(expectedDigest="first"), reviewers=dict(expectedDigest="second")))

        def step(operation, profile, digest):
            return dict(operation=operation, profile=profile, providerDigest=digest,
                        native=dict(project="licensing"), serviceRole="licensing-worker")

        steps = dict(lookup=step("licences.read", "licensing_read", "first"),
                     decide=step("reviewers.review", "licensing_producer", "second"),
                     update=step("licences.action", "licensing_write", "first"))
        plan = dict(packageDigest="reviewed", eventTriggers=[names.trigger],
                    operations=[s["operation"] for s in steps.values()],
                    processes={names.trigger: dict(steps=steps)})
        hosted.check_renewal_plan(plan, config, "reviewed", names, route)
        for change in (dict(profile="licensing_write"), dict(providerDigest="first"), dict(serviceRole="other")):
            with patch.dict(steps["decide"], change), self.assertRaises(AssertionError):
                hosted.check_renewal_plan(plan, config, "reviewed", names, route)
        with self.assertRaises(AssertionError):
            hosted.check_renewal_plan(plan, dict(config, permit={}), "reviewed", names, route)

    def test_wrong_owner_scope_trigger_or_meaning_refused(self):
        for change in (
                lambda p, x: x["definition"]["asService"].update(role="other"),
                lambda p, x: p["contracts"]["licences"].update(provider="breg.other"),
                lambda p, x: p["contracts"].update(other=dict(provider="breg.licensing")),
                lambda p, x: x["steps"]["notice"].update(reference="licences.other"),
                lambda p, x: x["steps"]["lookup"]["inputs"].update(revision={"value": "2"}),
                lambda p, x: x["steps"]["decide"]["settings"].update(policy="other"),
                lambda p, x: x["steps"]["decide"]["inputs"].update(newExpiry={"from": "lookup.currentExpiry"}),
                lambda p, x: x["steps"]["update"]["inputs"].update(approval={"value": "external"}),
                lambda p, x: x["steps"]["update"]["inputs"].update(newExpiry={"from": "lookup.currentExpiry"}),
                lambda p, x: x["routes"]["to_done"].update(target="update"),
                lambda p, x: x["routes"]["to_update"]["condition"].update(code="rejected"),
                lambda p, x: x["steps"].update(extra=x["steps"]["lookup"])):
            plan = candidate()
            change(plan, plan["processes"][NAMES[2]])
            with self.subTest(change=change), licensing.renewal_bindings(*NAMES), self.assertRaises(ValueError):
                licensing.renewal_route(plan)

    def test_only_one_confirmed_effect_per_expected_step_and_event(self):
        with licensing.renewal_bindings(*NAMES):
            route = licensing.renewal_route(candidate())
        result = dict(status="approved", resultId="proof")
        event = dict(eventId="event", revision=2)
        filing = dict(recordId="record", revision=2)
        read = ("lookup", "confirmed", event, filing,
                dict(filing, submission=dict(firstSubmittedAt="2026-02-01T15:30:00Z")), 1)
        review = ("decide", "confirmed", event, None, dict(result=result), 1)
        receipt = dict(action="renew_licence", applicationId="mutation",
                       results=dict(licence=dict(recordType="licence", recordId="record", revision=3)))
        action = ("update", "confirmed", event, dict(approval="proof", newExpiry="2028-01-31"), receipt, 1)

        def verify(rows):
            hosted.check_renewal_effects(rows, route, event, "record", "2028-01-31", result)

        verify([review, read, action])
        for rows in ([read, read, review, action], [read, review], [read, review, action, action],
                     [("lookup", "confirmed", dict(event, eventId="other"), *read[3:]), review, action],
                     [(*read[:3], dict(filing, revision=1), *read[4:]), review, action],
                     [(*read[:4], dict(filing), 1), review, action],
                     [(*read[:5], 2), review, action],
                     [read, review, (*action[:3], dict(approval="other", newExpiry="2028-01-31"), *action[4:])],
                     [read, review, (*action[:4], dict(receipt, action="other"), 1)]):
            with self.assertRaises(AssertionError):
                verify(rows)
        result["status"] = "rejected"
        verify([read, review])
        with self.assertRaises(AssertionError):
            verify([read, review, action])
