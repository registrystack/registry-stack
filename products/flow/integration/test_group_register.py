# SPDX-License-Identifier: Apache-2.0
"""Verify the grouped licensing fixture independently of the hosted driver."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from uuid import UUID

import group_register as group
import register_runs as register
from projects import read


class RegisterDefinition(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.digest = "sha256:" + "3" * 64
        self.service = dict(products={}, roles={})
        self.dev = dict(audiences={}, people={})
        group.licensing(root, "http://127.0.0.1:4321", self.service, self.dev, self.digest, trigger="group")
        self.project = read(root / "breg/registry.yaml")

    def test_only_the_grouped_answer_contract_changes_in_the_licensing_actions(self):
        original = register.licensing_project(self.digest, answers=("file", "sites"))
        approval = self.project["actions"]["renew_licence"]["commitGuards"]["approval"]
        self.assertEqual(approval.pop("answerGroups", None), {"sites": dict(relationship="sites", maximumItems=2)})
        self.assertEqual(self.project["actions"], original["actions"])
        root = self.project["recordTypes"]["licence"]
        self.assertEqual(root.pop("readPaths"), [dict(id="sites", through="licence-site", to="site", route="sites")])
        self.assertEqual(root, original["recordTypes"]["licence"])
        self.assertEqual(self.dev["externalBreg"]["hooks"]["submissions"]["path"], "/v1/triggers/group/hooks")
        link = self.project["recordTypes"]["licence-site"]
        self.assertEqual([(f["apiName"], f["target"]) for f in link["fields"]],
                         [("licenceId", "licence"), ("siteId", "site")])
        self.assertTrue(all(f["required"] and f["type"] == "reference" for f in link["fields"]))

    def test_separate_owner_and_flow_grants_reveal_the_same_membership_only_through_the_path(self):
        profiles = self.project["accessProfiles"]
        role = "licensing_membership"
        self.assertIn(role, profiles)
        self.assertEqual(profiles[role]["requiredScopes"], ["registry:licensing:membership"])
        self.assertEqual(profiles[role]["requesterClients"], ["licensing-membership"])
        self.assertEqual(self.service["roles"][role], dict(actorKind="service", accessProfiles={"breg": [role]}))
        self.assertEqual(self.dev["people"]["membership-worker"],
                         dict(subject="licensing-membership", client="licensing-membership", roles=[role]))
        for name in (role, "licensing_read", "licensing_write"):
            grants = profiles[name]["permissions"]
            [record] = grants["records"]
            self.assertEqual(record["recordType"], "licence")
            self.assertEqual(record["operations"], ["get"])
            self.assertEqual(record["rowBoundaries"], "unrestricted")
            self.assertEqual(record["readPaths"], [dict(path="sites", readableFields=["name"])])
            if name == "licensing_write":
                self.assertEqual(record["readableFields"], ["status"])
                self.assertEqual([a["action"] for a in grants["actions"]], ["renew_licence"])
            else:
                self.assertNotIn("actions", grants)
                self.assertEqual(set(record["readableFields"]),
                                 {"registration-number", "category", "current-expiry", "proposed-expiry",
                                  "first-submitted-at", "submitter-issuer", "submitter-claim", "submitter-subject"})
        self.assertNotIn("licensing-membership", profiles["licensing_read"]["requesterClients"])
        clerk = profiles["licensing_clerk"]["permissions"]["records"]
        self.assertEqual({r["recordType"]: r["operations"] for r in clerk},
                         {"licence": ["reference"], "site": ["create", "get"], "licence-site": ["create", "get"]})

    def test_flow_variant_uses_the_pinned_relationship_and_no_general_site_query(self):
        meta = dict(id="licensing", revision="sha256:" + "1" * 64)
        variant = group.sites_variant(meta)
        self.assertEqual(variant["settings"], dict(projection="sites"))
        binding = variant["register"]
        self.assertEqual((binding["source"], binding["registryRevision"]), ("licensing", meta["revision"]))
        self.assertEqual(binding["collection"], dict(
            recordType="site", route="sites", dataset="licensing", output="sites", status="current",
            identity="site", version="version", fields=dict(name="name"), maximumItems=2,
            maximumBytes=32768, maximumPages=1, pageSize=2, request={
                "type": "relationship", "sourceRecordType": "licence", "sourceRoute": "licences",
                "path": "sites", "route": "sites", "from": "licence"}))
        with self.assertRaises(ValueError):
            group.sites_variant(dict(meta, id="other"))


RECORD, B, C, A, LINK_A, LINK_B, LINK_C = (str(UUID(int=n)) for n in range(1, 8))
PATH = "/v1/records/licences/" + RECORD + "/sites?accessProfile=licensing_membership"


def row(key, **data):
    return dict(recordId=key, revisionId="1", domainData=data)


def page(*rows):
    return dict(meta=dict(registryId="licensing", datasetId="licensing", recordTypeId="site"),
                pageInfo=dict(nextCursor=None), items=list(rows))


class RegisterRequests(unittest.TestCase):
    def test_clerk_links_before_filing_and_adds_one_member_without_changing_the_filing(self):
        number, category, proposed = register.CASES[0]
        initial = dict(registrationNumber=number, category=category, currentExpiry=register.CURRENT)
        filed = dict(data=dict(row(RECORD, **initial, status="filed", proposedExpiry=proposed), revisionId="2"))
        create = dict(results=dict(licence=dict(recordId=RECORD, revision=1)))
        file = dict(results=dict(licence=dict(recordId=RECORD, revision=2)))
        conditions = dict(preconditions=dict(licence="pinned"))
        a, b, c = row(A, name="A"), row(B, name="B"), row(C, name="C")
        two, three = page(b, a), page(b, c, a)
        service = Mock()
        responses = [
            create, create,
            dict(data=a), dict(data=row(LINK_A, licenceId=RECORD, siteId=A)),
            dict(data=b), dict(data=row(LINK_B, licenceId=RECORD, siteId=B)),
            two, conditions, file, file, filed, two,
            filed, two, dict(data=c), dict(data=row(LINK_C, licenceId=RECORD, siteId=C)), three, filed,
        ]
        service.request.side_effect = [(200, response, {}) for response in responses]
        filing = group.file_renewal(service, number, category, proposed)
        self.assertEqual(filing.record, RECORD)
        self.assertEqual(filing.sites, (group.Site(B, 1, "B"), group.Site(A, 1, "A")))
        self.assertEqual(group.add_site(service, filing), (filing.sites[0], group.Site(C, 1, "C"), filing.sites[1]))
        calls = service.request.call_args_list
        self.assertEqual(len(calls), len(responses))
        self.assertEqual(calls[0].kwargs["body"], dict(input=initial))
        self.assertEqual(calls[7].args[1], "/v1/actions/file_renewal/target-conditions")
        self.assertEqual(calls[8].kwargs["body"], dict(**conditions, input=dict(licenceId=RECORD, proposedExpiry=proposed)))
        for i in (0, 8):
            self.assertEqual(calls[i + 1].kwargs["body"], dict(lookupReceipt=calls[i].kwargs["body"]))
            self.assertEqual(calls[i + 1].kwargs["key"], calls[i].kwargs["key"])
        for i in (6, 11, 13, 16):
            self.assertEqual(calls[i].args, ("breg", PATH, "membership-worker"))
        for i, site in ((2, A), (4, B), (14, C)):
            self.assertEqual(calls[i].args, ("breg", "/v1/records/sites?accessProfile=licensing_clerk", "clerk"))
            link = calls[i + 1]
            self.assertEqual(link.args, ("breg", "/v1/records/licence-sites?accessProfile=licensing_clerk", "clerk"))
            self.assertEqual(link.kwargs["body"], dict(data=dict(licenceId=RECORD, siteId=site)))
            for change in (calls[i], link):
                self.assertEqual(change.kwargs["method"], "POST")
                self.assertEqual(change.kwargs["expected"], (201,))
        self.assertEqual(len({calls[i].kwargs["key"] for i in (0, 2, 3, 4, 5, 8, 14, 15)}), 8)

    def test_refuse_partial_unordered_duplicate_or_invalid_membership(self):
        a, b = row(A, name="A"), row(B, name="B")
        for invalid in (page(a, b), page(a, a), page(dict(a, revisionId="0")), page(dict(a, revisionId="01")),
                        page(row(A, name="A", extra=True)), dict(page(b, a), pageInfo=dict(nextCursor="more")),
                        dict(page(b, a), meta=dict(registryId="licensing", datasetId="licensing", recordTypeId="other"))):
            service = Mock()
            service.request.return_value = (200, invalid, {})
            with self.assertRaises(AssertionError):
                group.members(service, RECORD)

    def test_stale_filing_or_membership_stops_before_writing(self):
        filing = group.Filing(RECORD, (group.Site(B, 1, "B"), group.Site(A, 1, "A")))
        root = dict(row(RECORD, status="filed"), revisionId="2")
        a, b = row(A, name="A"), row(B, name="B")
        for record, sites in ((dict(root, revisionId="3"), page(b, a)), (root, page(b)),
                              (root, page(b, dict(a, revisionId="2"))), (root, page(b, row(C, name="A")))):
            service = Mock()
            service.request.side_effect = [(200, dict(data=record), {}), (200, sites, {})]
            with self.assertRaises(AssertionError):
                group.add_site(service, filing)
            self.assertTrue(all("method" not in request.kwargs for request in service.request.call_args_list))
