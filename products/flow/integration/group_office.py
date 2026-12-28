# SPDX-License-Identifier: Apache-2.0
"""Submitted licence checks and a decision over the register's complete site list."""

import human_runs as office
import licensing
import register_runs as register
from projects import closed, read, write
from services import loopback


def findings_office(root, bin_dir, *, issuer=office.ISSUER):
    """Pin the answer policies with the actual issuer before compiling the decision."""
    service, dev, probe = office.licensing_office(root)
    location = root / "casework/casework.yaml"
    model = read(location)
    policies = model["reviewPolicies"]
    check, visit = policies["filing_check"], policies["site_visit"]
    decision = policies["licence_renewal"]
    model["reviewPolicies"] = dict(check_file=check, visit=visit, licence_renewal=decision)
    dev["issuer"] = issuer
    model["trustedProducers"]["flow"].update(issuer=issuer, trustedInitiatorIssuer=issuer,
                                             reviewPolicies=list(model["reviewPolicies"]))

    def outcome(label):
        return dict(label=label, settlement="answered", reasonRequired=False, publicReason="none")

    # The answer is the outcome. The decision holder sees only final findings
    # supplied by Casework, without a producer-supplied result or proof fields.
    for policy in (check, visit):
        del policy["resultSchema"]
        policy["outcomes"] = dict(clear=outcome("Clear"), blocked=outcome("Blocked"),
                                  unavailable=outcome("Unable to check"))
    visit["displaySchema"] = closed(registrationNumber=office.REGISTRATION,
                                    name=dict(type="string", minLength=1, maxLength=64))
    visit["outcomes"]["revisit"] = outcome("Request another visit")
    write(location, model)
    pins = licensing.policies(root, bin_dir)

    def role(name, cardinality, **options):
        pin = pins[name]
        if pin["id"] != name or pin["version"] != model["reviewPolicies"][name]["version"]:
            raise ValueError("unexpected answer policy")
        return dict(policy=pin, procedure=name, step="ask", cardinality=cardinality, outcomes=["clear"],
                    question=dict(registrationNumber="registrationNumber"), **options)

    decision["answerRoles"] = dict(
        file=role("check_file", "one"),
        sites=role("visit", "each", relationship="sites", maximumItems=2,
                   revisit=dict(outcome="revisit", maximumPasses=3)))
    write(location, model)
    final = licensing.policies(root, bin_dir)
    if (any(final[name] != pins[name] for name in ("check_file", "visit"))
            or final["licence_renewal"]["digest"] == pins["licence_renewal"]["digest"]):
        raise ValueError("expected stable answer policies and a newly bound decision")
    return service, dev, probe


def group_sources(base_url, token_ref, registry_revision):
    """Use the office's own read-only membership credential and the checked BReg revision."""
    loopback(base_url)
    if not token_ref.startswith(("secret:env/", "secret:file/")):
        raise ValueError("expected a membership credential reference")
    return dict(licence_renewal=dict(
        baseUrl=base_url, tokenRef=token_ref, profile="licensing_membership", source="licensing",
        registryRevision=registry_revision, recordType="licence", procedure="renewal", step="decide",
        subjectFields=list(register.FILED), issuerField="submitterIssuer", claimField="submitterClaim",
        subjectField="submitterSubject", firstSubmittedAt="firstSubmittedAt"))
