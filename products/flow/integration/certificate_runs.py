# SPDX-License-Identifier: Apache-2.0
"""Exercise one authorised certificate delivery and a separate refusal."""

import json
from datetime import datetime, timedelta

from delivery import (NAME, PHONE, PRIVATE, PUBLIC, assert_inbox, check_pdf, digest, download,
                      inbox, reject_leaks, verify_access)
from projects import read
from receiver import wait_for
from reviews import staff_queue
from services import exchange
from verifier import REJECT

PACKAGE = "sha256:b243046084e4fd549939270cfa8d58a5fd4db9dc5ebfeb00816ca99dee7ed3e1"
EXPORTS = {
    "casework.municipal": "d3beae4803dc43db617cadef3ce2805d4a99e6f82931d8606169265d065cda8d",
    "documents.municipal": "6adf910be4204892412c87ea0ec1ed69977150f079446571aa37b0a2aff6bde6",
    "messaging.counter": "c867bf751fe436d49331a2a3cf8a9fc5194669f288328f0b3b96f75d00a11d2b",
    "render.certificates": "6399d5dd9aab0c93ee229a7678acd78befebd221047470cfd51ec0cfd37f1fad",
    "service.counter": "85ce9008646a9f39a8483d50bbe73f753a6aca7e81c125cbaaafc25916fd922c",
}
DOCUMENT_PIN = dict(id="issued_certificates", version="1",
                    digest="sha256:5cd581b9c9285e5f26cf3264cd19c17af95125211735ffb2cfaf6d87f9709ae3")
OFFICE_PIN = dict(id="certificate", version="1",
                  digest="sha256:a0767c5df180a84708569851b415d0c3fb231880c601a88ac940aa0b71300b88")
CLIENT = "counter-intake"
ROLE = "certificate-worker"


def document_binding(policy):
    # This fixture uses only ASCII keys, strings, booleans and small integers.
    envelope = dict(schema="registry-documents-document-policy/v1", id=DOCUMENT_PIN["id"], policy=policy)
    raw = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
    if digest(raw) != DOCUMENT_PIN["digest"]:
        raise ValueError("unexpected certificate document policy")
    return DOCUMENT_PIN


def contact_bindings(issuer):
    return [dict(issuer=issuer, subject=CLIENT, application="certificate-" + name,
                 recipient=person, contact="contact-" + name, phone=PHONE)
            for name, person in [("one", "starter-staff"), ("two", "other-reader"),
                                 ("three", "starter-staff")]]


def start_body(service, row):
    """What the intake sends. It answers for the recipient and for where that person signs in."""
    return dict(application=row["application"], name=NAME, recipient=row["recipient"],
                recipientSignInIssuer=service.sign_in_issuer("documents-staff"), contact=row["contact"])


def verify_grant(grant, document, version, issuer):
    assert grant["grantee"] == {"kind": "human", "subject": "starter-staff", "issuer": issuer}
    assert grant["documentId"] == document and grant["versionId"] == version
    assert grant["state"] == "active"
    expires, issued = (datetime.fromisoformat(grant[name]) for name in ("expiresAt", "issuedAt"))
    assert expires - issued == timedelta(hours=48)


def custodian(dev):
    subject = dev["people"]["documents-reader"]["subject"]
    if subject != "office":
        raise ValueError("unexpected reserving service identity")
    return subject


def configure(service, env, provider, roles, issuer):
    dev = read(service.source / "dev.yaml")
    provider("intake", "service.counter")
    roles[CLIENT] = dict(actorKind="service", accessProfiles={"flow": ["intake"]})
    profiles = {}
    roles[ROLE] = dict(actorKind="service", accessProfiles=profiles)
    for alias, product, identity, actor, profile, operations in (
        ("offices", "casework", "casework.municipal", ROLE, "producer", ["review"]),
        ("renderer", "document-generation", "render.certificates", "document-generation-reader", "render", ["render"]),
        ("store", "documents", "documents.municipal", "documents-reader", "custodian-app",
         ["reserve_and_upload", "grant"]),
        ("notices", "notifications", "messaging.counter", "notifications-case-system", "case-notices", ["send"]),
    ):
        # Authorize the current product while retaining the pinned provider identity.
        profiles[product] = [profile]
        grants = {}
        for operation in operations:
            name = operation.upper() + "_TOKEN"
            env[name] = service.token(actor)["Authorization"].split(" ", 1)[1]
            grants[operation] = dict(profile=profile, role=ROLE, tokenRef="secret:env/" + name,
                                     attemptTimeoutMilliseconds=60000)
        provider(alias, identity, endpoint=service.origins[product],
                 audience=dev["audiences"][product], operations=grants)

    policy = read(service.source / "documents/documents.yaml")["documentPolicies"][DOCUMENT_PIN["id"]]
    binding = document_binding(policy)
    [active] = service.request("documents", "/v1/document-policies", "documents-reader")[1]["items"]
    assert active["id"] == binding["id"] and active["version"] == binding["version"]
    # Read the active package before dispatch. No preflight rendering or upload.
    catalog = service.request("document-generation", "/v1/document-types", "document-generation-reader")[1]
    assert any(t["id"] == "certificate" and t["version"] == 2 for t in catalog["documentTypes"])
    bundle = catalog["bundleHash"]
    assert len(bundle) == 64 and all(c in "0123456789abcdef" for c in bundle)
    env["CONTACTS"] = json.dumps(contact_bindings(issuer), separators=(",", ":"))
    return dict(producerId="registry", source="counter", officePolicy=OFFICE_PIN,
                renderPackageDigest="sha256:" + bundle, documentPolicy=binding,
                custodian=custodian(dev), contactsRef="secret:env/CONTACTS",
                contactsDigest=digest(env["CONTACTS"].encode()), budgetSeconds=3600)


def begin(host, body, key, token="INTAKE"):
    headers = {"Authorization": "Bearer " + host.env[token], "Idempotency-Key": key}
    path = "/v1/flows/approve_document/runs"

    def post():
        return exchange(host.origin, path, headers, method="POST", body=body, expected=(202,))[1]

    first = post()
    assert post() == first
    reject_leaks(first, NAME, PHONE, PRIVATE)
    assert host.status(first)["version"] == first["version"]
    return first


def tasks(service):
    path = "/v1/review-tasks?queue=certificates"
    return service.request("casework", path, "staff")[1]["items"]


def decide(service, host, admission, body, accepted):
    def loaded():
        assert host.status(admission)["state"] not in ("blocked", "failed", "completed")
        return tasks(service)

    [task] = wait_for(loaded, 90)
    request = task["requestId"]
    path = "/v1/review-tasks/" + task["taskId"]
    result_path = "/v1/review-requests/" + request + "/result"
    service.request("casework", result_path, ROLE, expected=(202,))
    claim = service.request("casework", path + "/claim", "staff", key="claim-" + request,
                            method="POST", revision=task["revision"])[1]
    context = service.request("casework", path + "/context", "staff")[1]
    assert context["context"]["snapshot"] == {"name": body["name"]}
    assert context["policy"] == OFFICE_PIN
    assert context["subject"]["id"] == body["application"]
    assert context["subject"]["version"] == admission["run"]
    reject_leaks(context, PHONE, PRIVATE, body["recipient"], body["contact"])
    decision = (dict(type="approve", outcome="approved") if accepted else
                dict(type="reject", outcome="rejected", reason=PRIVATE, publicReason=PUBLIC))
    for _ in range(2):
        service.request("casework", path + "/decisions", "staff", key="decision-" + request,
                        method="POST", body=dict(decision=decision), revision=claim["revision"],
                        expected=(204,))
    result = service.request("casework", result_path, ROLE)[1]
    assert result == service.request("casework", result_path, ROLE)[1]
    assert result["subject"] == context["subject"] and result["policy"] == OFFICE_PIN
    assert result["outcome"] == decision["outcome"] and result["requestId"] == request
    assert result.get("publicReason") == decision.get("publicReason")
    reject_leaks(result, NAME, PHONE, PRIVATE)
    print("Certificate review", request, result["resultId"], result["submissionDigest"], flush=True)
    return task["requesterReference"], result


def compare_store(rows, verdicts):
    assert len(rows) == len(verdicts)
    for item, (content_digest, verdict) in zip(rows, verdicts, strict=True):
        assert item["policy"] == DOCUMENT_PIN
        assert item["version"]["expectedDigest"] == content_digest
        assert item["version"]["status"] == {"approved": "ready", "rejected": "rejected"}[verdict]


def check_receipts(keys, receipts, lookups, results, saved):
    from permit_loss import check_lookup, check_review_recovery

    assert len(keys) == len(set(keys)) == len(receipts) == len(results) == 3
    assert {row[2] for row in lookups} == set(keys) == set(saved)
    assert len({receipt["requestId"] for receipt in receipts}) == len(keys)
    for key, receipt, (reference, result) in zip(keys, receipts, results, strict=True):
        assert reference == key
        check_lookup([key], [row for row in lookups if row[2] == key], receipt)
        check_review_recovery([receipt], result)
        assert saved[key] == receipt


def run_certificate(host, service, body, outcome):
    admission = begin(host, body, body["application"])
    decision = decide(service, host, admission, body, outcome != "refused")
    status = host.completed(admission, outcome, None)
    assert begin(host, body, body["application"]) == admission
    reject_leaks(status, NAME, PHONE, PRIVATE)
    assert not tasks(service)
    return decision


def exercise_documents(host, service, issuer, verdicts, *, recovery=None):
    staff_queue(service, "certificates", "certificate-office", ["staff"])
    first, second, rejected = [start_body(service, row) for row in contact_bindings(issuer)]

    rejected["name"] = REJECT
    cases = [(first, "delivered"), (second, "refused"), (rejected, "document_rejected")]
    if recovery:
        import psycopg

        loss, db = recovery
        _, receipts, (keys, lookups) = loss
        results = [run_certificate(host, service, body, outcome) for body, outcome in cases]
        with psycopg.connect(db["RSTACK_DEV_DATABASE_URL"], sslmode="verify-full",
                             sslrootcert=db["RSTACK_DEV_DATABASE_CA"],
                             options="-c default_transaction_read_only=on") as connection:
            saved = connection.execute(
                "SELECT operation_key, receipt FROM registry_flow.flow_delivery_attempts "
                "WHERE operation_key = ANY(%s)", (keys,)).fetchall()
        check_receipts(keys, receipts, lookups, results, dict(saved))
        assert [verdict for _, verdict in verdicts] == ["approved", "rejected"]
        print(f"Recovered {len(keys)} original certificate reviews with {len(lookups)} receipt reads")
        return

    def grants(actor):
        return service.request("documents", "/v1/document-grants", actor)[1]["items"]

    def documents():
        page = service.request("documents", "/v1/documents", "documents-reader")[1]
        assert not page.get("nextCursor")
        return page["items"]

    assert inbox(service) == [] and grants("documents-staff") == [] and documents() == []
    # An identical phone does not make these two authorised recipients interchangeable.
    for index, (body, token) in enumerate([
        (dict(first, recipient=second["recipient"]), "INTAKE"),
        (dict(first, application=second["application"]), "INTAKE"),
        (dict(first, contact=second["contact"]), "INTAKE"),
        (first, "OTHER_INTAKE"),
    ]):
        run = begin(host, body, f"mismatch-{index}", token)
        wait_for(lambda: host.status(run)["state"] == "blocked", 60)
        assert not tasks(service) and not inbox(service)
        assert not grants("documents-staff") and not grants("other-reader") and not documents()

    for body, outcome in cases:
        _, result = run_certificate(host, service, body, outcome)
        if outcome == "delivered":
            [grant] = grants("documents-staff")
            document, version = grant["documentId"], grant["versionId"]
            verify_grant(grant, document, version, service.sign_in_issuer("documents-staff"))
            content = download(service, document, version, "documents-staff")
            check_pdf(content, NAME)
            assert verify_access(service, document, version, content) == grant
            owner = service.request("documents", "/v1/documents/" + document, "documents-reader")[1]
            assert owner["version"]["expectedDigest"] == digest(content)
            assert owner["version"]["status"] == "ready" and owner["version"]["id"] == version
            assert_inbox(inbox(service), [document])
            assert verdicts == [(digest(content), "approved")]
            print("Verified document", document, version, digest(content), flush=True)
        else:
            assert grants("documents-staff") == [grant] and not grants("other-reader")
            assert_inbox(inbox(service), [document, PUBLIC])
            if outcome == "document_rejected":
                assert len(verdicts) == 2 and verdicts[1][1] == "rejected"
                assert verdicts[0][0] != verdicts[1][0]
            else:
                assert result["publicReason"] == PUBLIC and len(verdicts) == 1
        rows = documents()
        compare_store(rows, verdicts)
        if outcome == "document_rejected":
            for actor in ("documents-staff", "other-reader"):
                download(service, rows[-1]["id"], rows[-1]["version"]["id"], actor, expected=(404,))
    service.request("documents", "/v1/document-grants/" + grant["id"], "documents-reader",
                    method="DELETE", expected=(200,))
    download(service, document, version, "documents-staff", expected=(404,))
    assert not grants("documents-staff")
