# SPDX-License-Identifier: Apache-2.0
"""Owner API probes for the certificate fixture. No worker state is written here."""

import json
import subprocess
from urllib.parse import urlsplit

from owner_http import digest
from receiver import wait_for
from services import exchange

PHONE = "+15555550100"
PRIVATE = "internal-reason-canary"
PUBLIC = "Venue unavailable"
NAME = "Example Citizen"
ISSUED = "2026-01-01T00:00:00Z"


def reject_leaks(data, *values):
    encoded = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
    if any(v.encode() in encoded for v in values):
        raise AssertionError("unexpected disclosure")


def assert_inbox(sent, messages):
    assert [s["provider"] for s in sent] == ["sms-gateway"] * len(messages)
    assert [s["body"] for s in sent] == [
        dict(channel="sms", to=PHONE, text=text, **{"from": "Registry"}) for text in messages
    ]


def inbox(service):
    gateway = service.report["sinks"]["sms-gateway"]["url"]
    return exchange(gateway, urlsplit(gateway).path or "/")[1]["sent"]


def check_pdf(content, *expected):
    assert content.startswith(b"%PDF-")
    extracted = subprocess.run(["pdftotext", "-", "-"], input=content, capture_output=True,
                               timeout=15, check=True).stdout
    assert all(value.encode() in extracted for value in expected)
    for data in (content, extracted):
        reject_leaks(data, PRIVATE, PHONE, "socialLevel", "issuerToken")


def render(service):
    body = dict(locale="en", issuedAt=ISSUED, data={"name": NAME})
    def call(request, expected=(200,)):
        return service.request("document-generation", "/v1/render/certificate", "document-generation-reader",
                               method="POST", body=request, expected=expected)

    _, error, _ = call(dict(body, data={"name": NAME, "unexpected": PRIVATE}), (400, 422))
    reject_leaks(error, PRIVATE)
    _, content, headers = call(body)
    assert headers.get_content_type() == "application/pdf"
    assert headers["X-Registry-Document-Version"] == "certificate v2"
    assert headers["X-Registry-Pdf-Digest"] == digest(content)
    assert headers["X-Registry-Warning-Count"] == "0"
    check_pdf(content, NAME)
    assert call(body)[1] == content
    return content


def download(service, document, version, person, expected=(200,)):
    path = f"/v1/documents/{document}/versions/{version}/content"
    return service.request("documents", path, person, expected=expected)[1]


def verify_access(service, document, version, content):
    assert download(service, document, version, "documents-staff") == content
    download(service, document, version, "other-reader", expected=(404,))
    def received(person):
        return service.request("documents", "/v1/document-grants", person)[1]["items"]
    [grant] = received("documents-staff")
    assert received("other-reader") == []
    return grant


def store(service, content):
    def call(path, **options):
        return service.request("documents", path, "documents-reader", **options)[1]
    command = dict(policyId="issued_certificates", custodian={"subject": "office"},
                   expectedDigest=digest(content), length=len(content), mediaType="application/pdf")
    reserve = dict(method="POST", body=command, key="reserve-one", expected=(201,))
    reservation = call("/v1/documents", **reserve)
    assert call("/v1/documents", **reserve) == reservation
    view = reservation["document"]
    document, version = view["id"], view["version"]["id"]
    assert view["version"]["expectedDigest"] == digest(content)
    path = f"/v1/documents/{document}"
    upload = reservation["uploadPath"]
    binary = dict(method="PUT", headers={"Content-Type": "application/pdf"})
    service.request("documents", upload, "documents-staff", **binary, body=content, expected=(404,))
    call(upload, **binary, body=bytes([content[0] ^ 1]) + content[1:], expected=(422,))
    assert call(path)["version"]["status"] != "ready"
    call(upload, body=content, **binary)
    wait_for(lambda: call(path)["version"]["status"] == "ready", 30)
    assert call(path)["version"]["id"] == version
    download(service, document, version, "documents-staff", expected=(404,))
    reader = dict(kind="human", subject="starter-staff",
                  signInIssuer=service.sign_in_issuer("documents-staff"))
    grant = dict(versionId=version, grantee=reader, expiryHours=48)
    submit = dict(method="POST", body=grant, key="grant-one", expected=(201,))
    issued = call(path + "/grants", **submit)
    assert call(path + "/grants", **submit) == issued
    assert verify_access(service, document, version, content)["id"] == issued["id"]
    return document, version, issued["id"]


def message(service, message_id):
    return service.request("notifications", f"/v1/messages/{message_id}", "notifications-case-system")[1]


def notice(service, template, value, previous):
    version, field = {"ready": ("2", "document"), "refused": ("1", "publicReason")}[template]
    request = dict(senderProfile="counter", to=dict(phone=PHONE), locale="en",
                   template=dict(id=template, version=version), data={field: value})
    def submit(suffix="", body=request, key=template, expected=(202, 201)):
        return service.request("notifications", "/v1/messages" + suffix, "notifications-case-system",
                               key=key, method="POST", body=body, expected=expected)[1]

    assert_inbox(inbox(service), previous)
    receipt = submit()
    assert message(service, receipt["id"]).get("report") != "delivered"
    assert submit("/receipt", expected=(200,)) == receipt
    assert submit() == receipt
    for changes in (dict(key="unknown"), dict(body=dict(request, data={field: PRIVATE}))):
        error = submit("/receipt", expected=(409,), **changes)
        reject_leaks(error, PRIVATE, value, PHONE)
    wait_for(lambda: message(service, receipt["id"]).get("report") == "delivered", 30)
    assert_inbox(inbox(service), [*previous, value])


def exercise(service):
    content = render(service)
    print("Render exact certificate, text, digest and deterministic repeat passed", flush=True)
    document, version, grant = store(service, content)
    print("Documents reservation, upload verification, grant replay and role checks passed", flush=True)
    notice(service, "ready", document, [])
    notice(service, "refused", PUBLIC, [document])
    print("Notifications receipt, delivery and exact SMS gateway fields passed", flush=True)
    service.request("documents", "/v1/document-grants/" + grant, "documents-reader",
                    method="DELETE", expected=(200,))
    assert service.request("documents", "/v1/document-grants", "documents-staff")[1]["items"] == []
    download(service, document, version, "documents-staff", expected=(404,))
