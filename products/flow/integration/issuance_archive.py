# SPDX-License-Identifier: Apache-2.0
"""Archive the exact selected Casework result file using an independent Documents store."""
import argparse
import os
import tempfile
import time
from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path

import delivery_runs as delivery
import hosted
import issuance_runs as issuance
import human_runs as office
import licensing
import projects
import register_runs as register
from delivery import NAME, digest, download, reject_leaks
from projects import PRODUCTS, read, write
from services import launch
from verifier import verified_store

PROJECT = PRODUCTS / "flow/examples/renewal-files"
POLICY = "issued_certificates"
IDENTITY = "documents.reports"
SETTINGS = dict(policy=POLICY, custodian="office")
VARIANT = "renewal-files"


def report(number):
    """Two distinct, tiny PDF attachments supplied by a reviewer."""
    text = f"BT /F1 14 Tf 50 680 Td (Licence review - {NAME} - Schedule {number}) Tj ET\n".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(text) + text + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    pdf = b"%PDF-1.7\n"
    xref = b"xref\n0 6\n0000000000 65535 f \n"
    for index, content in enumerate(objects, 1):
        xref += b"%010d 00000 n \n" % len(pdf)
        pdf += b"%d 0 obj\n" % index + content + b"\nendobj\n"
    return pdf + xref + b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % len(pdf)


def archive_contract():
    signed = dict(group="signed", provider="casework.licensing", operation="review",
                  settings=dict(policy="licence_renewal", version="1", office="licensing"))
    published = dict(type="reference", on=["ready"], publish=True)
    operation = delivery.capability(
        "store-document", SETTINGS,
        delivery.confirmed(dict(application=delivery.REF, content=delivery.REF)),
        dict(document=published, version=published), ["ready", "rejected"],
        dict(application=dict(signed, field="receipt"), content=dict(signed, field="reportVersion")))
    operation.update(recipient="licensing", purpose="records")
    return delivery.provider(IDENTITY, operations=dict(archive=[operation]))


def append_archive(project):
    """Extend a private copy of the signed renewal. Preserve its native owner contracts."""
    entry = project / "flow.yaml"
    model = read(entry)
    model["connections"]["custody"] = IDENTITY
    model["processes"]["renewal_files"]["asService"]["products"].append("custody")
    assert set(model["connections"]) == {"custody", "register", "offices"}
    write(entry, model)
    write(project / "contracts/providers" / (IDENTITY + ".json"), archive_contract())
    process = project / "processes/service.bpmn"
    tail = '<sequenceFlow id="path8" sourceRef="renew" targetRef="done"/>'
    body = process.read_text()
    assert body.count(tail) == body.count('<endEvent id="done"/>') == 1
    body = body.replace('<endEvent id="done"/>', '''<serviceTask id="archive">
      <extensionElements>
        <flow:call ref="custody.archive" policy="issued_certificates" custodian="office">
          <flow:input name="application" from="review.receipt"/>
          <flow:input name="content" from="review.reportVersion"/>
        </flow:call>
      </extensionElements>
    </serviceTask>
    <exclusiveGateway id="stored" gatewayDirection="Diverging"/>
    <endEvent id="rejected_file"/>
    <endEvent id="done">
      <extensionElements>
        <flow:output name="document" from="archive.document"/>
        <flow:output name="version" from="archive.version"/>
      </extensionElements>
    </endEvent>''')
    process.write_text(body.replace(tail, '''<sequenceFlow id="path8" sourceRef="renew" targetRef="archive"/>
    <sequenceFlow id="path9" sourceRef="archive" targetRef="stored"/>
    <sequenceFlow id="path10" sourceRef="stored" targetRef="done">
      <conditionExpression xsi:type="bpmn:tFormalExpression">archive.status = "ready"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="path11" sourceRef="stored" targetRef="rejected_file">
      <conditionExpression xsi:type="bpmn:tFormalExpression">archive.status = "rejected"</conditionExpression>
    </sequenceFlow>'''))
    success = project / "examples/success.json"
    example = read(success)
    confirmed = example["responses"]["review"]
    output = dict(document="fixture:document", version="fixture:archived")
    example["responses"]["archive"] = dict(output, status="ready")
    example["expect"]["calls"].append(dict(
        step="archive", operation="custody.archive", policy=POLICY,
        values=dict(application=confirmed["receipt"], content=confirmed["reportVersion"])))
    example["expect"]["output"] = output
    write(success, example)


def custody(root, _bin_dir, _scenario):
    """Keep archival authority separate from the source Casework custodian."""
    source = root / "service"
    source.mkdir(mode=0o700)
    starter = PRODUCTS / "documents/examples/development-starter"
    projects.documents(source)
    model = read(starter / "service.yaml")
    model["products"]["documents"]["path"] = "documents"
    dev = read(starter / "dev.yaml")
    dev["people"]["reader"]["subject"] = "office"
    tests = read(starter / "dev-journeys.yaml")
    tests["journeys"] = [dict(id="read", steps=[{
        "id": "read", "product": "documents", "as": "reader", "method": "GET",
        "path": "/v1/documents", "expect": {"status": 200}}])]
    for name, value in (("dev", dev), ("service", model), ("dev-journeys", tests)):
        write(source / (name + ".yaml"), value)
    return source


def configuration(owners, store, project, env):
    config, roles, hook = hosted.installation(VARIANT, owners, project, env, None)
    worker = office.WORKER
    profile = "custodian-app"
    roles[worker]["accessProfiles"]["documents"] = [profile]
    raw = (project / "contracts/providers" / (IDENTITY + ".json")).read_bytes()
    env["REPORT_EXPORT"] = raw.decode()
    env["STORE_TOKEN"] = store.token("reader")["Authorization"].split(" ", 1)[1]
    archive = dict(kind="store", policy=delivery.policy_binding(store, POLICY), custodian="office",
                   contentRole="signed", fileField="report")
    grant = dict(hosted.grant(profile, worker, "STORE_TOKEN"), attemptTimeoutMilliseconds=60000,
                 variants=[dict(settings=SETTINGS, delivery=archive)])
    config["providers"]["custody"] = dict(
        provider=IDENTITY, contractRef="secret:env/REPORT_EXPORT",
        expectedDigest=digest(raw), endpoint=store.origins["documents"],
        audience=read(store.source / "dev.yaml")["audiences"]["documents"],
        operations=dict(archive=grant))
    return config, roles, hook


def negative_installations(host, config, root):
    bad = deepcopy(config)
    archive = bad["providers"]["custody"]["operations"]["archive"]["variants"][0]["delivery"]
    del archive["fileField"]
    path = root / "unbound.yaml"
    write(path, bad)
    hosted.run(host.command[:-1] + [path, "capabilities"], host.env, denied=True)
    print("Refused archival with no signed file binding", flush=True)


class ReviewClient:
    """Retry only Casework's explicitly retryable response for the same file slot."""

    def __init__(self, owners):
        self.owners = owners

    def request(self, product, path, person, **options):
        request = self.owners.request
        if (product == "casework" and path.startswith("/v1/review-tasks/") and path.endswith("/file")
                and options.get("method") == "PUT"):
            for delay in (1, 2, 4):
                result = request(product, path, person, expected=(200, 503), **options)
                if result[0] == 200:
                    return result
                assert result[0] == 503 and result[1]["code"] == "review.file-store-unavailable"
                print("Casework file store unavailable, retrying the identical attachment", flush=True)
                time.sleep(delay)
        return request(product, path, person, **options)


def drive(owners, host, store, verdicts):
    number, category, expiry = register.CASES[0]
    office.staff_office(owners)
    record = register.file_renewal(owners, number, category, expiry)
    _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], 0)
    assert revision == 2
    admission = host.admitted(reference)
    policy = licensing.policies(owners.source, owners.bin_dir)["licence_renewal"]
    display = dict(registrationNumber=number, currentExpiry=register.CURRENT, newExpiry=expiry)
    decision = dict(type="approve-form", outcome="renew", result={"newExpiry": expiry})
    first, second = report(1), report(2)
    result = office.decide(ReviewClient(owners), policy, display, decision,
                           people=("staff", "relief"), reports=(first, second))
    assert result["subject"]["id"] == record and result["subject"]["version"] == "2"
    source, other = result["result"]["report"]
    assert source["versionId"] != other["versionId"]
    assert source["digest"] == digest(first) != other["digest"] == digest(second)
    status = host.completed(admission, "done", reference)
    row = register.inspect_licence(owners, record)
    assert int(row["revisionId"]) == 3 and row["domainData"]["approvalResultId"] == result["resultId"]
    output = host.output(status)
    reject_leaks([admission, status, output], source["versionId"], other["versionId"], NAME)
    doc, version = output["document"], output["version"]
    assert doc != source["documentId"] and version != source["versionId"]
    assert verdicts == [(source["digest"], "approved")]
    collection = store.request("documents", "/v1/documents", "reader")[1]
    assert not collection.get("nextCursor")
    view, = collection["items"]
    assert view["id"] == doc and view["version"]["id"] == version
    assert view["version"]["expectedDigest"] == source["digest"]
    assert view["policy"] == delivery.policy_binding(store, POLICY)
    assert view["version"]["status"] == "ready"
    assert not store.request("documents", f"/v1/documents/{doc}/grants", "reader")[1]["items"]
    download(store, doc, version, "staff", expected=(404,))
    print("Verified two settled signatures, one exact report retained, no render or grants", flush=True)


def exercise(args):
    if not __debug__:
        raise RuntimeError("run without Python optimization to keep assertions enabled")
    with tempfile.TemporaryDirectory(prefix="issuance-archive-") as private, ExitStack() as stack:
        root = Path(private)
        address, origin, env = issuance.host_environment(args, root, stack)
        store = stack.enter_context(delivery.owners(args.bin_dir, args.postgres_bin_dir, prepare=custody))
        verdicts = stack.enter_context(verified_store(store, root, expected="Licence review"))
        owners = stack.enter_context(launch(VARIANT, args.bin_dir, args.postgres_bin_dir, hook_origin=origin))
        flow = args.flow_bin_dir / "flow"
        project = licensing.authored(root, PROJECT, owners, flow)
        append_archive(project)
        checked = licensing.report(flow, "test", project)
        build = licensing.report(flow, "build", project, "--output", root / "package")
        assert checked["digest"] == build["digest"]
        if args.expected_digest and args.expected_digest != build["digest"]:
            raise ValueError("the reviewed archive package digest did not match")
        config, roles, hook = configuration(owners, store, project, env)
        host = issuance.create_host(args, root, env, address, origin, hook, roles, build["digest"])
        issuance.activate(root, host, config, build["digest"], negative_installations)
        stack.enter_context(hosted.serving(host.command, host.env, host.origin))
        drive(owners, host, store, verdicts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=hosted.STACK / "target/debug")
    parser.add_argument("--flow-bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--expected-digest")
    args = parser.parse_args()
    args.flow_bin_dir = args.flow_bin_dir or args.bin_dir
    exercise(args)


if __name__ == "__main__":
    main()
