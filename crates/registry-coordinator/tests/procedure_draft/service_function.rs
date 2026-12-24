// SPDX-License-Identifier: Apache-2.0
//! An institutional service function runs only after a reviewed, guarded BReg
//! disposition on the exact unchanged record read, using an operator-managed
//! `service-function` connection and named `serviceFunction`. It receives only
//! the posted disposition reference (`recordId`, successor `revision`, and
//! `applicationId`), never reviewed display facts, hidden facts, or review
//! fingerprints. Its typed receipt proves only that the function returned a
//! matching receipt for that record and revision, distinct from both the
//! register disposition and any later document retrieval.
use super::{
    disposition::{
        action_contract, base_service, example as disposition_example, install_service,
        journey as disposition_journey, standalone, write_files, OTHER, RECORD,
    },
    missing,
    officer_decision::{promote, read_yaml, try_example},
    plan, run, save, workflow_file,
};
use registry_coordinator::definition::Definition;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, process::Command};

const DISPOSITION_APPLICATION_ID: &str = "00000000-0003-4000-8000-000000000003";
const RECEIPT_ID: &str = "00000000-0004-4000-8000-000000000001";
const REFUSALS: [&str; 4] = [
    "custody.document-not-ready",
    "custody.revision-mismatch",
    "custody.disposition-not-approved",
    "custody.grant-revoked",
];

pub(super) fn grant_service() -> Value {
    let mut service = base_service();
    service["operations"]["issue-copy-grant"] = json!({
        "uses": "service.invoke-function/v1",
        "connection": "custody",
        "serviceFunction": "issue-disclosure-grant"
    });
    service["offers"]["request-grant"] = json!({
        "label": "Request disclosure grant",
        "kind": "action",
        "operation": "issue-copy-grant",
        "inputs": {"request": "copy-request"},
        "function": {"type": "after-disposition", "after": "record-approval", "refusals": REFUSALS}
    });
    service
}

pub(super) fn grant_installation() -> tempfile::TempDir {
    install_service(&grant_service(), &action_contract())
}

pub(super) fn aliased_grant_service() -> Value {
    let mut service = grant_service();
    service["operations"]["issue-copy-grant-alias"] = json!({
        "uses": "service.invoke-function/v1",
        "connection": "custody-alias",
        "serviceFunction": "issue-disclosure-grant"
    });
    service["offers"]["request-grant-alias"] = json!({
        "label": "Request disclosure grant via alias",
        "kind": "action",
        "operation": "issue-copy-grant-alias",
        "inputs": {"request": "copy-request"},
        "function": {"type": "after-disposition", "after": "record-approval", "refusals": REFUSALS}
    });
    service["operations"]["route-check"] = json!({
        "uses": "external.get/v1",
        "connection": "checks",
        "path": "copy/route",
        "responseSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["status", "body"],
            "properties": {
                "status": {"type": "integer", "const": 200},
                "body": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["recordId", "route"],
                    "properties": {
                        "recordId": {"type": "string", "format": "uuid"},
                        "route": {"type": "string", "enum": ["direct", "reread"]}
                    }
                }
            }
        }
    });
    service["offers"]["route-check"] = json!({
        "label": "Check post-disposition route",
        "kind": "action",
        "operation": "route-check",
        "inputs": {"request": "copy-request"},
        "query": {"recordId": {"slot": "request", "field": "requestId"}},
        "decision": "/body/route"
    });
    service
}

pub(super) fn grant_journey() -> Value {
    let mut choices = disposition_journey();
    choices["placements"].as_array_mut().unwrap().push(
        json!({"id": "work-4", "offer": "copies.request-grant", "from": "work-3", "exit": "next"}),
    );
    let endings = choices["endings"].as_array_mut().unwrap();
    endings[0]["from"] = json!("work-4");
    endings[0]["exit"] = json!("next");
    endings[0]["label"] = json!("Grant requested");
    endings.push(json!({
        "id": "end-7",
        "from": "work-4",
        "exit": "refused",
        "label": "Grant refused",
        "meaning": "refused",
        "followUp": {"office": "intake", "work": "Follow up the refused disclosure grant."}
    }));
    choices
}

fn disposition_reference() -> Value {
    json!({"recordId": RECORD, "revision": "4"})
}

fn function_receipt(record_id: &str, revision: &str) -> Value {
    json!({"receiptId": RECEIPT_ID, "recordId": record_id, "revision": revision})
}

fn grant_example(id: &str, result: &str, end: &str, refusal_code: Option<&str>) -> Value {
    let mut ex = disposition_example(id, "approved", end);
    let mut step = json!({"id": "work-4", "query": disposition_reference(), "result": result});
    if result == "next" {
        step["output"] = function_receipt(RECORD, "4");
    }
    if let Some(code) = refusal_code {
        step["refusalCode"] = json!(code);
    }
    ex["reads"].as_array_mut().unwrap().push(step);
    ex
}

pub(super) fn grant_examples() -> Vec<Value> {
    vec![
        grant_example("granted", "next", "end-1", None),
        grant_example(
            "grant-refused",
            "refused",
            "end-7",
            Some("custody.document-not-ready"),
        ),
        grant_example(
            "grant-revoked",
            "refused",
            "end-7",
            Some("custody.grant-revoked"),
        ),
        disposition_example("rejected", "rejected", "end-2"),
        disposition_example("changes", "changes-requested", "end-3"),
        disposition_example("cancelled", "cancelled", "end-4"),
        disposition_example("superseded", "superseded", "end-5"),
        disposition_example("undecided", "pending-at-limit", "end-6"),
    ]
}

fn promoted_grant_files() -> Value {
    let temp = grant_installation();
    let report = plan(temp.path(), &grant_journey(), true);
    save(temp.path(), &report);
    promote(temp.path(), &grant_examples(), true)["files"].clone()
}

fn problem_body(status: u16, code: &str, outcome_unknown: bool) -> Value {
    json!({
        "type": format!("https://example.invalid/problems/{code}"),
        "title": "Function refused",
        "code": code,
        "detail": "Synthetic function problem.",
        "traceId": "trace-0001",
        "status": status,
        "outcomeUnknown": outcome_unknown
    })
}

fn assert_diagnostic(report: &Value, code: &str, path: Option<&str>) {
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(!diagnostics.is_empty(), "{report}");
    assert_eq!(diagnostics[0]["code"], code, "{report}");
    if let Some(expected_path) = path {
        assert_eq!(diagnostics[0]["path"], expected_path, "{report}");
    }
}

fn drop_rejected_ending(choices: &mut Value) {
    choices["endings"]
        .as_array_mut()
        .unwrap()
        .retain(|end| !(end["from"] == "work-2" && end["exit"] == "rejected"));
}

#[test]
fn service_function_sends_only_posted_disposition_reference_and_keeps_receipt_distinct() {
    let temp = grant_installation();
    let root = temp.path();

    let find = |report: &Value| {
        report["activities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "copies.request-grant")
            .unwrap()
            .clone()
    };
    let activity = find(&run(root, "author", &["--draft"], true));
    assert_eq!(activity["kind"], "action");
    assert_eq!(activity["connection"], "custody");
    assert_eq!(activity["exits"], json!(["next", "refused"]));
    assert_eq!(activity["wait"], Value::Null);
    assert!(activity.get("disposition").is_none() && activity.get("review").is_none());
    assert_eq!(
        activity["function"],
        json!({
            "serviceFunction": "issue-disclosure-grant",
            "after": "copies.record-approval",
            "decision": "copies.decision",
            "onDecision": "approved",
            "refusals": REFUSALS,
            "receiptProves": "function-receipt-only"
        })
    );
    assert_eq!(
        find(&run(root, "author", &[], true))["function"],
        activity["function"]
    );

    let report = plan(root, &grant_journey(), true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    let bpmn = report["files"]["procedure.bpmn"].as_str().unwrap();
    assert!(
        bpmn.contains(r#"errorCode="declared-refusal""#)
            && bpmn.contains(r#"attachedToRef="work-4""#)
    );
    assert!(!bpmn.contains("result-work-4"));

    save(root, &report);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["files"], report["files"]);
    assert_eq!(reopened["choices"], report["choices"]);

    for input in grant_examples() {
        assert_eq!(
            try_example(root, &input, true)["case"]["outcome"],
            input["ending"],
            "{input}"
        );
    }

    // Reviewed display facts, hidden facts, and review fingerprints must stay out of work-4.
    for (forbidden, value) in [
        ("proposedCopy", "Certified extract v3"),
        ("recipient", "recipient-42"),
        ("internalNote", "do-not-disclose"),
        (
            "contentDigest",
            "sha256:0000000000000000000000000000000000000000000000000000000000000001",
        ),
    ] {
        let mut leaked = grant_example("leaked", "next", "end-1", None);
        leaked["reads"][3]["query"][forbidden] = json!(value);
        assert_diagnostic(
            &try_example(root, &leaked, false),
            "coordinator.procedure.draft",
            None,
        );
    }

    // Wrong posted disposition revision (pre-disposition "3" instead of "4") or
    // wrong recordId fails expectation at /expect/reads/3; supplying a guessed
    // system-owned applicationId in query is refused with no compatibility shim.
    let mut stale_query = grant_example("stale-query", "next", "end-1", None);
    stale_query["reads"][3]["query"]["revision"] = json!("3");
    assert_diagnostic(
        &try_example(root, &stale_query, false),
        "coordinator.scenario.expectation",
        Some("/expect/reads/3"),
    );
    let mut wrong_record = grant_example("wrong-record", "next", "end-1", None);
    wrong_record["reads"][3]["query"]["recordId"] = json!(OTHER);
    assert_diagnostic(
        &try_example(root, &wrong_record, false),
        "coordinator.scenario.expectation",
        Some("/expect/reads/3"),
    );
    let mut guessed_application = grant_example("guessed-app", "next", "end-1", None);
    guessed_application["reads"][3]["query"]["applicationId"] = json!(DISPOSITION_APPLICATION_ID);
    assert_diagnostic(
        &try_example(root, &guessed_application, false),
        "coordinator.procedure.draft",
        None,
    );

    let promoted = promote(root, &grant_examples(), true);
    let wf = workflow_file(&promoted);
    let op = &wf["operations"]["work-4"];
    assert_eq!(op["uses"], "service.invoke-function/v1");
    assert_eq!(op["connection"], "custody");
    assert_eq!(op["serviceFunction"], "issue-disclosure-grant");
    assert!(
        op.get("interpret").is_some()
            && op.get("responseSchema").is_some()
            && op.get("action").is_none()
    );
    assert_eq!(
        wf["workflow"]["bindings"]["work-3"]["ifUnchanged"],
        "work-1"
    );
    assert_eq!(
        wf["workflow"]["activities"]["work-4"],
        json!({
            "kind": "action",
            "label": "Request disclosure grant",
            "elements": ["work-4"],
            "requires": [{"activity": "work-2", "output": "approved"}]
        })
    );

    // work-4 binding reads only the posted disposition receipt (work-3), never work-1 facts.
    let call_binding = &wf["workflow"]["bindings"]["work-4"];
    let call_text = call_binding.to_string();
    assert!(call_text.contains("work-3"), "{call_text}");
    for forbidden in [
        "work-1",
        "proposedCopy",
        "recipient",
        "internalNote",
        "fingerprint",
        "contentDigest",
    ] {
        assert!(!call_text.contains(forbidden), "{forbidden} in {call_text}");
    }
    if let Some(transform) = call_binding["input"]["transform"].as_str() {
        assert_eq!(
            wf["transforms"][transform]["inputs"],
            json!({"disposition": {"operationOutput": "work-3"}})
        );
    }

    let alone = standalone(&promoted["files"]);
    let explained = run(
        alone.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    )
    .to_string();
    assert!(
        explained.contains("record-copy-approval") && explained.contains("issue-disclosure-grant")
    );
    assert!(!explained.contains("do-not-disclose"));
    assert_eq!(
        run(alone.path(), "test", &[], true)["fixtures"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    let package = alone.path().join("package");
    run(
        alone.path(),
        "package",
        &["--output", package.to_str().unwrap()],
        true,
    );

    // Disposition receipt (work-3) and function receipt (work-4) stay distinct; no retrieval claim.
    let granted = read_yaml(&alone.path().join("fixtures/granted.yaml"));
    assert_eq!(granted["replies"]["work-3"][0]["type"], "success");
    assert_eq!(
        granted["replies"]["work-3"][0]["value"]["applicationId"],
        DISPOSITION_APPLICATION_ID
    );
    assert_eq!(
        granted["replies"]["work-3"][0]["value"]["results"]["copyRequest"]["revision"],
        4
    );
    assert_eq!(granted["replies"]["work-4"][0]["type"], "response");
    assert_eq!(granted["replies"]["work-4"][0]["value"]["status"], 200);
    assert_eq!(
        granted["replies"]["work-4"][0]["value"]["body"],
        function_receipt(RECORD, "4")
    );

    // Evaluate the compiled work-4 call input directly from the standalone promoted
    // definition with a distinct synthetic applicationId to prove the actual POST
    // carries exactly the three posted-disposition fields, the actual applicationId,
    // and the decimal successor revision as a string.
    let definition = Definition::load(alone.path()).unwrap();
    let mut work3_output = granted["replies"]["work-3"][0]["value"].clone();
    let substituted_application_id = "00000000-0003-4000-8000-000000000077";
    work3_output["applicationId"] = json!(substituted_application_id);
    let actual_post = definition
        .evaluate(
            "work-4",
            &granted["expect"]["input"],
            &BTreeMap::from([("work-3".to_owned(), work3_output)]),
        )
        .unwrap();
    assert_eq!(
        actual_post,
        json!({
            "recordId": RECORD,
            "revision": "4",
            "applicationId": substituted_application_id,
        })
    );
    assert_eq!(actual_post.as_object().unwrap().len(), 3);
    assert_eq!(actual_post["revision"].as_str(), Some("4"));

    // Terminal refusals including revoked-grant replay keep no reactivation and no retrieval claim.
    for (file, code) in [
        ("fixtures/grant-refused.yaml", "custody.document-not-ready"),
        ("fixtures/grant-revoked.yaml", "custody.grant-revoked"),
    ] {
        let refused = read_yaml(&alone.path().join(file));
        assert_eq!(refused["replies"]["work-4"][0]["value"]["status"], 409);
        assert_eq!(
            refused["replies"]["work-4"][0]["value"]["body"]["code"],
            code
        );
        assert_eq!(
            refused["replies"]["work-4"][0]["value"]["body"]["outcomeUnknown"],
            false
        );
        assert_eq!(refused["expect"]["outcome"]["value"], "end-7");
    }

    // Checked procedure reopens unchanged alongside the installed pack.
    let with_pack = grant_installation();
    write_files(with_pack.path(), &promoted["files"]);
    run(
        with_pack.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    run(with_pack.path(), "test", &[], true);
    let revised = run(with_pack.path(), "author", &["--draft"], true);
    let mut expected = report["choices"].clone();
    expected["examples"] = json!(grant_examples());
    assert_eq!(revised["choices"], expected);
    assert_eq!(
        revised["files"]["procedure.bpmn"],
        report["files"]["procedure.bpmn"]
    );
}

#[test]
fn refuses_mismatched_receipt_refusal_claiming_success_and_uncertainty() {
    let temp = grant_installation();
    let root = temp.path();
    let report = plan(root, &grant_journey(), true);
    save(root, &report);

    let bad_code = grant_example(
        "bad-code",
        "refused",
        "end-7",
        Some("custody.unexpected-code"),
    );
    assert_diagnostic(
        &try_example(root, &bad_code, false),
        "coordinator.procedure.draft",
        None,
    );
    for (record_id, revision) in [(OTHER, "4"), (RECORD, "3")] {
        let mut mismatch = grant_example("mismatch", "next", "end-1", None);
        mismatch["reads"][3]["output"] = function_receipt(record_id, revision);
        assert_diagnostic(
            &try_example(root, &mismatch, false),
            "coordinator.procedure.draft",
            None,
        );
    }

    let files = promoted_grant_files();
    let mut extra_field = function_receipt(RECORD, "4");
    extra_field["retrieved"] = json!(true);
    let mut bad_receipt_id = function_receipt(RECORD, "4");
    bad_receipt_id["receiptId"] = json!("not-a-uuid");

    let must_hold_uncertain = [
        json!({"type": "response", "value": {"status": 200, "body": function_receipt(OTHER, "4")}}),
        json!({"type": "response", "value": {"status": 200, "body": function_receipt(RECORD, "3")}}),
        json!({"type": "response", "value": {"status": 200, "body": extra_field}}),
        json!({"type": "response", "value": {"status": 200, "body": bad_receipt_id}}),
        json!({"type": "response", "value": {"status": 409, "body": function_receipt(RECORD, "4")}}),
        json!({"type": "response", "value": {"status": 409, "body": problem_body(409, "custody.document-not-ready", true)}}),
        json!({"type": "response", "value": {"status": 409, "body": problem_body(409, "custody.grant-revoked", true)}}),
        json!({"type": "response", "value": {"status": 409, "body": problem_body(409, "custody.unexpected-code", false)}}),
        json!({"type": "uncertain", "code": "external-unavailable"}),
    ];

    let check_reply = |reply: &Value, expect_uncertain: bool| {
        let dir = standalone(&files);
        let path = dir.path().join("fixtures/granted.yaml");
        let mut fixture = read_yaml(&path);
        fixture["replies"]["work-4"] = json!([reply]);
        if expect_uncertain {
            fixture["expect"] = json!({
                "path": ["work-1", "work-2", "wait-work-2", "result-work-2", "work-3", "work-4"],
                "state": "uncertain"
            });
        }
        fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
        let report = run(dir.path(), "test", &[], expect_uncertain);
        if !expect_uncertain {
            let diagnostics = report["diagnostics"].as_array().unwrap();
            assert!(
                diagnostics.iter().any(|d| {
                    d["code"] == "coordinator.scenario.expectation"
                        && d["path"] == "/expect/state"
                        && d["message"]
                            .as_str()
                            .is_some_and(|m| m.contains("uncertain"))
                }),
                "{report}"
            );
        }
    };
    for reply in &must_hold_uncertain {
        check_reply(reply, false);
        check_reply(reply, true);
    }

    // Lost response (uncertain) followed by same-command recovery receiving
    // custody.grant-revoked stays held uncertain (never advancing to end-1 or
    // pretending the original call had no effect at end-7); a matching 200
    // receipt on retry-same settles to end-1.
    for outcome_unknown in [false, true] {
        let dir = standalone(&files);
        let path = dir.path().join("fixtures/grant-revoked.yaml");
        let mut fixture = read_yaml(&path);
        fixture["recovery"] = json!({"work-4": "retry-same"});
        fixture["replies"]["work-4"] = json!([
            {"type": "uncertain", "code": "external-unavailable"},
            {"type": "response", "value": {"status": 409, "body": problem_body(409, "custody.grant-revoked", outcome_unknown)}}
        ]);
        fixture["expect"] = json!({
            "path": ["work-1", "work-2", "wait-work-2", "result-work-2", "work-3", "work-4"],
            "state": "uncertain"
        });
        fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
        run(dir.path(), "test", &[], true);
    }
    {
        let dir = standalone(&files);
        let path = dir.path().join("fixtures/granted.yaml");
        let mut fixture = read_yaml(&path);
        fixture["recovery"] = json!({"work-4": "retry-same"});
        fixture["replies"]["work-4"] = json!([
            {"type": "uncertain", "code": "external-unavailable"},
            {"type": "response", "value": {"status": 200, "body": function_receipt(RECORD, "4")}}
        ]);
        fs::write(&path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
        run(dir.path(), "test", &[], true);
    }
}

#[test]
fn refuses_missing_or_wrong_prerequisite_before_service_function() {
    let temp = grant_installation();
    let root = temp.path();

    let report = plan(root, &grant_journey(), true);
    for (from, exit) in [
        ("work-1", "next"),
        ("work-2", "approved"),
        ("work-2", "rejected"),
        ("work-4", "next"),
        ("work-4", "refused"),
    ] {
        assert_eq!(
            missing(&report, from, exit, "copies.request-grant"),
            json!(["record-approval.next"])
        );
    }
    assert_eq!(
        missing(&report, "work-3", "next", "copies.request-grant"),
        json!([])
    );

    let invalid_plans = [
        json!({
            "start": "copies.submitted",
            "limitSeconds": 2_592_000,
            "deadlineFollowUp": {"office": "intake", "work": "Review the unfinished copy request."},
            "placements": [
                {"id": "work-1", "offer": "copies.read-request", "from": "start", "exit": "next"},
                {"id": "work-2", "offer": "copies.request-grant", "from": "work-1", "exit": "next"}
            ],
            "endings": [
                {"id": "end-1", "from": "work-2", "exit": "next", "label": "Grant requested"},
                {"id": "end-2", "from": "work-2", "exit": "refused", "label": "Grant refused"}
            ]
        }),
        {
            let mut c = grant_journey();
            c["placements"].as_array_mut().unwrap().remove(2);
            c["placements"][2]["from"] = json!("work-2");
            c["placements"][2]["exit"] = json!("approved");
            c
        },
        {
            let mut c = grant_journey();
            c["placements"][3]["from"] = json!("work-2");
            c["placements"][3]["exit"] = json!("rejected");
            drop_rejected_ending(&mut c);
            c
        },
        {
            let mut c = grant_journey();
            c["joins"] = json!([{"from": "work-2", "exit": "rejected", "to": "work-4"}]);
            drop_rejected_ending(&mut c);
            c
        },
        {
            let mut c = grant_journey();
            c["placements"].as_array_mut().unwrap().insert(
                3,
                json!({"id": "work-5", "offer": "copies.read-request", "from": "work-3", "exit": "next"}),
            );
            c["placements"][4]["from"] = json!("work-5");
            c["placements"][4]["exit"] = json!("next");
            c["placements"][4]["sources"] = json!([{"role": "copy-request", "from": "work-5"}]);
            c
        },
        // Repeated placement on either exit cannot cause duplicate delivery for the same disposition.
        {
            let mut c = grant_journey();
            c["placements"].as_array_mut().unwrap().push(
                json!({"id": "work-5", "offer": "copies.request-grant", "from": "work-4", "exit": "next"}),
            );
            c["endings"][0]["from"] = json!("work-5");
            c["endings"][0]["exit"] = json!("next");
            c["endings"].as_array_mut().unwrap().push(
                json!({"id": "end-8", "from": "work-5", "exit": "refused", "label": "Duplicate grant refused"}),
            );
            c
        },
        {
            let mut c = grant_journey();
            c["placements"].as_array_mut().unwrap().push(
                json!({"id": "work-5", "offer": "copies.request-grant", "from": "work-4", "exit": "refused"}),
            );
            let endings = c["endings"].as_array_mut().unwrap();
            let refused_end = endings.iter_mut().find(|e| e["id"] == "end-7").unwrap();
            refused_end["from"] = json!("work-5");
            refused_end["exit"] = json!("refused");
            endings.push(
                json!({"id": "end-8", "from": "work-5", "exit": "next", "label": "Duplicate grant after refusal"}),
            );
            c
        },
    ];
    for choices in &invalid_plans {
        assert_diagnostic(
            &plan(root, choices, false),
            "coordinator.procedure.draft",
            None,
        );
    }

    for invalid_after in [
        vec![
            "--start",
            "copies.submitted",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.decision=approved",
            "--after",
            "copies.request-grant=next",
        ],
        vec![
            "--start",
            "copies.submitted",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.decision=approved",
            "--after",
            "copies.record-approval=next",
            "--after",
            "copies.request-grant=next",
            "--after",
            "copies.request-grant=next",
        ],
    ] {
        let discovered = run(root, "author", &invalid_after, false);
        assert_diagnostic(&discovered, "coordinator.pack.contract", None);
    }

    // Stale reread selecting old work-1 (direct or via an incoming branch) and a second
    // invocation through another connection alias on either exit must all be refused.
    let aliased = install_service(&aliased_grant_service(), &action_contract());
    let aliased_root = aliased.path();
    let aliased_report = plan(aliased_root, &grant_journey(), true);
    for (from, exit) in [("work-4", "next"), ("work-4", "refused")] {
        assert_eq!(
            missing(&aliased_report, from, exit, "copies.request-grant-alias"),
            json!(["record-approval.next"])
        );
    }
    let stale_and_alias_plans = [
        // Intervening reread with explicit sources pointing back to old work-1.
        {
            let mut c = grant_journey();
            c["placements"].as_array_mut().unwrap().insert(
                3,
                json!({"id": "work-5", "offer": "copies.read-request", "from": "work-3", "exit": "next"}),
            );
            c["placements"][4]["from"] = json!("work-5");
            c["placements"][4]["exit"] = json!("next");
            c["placements"][4]["sources"] = json!([{"role": "copy-request", "from": "work-1"}]);
            c
        },
        // Intervening branch + reread joining into work-4 with explicit sources pointing to old work-1.
        {
            let mut c = grant_journey();
            c["placements"].as_array_mut().unwrap().insert(
                3,
                json!({"id": "work-5", "offer": "copies.route-check", "from": "work-3", "exit": "next"}),
            );
            c["placements"].as_array_mut().unwrap().insert(
                4,
                json!({"id": "work-6", "offer": "copies.read-request", "from": "work-5", "exit": "reread"}),
            );
            c["placements"][5]["from"] = json!("work-5");
            c["placements"][5]["exit"] = json!("direct");
            c["placements"][5]["sources"] = json!([{"role": "copy-request", "from": "work-1"}]);
            c["joins"] = json!([{"from": "work-6", "exit": "next", "to": "work-4"}]);
            c
        },
        // Second invocation via another connection alias on work-4 next.
        {
            let mut c = grant_journey();
            c["placements"].as_array_mut().unwrap().push(
                json!({"id": "work-5", "offer": "copies.request-grant-alias", "from": "work-4", "exit": "next"}),
            );
            c["endings"][0]["from"] = json!("work-5");
            c["endings"][0]["exit"] = json!("next");
            c["endings"].as_array_mut().unwrap().push(
                json!({"id": "end-8", "from": "work-5", "exit": "refused", "label": "Alias grant refused"}),
            );
            c
        },
        // Second invocation via another connection alias on work-4 refused.
        {
            let mut c = grant_journey();
            c["placements"].as_array_mut().unwrap().push(
                json!({"id": "work-5", "offer": "copies.request-grant-alias", "from": "work-4", "exit": "refused"}),
            );
            let endings = c["endings"].as_array_mut().unwrap();
            let refused_end = endings.iter_mut().find(|e| e["id"] == "end-7").unwrap();
            refused_end["from"] = json!("work-5");
            refused_end["exit"] = json!("refused");
            endings.push(
                json!({"id": "end-8", "from": "work-5", "exit": "next", "label": "Alias grant after refusal"}),
            );
            c
        },
    ];
    for choices in &stale_and_alias_plans {
        assert_diagnostic(
            &plan(aliased_root, choices, false),
            "coordinator.procedure.draft",
            None,
        );
    }
    for invalid_after in [
        vec![
            "--start",
            "copies.submitted",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.decision=approved",
            "--after",
            "copies.record-approval=next",
            "--after",
            "copies.request-grant=next",
            "--after",
            "copies.request-grant-alias=next",
        ],
        vec![
            "--start",
            "copies.submitted",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.decision=approved",
            "--after",
            "copies.record-approval=next",
            "--after",
            "copies.request-grant=refused",
            "--after",
            "copies.request-grant-alias=next",
        ],
        vec![
            "--start",
            "copies.submitted",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.decision=approved",
            "--after",
            "copies.record-approval=next",
            "--after",
            "copies.read-request=next",
            "--after",
            "copies.request-grant=next",
        ],
    ] {
        let discovered = run(aliased_root, "author", &invalid_after, false);
        assert_diagnostic(&discovered, "coordinator.pack.contract", None);
    }
}

#[test]
fn refuses_invalid_service_function_pack_contract_and_tampered_reopen() {
    let invalid_services = [
        (
            {
                let mut s = grant_service();
                s["operations"]["issue-copy-grant"]
                    .as_object_mut()
                    .unwrap()
                    .remove("serviceFunction");
                s
            },
            "coordinator.pack.contract",
            "/operations/issue-copy-grant/serviceFunction",
        ),
        (
            {
                let mut s = grant_service();
                s["operations"]["issue-copy-grant"]["serviceFunction"] = json!("../admin");
                s
            },
            "config.invalid-value",
            "/operations/issue-copy-grant/serviceFunction",
        ),
        (
            {
                let mut s = grant_service();
                s["offers"]["request-grant"]["function"]["after"] = json!("decision");
                s
            },
            "coordinator.pack.contract",
            "/offers/request-grant/function/after",
        ),
        (
            {
                let mut s = grant_service();
                s["offers"]["request-grant"]["function"]["refusals"] = json!([]);
                s
            },
            "coordinator.pack.contract",
            "/offers/request-grant/function/refusals",
        ),
        (
            {
                let mut s = grant_service();
                s["offers"]["request-grant"]["function"]["refusals"] = json!(["bad\ncode"]);
                s
            },
            "coordinator.pack.contract",
            "/offers/request-grant/function/refusals",
        ),
    ];
    for (service, code, path) in invalid_services {
        let temp = install_service(&service, &action_contract());
        assert_diagnostic(
            &run(temp.path(), "author", &["--draft"], false),
            code,
            Some(path),
        );
    }

    let files = promoted_grant_files();
    let with_pack = grant_installation();
    write_files(with_pack.path(), &files);
    let mut wf = read_yaml(&with_pack.path().join("workflow.yaml"));
    wf["operations"]["work-4"]["serviceFunction"] = json!("other-function");
    fs::write(
        with_pack.path().join("workflow.yaml"),
        serde_json::to_string_pretty(&wf).unwrap(),
    )
    .unwrap();
    assert_diagnostic(
        &run(with_pack.path(), "author", &["--draft"], false),
        "coordinator.procedure.draft",
        None,
    );
}

/// The grant journey whose first ending closes on the custody service's answer.
fn confirmed_journey() -> Value {
    let mut choices = grant_journey();
    choices["endings"][0]["followUp"]["confirmation"] =
        json!({"receipt": "work-4", "state": "revoked", "at": "revokedAt"});
    choices
}

#[test]
fn a_handover_can_ask_the_function_that_issued_its_receipt() {
    let temp = grant_installation();
    let root = temp.path();
    let choices = confirmed_journey();
    let report = plan(root, &choices, true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    save(root, &report);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["files"], report["files"]);
    assert_eq!(reopened["choices"], report["choices"]);
    assert_eq!(reopened["choices"]["endings"], choices["endings"]);

    let promoted = promote(root, &grant_examples(), true);
    let native = workflow_file(&promoted);
    let bindings = &native["workflow"]["bindings"];
    let confirmation = &bindings["end-1"]["followUp"]["confirmation"];
    assert_eq!(
        confirmation,
        &choices["endings"][0]["followUp"]["confirmation"]
    );
    // The receipt is the promoted call to the named function.
    let call = &bindings[confirmation["receipt"].as_str().unwrap()];
    let operation = &native["operations"][call["operation"].as_str().unwrap()];
    assert_eq!(operation["serviceFunction"], "issue-disclosure-grant");
    // An ending that does not opt in keeps its ordinary handover.
    assert!(bindings["end-7"]["followUp"].get("confirmation").is_none());

    let alone = standalone(&promoted["files"]);
    run(alone.path(), "check", &["--deny-warnings"], true);
    run(alone.path(), "test", &[], true);
    let definition = Definition::load(alone.path()).unwrap();
    let pinned = definition.workflow.follow_up["end-1"].confirmation.as_ref();
    assert_eq!(pinned.unwrap().receipt, "work-4");

    let with_pack = grant_installation();
    write_files(with_pack.path(), &promoted["files"]);
    let revised = run(with_pack.path(), "author", &["--draft"], true);
    assert_eq!(revised["choices"]["endings"], choices["endings"]);
}

#[test]
fn a_confirmation_needs_a_receipt_issued_on_every_route() {
    let temp = grant_installation();
    let root = temp.path();
    let confirmation =
        |receipt: &str| json!({"receipt": receipt, "state": "revoked", "at": "revokedAt"});
    // An unknown step, a register write and a decision issue no function receipt.
    for receipt in ["work-9", "work-3", "work-2"] {
        let mut choices = confirmed_journey();
        choices["endings"][0]["followUp"]["confirmation"] = confirmation(receipt);
        assert_diagnostic(
            &plan(root, &choices, false),
            "coordinator.procedure.draft",
            None,
        );
    }
    // These endings are reached without an accepted grant.
    for end in ["end-2", "end-6", "end-7"] {
        let mut choices = grant_journey();
        let endings = choices["endings"].as_array_mut().unwrap();
        let ending = endings.iter_mut().find(|e| e["id"] == end).unwrap();
        ending["followUp"]["confirmation"] = confirmation("work-4");
        assert_diagnostic(
            &plan(root, &choices, false),
            "coordinator.procedure.draft",
            None,
        );
    }
    let mut joined = confirmed_journey();
    joined["joins"] = json!([{"from": "work-2", "exit": "rejected", "to": "end-1"}]);
    drop_rejected_ending(&mut joined);
    assert_diagnostic(
        &plan(root, &joined, false),
        "coordinator.procedure.draft",
        None,
    );
    joined["endings"][0]["followUp"]
        .as_object_mut()
        .unwrap()
        .remove("confirmation");
    plan(root, &joined, true);
    // The run can reach its limit before any grant.
    let mut deadline = grant_journey();
    deadline["deadlineFollowUp"]["confirmation"] = confirmation("work-4");
    assert_diagnostic(
        &plan(root, &deadline, false),
        "coordinator.procedure.draft",
        None,
    );
    for missing in ["receipt", "state", "at"] {
        let mut choices = confirmed_journey();
        choices["endings"][0]["followUp"]["confirmation"]
            .as_object_mut()
            .unwrap()
            .remove(missing);
        plan(root, &choices, false);
    }
}

#[test]
fn a_confirmation_cannot_read_its_time_from_another_member() {
    let temp = grant_installation();
    let root = temp.path();
    let mut choices = confirmed_journey();
    choices["endings"][0]["followUp"]["confirmation"]["at"] = json!("observedAt");
    let report = plan(root, &choices, true);
    save(root, &report);
    let refused = promote(root, &grant_examples(), false);
    assert!(
        refused
            .to_string()
            .contains("definition.follow-up-evidence"),
        "{refused}"
    );
}

/// The given ending lets a person close its work.
pub(super) fn closed_by_a_person(end: &str) -> Value {
    let mut choices = grant_journey();
    let endings = choices["endings"].as_array_mut().unwrap();
    let ending = endings.iter_mut().find(|e| e["id"] == end).unwrap();
    ending["followUp"]["resolution"] = json!("recorded-reference");
    choices
}

/// A person closes the work of the ending for a request without an answer.
pub(super) fn closed_without_an_answer() -> Value {
    let mut choices = grant_journey();
    let late = &mut choices["endings"][5];
    assert_eq!(late["exit"], "pending-at-limit");
    late["followUp"] = json!({
        "office": "intake", "work": "Ask the office.", "resolution": "recorded-reference"
    });
    choices
}

const HIDDEN: &str = "procedure.ending.refused-change-hidden";
const OPEN_REQUEST: &str = "procedure.ending.open-request-hidden";

#[test]
fn an_ending_can_let_a_person_close_its_work_in_a_procedure_that_changes_records() {
    let temp = grant_installation();
    let root = temp.path();
    let choices = closed_by_a_person("end-1");
    let report = plan(root, &choices, true);
    assert_eq!(report["choices"], choices);
    for code in [HIDDEN, OPEN_REQUEST] {
        assert!(
            !report["diagnostics"].to_string().contains(code),
            "{report}"
        );
    }
    save(root, &report);
    // The saved draft gives the same choices back.
    assert_eq!(run(root, "author", &["--draft"], true)["choices"], choices);

    let files = promote(root, &grant_examples(), true)["files"].clone();
    let project = standalone(&files);
    let definition = Definition::load(project.path()).unwrap();
    let work = serde_json::to_value(&definition.workflow.follow_up).unwrap();
    assert_eq!(work["end-1"]["resolution"], "recorded-reference");
    assert_eq!(work["end-1"]["closedByPerson"], true);
    // Every other ending keeps its rule and its bytes.
    for (end, work) in work.as_object().unwrap() {
        if end != "end-1" {
            assert!(work.get("resolution").is_none(), "{end}: {work}");
            assert!(work.get("closedByPerson").is_none(), "{end}: {work}");
        }
    }

    let text = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["author", root.to_str().unwrap(), "--draft"])
        .output()
        .unwrap();
    let text = String::from_utf8(text.stdout).unwrap();
    let line = "    A person closes this work with a reference. No service confirms it.\n";
    assert_eq!(text.matches(line).count(), 1, "{text}");
}

#[test]
fn work_that_a_person_closes_after_a_refused_change_is_pointed_out() {
    let temp = grant_installation();
    let report = plan(temp.path(), &closed_by_a_person("end-7"), true);
    let found = report["diagnostics"].as_array().unwrap();
    let hidden: Vec<_> = found.iter().filter(|f| f["code"] == HIDDEN).collect();
    assert_eq!(hidden.len(), 1, "{report}");
    assert_eq!(hidden[0]["severity"], "warning");
    assert_eq!(hidden[0]["path"], "/endings/6/followUp/resolution");
    let message = hidden[0]["message"].as_str().unwrap();
    assert!(
        message.contains("\"Request disclosure grant\" was refused or failed"),
        "{message}"
    );
}

/// A draft that is planned again after the installation changed keeps the
/// person who closes the work, and what is pointed out about it.
#[test]
fn a_changed_installation_keeps_the_warning_about_work_that_a_person_closes() {
    let temp = grant_installation();
    let root = temp.path();
    let choices = closed_by_a_person("end-7");
    save(root, &plan(root, &choices, true));
    let path = root.join("dependencies.yaml");
    let before = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("# Agreed on Monday\n{before}")).unwrap();
    let opened = run(root, "author", &["--draft"], true);
    assert_eq!(opened["choices"], choices);
    let found = opened["diagnostics"].as_array().unwrap();
    for code in ["procedure.draft.installation-changed", HIDDEN] {
        let named = found.iter().filter(|f| f["code"] == code).count();
        assert_eq!(named, 1, "{code}: {opened}");
    }
}

/// The office may still answer a request whose time is over. The version says
/// so once, about the choices.
#[test]
fn work_that_a_person_closes_without_an_answer_is_pointed_out() {
    let temp = grant_installation();
    let root = temp.path();
    let choices = closed_without_an_answer();
    let named = |report: &Value| {
        let found = report["diagnostics"].as_array().unwrap().iter();
        found
            .filter(|f| {
                let code = f["code"].as_str().unwrap();
                code.ends_with("-hidden")
            })
            .map(|f| (f["code"].clone(), f["path"].clone()))
            .collect::<Vec<_>>()
    };
    let expected = [(json!(OPEN_REQUEST), json!("/endings/5/followUp/resolution"))];
    let report = plan(root, &choices, true);
    assert_eq!(named(&report), expected, "{report}");
    save(root, &report);
    assert_eq!(named(&promote(root, &grant_examples(), false)), expected);
    // Without `--deny-warnings` the finished workflow is checked too.
    let saved = run(root, "author", &["--promote"], true);
    assert_eq!(named(&saved), expected, "{saved}");
}

#[test]
fn only_an_ending_without_its_own_check_can_choose_a_person() {
    let temp = grant_installation();
    let root = temp.path();
    let mut deadline = grant_journey();
    deadline["deadlineFollowUp"]["resolution"] = json!("recorded-reference");
    let refused = plan(root, &deadline, false);
    assert_diagnostic(
        &refused,
        "coordinator.procedure.draft",
        Some("/deadlineFollowUp/resolution"),
    );

    // A service confirms this work, so a person cannot close it as well.
    let mut both = closed_by_a_person("end-1");
    both["endings"][0]["followUp"]["confirmation"] =
        json!({"receipt":"work-4","state":"revoked","at":"revokedAt"});
    save(root, &plan(root, &both, true));
    let refused = promote(root, &grant_examples(), false);
    assert_diagnostic(&refused, "coordinator.definition.follow-up-evidence", None);
}
