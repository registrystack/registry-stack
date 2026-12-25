// SPDX-License-Identifier: Apache-2.0
//! Order work from a named service with authorized inputs. The receipt proves
//! only that the service accepted the order. A later report must return that
//! receipt and every field of the order before its finding can take a route.
use super::{
    disposition::{action_contract, base_service, install_service, standalone, write_files},
    missing,
    officer_decision::{read_yaml, try_example},
    plan, run, save, workflow_file,
};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path};

const RECEIPT: &str = "00000000-0004-4000-8000-000000000001";
const OTHER_RECEIPT: &str = "00000000-0004-4000-8000-000000000002";
const FIELDS: [&str; 5] = ["application", "revision", "assignment", "lot", "visit"];

pub(super) fn laboratory() -> tempfile::TempDir {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/laboratory-order");
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir_all(temp.path().join("packs/laboratory")).unwrap();
    for file in [
        "dependencies.yaml",
        "choices.json",
        "examples.json",
        "packs/laboratory/pack.yaml",
        "packs/laboratory/service.yaml",
    ] {
        fs::copy(source.join(file), temp.path().join(file)).unwrap();
    }
    temp
}

/// Install a variation of the laboratory service under its own verified pins.
pub(super) fn vary(root: &Path, edit: impl FnOnce(&mut Value)) {
    let dir = root.join("packs/laboratory");
    let mut service = read_yaml(&dir.join("service.yaml"));
    edit(&mut service);
    let service = service.to_string();
    let mut pack = read_yaml(&dir.join("pack.yaml"));
    pack["members"]["service.yaml"] = json!(sha256_uri(service.as_bytes()));
    let pack = pack.to_string();
    let mut dependencies = read_yaml(&root.join("dependencies.yaml"));
    dependencies["releases"]["laboratory"]["digest"] = json!(sha256_uri(pack.as_bytes()));
    fs::write(dir.join("service.yaml"), service).unwrap();
    fs::write(dir.join("pack.yaml"), pack).unwrap();
    fs::write(root.join("dependencies.yaml"), dependencies.to_string()).unwrap();
}

pub(super) fn json_file(root: &Path, name: &str) -> Value {
    serde_json::from_slice(&fs::read(root.join(name)).unwrap()).unwrap()
}

fn visit() -> Value {
    json!({"application":"application-42","revision":"3","assignment":"assignment-7",
        "lot":"lot-9","visit":"visit-2"})
}

fn accepted() -> Value {
    let mut body = visit();
    body["receiptId"] = json!(RECEIPT);
    body
}

fn response(status: u16, body: &Value) -> Value {
    json!({"type":"response","value":{"status":status,"body":body}})
}

fn problem(code: &str, outcome_unknown: bool) -> Value {
    response(
        409,
        &json!({"code":code,"outcomeUnknown":outcome_unknown,"status":409}),
    )
}

/// The checked files of the starter's procedure, promoted from its examples.
fn promoted() -> Value {
    let temp = laboratory();
    let root = temp.path();
    let report = plan(root, &json_file(root, "choices.json"), true);
    save(root, &report);
    run(root, "author", &["--promote", "--deny-warnings"], true)["files"].clone()
}

/// Run one fixture of the checked project after an edit.
fn rerun(files: &Value, name: &str, success: bool, edit: impl FnOnce(&mut Value)) -> Value {
    let dir = standalone(files);
    let path = dir.path().join(format!("fixtures/{name}.yaml"));
    let mut fixture = read_yaml(&path);
    edit(&mut fixture);
    fs::write(&path, fixture.to_string()).unwrap();
    run(dir.path(), "test", &[], success)
}

/// The run stops at the order, so the report is never read.
fn held(fixture: &mut Value) {
    fixture["waits"] = json!({});
    fixture["expect"] = json!({"path":["work-1"],"state":"uncertain"});
}

#[test]
fn an_order_starts_from_authorized_inputs_and_supplies_only_its_receipt() {
    let temp = laboratory();
    let root = temp.path();
    let choices = json_file(root, "choices.json");
    let discovered = run(root, "author", &["--start", "laboratory.sampled"], true);
    let find = |report: &Value, id: &str| {
        let activities = report["activities"].as_array().unwrap();
        activities.iter().find(|a| a["id"] == id).unwrap().clone()
    };
    let order = find(&discovered, "laboratory.order");
    assert_eq!(order["missing"], json!([]));
    assert_eq!(order["exits"], json!(["next", "refused"]));
    let sent = |field: &str| json!({"parameter":field,"role":"assigned-visit","field":field});
    let mut sorted = FIELDS;
    sorted.sort_unstable();
    assert_eq!(
        order["function"],
        json!({
            "serviceFunction":"accept-order",
            "request":sorted.map(sent),
            "receipt":"laboratory-order",
            "refusals":["order-refused"],
            "receiptProves":"order-accepted-only",
            "approval":"not-required"
        })
    );
    // Nobody can ask for a report before an order was accepted.
    assert_eq!(
        find(&discovered, "laboratory.report")["missing"],
        json!(["laboratory-order"])
    );
    for (exit, expected) in [
        ("next", json!([])),
        ("refused", json!(["laboratory-order"])),
    ] {
        let visit = format!("laboratory.order={exit}");
        let args = ["--start", "laboratory.sampled", "--after", visit.as_str()];
        let after = run(root, "author", &args, true);
        assert_eq!(find(&after, "laboratory.report")["missing"], expected);
    }

    let report = plan(root, &choices, true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    assert_eq!(
        missing(&report, "work-1", "refused", "laboratory.report"),
        json!(["laboratory-order"])
    );
    let input = workflow_file(&report)["workflow"]["bindings"]["work-1"]["input"].clone();
    let expected = FIELDS.map(|f| (f, json!({"type":"input","path":format!("/{f}")})));
    assert_eq!(
        input,
        json!({"type":"fields","fields":BTreeMap::from(expected)})
    );
    save(root, &report);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["files"], report["files"]);

    let examples = json_file(root, "examples.json")["examples"].clone();
    for example in examples.as_array().unwrap() {
        let tried = try_example(root, example, true);
        assert_eq!(tried["case"]["outcome"], example["ending"], "{example}");
    }
    let checked = run(root, "author", &["--promote", "--deny-warnings"], true);
    let native = workflow_file(&checked);
    assert_eq!(
        native["workflow"]["bindings"]["work-1"],
        json!({"type":"call","operation":"work-1","input":input})
    );
    let receipt = json!({"type":"step","step":"work-1","path":"/receiptId"});
    let query = &native["workflow"]["bindings"]["work-2"]["input"]["fields"]["query"]["fields"];
    assert_eq!(query["receiptId"], receipt);
    assert_eq!(query.as_object().unwrap().len(), 6);

    let alone = standalone(&checked["files"]);
    run(
        alone.path(),
        "check",
        &["--deny-warnings", "--explain"],
        true,
    );
    let tested = run(alone.path(), "test", &[], true);
    assert_eq!(tested["fixtures"].as_array().unwrap().len(), 6);
    let package = alone.path().join("package");
    let args = ["--output", package.to_str().unwrap()];
    run(alone.path(), "package", &args, true);

    let revised = laboratory();
    write_files(revised.path(), &checked["files"]);
    let revised = run(revised.path(), "author", &["--draft"], true);
    let mut expected = report["choices"].clone();
    expected["examples"] = examples;
    assert_eq!(revised["choices"], expected);
}

#[test]
fn a_procedure_can_order_and_end_with_the_receipt() {
    let temp = laboratory();
    let root = temp.path();
    let mut choices = json_file(root, "choices.json");
    choices["placements"].as_array_mut().unwrap().pop();
    let refused = choices["endings"][3].clone();
    choices["endings"] = json!([
        {"id":"end-1","from":"work-1","exit":"next","label":"Order accepted"},
        refused
    ]);
    let report = plan(root, &choices, true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
}

#[test]
fn only_a_matching_receipt_accepts_an_order() {
    let files = promoted();
    let mut replies = vec![
        response(409, &accepted()),
        problem("order-refused", true),
        problem("laboratory.unknown", false),
        json!({"type":"uncertain","code":"external-unavailable"}),
    ];
    for field in FIELDS {
        let mut changed = accepted();
        changed[field] = json!("another");
        replies.push(response(200, &changed));
        let mut absent = accepted();
        absent.as_object_mut().unwrap().remove(field);
        replies.push(response(200, &absent));
    }
    for (field, value) in [("receiptId", json!("no-uuid")), ("fulfilled", json!(true))] {
        let mut changed = accepted();
        changed[field] = value;
        replies.push(response(200, &changed));
    }
    for reply in replies {
        rerun(&files, "met", true, |fixture| {
            fixture["replies"]["work-1"] = json!([reply]);
            held(fixture);
        });
    }
}

#[test]
fn recovery_repeats_the_order_and_never_turns_doubt_into_refusal() {
    let files = promoted();
    let lost = json!({"type":"uncertain","code":"external-unavailable"});
    rerun(&files, "met", true, |fixture| {
        fixture["recovery"] = json!({"work-1":"retry-same"});
        fixture["replies"]["work-1"] = json!([lost, response(200, &accepted())]);
    });
    rerun(&files, "order-refused", true, |fixture| {
        fixture["recovery"] = json!({"work-1":"retry-same"});
        fixture["replies"]["work-1"] = json!([lost, problem("order-refused", false)]);
        held(fixture);
    });
}

#[test]
fn a_report_for_another_order_or_sample_settles_nothing() {
    let files = promoted();
    for field in ["receiptId"].into_iter().chain(FIELDS) {
        let report = rerun(&files, "germination-failed", false, |fixture| {
            let other = if field == "receiptId" {
                OTHER_RECEIPT
            } else {
                "another"
            };
            fixture["waits"]["wait-work-2"]["responses"][0]["body"][field] = json!(other);
        });
        let text = report["diagnostics"].to_string();
        assert!(
            text.contains("scenario.wait-observation"),
            "{field}: {text}"
        );
    }
}

#[test]
fn an_order_from_a_record_checks_its_facts_before_sending() {
    let temp = laboratory();
    let root = temp.path();
    vary(root, |service| {
        let uuid = json!({"type":"string","format":"uuid"});
        service["types"]["visit-reference"] = json!({"type":"object","additionalProperties":false,
            "required":["visitId"],"properties":{"visitId":uuid}});
        let sample = json!({"type":"string","minLength":1,"maxLength":64});
        service["types"]["assigned-visit"]["properties"]["visit"] = uuid.clone();
        service["types"]["assigned-visit"]["properties"]["revision"] = sample;
        service["starts"]["sampled"]["event"] = json!({"type":"object","required":["data"],
            "properties":{"data":{"type":"object","required":["visit"],"properties":{"visit":uuid}}}});
        service["starts"]["sampled"]["input"] = json!({"type":"fields","fields":{
            "visitId":{"type":"input","path":"/data/visit"}}});
        service["starts"]["sampled"]["produces"] = json!("visit-reference");
        service["operations"]["read-visit"] =
            json!({"uses":"breg.read-record/v1","connection":"visits"});
        service["offers"]["visit"] = json!({"label":"Read the assigned visit","kind":"action",
            "operation":"read-visit","inputs":{"reference":"visit-reference"},
            "record":{"collection":"visits","idFrom":{"slot":"reference","field":"visitId"},
                "facts":{"visit":"/data/recordId","revision":"/data/revisionId",
                    "application":"/data/domainData/application",
                    "assignment":"/data/domainData/assignment","lot":"/data/domainData/lot"},
                "produces":"assigned-visit"}});
    });
    let choices = json!({"start":"laboratory.sampled","limitSeconds":2_592_000,
        "placements":[
            {"id":"work-1","offer":"laboratory.visit","from":"start","exit":"next"},
            {"id":"work-2","offer":"laboratory.order","from":"work-1","exit":"next"}],
        "endings":[
            {"id":"end-1","from":"work-2","exit":"next","label":"Order accepted"},
            {"id":"end-2","from":"work-2","exit":"refused","label":"Order refused"}]});
    let report = plan(root, &choices, true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    save(root, &report);
    let id = "00000000-0000-4000-8000-000000000021";
    let mut facts = visit();
    facts["visit"] = json!(id);
    let example = |name: &str, order: Value, ending: &str| {
        let mut order = order;
        order["id"] = json!("work-2");
        order["query"] = facts.clone();
        json!({"id":name,"events":{"laboratory.sampled":{"/data/visit":id}},
            "start":{"visitId":id},"ending":ending,"reads":[
                {"id":"work-1","query":{"recordId":id},"result":"next","output":facts},order]})
    };
    let examples = json!([
        example(
            "accepted",
            json!({"result":"next","output":{"receiptId":RECEIPT}}),
            "end-1"
        ),
        example(
            "refused",
            json!({"result":"refused","refusalCode":"order-refused"}),
            "end-2"
        )
    ]);
    fs::write(
        root.join("examples.json"),
        json!({"project":{"id":"orders","label":"Order"},"examples":examples}).to_string(),
    )
    .unwrap();
    let checked = run(root, "author", &["--promote"], true);
    let native = workflow_file(&checked);
    assert_eq!(
        native["workflow"]["bindings"]["work-2"]["input"]["transform"],
        "request-work-2"
    );
    rerun(&checked["files"], "accepted", false, |fixture| {
        fixture["replies"]["work-1"][0]["value"]["data"]["domainData"]["lot"] =
            json!("x".repeat(65));
    });
}

#[test]
fn a_predicted_order_must_match_what_the_procedure_sends() {
    let temp = laboratory();
    let root = temp.path();
    save(root, &plan(root, &json_file(root, "choices.json"), true));
    let example = json_file(root, "examples.json")["examples"][0].clone();
    let mut wrong = example.clone();
    wrong["reads"][0]["query"]["lot"] = json!("another");
    let refused = try_example(root, &wrong, false);
    let finding = &refused["diagnostics"][0];
    assert_eq!(finding["code"], "coordinator.scenario.expectation");
    assert_eq!(finding["path"], "/expect/reads/0");
    let mut extra = example;
    extra["reads"][0]["output"]["lot"] = json!("lot-9");
    try_example(root, &extra, false);
}

#[test]
fn an_order_contract_names_its_inputs_and_one_receipt() {
    type Edit = fn(&mut Value);
    let cases: [(&str, Edit); 9] = [
        // The type names one form, so members of the other are unknown.
        ("/offers/order/function/after", |s| {
            s["offers"]["order"]["function"]["after"] = json!("report");
        }),
        ("/offers/order/function/receipt", |s| {
            let function = &mut s["offers"]["order"]["function"];
            function.as_object_mut().unwrap().remove("approval");
            function["type"] = json!("after-disposition");
            function["after"] = json!("report");
        }),
        ("/offers/order/function", |s| {
            let function = s["offers"]["order"]["function"].as_object_mut().unwrap();
            function.remove("type");
        }),
        ("/offers/order/function", |s| {
            let function = s["offers"]["order"]["function"].as_object_mut().unwrap();
            function.remove("receipt");
        }),
        ("/offers/order/function", |s| {
            let function = s["offers"]["order"]["function"].as_object_mut().unwrap();
            function.remove("request");
        }),
        ("/offers/order/function/request", |s| {
            s["offers"]["order"]["function"]["request"]["receiptId"] =
                json!({"slot":"visit","field":"lot"});
        }),
        ("/offers/order/function/request", |s| {
            s["offers"]["order"]["function"]["request"]["lot"]["field"] = json!("unknown");
        }),
        ("/offers/order/function/receipt", |s| {
            s["types"]["laboratory-order"]["properties"]["fulfilled"] = json!({"type":"boolean"});
        }),
        ("/offers/order/function/receipt", |s| {
            s["types"]["laboratory-order"]["properties"]["receiptId"] = json!({"type":"string"});
        }),
    ];
    for (path, edit) in cases {
        let temp = laboratory();
        vary(temp.path(), edit);
        let report = run(temp.path(), "author", &[], false);
        assert_eq!(report["diagnostics"][0]["path"], path, "{report}");
    }
}

#[test]
fn a_record_guarded_by_a_disposition_cannot_be_ordered_directly() {
    let mut service = base_service();
    service["types"]["grant"] = json!({"type":"object","additionalProperties":false,
        "required":["receiptId"],
        "properties":{"receiptId":{"type":"string","format":"uuid"}}});
    service["operations"]["issue-grant"] = json!({"uses":"service.invoke-function/v1",
        "connection":"custody","serviceFunction":"issue-disclosure-grant"});
    service["offers"]["grant"] = json!({"label":"Request a grant","kind":"action",
        "operation":"issue-grant","inputs":{"request":"copy-request"},
        "function":{"type":"order","request":{"note":{"slot":"request","field":"internalNote"}},
            "receipt":"grant","refusals":["custody.closed"]}});
    let temp = install_service(&service, &action_contract());
    let report = run(temp.path(), "author", &[], false);
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/offers/grant/function/request"
    );
}

#[test]
fn an_accepted_order_is_not_a_receipt_that_can_close_a_handover() {
    let temp = laboratory();
    let root = temp.path();
    let mut choices = json_file(root, "choices.json");
    choices["endings"][2]["followUp"]["confirmation"] =
        json!({"receipt":"work-1","state":"done","at":"doneAt"});
    let report = plan(root, &choices, false);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "coordinator.procedure.draft"
    );
}
