// SPDX-License-Identifier: Apache-2.0
use serde_json::{json, Value};
use std::process::Command;

#[test]
fn an_owner_revision_and_input_domain_change_the_reviewed_export() {
    let root = tempfile::tempdir().unwrap();
    let mapping = "../../products/flow/mappings/enquiry/casework.json";
    let report = root.path().join("owner.json");
    let run = |file: &str, before: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_flow"));
        cmd.args(["export", mapping, "--owner-report"])
            .arg(&report)
            .arg("--output")
            .arg(root.path().join(file))
            .args(["--format", "json"]);
        if let Some(prior) = before {
            cmd.arg("--against").arg(root.path().join(prior));
        }
        cmd.output().unwrap()
    };
    let mut native = json!({"ok":true,"command":"explain","kind":"CaseworkReport",
    "apiVersion":"id.registrystack.org/formats/casework/report/v1",
    "project":{"id":"licensing"},"reviewPolicies":[{
        "binding":{"id":"premises_inspection","version":"1","digest":format!("sha256:{}","1".repeat(64))},
        "purpose":"answer","label":"sensitive test value",
        "displaySchema":{"type":"object","required":["registrationNumber"],"properties":{
            "registrationNumber":{"type":"string","minLength":1,"maxLength":64}}},
        "resultSchema":{"type":"object","required":["inspectedOn","finding"],"properties":{
            "inspectedOn":{"type":"string","format":"date"},"finding":{"type":"string","enum":["clear","blocked"]}}},
        "outcomes":[{"id":"inspected","settlement":"answered","resultRequired":true},{"id":"no-visit","settlement":"answered"}]
    }]});
    let save = |report_data: &Value| {
        std::fs::write(&report, serde_json::to_vec(report_data).unwrap()).unwrap()
    };
    save(&native);
    let first = run("a.json", None);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stdout)
    );
    assert!(run("b.json", None).status.success());
    assert_eq!(
        std::fs::read(root.path().join("a.json")).unwrap(),
        std::fs::read(root.path().join("b.json")).unwrap()
    );
    let conflict = run("a.json", None);
    assert_eq!(conflict.status.code(), Some(1));
    assert!(conflict.stderr.is_empty());
    let result: Value = serde_json::from_slice(&conflict.stdout).unwrap();
    let finding = &result["diagnostics"][0];
    assert_eq!(finding["code"], "flow.export.destination");
    assert!(finding["message"]
        .as_str()
        .unwrap()
        .contains(&std::io::ErrorKind::AlreadyExists.to_string()));
    assert!(!result.to_string().contains(root.path().to_str().unwrap()));
    assert!(!result.to_string().contains("sensitive test value"));
    native["reviewPolicies"][0]["binding"]["digest"] = json!(format!("sha256:{}", "2".repeat(64)));
    native["reviewPolicies"][0]["displaySchema"]["properties"]["registrationNumber"]["maxLength"] =
        json!(40);
    save(&native);
    let next = run("c.json", Some("a.json"));
    assert!(next.status.success());
    let summary: Value = serde_json::from_slice(&next.stdout).unwrap();
    assert!(summary["export"]["changed"].as_bool().unwrap());
    assert!(!String::from_utf8(next.stdout)
        .unwrap()
        .contains("sensitive test value"));
    let data: Value =
        serde_json::from_slice(&std::fs::read(root.path().join("c.json")).unwrap()).unwrap();
    assert_eq!(
        data["operations"]["ask"][0]["inputs"]["registrationNumber"]["maximumLength"],
        40
    );
    for length in [2, 8, 40, 41] {
        native["reviewPolicies"][0]["displaySchema"]["properties"]["registrationNumber"]
            ["minLength"] = json!(length);
        save(&native);
        let file = format!("min-{length}.json");
        let result = run(&file, None);
        if length > 40 {
            assert!(!result.status.success());
            continue;
        }
        assert!(result.status.success());
        let provider: Value =
            serde_json::from_slice(&std::fs::read(root.path().join(file)).unwrap()).unwrap();
        let input = &provider["operations"]["ask"][0]["inputs"]["registrationNumber"];
        assert_eq!(input["minimumLength"], length);
    }
    native["reviewPolicies"][0]["displaySchema"]["properties"]["registrationNumber"]["minLength"] =
        json!(1);
    native["reviewPolicies"][0]["binding"]["version"] = json!("2");
    save(&native);
    assert!(!run("mismatch.json", None).status.success());
    assert!(!root.path().join("mismatch.json").exists());
}

#[test]
fn an_issued_only_read_can_require_the_verified_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("model.json");
    let mapping = dir.path().join("mapping.json");
    let dst = dir.path().join("contract.json");
    let mut definition: Value = serde_json::from_slice(
        &std::fs::read("../../products/flow/mappings/enquiry/breg.json").unwrap(),
    )
    .unwrap();
    let native = json!({"ok":true, "command":"explain", "kind":"BRegCtlReport",
        "apiVersion":"id.registrystack.org/formats/breg/ctl-report/v1alpha1",
        "explanation":{"kind":"BRegModelExplanation","registryId":"licensing",
        "revision":format!("sha256:{}","d".repeat(64)),
        "recordTypes":[{"id":"licence","fields":[{"apiName":"issuedAt","required":false,
          "schema":{"anyOf":[{"type":"string","format":"date-time"},{"type":"null"}]}}]}]}});
    std::fs::write(&report, serde_json::to_vec(&native).unwrap()).unwrap();
    let export = |definition: &Value| {
        std::fs::write(&mapping, serde_json::to_vec(definition).unwrap()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_flow"))
            .arg("export")
            .arg(&mapping)
            .arg("--owner-report")
            .arg(&report)
            .arg("--output")
            .arg(&dst)
            .args(["--format", "json"])
            .output()
            .unwrap()
            .status
            .success()
    };
    let path = "/operations/read/0";
    let read = definition.pointer_mut(path).unwrap();
    read["outputs"] = json!({"when":"issuedAt"});
    read["proposed"] = json!([]);
    read["requiredOutputs"] = json!(["absent"]);
    assert!(!export(&definition));
    definition.pointer_mut(path).unwrap()["requiredOutputs"] = json!(["when"]);
    definition.pointer_mut(path).unwrap()["proposed"] = json!(["when"]);
    assert!(!export(&definition));
    definition.pointer_mut(path).unwrap()["proposed"] = json!([]);
    assert!(export(&definition));
    let provider: Value = serde_json::from_slice(&std::fs::read(dst).unwrap()).unwrap();
    let field = &provider.pointer(path).unwrap()["outputs"]["when"];
    assert_eq!(field["type"], "instant");
    assert_eq!(field["basis"], "confirmed");
    assert_ne!(field["optional"], true);
}

/// Run one export. The result is the provider document or the first finding.
fn export(mapping: &Value, report: &Value) -> Result<Value, Value> {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("mapping.json"), mapping.to_string()).unwrap();
    std::fs::write(path("report.json"), report.to_string()).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_flow"))
        .arg("export")
        .arg(path("mapping.json"))
        .arg("--owner-report")
        .arg(path("report.json"))
        .arg("--output")
        .arg(path("provider.json"))
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(result.stderr.is_empty());
    if result.status.success() {
        let bytes = std::fs::read(path("provider.json")).unwrap();
        return Ok(serde_json::from_slice(&bytes).unwrap());
    }
    assert_eq!(result.status.code(), Some(1));
    assert!(!path("provider.json").exists());
    let body: Value = serde_json::from_slice(&result.stdout).unwrap();
    Err(body["diagnostics"][0].clone())
}

fn read_json(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// A refusal names the member of the mapping and says why.
fn refused(result: Result<Value, Value>, path: &str, words: &str) {
    let finding = result.expect_err("the export must be refused");
    assert_eq!(finding["code"], "flow.export.incompatible");
    assert_eq!(finding["path"], path, "{finding}");
    assert!(
        finding["message"].as_str().unwrap().contains(words),
        "{finding}"
    );
}

fn digest(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

fn decision_report() -> Value {
    json!({"ok":true,"command":"explain","kind":"CaseworkReport",
        "apiVersion":"id.registrystack.org/formats/casework/report/v1",
        "project":{"id":"licensing"},"reviewPolicies":[{
            "binding":{"id":"licence_renewal","version":"1","digest":digest('1')},
            "purpose":"approval","resultSchema":null,
            "displaySchema":{"type":"object",
                "required":["registrationNumber","currentExpiry","newExpiry"],"properties":{
                "registrationNumber":{"type":"string","minLength":1,"maxLength":64},
                "currentExpiry":{"type":"string","format":"date"},
                "newExpiry":{"type":"string","format":"date"}}},
            "stages":[{"id":"review","outcomes":["renew","decline"]}],
            "outcomes":[{"id":"renew","settlement":"approved"},
                {"id":"decline","settlement":"rejected"}]}]})
}

#[test]
fn a_decision_that_the_policy_gained_must_be_reportable() {
    const CODES: &str = "/operations/review/0/contract/outputs/outcome/codes";
    const STATUS: &str = "/operations/review/0/contract/outputs/status/codes";
    let mapping = read_json("../../products/flow/mappings/renewal/casework.v1alpha2.json");
    let native = decision_report();
    export(&mapping, &native).unwrap();
    let gained = |id: &str, settlement: &str, stages: Value| {
        let mut report = native.clone();
        let policy = &mut report["reviewPolicies"][0];
        policy["outcomes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":id,"settlement":settlement}));
        policy["stages"] = stages;
        report
    };
    let last =
        |ids: Value| json!([{"id":"first","outcomes":["renew"]},{"id":"last","outcomes":ids}]);

    let defer = gained(
        "defer",
        "rejected",
        last(json!(["renew", "decline", "defer"])),
    );
    refused(export(&mapping, &defer), CODES, "decision defer");
    let mut listed = mapping.clone();
    *listed.pointer_mut(CODES).unwrap() = json!(["renew", "decline", "defer"]);
    export(&listed, &defer).unwrap();
    // Without a code that settles as a refusal, no operator link can work.
    let mut approvals = listed.clone();
    *approvals.pointer_mut(STATUS).unwrap() = json!(["approved", "superseded", "cancelled"]);
    refused(export(&approvals, &defer), STATUS, "decision decline");

    // An approval that the last stage does not offer never settles the review.
    let ids = json!(["renew", "decline"]);
    export(&mapping, &gained("endorse", "approved", last(ids))).unwrap();
    let ids = json!(["renew", "decline", "endorse"]);
    let endorse = gained("endorse", "approved", last(ids));
    refused(export(&mapping, &endorse), CODES, "decision endorse");

    // A return for correction has its own fixed code.
    let ids = json!(["renew", "decline", "correct"]);
    let returned = gained("correct", "changes-requested", last(ids));
    let mut listed = mapping.clone();
    *listed.pointer_mut(CODES).unwrap() = json!(["renew", "decline", "correct"]);
    refused(export(&listed, &returned), STATUS, "decision correct");
    let codes = [
        "approved",
        "rejected",
        "changes-requested",
        "superseded",
        "cancelled",
    ];
    *listed.pointer_mut(STATUS).unwrap() = json!(codes);
    listed["operations"]["review"][0]["contract"]["outputs"]["outcome"]["on"] =
        json!(["approved", "rejected", "changes-requested"]);
    export(&listed, &returned).unwrap();
    // The policy lost the return again, so its code can never arrive.
    refused(
        export(&listed, &native),
        STATUS,
        "status code changes-requested",
    );
}

#[test]
fn an_answer_that_carries_no_result_needs_its_own_code() {
    const STATUS: &str = "/operations/ask/0/contract/outputs/status/codes";
    let mapping = read_json("../../products/flow/mappings/enquiry/casework.json");
    let mut native = json!({"ok":true,"command":"explain","kind":"CaseworkReport",
        "apiVersion":"id.registrystack.org/formats/casework/report/v1",
        "project":{"id":"licensing"},"reviewPolicies":[{
            "binding":{"id":"premises_inspection","version":"1","digest":digest('1')},
            "purpose":"answer",
            "displaySchema":{"type":"object","required":["registrationNumber"],"properties":{
                "registrationNumber":{"type":"string","minLength":1,"maxLength":64}}},
            "resultSchema":{"type":"object","required":["inspectedOn","finding"],"properties":{
                "inspectedOn":{"type":"string","format":"date"},
                "finding":{"type":"string","enum":["clear","blocked"]}}},
            "stages":[{"id":"review","outcomes":["inspected","no-visit"]}],
            "outcomes":[{"id":"inspected","settlement":"answered","resultRequired":true},
                {"id":"no-visit","settlement":"answered"}]}]});
    export(&mapping, &native).unwrap();
    let mut narrow = mapping.clone();
    *narrow.pointer_mut(STATUS).unwrap() = json!(["answered", "superseded", "cancelled"]);
    refused(export(&narrow, &native), STATUS, "decision no-visit");
    // No decision promises the required result any more.
    native["reviewPolicies"][0]["outcomes"][0]["resultRequired"] = json!(false);
    refused(export(&mapping, &native), STATUS, "status code answered");
}

fn action_mapping() -> Value {
    let origin = |field: &str| {
        json!({"group":"request","field":field,"start":true,
            "trigger":{"provider":"service.intake","request":"submit","version":"1"}})
    };
    json!({"apiVersion":"id.registrystack.org/formats/flow/mapping/v1alpha2","kind":"FlowMapping",
        "provider":"breg.holdings","version":"1","owner":{"product":"breg","project":"holdings"},
        "operations":{"add":[{"contract":{
            "activity":"run-registry-action","recipient":"holdings","purpose":"intake",
            "settings":{"action":"add-item"},"inputs":{},
            "origins":{"reference":origin("reference"),"quantity":origin("quantity")},
            "exclusiveKey":"reference",
            "outputs":{"status":{"type":"code","codes":["committed"],"basis":"confirmed"}},
            "recovery":{"method":"lookup","settlement":"by-key","protection":"business-key",
                "maximumAttempts":3,"retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":86400}},
            "inputs":{"reference":"reference","quantity":"quantity"},
            "outputs":{},"effects":["item"]}]}})
}

fn action_report(quantity: Value) -> Value {
    json!({"ok":true,"command":"explain","kind":"BRegCtlReport",
        "apiVersion":"id.registrystack.org/formats/breg/ctl-report/v1alpha1",
        "explanation":{"kind":"BRegModelExplanation","registryId":"holdings",
            "revision":digest('d'),"recordTypes":[],
            "actions":[{"id":"add-item","revision":digest('a'),
                "execution":{"mode":"immediate"},"plan":{"effects":[{"id":"item"}]},
                "inputs":[
                    {"apiName":"reference","required":true,
                        "schema":{"type":"string","minLength":1,"maxLength":40}},
                    {"apiName":"quantity","required":true,"schema":quantity}]}]}})
}

#[test]
fn an_immediate_action_offers_only_results_the_host_accepts() {
    const STATUS: &str = "/operations/add/0/contract/outputs/status/codes";
    let native = action_report(json!({"type":"integer","minimum":1,"maximum":9}));
    let mapping = action_mapping();
    let accepted = export(&mapping, &native).unwrap();
    assert_eq!(
        accepted["operations"]["add"][0]["outputs"]["status"]["codes"],
        json!(["committed"])
    );
    for codes in [
        json!(["committed", "declined"]),
        json!(["declined"]),
        json!(["refused", "conflict"]),
    ] {
        let mut changed = mapping.clone();
        *changed.pointer_mut(STATUS).unwrap() = codes;
        refused(export(&changed, &native), STATUS, "committed");
    }
}

/// A refusal is a result only when the register can confirm that it saved
/// nothing, and then the action has no other result to give.
#[test]
fn a_refused_action_can_have_a_path_only_with_settlement_by_key() {
    const CONTRACT: &str = "/operations/add/0/contract";
    let native = action_report(json!({"type":"integer","minimum":1,"maximum":9}));
    let mut mapping = action_mapping();
    let contract = mapping.pointer_mut(CONTRACT).unwrap();
    contract["outputs"]["status"]["codes"] = json!(["committed", "refused", "conflict"]);
    contract["outputs"]["item"] =
        json!({"type":"reference","basis":"confirmed","on":["committed"]});
    let accepted = export(&mapping, &native).unwrap();
    let outputs = &accepted["operations"]["add"][0]["outputs"];
    assert_eq!(
        outputs["status"]["codes"],
        json!(["committed", "refused", "conflict"])
    );
    assert_eq!(outputs["item"]["on"], json!(["committed"]));

    let changed = |edit: &dyn Fn(&mut Value)| {
        let mut mapping = mapping.clone();
        edit(mapping.pointer_mut(CONTRACT).unwrap());
        export(&mapping, &native)
    };
    // The first mapping version has no settlement by key.
    let mut original = mapping.clone();
    original["apiVersion"] = json!("id.registrystack.org/formats/flow/mapping/v1alpha1");
    original["capabilityVersion"] = json!(2);
    original.pointer_mut(CONTRACT).unwrap()["recovery"]
        .as_object_mut()
        .unwrap()
        .remove("settlement");
    let at = format!("{CONTRACT}/recovery/settlement");
    refused(export(&original, &native), &at, "saved nothing");
    let at = format!("{CONTRACT}/outputs/item/on");
    for on in [json!([]), json!(["committed", "refused"])] {
        let promised = changed(&|c| c["outputs"]["item"]["on"] = on.clone());
        refused(promised, &at, "no such result");
    }
}

#[test]
fn a_whole_number_sent_to_an_action_needs_no_stated_range() {
    let bounds = |quantity: Value, stored: Option<Value>| {
        let mut report = action_report(quantity);
        if let Some(range) = stored {
            report["explanation"]["actions"][0]["inputs"][1]["storedRange"] = range;
        }
        let provider = export(&action_mapping(), &report).unwrap();
        let input = &provider["operations"]["add"][0]["inputs"]["quantity"];
        assert_eq!(input["type"], "integer");
        (
            input["minimum"].as_i64().unwrap(),
            input["maximum"].as_i64().unwrap(),
        )
    };
    // JSON carries these numbers exactly in every reader.
    let exact = 9_007_199_254_740_991_i64;
    let open = json!({"type":"integer","format":"int64"});
    assert_eq!(bounds(open.clone(), None), (-exact, exact));
    assert_eq!(bounds(open.clone(), Some(json!({"minimum":0}))), (0, exact));
    assert_eq!(
        bounds(open.clone(), Some(json!({"minimum":3,"maximum":40}))),
        (3, 40)
    );
    // The input's own bounds and the stored range both hold.
    assert_eq!(
        bounds(
            json!({"type":"integer","minimum":5,"maximum":90}),
            Some(json!({"minimum":3,"maximum":40}))
        ),
        (5, 40)
    );
    for range in [json!({"minimum":9,"maximum":2}), json!({"minimum":"3"})] {
        let mut report = action_report(open.clone());
        report["explanation"]["actions"][0]["inputs"][1]["storedRange"] = range;
        refused(
            export(&action_mapping(), &report),
            "/operations/add/0/inputs/quantity",
            "bounds",
        );
    }
}

#[test]
fn a_whole_number_read_from_a_register_uses_the_range_of_its_record_type() {
    const AT: &str = "/operations/read/0/outputs/quantity";
    let mapping = json!({"apiVersion":"id.registrystack.org/formats/flow/mapping/v1alpha2","kind":"FlowMapping",
        "provider":"breg.holdings","version":"1","owner":{"product":"breg","project":"holdings"},
        "operations":{"read":[{"contract":{
            "activity":"read-record","recipient":"holdings","purpose":"intake",
            "settings":{"projection":"item"},
            "inputs":{"subject":{"type":"reference","basis":"confirmed"}},"origins":{},
            "outputs":{"status":{"type":"code","codes":["found"],"basis":"confirmed"}},
            "recovery":{"method":"read","protection":"none",
                "maximumAttempts":3,"retryDelaySeconds":1,"windowSeconds":10,"evidenceSeconds":86400}},
            "recordType":"item","inputs":{},"outputs":{"quantity":"itemQuantity"}}]}});
    let report = |constraints: Value| {
        let mut report = action_report(json!({"type":"integer"}));
        report["explanation"]["recordTypes"] = json!([{"id":"item","constraints":constraints,"fields":[
            {"id":"item-quantity","apiName":"itemQuantity","required":true,
                "schema":{"type":"integer","format":"int64"}}]}]);
        report
    };
    let range = |field: &str, minimum: i64, maximum: Value| json!({"type":"int-range","field":field,"minimum":minimum,"maximum":maximum});
    let provider = export(
        &mapping,
        &report(
            json!({"a":range("item-quantity",0,json!(50)),"b":range("item-quantity",2,json!(90)),
            "c":range("other",7,json!(8)),"d":{"type":"unique","fields":["item-quantity"]}}),
        ),
    )
    .unwrap();
    let read = &provider["operations"]["read"][0]["outputs"]["quantity"];
    assert_eq!(
        (&read["minimum"], &read["maximum"]),
        (&json!(2), &json!(50))
    );
    for constraints in [
        json!({}),
        json!({"a":range("item-quantity",0,Value::Null)}),
        json!({"a":range("other",0,json!(50))}),
    ] {
        let finding = export(&mapping, &report(constraints)).unwrap_err();
        assert!(finding["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("int-range constraint with a minimum and a maximum for itemQuantity"));
        refused(Err(finding), AT, "no minimum and maximum");
    }
}
