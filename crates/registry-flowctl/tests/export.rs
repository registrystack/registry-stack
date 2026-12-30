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
fn a_report_of_another_command_is_named_with_the_one_that_is_needed() {
    let model = action_report(json!({"type":"integer","minimum":1,"maximum":9}));
    let mut actions = model.clone();
    actions["explanation"]["kind"] = json!("BRegActionsExplanation");
    let mut checked = model.clone();
    checked["command"] = json!("check");
    for report in [actions, checked, decision_report()] {
        let finding = export(&action_mapping(), &report).expect_err("another kind of report");
        assert_eq!(finding["code"], "flow.export.incompatible");
        let words = format!("{} {}", finding["message"], finding["suggestedAction"]);
        assert!(words.contains("`bregctl explain model`"), "{finding}");
    }
    // The right report of another project stays a finding about the project.
    let mut other = model;
    other["explanation"]["registryId"] = json!("elsewhere");
    let finding = export(&action_mapping(), &other).expect_err("another project");
    assert!(finding["message"]
        .as_str()
        .unwrap()
        .contains("another project"));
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

const PROPOSAL: &str = "tests/fixtures/proposal";

/// The register's report for one action that works through a proposal.
fn proposal_report(application: &str) -> Value {
    json!({"ok":true,"command":"explain","kind":"BRegCtlReport",
        "apiVersion":"id.registrystack.org/formats/breg/ctl-report/v1alpha1",
        "explanation":{"kind":"BRegModelExplanation","registryId":"registry",
            "revision":digest('d'),"recordTypes":[],
            "actions":[{"id":"change-address","revision":digest('a'),
                "execution":{"mode":"proposal","proposal":{
                    "review":{"type":"required"},"application":{"mode":application}}},
                "plan":{"effects":[{"id":"residence"}]},
                "inputs":[
                    {"apiName":"subjectId","required":true,
                        "schema":{"type":"string","format":"uuid"}},
                    {"apiName":"rooms","required":false,"storedRange":{"minimum":0,"maximum":60},
                        "schema":{"type":"integer"}},
                    {"apiName":"address","required":true,
                        "schema":{"type":"string","minLength":1,"maxLength":100}}]}]}})
}

/// What an author writes for one step: no handle fields and no results.
fn proposal_step(contract: Value, inputs: Value) -> Value {
    let mut step = json!({"contract":{"recipient":"registry","purpose":"address",
        "settings":{"action":"change-address","version":"R2"},"inputs":{},"outputs":{},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"none",
            "maximumAttempts":1,"retryDelaySeconds":2,"windowSeconds":86400,"evidenceSeconds":86400}},
        "inputs":inputs,"outputs":{}});
    for (key, value) in contract.as_object().unwrap() {
        step["contract"][key] = value.clone();
    }
    step
}

fn from_step(operation: &str) -> Value {
    json!({"proposalId":{"group":"handle","provider":"breg.registry","operation":operation,
        "field":"proposalId","settings":{"action":"change-address","version":"R2"}}})
}

fn proposal_mapping() -> Value {
    let asked = |field: &str| {
        json!({"group":"request","field":field,"start":true,
            "trigger":{"provider":"service.intake","request":"submit","version":"1"}})
    };
    json!({"apiVersion":"id.registrystack.org/formats/flow/mapping/v1alpha2","kind":"FlowMapping",
        "provider":"breg.registry","version":"2","owner":{"product":"breg","project":"registry"},
        "operations":{
            "start":[proposal_step(json!({"activity":"proposal-operation",
                "proposal":{"command":"start"},
                "origins":{"resident":asked("resident"),"address":asked("address"),
                    "rooms":asked("rooms")}}),
                json!({"resident":"subjectId","address":"address","rooms":"rooms"}))],
            "submit":[proposal_step(json!({"activity":"proposal-operation",
                "proposal":{"command":"submit"},"origins":from_step("start")}), json!({}))],
            "eligible":[proposal_step(json!({"activity":"await-proposal",
                "origins":from_step("submit"),
                "recovery":{"method":"read","protection":"none","maximumAttempts":1,
                    "retryDelaySeconds":2,"windowSeconds":86400,"evidenceSeconds":86400},
                "wait":{"until":"resolution","applicationMode":"manual",
                    "reconciliationIntervalSeconds":3,"maximumProposalWaitSeconds":86400}}),
                json!({}))],
            "apply":[proposal_step(json!({"activity":"proposal-operation",
                "proposal":{"command":"apply"},"origins":from_step("eligible")}), json!({}))]}})
}

/// The exporter writes the handle, the results and the types. The outcome is
/// the contract that a reviewer wrote by hand for the same steps.
#[test]
fn proposal_steps_export_the_contract_that_a_reviewer_would_write() {
    let exported = export(&proposal_mapping(), &proposal_report("manual")).unwrap();
    let start = &exported["operations"]["start"][0];
    assert_eq!(
        start["proposal"]["inputs"],
        json!({"subjectId":"resident","address":"address","rooms":"rooms"})
    );
    assert_eq!(start["inputs"]["address"]["maximumLength"], 100);
    assert_eq!(start["inputs"]["rooms"]["maximum"], 60);
    assert_eq!(start["inputs"]["rooms"]["optional"], true);
    assert_eq!(start["native"]["actionRevision"], digest('a'));
    assert_eq!(
        exported["operations"]["submit"][0]["origins"]["submissionVersion"]["field"],
        "submissionVersion"
    );

    let path = format!("{PROPOSAL}/contracts/providers/breg.registry.json");
    let mut reviewed = read_json(&path);
    for name in ["eligible", "apply"] {
        let mut ours = exported["operations"][name][0].clone();
        let pin = ours.as_object_mut().unwrap().remove("native").unwrap();
        assert_eq!(pin["project"], "registry");
        let theirs = &mut reviewed["operations"][name][0];
        // An export writes the defaults that a reviewer may leave out.
        let parsed: registry_flow_core::Operation = serde_json::from_value(theirs.clone()).unwrap();
        *theirs = serde_json::to_value(parsed).unwrap();
        for part in ["inputs", "outputs", "correlates", "settings"] {
            let codes = |v: &Value| -> Option<std::collections::BTreeSet<String>> {
                serde_json::from_value(v["status"]["codes"].clone()).ok()
            };
            let (mut a, mut b) = (ours[part].clone(), theirs[part].clone());
            if part == "outputs" {
                assert_eq!(codes(&a), codes(&b));
                a["status"]["codes"] = Value::Null;
                b["status"]["codes"] = Value::Null;
            }
            assert_eq!(a, b, "{name} {part}");
        }
        // The process of the reviewed project starts from an event.
        ours["origins"] = theirs["origins"].clone();
        ours["native"] = pin;
        *theirs = ours;
    }
    // The checker accepts the exported steps inside that project.
    let dir = tempfile::tempdir().unwrap();
    for file in [
        "flow.yaml",
        "processes/change.bpmn",
        "contracts/providers/breg.registry.json",
    ] {
        let to = dir.path().join(file);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(format!("{PROPOSAL}/{file}"), to).unwrap();
    }
    let provider = dir.path().join("contracts/providers/breg.registry.json");
    std::fs::write(&provider, reviewed.to_string()).unwrap();
    let check = || {
        let result = Command::new(env!("CARGO_BIN_EXE_flow"))
            .args(["check", "--format", "json"])
            .arg(dir.path())
            .output()
            .unwrap();
        (
            result.status.success(),
            String::from_utf8(result.stdout).unwrap(),
        )
    };
    let (passed, report) = check();
    assert!(passed, "{report}");
    // A pin that no longer matches its step is not an export.
    reviewed["operations"]["apply"][0]["native"]["effects"] = json!(["residence"]);
    std::fs::write(&provider, reviewed.to_string()).unwrap();
    assert!(!check().0);
}

#[test]
fn a_proposal_states_the_record_type_where_its_reference_comes_from() {
    let mut report = proposal_report("manual");
    let actions = report["explanation"]["actions"].as_array_mut().unwrap();
    actions[0]["inputs"][0]["fieldType"] = json!({"type":"reference","target":"resident"});
    actions.push(json!({"id":"add-resident","revision":digest('b'),
        "execution":{"mode":"immediate"},
        "plan":{"effects":[{"id":"resident","target":{"recordType":"resident"}}]},
        "inputs":[{"apiName":"number","required":true,
            "schema":{"type":"string","minLength":1,"maxLength":40}}]}));
    let mut mapping = proposal_mapping();
    let mut add = action_mapping()["operations"]["add"][0].clone();
    add["contract"]["recipient"] = json!("registry");
    add["contract"]["settings"] = json!({"action":"add-resident"});
    add["contract"]["origins"] = json!({"number":add["contract"]["origins"]["reference"]});
    add["contract"]["exclusiveKey"] = json!("number");
    add["contract"]["outputs"]["person"] = json!({"type":"reference","basis":"confirmed"});
    add["inputs"] = json!({"number":"number"});
    add["effects"] = json!(["resident"]);
    mapping["operations"]["add"] = json!([add]);
    mapping["operations"]["start"][0]["contract"]["origins"]["resident"] = json!({
        "group":"added","provider":"breg.registry","operation":"add",
        "field":"person","settings":{"action":"add-resident"}});
    let resident = json!({"kind":"record","name":"resident","source":"breg.registry"});
    let exported = export(&mapping, &report).unwrap();
    let step = |name: &str| exported["operations"][name][0].clone();
    assert_eq!(step("start")["inputs"]["resident"]["resource"], resident);
    assert_eq!(step("add")["outputs"]["person"]["resource"], resident);
    assert!(step("start")["inputs"]["address"].get("resource").is_none());

    // An author who already states it gets the same contract.
    let mut stated = mapping.clone();
    stated["operations"]["add"][0]["contract"]["outputs"]["person"]["resource"] = resident;
    assert_eq!(export(&stated, &report).unwrap(), exported);

    // The register would refuse a record of another type.
    let created = "/explanation/actions/1/plan/effects/0/target/recordType";
    *report.pointer_mut(created).unwrap() = json!("household");
    refused(
        export(&mapping, &report),
        "/operations/start/0/contract/origins/resident",
        "type \"resident\"",
    );
}

#[test]
fn a_proposal_step_that_the_register_would_refuse_is_not_exported() {
    let report = proposal_report("manual");
    let changed = |at: &str, value: Value, report: &Value| {
        let mut mapping = proposal_mapping();
        let parent = at.rsplit_once('/').unwrap();
        mapping.pointer_mut(parent.0).unwrap()[parent.1] = value;
        export(&mapping, report)
    };
    let at = |step: &str, member: &str| format!("/operations/{step}/0{member}");

    // The register applies an automatic action itself.
    let automatic = proposal_report("automatic");
    let mut mapping = proposal_mapping();
    *mapping
        .pointer_mut("/operations/eligible/0/contract/wait/applicationMode")
        .unwrap() = json!("automatic");
    refused(
        export(&mapping, &automatic),
        &at("apply", "/contract/proposal/command"),
        "applies this action itself",
    );
    mapping["operations"]
        .as_object_mut()
        .unwrap()
        .remove("apply");
    let codes = export(&mapping, &automatic).unwrap()["operations"]["eligible"][0]["outputs"]
        ["status"]["codes"]
        .clone();
    assert!(!codes.as_array().unwrap().contains(&json!("ready-to-apply")));
    refused(
        export(&mapping, &report),
        &at("eligible", "/contract/wait/applicationMode"),
        "the other way",
    );

    // Commands that carry free text or a file stay with a reviewer.
    for verb in ["add", "answer", "message"] {
        let path = at("submit", "/contract/proposal/command");
        refused(changed(&path, json!(verb), &report), &path, verb);
    }
    // A register action of the other kind needs the other step.
    let mut immediate = report.clone();
    immediate["explanation"]["actions"][0]["execution"] = json!({"mode":"immediate"});
    let result = export(&proposal_mapping(), &immediate).expect_err("not a proposal");
    assert!(result["path"]
        .as_str()
        .unwrap()
        .ends_with("/contract/settings/action"));

    let inputs = json!({"address":"address","rooms":"rooms"});
    let path = at("start", "/inputs");
    refused(changed(&path, inputs, &report), &path, "input subjectId");
    let path = at("submit", "/inputs");
    refused(
        changed(&path, json!({"address":"address"}), &report),
        &path,
        "sends no input",
    );
    let path = at("start", "/inputs");
    let taken = json!({"revision":"subjectId","address":"address"});
    refused(
        changed(&path, taken, &report),
        &at("start", "/inputs/revision"),
        "proposal handle",
    );
    // The exporter owns the handle and the results.
    let path = at("submit", "/contract/outputs");
    let own = json!({"status":{"type":"code","basis":"confirmed","codes":["committed"]}});
    refused(changed(&path, own, &report), &path, "exporter writes");
    // More than one send, or a handle from the applicant, is not a proposal step.
    refused(
        changed(
            &at("submit", "/contract/recovery/maximumAttempts"),
            json!(3),
            &report,
        ),
        &at("submit", "/contract/recovery"),
        "sent once",
    );
    let typed = json!({"proposalId":{"group":"request","field":"proposal","start":true,
        "trigger":{"provider":"service.intake","request":"submit","version":"1"}}});
    refused(
        changed(&at("submit", "/contract/origins"), typed, &report),
        &at("submit", "/contract/origins/proposalId"),
        "one step",
    );
}

#[test]
fn a_proposal_export_says_what_the_register_still_has_to_grant() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("mapping.json"), proposal_mapping().to_string()).unwrap();
    let mut report = proposal_report("manual");
    std::fs::write(path("report.json"), report.to_string()).unwrap();
    let run = |format: &str| {
        let result = Command::new(env!("CARGO_BIN_EXE_flow"))
            .arg("export")
            .arg(path("mapping.json"))
            .arg("--owner-report")
            .arg(path("report.json"))
            .arg("--output")
            .arg(path(format))
            .args(["--format", format])
            .output()
            .unwrap();
        assert!(result.status.success());
        String::from_utf8(result.stdout).unwrap()
    };
    let body: Value = serde_json::from_str(&run("json")).unwrap();
    let notes = body["export"]["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 3, "{notes:?}");
    let text = run("text");
    for (start, words) in [
        ("apply: ", "separate Apply grant"),
        ("start: ", "excludes the person who asked"),
        ("submit: ", "excludes the person who asked"),
    ] {
        let note = notes
            .iter()
            .filter_map(Value::as_str)
            .find(|note| note.starts_with(start))
            .unwrap();
        assert!(note.contains(words), "{note}");
        assert!(text.contains(note));
    }
    // Without a review there is no office to refuse the proposal.
    report["explanation"]["actions"][0]["execution"]["proposal"]["review"] = json!({"type":"none"});
    std::fs::write(path("report.json"), report.to_string()).unwrap();
    std::fs::remove_file(path("json")).unwrap();
    let body: Value = serde_json::from_str(&run("json")).unwrap();
    assert_eq!(body["export"]["notes"].as_array().unwrap().len(), 1);
}

/// Look a licence up by its number, then change the one that was found.
fn search_mapping() -> Value {
    let mut change = action_mapping()["operations"]["add"][0].clone();
    change["contract"]["settings"] = json!({"action":"relabel"});
    change["contract"]["origins"]["licence"] = json!({"group":"found","provider":"breg.holdings",
        "operation":"find","field":"recordId","settings":{"projection":"by-number"}});
    change["contract"]["origins"]
        .as_object_mut()
        .unwrap()
        .remove("quantity");
    change["inputs"] = json!({"reference":"reference","licence":"licence"});
    json!({"apiVersion":"id.registrystack.org/formats/flow/mapping/v1alpha2","kind":"FlowMapping",
        "provider":"breg.holdings","version":"1","owner":{"product":"breg","project":"holdings"},
        "operations":{"find":[{"contract":{
            "activity":"read-record","recipient":"holdings","purpose":"intake",
            "settings":{"projection":"by-number"},"inputs":{},"origins":{},"outputs":{},
            "recovery":{"method":"read","protection":"none",
                "maximumAttempts":3,"retryDelaySeconds":1,"windowSeconds":10,"evidenceSeconds":86400}},
            "recordType":"licence","inputs":{"number":"registrationNumber"},
            "outputs":{"holder":"holderName","ends":"endDate"}}],
        "change":[change]}})
}

fn search_report() -> Value {
    let mut report = action_report(json!({"type":"integer"}));
    report["explanation"]["recordTypes"] = json!([{"id":"licence","constraints":{},"fields":[
        {"id":"registration-number","apiName":"registrationNumber","required":true,
            "schema":{"type":"string","minLength":4,"maxLength":20}},
        {"id":"holder-name","apiName":"holderName","required":true,
            "schema":{"type":"string","minLength":1,"maxLength":80}},
        {"id":"end-date","apiName":"endDate","required":false,
            "schema":{"anyOf":[{"type":"string","format":"date"},{"type":"null"}]}},
        {"id":"opened","apiName":"openedAt","required":true,
            "schema":{"type":"string","format":"date-time"}}]}]);
    report["explanation"]["actions"] = json!([{"id":"relabel","revision":digest('a'),
        "execution":{"mode":"immediate"},
        "plan":{"effects":[{"id":"item","target":{"recordType":"licence"}}]},
        "inputs":[
            {"apiName":"reference","required":true,
                "schema":{"type":"string","minLength":1,"maxLength":40}},
            {"apiName":"licence","required":true,
                "schema":{"type":"string","format":"uuid"}}]}]);
    report
}

#[test]
fn a_search_for_one_record_exports_its_conditions_and_three_results() {
    let (mapping, report) = (search_mapping(), search_report());
    let provider = export(&mapping, &report).unwrap();
    let find = &provider["operations"]["find"][0];
    let number = &find["inputs"]["number"];
    assert_eq!(
        (&number["type"], &number["maximumLength"], &number["basis"]),
        (&json!("string"), &json!(20), &json!("proposed"))
    );
    // A short number is a valid question. It finds nothing.
    assert_eq!(number["allowEmpty"], true);
    assert!(number.get("minimumLength").is_none());
    let outputs = find["outputs"].as_object().unwrap();
    assert!(outputs
        .keys()
        .eq(["ends", "holder", "recordId", "revision", "status"]));
    assert_eq!(
        outputs["status"]["codes"],
        json!(["one", "none", "several"])
    );
    for (name, field) in outputs {
        assert_eq!(field["basis"], "confirmed", "{name}");
        let on = if name == "status" {
            json!([])
        } else {
            json!(["one"])
        };
        assert_eq!(field["on"], on, "{name}");
    }
    assert_eq!(outputs["ends"]["optional"], true);
    assert_eq!(
        find["native"]["inputs"],
        json!({"number":"registrationNumber"})
    );
}

#[test]
fn a_search_that_the_host_could_not_run_is_not_exported() {
    let report = search_report();
    let changed = |path: &str, value: Value| {
        let mut mapping = search_mapping();
        let (parent, name) = path.rsplit_once('/').unwrap();
        mapping.pointer_mut(parent).unwrap()[name] = value;
        export(&mapping, &report)
    };
    const FIND: &str = "/operations/find/0";
    for (at, value, path, words) in [
        (
            "inputs",
            json!({"number":"other"}),
            "inputs/number",
            "no such field",
        ),
        (
            "inputs",
            json!({"number":"openedAt"}),
            "inputs/number",
            "cannot search",
        ),
        ("outputs", json!({}), "outputs", "selects no field"),
        (
            "outputs",
            json!({"recordId":"holderName"}),
            "outputs/recordId",
            "belongs to the search",
        ),
        (
            "contract/outputs",
            json!({"status":{"type":"code","codes":["one"],"basis":"confirmed"}}),
            "contract/outputs",
            "exporter writes",
        ),
        (
            "contract/inputs",
            json!({"number":{"type":"string","maximumLength":20}}),
            "contract/inputs",
            "exporter writes",
        ),
    ] {
        refused(
            changed(&format!("{FIND}/{at}"), value),
            &format!("{FIND}/{path}"),
            words,
        );
    }

    // The three results without a condition on a field were a promise that no
    // host keeps.
    let mut by_hand = search_mapping();
    let find = by_hand.pointer_mut(FIND).unwrap();
    find["inputs"] = json!({});
    find["contract"]["inputs"] = json!({"number":{"type":"string","maximumLength":20}});
    find["contract"]["outputs"] =
        json!({"status":{"type":"code","codes":["one","none","several"],"basis":"confirmed"}});
    refused(
        export(&by_hand, &report),
        &format!("{FIND}/contract/outputs/status/codes"),
        "have one result",
    );
}

const SEARCH_PROCESS: &str = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:holdings"
    expressionLanguage="urn:registry:flow:condition:1">
  <process id="relabel" isExecutable="true">
    <startEvent id="start"><extensionElements><flow:request ref="intake.submit"/></extensionElements></startEvent>
    <serviceTask id="find"><extensionElements><flow:call ref="register.find" projection="by-number">
      <flow:input name="number" from="start.number"/>
    </flow:call></extensionElements></serviceTask>
    <exclusiveGateway id="found" gatewayDirection="Diverging"/>
    <serviceTask id="change"><extensionElements><flow:call ref="register.change" action="relabel">
      <flow:input name="reference" from="start.reference"/>
      <flow:input name="licence" from="find.recordId"/>
    </flow:call></extensionElements></serviceTask>
    <endEvent id="done"/>
    <endEvent id="unknown"/>
    <endEvent id="unclear"/>
    <sequenceFlow id="a" sourceRef="start" targetRef="find"/>
    <sequenceFlow id="b" sourceRef="find" targetRef="found"/>
    <sequenceFlow id="c" sourceRef="found" targetRef="change">
      <conditionExpression xsi:type="bpmn:tFormalExpression">find.status = "one"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="d" sourceRef="found" targetRef="unknown">
      <conditionExpression xsi:type="bpmn:tFormalExpression">find.status = "none"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="e" sourceRef="found" targetRef="unclear">
      <conditionExpression xsi:type="bpmn:tFormalExpression">find.status = "several"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="f" sourceRef="change" targetRef="done"/>
  </process>
</definitions>"#;

#[test]
fn the_checker_asks_for_a_path_for_each_result_of_an_exported_search() {
    let provider = export(&search_mapping(), &search_report()).unwrap();
    let intake = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"service.intake","version":"1","operations":{},
        "requests":{"submit":{"version":"1","fields":{
            "reference":{"type":"string","minimumLength":4,"maximumLength":40,"basis":"confirmed"},
            "number":{"type":"string","maximumLength":20,"basis":"proposed"}}}}});
    let run = |command: &str, provider: &Value, process: &str| {
        let dir = tempfile::tempdir().unwrap();
        for (file, text) in [
            (
                "flow.yaml",
                r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: relabel, version: "1"}
connections: {intake: service.intake, register: breg.holdings}
processes:
  relabel:
    file: processes/relabel.bpmn
    callers: {machine: {roles: [front-desk]}}
    asService: {role: holdings-worker, products: [register]}
"#
                .to_owned(),
            ),
            ("processes/relabel.bpmn", process.to_owned()),
            (
                "contracts/providers/breg.holdings.json",
                provider.to_string(),
            ),
            (
                "contracts/providers/service.intake.json",
                intake.to_string(),
            ),
        ] {
            let to = dir.path().join(file);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::write(to, text).unwrap();
        }
        let result = Command::new(env!("CARGO_BIN_EXE_flow"))
            .args([command, "--format", "json"])
            .arg(dir.path())
            .output()
            .unwrap();
        (
            result.status.success(),
            String::from_utf8(result.stdout).unwrap(),
        )
    };
    let check = |provider: &Value, process: &str| run("check", provider, process);
    // The number comes from a form. The register confirms the record, so the
    // action takes its identity.
    let (passed, report) = check(&provider, SEARCH_PROCESS);
    assert!(passed, "{report}");
    let (reviewed, report) = run("review", &provider, SEARCH_PROCESS);
    assert!(reviewed, "{report}");
    for words in [
        "looks for one record by the value of its fields",
        "does not say that no such record exists",
        "needs get as well as list",
    ] {
        assert!(report.contains(words), "{report}");
    }

    // Every result needs a path, and a record exists on one path alone.
    let changed = |edits: &[(&str, &str)]| {
        edits
            .iter()
            .fold(SEARCH_PROCESS.to_owned(), |process, (before, after)| {
                assert!(process.contains(before), "{before}");
                process.replace(before, after)
            })
    };
    for edits in [
        &[(r#"find.status = "several""#, r#"find.status = "none""#)][..],
        &[(r#"find.status = "one""#, r#"find.status = "found""#)],
        &[
            (r#"targetRef="unclear""#, r#"targetRef="change""#),
            (r#"<endEvent id="unclear"/>"#, ""),
        ],
    ] {
        assert!(!check(&provider, &changed(edits)).0, "{edits:?}");
    }

    let mut promised = provider.clone();
    promised["operations"]["find"][0]["outputs"]["holder"]["on"] = json!([]);
    let (passed, report) = check(&promised, SEARCH_PROCESS);
    assert!(!passed);
    assert!(report.contains("Without exactly one record"), "{report}");

    // The checker and the export give the same reason for a plain read.
    let mut plain = provider;
    let find = &mut plain["operations"]["find"][0];
    find["native"]["inputs"] = json!({});
    let (passed, report) = check(&plain, SEARCH_PROCESS);
    assert!(!passed);
    assert!(
        report.contains("A read by ID and a list have one result."),
        "{report}"
    );

    // Outside a search, a typed value stays refused as the operand.
    plain["operations"]["find"][0]["outputs"]["status"]["codes"] = json!(["one"]);
    let straight = SEARCH_PROCESS
        .replace(
            r#"sourceRef="find" targetRef="found""#,
            r#"sourceRef="find" targetRef="change""#,
        )
        .lines()
        .filter(|line| {
            ![
                r#"id="found""#,
                r#"id="unknown""#,
                r#"id="unclear""#,
                r#"sourceRef="found""#,
                "conditionExpression",
                "</sequenceFlow>",
            ]
            .iter()
            .any(|part| line.contains(part))
        })
        .collect::<Vec<_>>()
        .join("\n");
    let (passed, report) = check(&plain, &straight);
    assert!(!passed);
    assert!(report.contains("mapping.origin"), "{report}");
}

#[test]
fn an_exported_search_says_which_grant_a_later_change_needs() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(path("report.json"), search_report().to_string()).unwrap();
    let notes = |mapping: &Value, output: &str| {
        std::fs::write(path("mapping.json"), mapping.to_string()).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_flow"))
            .arg("export")
            .arg(path("mapping.json"))
            .arg("--owner-report")
            .arg(path("report.json"))
            .arg("--output")
            .arg(path(output))
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(result.status.success());
        let body: Value = serde_json::from_slice(&result.stdout).unwrap();
        body["export"]["notes"].to_string()
    };
    let mut mapping = search_mapping();
    let stated = notes(&mapping, "changed.json");
    assert!(stated.contains("needs get as well as list"), "{stated}");
    mapping["operations"]
        .as_object_mut()
        .unwrap()
        .remove("change");
    let stated = notes(&mapping, "found.json");
    assert!(!stated.contains("get as well as list"), "{stated}");
}
