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
        "outcomes":[{"id":"inspected","settlement":"answered"},{"id":"no-visit","settlement":"answered"}]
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
