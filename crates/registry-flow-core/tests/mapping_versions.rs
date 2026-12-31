// SPDX-License-Identifier: Apache-2.0
//! Both mapping profiles must use the same owner binding and export checks.
use registry_flow_core::{export::export, verify_provider, Errors};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::fs;

const ROOT: &str = "../../products/flow";
const CASEWORK: &str = "casework";
const BREG: &str = "breg";
const RECOVERY: &str = "/operations/review/0/contract/recovery";

fn mapping(owner: &str) -> Value {
    serde_json::from_slice(&fs::read(format!("{ROOT}/mappings/renewal/{owner}.json")).unwrap())
        .unwrap()
}

fn original(owner: &str) -> Vec<u8> {
    fs::read(format!(
        "{ROOT}/examples/renewal/contracts/providers/{owner}.licensing.json"
    ))
    .unwrap()
}

fn upgraded(owner: &str) -> Value {
    let mut m = mapping(owner);
    m["apiVersion"] = json!("id.registrystack.org/formats/flow/mapping/v1alpha2");
    m.as_object_mut().unwrap().remove("capabilityVersion");
    m["operations"].as_object_mut().unwrap().remove("action");
    if owner == CASEWORK {
        let r = m.pointer_mut(RECOVERY).unwrap();
        r["settlement"] = json!("by-key");
        r["reconciliationIntervalSeconds"] = json!(30);
    }
    m
}

// Minimal, synthetic owner explanations for the checked-in licensing fixtures.
fn explanation(owner: &str) -> Value {
    let prior: Value = serde_json::from_slice(&original(owner)).unwrap();
    let outputs = &prior["operations"];
    let date = json!({"type":"string","format":"date"});
    let number = json!({"type":"string","minLength":1,"maxLength":64});
    if owner == CASEWORK {
        return json!({"command":"explain","ok":true,"kind":"CaseworkReport",
        "apiVersion":"id.registrystack.org/formats/casework/report/v1",
        "project":{"id":"licensing"},"reviewPolicies":[{
            "binding":{"id":"licence_renewal","version":"1","digest":outputs["review"][0]["native"]["revision"]},
            "purpose":"approval",
            "outcomes":[{"id":"renew","settlement":"approved"},{"id":"decline","settlement":"rejected"}],
            "displaySchema":{
                "required":["currentExpiry","newExpiry","registrationNumber"],
                "properties":{"currentExpiry":date,"newExpiry":date,"registrationNumber":number}
            }
        }]});
    }
    json!({"command":"explain","ok":true,"kind":"BRegCtlReport",
    "apiVersion":"id.registrystack.org/formats/breg/ctl-report/v1alpha1",
    "explanation":{"kind":"BRegModelExplanation","registryId":"licensing",
        "revision":outputs["read"][0]["native"]["revision"],
        "recordTypes":[{"id":"licence","fields":[
            {"apiName":"registrationNumber","required":true,"schema":number},
            {"apiName":"category","required":true,"schema":{"type":"string","enum":["retail","professional"]}},
            {"apiName":"currentExpiry","required":true,"schema":date},
            {"apiName":"proposedExpiry","required":false,"schema":{"anyOf":[date,{"type":"null"}]}}
        ]}],
        "actions":[{"id":"renew_licence","execution":{"mode":"immediate"},"plan":{"effects":[{"id":"licence"}]},
            "revision":outputs["action"][0]["native"]["actionRevision"],
            "inputs":[{"apiName":"licenceId","required":true,"schema":{"type":"string","format":"uuid"}},
                      {"apiName":"newExpiry","required":true,"schema":date},
                      {"apiName":"approvalRequestId","approvalEvidence":true,"required":true}]}]
    }})
}

fn compile(mapping: &Value, report: &Value) -> Result<Vec<u8>, Errors> {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("mapping.json");
    let explanation = tmp.path().join("owner.json");
    let target = tmp.path().join("provider.json");
    fs::write(&source, serde_json::to_vec_pretty(mapping).unwrap()).unwrap();
    fs::write(&explanation, serde_json::to_vec(report).unwrap()).unwrap();
    let result = export(&source, &explanation, &target, None);
    if result.is_err() {
        assert!(!target.exists());
    }
    let (digest, _) = result?;
    let bytes = fs::read(target).unwrap();
    assert_eq!(digest, sha256_uri(&bytes));
    verify_provider(&bytes, mapping["provider"].as_str().unwrap(), &digest)?;
    Ok(bytes)
}

#[test]
fn original_mappings_still_produce_the_exact_reviewed_bytes() {
    for owner in [BREG, CASEWORK] {
        let got = compile(&mapping(owner), &explanation(owner)).unwrap();
        assert_eq!(sha256_uri(&got), sha256_uri(&original(owner)), "{owner}");
    }
}

#[test]
fn versioned_renewal_exports_change_only_the_declared_contract() {
    for owner in [BREG, CASEWORK] {
        let got = compile(&upgraded(owner), &explanation(owner)).unwrap();
        let mut expected: Value = serde_json::from_slice(&original(owner)).unwrap();
        expected["apiVersion"] = json!("id.registrystack.org/formats/flow/provider/v1alpha2");
        expected
            .as_object_mut()
            .unwrap()
            .remove("capabilityVersion");
        expected["operations"]
            .as_object_mut()
            .unwrap()
            .remove("action");
        if owner == CASEWORK {
            let r = &mut expected["operations"]["review"][0]["recovery"];
            r["settlement"] = json!("by-key");
            r["reconciliationIntervalSeconds"] = json!(30);
        }
        let mut bytes = serde_json::to_vec_pretty(&expected).unwrap();
        bytes.push(b'\n');
        assert_eq!(sha256_uri(&got), sha256_uri(&bytes), "{owner}");
        assert!(verify_provider(&got, "another.provider", &sha256_uri(&got)).is_err());
        assert!(verify_provider(
            &got,
            expected["provider"].as_str().unwrap(),
            &sha256_uri(&original(owner))
        )
        .is_err());
    }
}

/// The operator approves the exported bytes, so they name every value that the
/// author of the mapping left out.
#[test]
fn an_office_mapping_without_recovery_exports_the_whole_default() {
    let mut short = upgraded(CASEWORK);
    let contract = short["operations"]["review"][0]["contract"]
        .as_object_mut()
        .unwrap();
    contract.remove("recovery").unwrap();
    let got = compile(&short, &explanation(CASEWORK)).unwrap();
    let got: Value = serde_json::from_slice(&got).unwrap();
    assert_eq!(
        got["operations"]["review"][0]["recovery"],
        json!({"settlement":"by-key","reconciliationIntervalSeconds":30,"method":"lookup",
            "protection":"business-key","maximumAttempts":3,"retryDelaySeconds":5,
            "windowSeconds":3600,"evidenceSeconds":86400})
    );
    // The first format and a read have no default.
    let mut first = mapping(CASEWORK);
    let mut read = upgraded(BREG);
    for (owner, mapping, name) in [(CASEWORK, &mut first, "review"), (BREG, &mut read, "read")] {
        let contract = mapping["operations"][name][0]["contract"]
            .as_object_mut()
            .unwrap();
        contract.remove("recovery").unwrap();
        let errors = compile(mapping, &explanation(owner)).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|d| d.suggested_action.starts_with("Write recovery.")),
            "{errors:?}"
        );
    }
}

#[test]
fn original_mapping_and_provider_reject_new_keys_even_when_null() {
    for (field, value) in [
        ("settlement", json!("by-key")),
        ("reconciliationIntervalSeconds", json!(30)),
    ] {
        for value in [Value::Null, value] {
            let mut profile = mapping(CASEWORK);
            profile.pointer_mut(RECOVERY).unwrap()[field] = value.clone();
            let errors = compile(&profile, &explanation(CASEWORK)).unwrap_err();
            assert!(errors
                .iter()
                .any(|d| d.path.ends_with(field) && d.suggested_action.contains("v1alpha2")));
            let mut provider: Value = serde_json::from_slice(&original(CASEWORK)).unwrap();
            provider["operations"]["review"][0]["recovery"][field] = value;
            let bytes = serde_json::to_vec(&provider).unwrap();
            assert!(verify_provider(&bytes, "casework.licensing", &sha256_uri(&bytes)).is_err());
        }
    }
}

#[test]
fn invalid_settlement_reports_the_mapping_port_and_the_remedy() {
    for (field, value) in [
        ("settlement", json!("manual")),
        ("settlement", json!("after-cutoff")),
        ("settlement", Value::Null),
        ("reconciliationIntervalSeconds", json!(3601)),
        ("reconciliationIntervalSeconds", Value::Null),
    ] {
        let mut profile = upgraded(CASEWORK);
        profile.pointer_mut(RECOVERY).unwrap()[field] = value;
        let errors = compile(&profile, &explanation(CASEWORK)).unwrap_err();
        let d = errors
            .iter()
            .find(|d| d.path == format!("{RECOVERY}/{field}"))
            .unwrap();
        assert!(d.source.as_ref().is_some_and(|s| s.line.is_some()));
        assert!(
            d.suggested_action.contains("by-key")
                || d.suggested_action.contains("reconciliationIntervalSeconds")
        );
    }
    for field in ["settlement", "reconciliationIntervalSeconds"] {
        let mut profile = upgraded(CASEWORK);
        profile
            .pointer_mut(RECOVERY)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(compile(&profile, &explanation(CASEWORK)).is_err());
        let mut read = upgraded(BREG);
        read["operations"]["read"][0]["contract"]["recovery"][field] = Value::Null;
        assert!(compile(&read, &explanation(BREG)).is_err());
    }
}

#[test]
fn version_and_owner_mismatches_never_fall_back_to_another_profile() {
    for owner in [BREG, CASEWORK] {
        let mut legacy = mapping(owner);
        legacy.as_object_mut().unwrap().remove("capabilityVersion");
        assert!(compile(&legacy, &explanation(owner)).is_err());
        for version in [Value::Null, json!(2)] {
            let mut profile = upgraded(owner);
            profile["capabilityVersion"] = version;
            assert!(compile(&profile, &explanation(owner)).is_err());
        }
        let mut wrong = upgraded(owner);
        wrong["apiVersion"] = json!("id.registrystack.org/formats/flow/mapping/v1alpha3");
        assert!(compile(&wrong, &explanation(owner)).is_err());
        let mut wrong = upgraded(owner);
        wrong["owner"]["project"] = json!("other");
        assert!(compile(&wrong, &explanation(owner)).is_err());
    }
    let mut report = explanation(CASEWORK);
    report["reviewPolicies"][0]["binding"]["version"] = json!("2");
    assert!(compile(&upgraded(CASEWORK), &report).is_err());
    let mut report = explanation(BREG);
    report["explanation"]["recordTypes"][0]["fields"][0]["apiName"] = json!("other");
    assert!(compile(&upgraded(BREG), &report).is_err());
}

#[cfg(feature = "schema")]
#[test]
fn mapping_schema_is_versioned_independently_of_the_provider() {
    let docs = registry_flow_core::schema::documents().unwrap();
    let v1: Value = serde_json::from_slice(&docs["mapping.schema.json"]).unwrap();
    let v2: Value = serde_json::from_slice(&docs["mapping.v1alpha2.schema.json"]).unwrap();
    assert_eq!(
        v2["properties"]["apiVersion"]["const"],
        "id.registrystack.org/formats/flow/mapping/v1alpha2"
    );
    assert_eq!(v2["additionalProperties"], false);
    assert!(v1["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k == "capabilityVersion"));
    assert!(v2["properties"].get("capabilityVersion").is_none());
    assert!(!v2["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k == "capabilityVersion"));
    for name in ["settlement", "reconciliationIntervalSeconds"] {
        assert!(v1["$defs"]["Recovery"]["properties"].get(name).is_none());
        assert!(v2["$defs"]["Recovery"]["properties"].get(name).is_some());
    }
}

#[test]
fn the_decision_export_pins_the_owners_roles_without_accepting_author_assertions() {
    let v2 = upgraded(CASEWORK);
    let mut report = explanation(CASEWORK);
    let binding = |id: &str| json!({"id":id,"version":"1","digest":sha256_uri(id.as_bytes())});
    let roles = json!({
        "file":{"policy":binding("verify"),"cardinality":"one","outcomes":["clear"],
                "procedure":"check_file","step":"ask","question":{"registrationNumber":"registrationNumber"}},
        "sites":{"policy":binding("visit"),"cardinality":"each","relationship":"sites",
                 "maximumItems":2,"procedure":"visit","step":"ask","outcomes":["clear"],
                 "revisit":{"outcome":"revisit","maximumPasses":3}}
    });
    report["reviewPolicies"][0]["answerRoles"] = roles.clone();
    let bytes = compile(&v2, &report).unwrap();
    let mut contract: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        contract["operations"]["review"][0]["native"]["answerRoles"],
        roles
    );
    assert!(
        compile(&mapping(CASEWORK), &report).is_err(),
        "v1 cannot silently drop a group requirement"
    );
    for (path, value) in [
        ("/sites/cardinality", json!("one")),
        ("/sites/maximumItems", json!(0)),
        ("/sites/revisit/outcome", json!("clear")),
        ("/sites/outcomes", json!(["clear", "clear"])),
        ("/file/policy/digest", json!("latest")),
        ("/sites/relationship", Value::Null),
    ] {
        let mut bad = report.clone();
        *bad["reviewPolicies"][0]["answerRoles"]
            .pointer_mut(path)
            .unwrap() = value;
        assert!(compile(&v2, &bad).is_err(), "{path}");
    }
    contract["operations"]["review"][0]["native"]["answerRoles"]["sites"]["cardinality"] =
        json!("one");
    let bytes = serde_json::to_vec(&contract).unwrap();
    assert!(verify_provider(&bytes, "casework.licensing", &sha256_uri(&bytes)).is_err());
}

#[test]
fn an_ordinary_decision_cannot_omit_a_grouped_policy_requirement() {
    use registry_flow_core::{load, load_sources};
    let project = load(format!("{ROOT}/examples/renewal")).unwrap();
    let mut files = project.sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let manifest = String::from_utf8(files["flow.yaml"].clone())
        .unwrap()
        .replace("v1alpha1", "v1alpha2")
        .replace("capabilityVersion: 2\n", "");
    files.insert("flow.yaml".into(), manifest.into_bytes());
    for name in [CASEWORK, BREG] {
        let mut provider: Value = serde_json::from_slice(&original(name)).unwrap();
        provider
            .as_object_mut()
            .unwrap()
            .remove("capabilityVersion");
        provider["apiVersion"] = json!("id.registrystack.org/formats/flow/provider/v1alpha2");
        if name == CASEWORK {
            provider["operations"]["review"][0]["recovery"]["settlement"] = json!("by-key");
            provider["operations"]["review"][0]["recovery"]["reconciliationIntervalSeconds"] =
                json!(30);
        } else {
            provider["operations"]["action"][0]["recovery"]["settlement"] = json!("by-key");
        }
        files.insert(
            format!("contracts/providers/{name}.licensing.json"),
            serde_json::to_vec(&provider).unwrap(),
        );
    }
    load_sources(files.clone()).expect("ordinary approval with an independent work id");
    let mut report = explanation(CASEWORK);
    report["reviewPolicies"][0]["answerRoles"] = json!({"file":{
        "policy":{"id":"verify","version":"1","digest":sha256_uri(b"verify")},
        "procedure":"check_file","step":"ask","cardinality":"one","outcomes":["clear"]}});
    files.insert(
        "contracts/providers/casework.licensing.json".into(),
        compile(&upgraded(CASEWORK), &report).unwrap(),
    );
    let errors = load_sources(files).expect_err("grouped approvals must bind every private role");
    assert!(
        errors
            .iter()
            .any(|d| d.code == "flow.decision.findings" && d.finding.message.contains("file")),
        "{errors:?}"
    );
}

#[test]
fn only_a_partner_outside_the_products_says_that_it_keeps_every_key() {
    let mut profile = upgraded(CASEWORK);
    profile.pointer_mut(RECOVERY).unwrap()["keepsEveryKey"] = json!(true);
    let errors = compile(&profile, &explanation(CASEWORK)).unwrap_err();
    assert!(errors
        .iter()
        .any(|d| d.path == format!("{RECOVERY}/keepsEveryKey")));

    let source =
        registry_flow_core::load("../../products/flow/integration/direct_booking").unwrap();
    let mut files = source.sources().clone();
    let export = files
        .get_mut("contracts/providers/partner.inspection.json")
        .unwrap();
    let mut provider: Value = serde_json::from_slice(export).unwrap();
    provider["operations"]["book"][0]["recovery"]["keepsEveryKey"] = json!(true);
    *export = serde_json::to_vec(&provider).unwrap();
    let kept = registry_flow_core::load_sources(files).unwrap();
    let recovery = |project: &registry_flow_core::Project| {
        let contract = project.plan.contracts.values().next().unwrap();
        contract.operations["book"][0].recovery.keeps_every_key
    };
    assert!(!recovery(&source));
    assert!(recovery(&kept));
}
