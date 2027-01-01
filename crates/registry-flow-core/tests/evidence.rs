// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::verify_provider;
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};

fn operation(activity: &str) -> Value {
    let mut op = json!({
        "activity":activity, "recipient":"authority", "purpose":"eligibility",
        "settings":{"evidence":"reviewed"}, "inputs":{}, "origins":{},
        "requires":[
            {"group":"record","provider":"breg.source","operation":"read","field":"filing"},
            {"group":"record","provider":"breg.source","operation":"read","field":"applicant"}
        ],
        "evidence":{"profile":"reviewed","audience":"urn:example:recipient",
            "issuer":"urn:example:issuer","purpose":"eligibility","maximumAgeSeconds":120,
            "statusPolicy":"not-checked","source":"record","applicant":"applicant",
            "filing":"filing","answerType":"boolean","verifier":"approved"},
        "outputs":{"status":{"type":"code","basis":"confirmed","codes":["verified","not-established"]},
            "answer":{"type":"boolean","on":["verified"],"basis":"confirmed"},
            "verifiedAt":{"type":"instant","on":["verified"],"basis":"confirmed"},
            "usableUntil":{"type":"instant","on":["verified"],"basis":"confirmed"}},
        "recovery":{"method":"read","protection":"none","maximumAttempts":2,
            "retryDelaySeconds":2,"windowSeconds":600,"evidenceSeconds":900}
    });
    if matches!(activity, "request-presentation" | "offer-credential") {
        op["decision"] = json!("none");
        op["recovery"]["method"] = json!("lookup");
        op["recovery"]["protection"] = json!("business-key");
        op["recovery"]["settlement"] = json!("by-key");
        op["recovery"]["reconciliationIntervalSeconds"] = json!(5);
        op["evidence"]["channel"] = json!("private-inbox");
        op["evidence"]["walletExpirySeconds"] = json!(300);
        op["outputs"]["status"]["codes"] = json!([
            "verified",
            "declined",
            "not-verified",
            "presentation-expired"
        ]);
    }
    if activity == "offer-credential" {
        op["evidence"]["until"] = json!("issued");
        op["outputs"] = json!({"status":{"type":"code","basis":"confirmed",
            "codes":["issued","offer-expired"]}});
    }
    if activity == "check-credential-status" {
        op["evidence"]["statusPolicy"] = json!("required");
        op["evidence"]["credential"] = json!("proof");
        op["requires"].as_array_mut().unwrap().push(json!({
            "group":"proof","provider":"evidence.authority","operation":"offer",
            "field":"status","code":"issued","settings":{"evidence":"reviewed"}
        }));
        op["outputs"] = json!({"status":{"type":"code","basis":"confirmed",
            "codes":["current","suspended","revoked"]}});
    }
    op
}

fn valid(op: Value, version: u8) -> bool {
    let bytes = serde_json::to_vec(&json!({
        "apiVersion":format!("id.registrystack.org/formats/flow/provider/v1alpha{version}"),
        "kind":"FlowProvider","provider":"evidence.authority","version":"1",
        "operations":{"check":[op]}
    }))
    .unwrap();
    verify_provider(&bytes, "evidence.authority", &sha256_uri(&bytes)).is_ok()
}

#[test]
fn signed_answer_has_a_distinct_absence_and_closed_disclosure() {
    let op = operation("check-evidence");
    assert!(valid(op.clone(), 2));
    assert!(!valid(op.clone(), 1));
    for (path, replacement) in [
        ("/activity", json!("read-record")),
        ("/evidence/maximumAgeSeconds", json!(0)),
        ("/evidence/answerType", json!("arbitrary")),
        ("/evidence/applicant", json!("filing")),
        ("/evidence/source", json!("start")),
        ("/evidence/statusPolicy", Value::Null),
        ("/settings/evidence", json!("another")),
        ("/purpose", json!("another")),
        ("/requires/1/group", json!("another")),
        ("/requires/1/provider", json!("breg.another")),
        ("/requires/1/operation", json!("different")),
        (
            "/requires/1",
            json!({"group":"record","start":true,"field":"applicant"}),
        ),
        ("/outputs/status/codes/1", json!("false")),
        ("/outputs/answer/on", json!([])),
        ("/outputs/answer/basis", json!("proposed")),
        ("/outputs/usableUntil/type", json!("boolean")),
        (
            "/inputs",
            json!({"subject":{"type":"reference","basis":"confirmed"}}),
        ),
    ] {
        let mut changed = op.clone();
        *changed.pointer_mut(path).unwrap() = replacement;
        assert!(!valid(changed, 2), "{path}");
    }
    for (key, value) in [
        ("url", json!("https://example.invalid")),
        ("proof", json!("not-a-proof")),
        ("until", json!("issued")),
        ("walletExpirySeconds", json!(1)),
        ("channel", json!("other")),
    ] {
        let mut changed = op.clone();
        changed["evidence"][key] = value;
        assert!(!valid(changed, 2), "{key}");
    }
    let mut changed = op;
    changed["outputs"]["issuer"] = json!({"type":"reference","basis":"confirmed"});
    assert!(!valid(changed, 2));
}

#[test]
fn wallet_steps_require_durable_acceptance_and_terminal_owner_proof() {
    for activity in ["request-presentation", "offer-credential"] {
        let op = operation(activity);
        assert!(valid(op.clone(), 2));
        for (path, replacement) in [
            ("/evidence/channel", json!("https://example.invalid")),
            ("/evidence/walletExpirySeconds", json!(0)),
            ("/evidence/walletExpirySeconds", json!(901)),
            ("/recovery/settlement", json!("manual")),
            ("/recovery/method", json!("read")),
            ("/recovery/protection", json!("none")),
            ("/outputs/status/codes/0", json!("pending")),
        ] {
            let mut changed = op.clone();
            *changed.pointer_mut(path).unwrap() = replacement;
            assert!(!valid(changed, 2), "{path}");
        }
    }
    let mut offer = operation("offer-credential");
    offer["evidence"]["until"] = json!("offered");
    assert!(!valid(offer.clone(), 2));
    offer["outputs"]["status"]["codes"] = json!(["offered"]);
    assert!(valid(offer, 2));
}

#[test]
fn no_credential_status_without_a_protected_source_and_explicit_policy() {
    let mut op = operation("check-credential-status");
    assert!(valid(op.clone(), 2));
    op["outputs"]["status"]["codes"] = json!(["not-checked"]);
    assert!(!valid(op.clone(), 2));
    op["evidence"]["statusPolicy"] = json!("not-checked");
    assert!(valid(op.clone(), 2));
    op["requires"][2]["code"] = json!("offered");
    assert!(!valid(op, 2));
}

#[test]
fn the_provider_generation_comes_from_the_format() {
    let bytes = serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha1",
        "kind":"FlowProvider","provider":"evidence.authority","version":"1",
        "capabilityVersion":2,"operations":{"check":[operation("check-evidence")]}
    }))
    .unwrap();
    assert!(verify_provider(&bytes, "evidence.authority", &sha256_uri(&bytes)).is_err());
}

#[test]
fn cutoff_settlement_is_refused_and_names_what_to_use() {
    for activity in ["request-presentation", "offer-credential"] {
        let mut op = operation(activity);
        op["recovery"]["settlement"] = json!("after-cutoff");
        assert!(!valid(op.clone(), 2));
        op["recovery"]["protection"] = json!("acceptance-deadline");
        assert!(!valid(op.clone(), 2));
        let bytes = serde_json::to_vec(&json!({
            "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
            "kind":"FlowProvider","provider":"evidence.authority","version":"1",
            "operations":{"check":[op.clone()]}
        }))
        .unwrap();
        let errors = verify_provider(&bytes, "evidence.authority", &sha256_uri(&bytes))
            .err()
            .unwrap();
        assert!(errors.iter().any(|d| d
            .suggested_action
            .starts_with("Use by-key settlement with business-key protection.")));
        op["recovery"]["settlement"] = json!("by-key");
        assert!(!valid(op, 2));
    }
}

#[cfg(feature = "schema")]
#[test]
fn the_evidence_schema_closes_the_question_without_inline_material() {
    let schema = serde_json::to_value(schemars::schema_for!(
        registry_flow_core::evidence::Evidence
    ))
    .unwrap();
    assert_eq!(schema["additionalProperties"], false);
    let required = schema["required"].as_array().unwrap();
    for field in [
        "profile",
        "audience",
        "issuer",
        "purpose",
        "maximumAgeSeconds",
        "statusPolicy",
        "source",
        "applicant",
        "filing",
        "answerType",
        "verifier",
    ] {
        assert!(required.iter().any(|name| name == field), "{field}");
    }
    for field in ["channel", "walletExpirySeconds", "until", "credential"] {
        assert!(schema["properties"].get(field).is_some());
        assert!(!required.iter().any(|name| name == field));
    }
    for field in [
        "token",
        "url",
        "credentialBytes",
        "subject",
        "proof",
        "qrCode",
        "walletPayload",
    ] {
        assert!(schema["properties"].get(field).is_none());
    }
}

#[test]
fn status_may_use_a_distinct_private_reference_in_the_original_confirmed_filing() {
    let mut op = operation("check-credential-status");
    op["evidence"]["credential"] = json!("record");
    op["requires"][2] =
        json!({"group":"record","provider":"breg.source","operation":"read","field":"asset"});
    assert!(valid(op.clone(), 2));
    for (field, value) in [
        ("provider", "breg.other"),
        ("operation", "proposed"),
        ("field", "applicant"),
        ("field", "filing"),
        ("group", "other"),
    ] {
        let mut bad = op.clone();
        bad["requires"][2][field] = json!(value);
        assert!(!valid(bad, 2), "{field}");
    }
}

#[test]
fn diagnostic_formatting_does_not_expose_the_approved_issuer_or_participant() {
    let source = operation("request-presentation")["evidence"].clone();
    let profile: registry_flow_core::evidence::Evidence =
        serde_json::from_value(source.clone()).unwrap();
    let message = format!("{profile:?}");
    for key in ["issuer", "audience", "channel"] {
        assert!(!message.contains(source[key].as_str().unwrap()), "{key}");
    }
    assert_eq!(serde_json::to_value(profile).unwrap(), source);
}
