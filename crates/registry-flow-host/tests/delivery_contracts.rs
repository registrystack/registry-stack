// SPDX-License-Identifier: Apache-2.0
//! What the check accepts for a document or a message, the host installs.
//! Both sides are asked about the same contract bytes.

use registry_flow::{Error, Kind};
use registry_flow_host::installation::{decode_export, Installation};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn text() -> Value {
    json!({"type":"string","maximumLength":60,"basis":"confirmed","nonblankWithoutControls":true})
}

fn start(field: &str) -> Value {
    json!({"group":"request","field":field,"start":true,
        "trigger":{"provider":"service.letter","request":"submit","version":"1"}})
}

fn letter() -> Value {
    json!({"activity":"render-document",
        "settings":{"documentType":"letter","version":"1","locale":"en"},
        "recipient":"document-service","purpose":"create-document",
        "inputs":{"notice":text(),"issuedAt":{"type":"instant","basis":"confirmed"}},
        "origins":{"notice":start("notice"),"issuedAt":start("issuedAt")}})
}

fn address() -> Value {
    json!({"type":"string","maximumLength":254,"optional":true,"basis":"confirmed"})
}

fn email() -> Value {
    json!({"activity":"send-message",
        "settings":{"sender":"office","template":"ready","version":"1","locale":"en",
            "evidence":"accepted"},
        "recipient":"mail-service","purpose":"send-email",
        "inputs":{"to":address(),"notice":text()},
        "origins":{"to":start("to"),"notice":start("notice")}})
}

fn provider(name: &str, operation: &Value) -> Vec<u8> {
    provider_with(name, std::slice::from_ref(operation))
}

fn provider_with(name: &str, operations: &[Value]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":name,"version":"1","operations":{"run":operations}
    }))
    .unwrap()
}

/// The host's own decision about one contract, without a database or an owner.
fn install(
    name: &str,
    operation: &Value,
    transport: &str,
) -> Result<registry_flow::Binding, Error> {
    let bytes = provider(name, operation);
    let digest = format!("sha256:{}", "a".repeat(64));
    let data: BTreeMap<&str, &str> = BTreeMap::from([("notice", "notice")]);
    let delivery = if operation["activity"] == "render-document" {
        json!({"type":"render","packageDigest":digest,"data":data})
    } else {
        json!({"type":"message","transport":transport,"data":data})
    };
    let site: Installation = serde_json::from_value(json!({
        "capabilityVersion":2,"secretProviders":{"environment":{}},"hooks":{},
        "providers":{"owner":{"provider":name,"contractRef":"secret:env/CONTRACT",
            "expectedDigest":sha256_uri(&bytes),"endpoint":"http://127.0.0.1:8809",
            "audience":"urn:example:owner",
            "operations":{"run":{"profile":"send","role":"worker","tokenRef":"secret:env/TOKEN",
                "attemptTimeoutMilliseconds":30000,
                "variants":[{"settings":operation["settings"],"delivery":delivery}]}}}}
    }))
    .unwrap();
    site.binding("owner.run", &bytes)
}

fn decoded(name: &str, operation: &Value) -> registry_flow_core::Operation {
    let bytes = provider(name, operation);
    decode_export(&bytes, name, &sha256_uri(&bytes))
        .unwrap()
        .operations["run"][0]
        .clone()
}

#[test]
fn an_email_without_recovery_is_installed_with_one_hour_of_patience() {
    let binding = install("notifications.email", &email(), "smtp").unwrap();
    assert!(binding.kind == Kind::Notification && binding.business_uniqueness);
    assert_eq!(binding.recovery_seconds, 3600);
    assert_eq!(
        (binding.maximum_attempts, binding.retry_delay_seconds),
        (10, 120)
    );
    let op = decoded("notifications.email", &email());
    assert!(op.outputs["message"].publish);
    let codes: Vec<_> = op.outputs["status"]
        .codes
        .iter()
        .map(|c| c.as_str())
        .collect();
    assert_eq!(codes, ["accepted", "no-recipient"]);
    assert_eq!(op.outputs["message"].on.len(), 1);
    let reason = &op.outputs["reason"];
    assert!(reason
        .codes
        .iter()
        .map(|c| c.as_str())
        .eq(["no-address", "invalid-address"]));
    assert!(reason.on.iter().map(|c| c.as_str()).eq(["no-recipient"]));
    for transport in ["smtp", "email"] {
        assert!(install("notifications.email", &email(), transport).is_ok());
    }
}

#[test]
fn a_letter_without_recovery_is_kept_by_flow_and_claims_no_settlement() {
    let binding = install("document-generation.document", &letter(), "").unwrap();
    assert_eq!(binding.recovery_seconds, 3600);
    assert_eq!(
        (binding.maximum_attempts, binding.retry_delay_seconds),
        (10, 120)
    );
    let op = decoded("document-generation.document", &letter());
    assert!(op.recovery.settlement.is_none());
    let codes: Vec<_> = op.outputs["status"]
        .codes
        .iter()
        .map(|c| c.as_str())
        .collect();
    assert_eq!(codes, ["rendered"]);
}

#[test]
fn a_letter_cannot_claim_that_its_owner_closes_a_key() {
    let mut operation = letter();
    operation["recovery"] = json!({"method":"lookup","settlement":"by-key","protection":"business-key",
        "maximumAttempts":10,"retryDelaySeconds":120,"windowSeconds":3600,"evidenceSeconds":86400});
    let bytes = provider("document-generation.document", &operation);
    assert!(decode_export(&bytes, "document-generation.document", &sha256_uri(&bytes)).is_err());
}

#[test]
fn store_and_grant_stay_refused_until_documents_can_close_a_key() {
    for activity in ["store-document", "grant-document-access"] {
        let mut operation = letter();
        operation["activity"] = json!(activity);
        let bytes = provider("documents.archive", &operation);
        assert!(
            decode_export(&bytes, "documents.archive", &sha256_uri(&bytes)).is_err(),
            "{activity}"
        );
    }
}

/// A flow with a single step, as its author saves it.
fn project(name: &str, operation: &Value, form: &Value, call: &str, after: &str) -> Vec<String> {
    project_with(name, std::slice::from_ref(operation), form, call, after)
}

fn project_with(
    name: &str,
    operations: &[Value],
    form: &Value,
    call: &str,
    after: &str,
) -> Vec<String> {
    let form = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"service.letter","version":"1",
        "requests":{"submit":{"version":"1","fields":form}}});
    let settings: String = operations[0]["settings"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| format!(" {k}=\"{}\"", v.as_str().unwrap()))
        .collect();
    let process = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="urn:example:letter" expressionLanguage="urn:registry:flow:condition:1"><process id="service" name="Service" isExecutable="true">
<startEvent id="start" name="Request received"><extensionElements><flow:request ref="form.submit"/></extensionElements></startEvent><sequenceFlow id="a" sourceRef="start" targetRef="work"/>
<serviceTask id="work" name="Make the letter"><extensionElements><flow:call ref="owner.run"{settings}>{call}</flow:call></extensionElements></serviceTask>{after}</process></definitions>"#
    );
    let flow = format!("apiVersion: id.registrystack.org/formats/flow/project/v1alpha2\nkind: FlowProject\nproject: {{id: letter, version: \"1\"}}\nconnections: {{form: service.letter, owner: {name}}}\nprocesses:\n  service:\n    file: processes/service.bpmn\n    callers: {{machine: {{roles: [intake]}}}}\n    asService: {{role: worker, products: [owner]}}\n");
    let files = [
        ("flow.yaml".to_owned(), flow.into_bytes()),
        ("processes/service.bpmn".to_owned(), process.into_bytes()),
        (
            "contracts/providers/service.letter.json".to_owned(),
            serde_json::to_vec(&form).unwrap(),
        ),
        (
            format!("contracts/providers/{name}.json"),
            provider_with(name, operations),
        ),
    ];
    match registry_flow_core::load_sources(files.into_iter().collect()) {
        Ok(_) => Vec::new(),
        Err(problems) => problems
            .iter()
            .map(|p| format!("{} {}", p.message, p.suggested_action))
            .collect(),
    }
}

const DONE: &str = r#"<endEvent id="end" name="Finished"/><sequenceFlow id="b" sourceRef="work" targetRef="end"/>"#;

fn letter_form() -> Value {
    json!({"notice":text(),"issuedAt":{"type":"instant","basis":"confirmed"}})
}
fn email_form() -> Value {
    json!({"to":address(),"notice":text()})
}

const EMAIL_CALL: &str =
    r#"<flow:input name="to" from="start.to"/><flow:input name="notice" from="start.notice"/>"#;
const LETTER_CALL: &str = r#"<flow:input name="notice" from="start.notice"/><flow:input name="issuedAt" from="start.issuedAt"/>"#;

#[test]
fn the_check_accepts_the_letter_and_the_email_that_the_host_installs() {
    let none: Vec<String> = Vec::new();
    assert_eq!(
        project(
            "document-generation.document",
            &letter(),
            &letter_form(),
            LETTER_CALL,
            DONE
        ),
        none
    );
    let form = email_form();
    assert_eq!(
        project("notifications.email", &email(), &form, EMAIL_CALL, DONE),
        none
    );
}

#[test]
fn the_check_names_the_step_and_the_remedy_for_what_the_host_refuses() {
    let mut odd = letter();
    odd["settings"]["channel"] = json!("print");
    let said = project(
        "document-generation.document",
        &odd,
        &letter_form(),
        LETTER_CALL,
        DONE,
    )
    .join("\n");
    assert!(
        said.contains("Make the letter") && said.contains("Remove channel"),
        "{said}"
    );
    for word in ["settlement", "digest", "pin", "by-key", "protection"] {
        assert!(!said.contains(word), "{word}: {said}");
    }
    assert!(install("document-generation.document", &odd, "").is_err());

    let mut listed = email();
    listed["settings"]["selector"] = json!("applicant");
    let mut reported = listed.clone();
    reported["settings"]["evidence"] = json!("delivered");
    reported["recovery"] = one_attempt();
    for (operation, transport) in [(listed, "smtp"), (reported, "sms-reports")] {
        let said = project(
            "notifications.email",
            &operation,
            &email_form(),
            EMAIL_CALL,
            DONE,
        )
        .join("\n");
        assert!(
            said.contains("Make the letter")
                && said.contains("Remove selector")
                && said.contains("Add the value to"),
            "{said}"
        );
        assert!(install("notifications.email", &operation, transport).is_err());
    }
}

/// One path and one end for each outcome.
fn fork(outcomes: &[&str]) -> String {
    let mut xml = String::from(
        r#"<exclusiveGateway id="made" name="Made?"/><sequenceFlow id="b" sourceRef="work" targetRef="made"/>"#,
    );
    for (i, code) in outcomes.iter().enumerate() {
        xml += &format!(
            r#"<endEvent id="end{i}" name="End {i}"/><sequenceFlow id="to{i}" sourceRef="made" targetRef="end{i}"><conditionExpression xsi:type="bpmn:tFormalExpression">work.status = "{code}"</conditionExpression></sequenceFlow>"#
        );
    }
    xml
}

/// The status alone asks for the path. The rest is filled in.
#[test]
fn a_refused_request_gets_a_path_of_its_own_if_the_author_draws_one() {
    for (name, mut operation, form, call, outcomes) in [
        (
            "document-generation.document",
            letter(),
            letter_form(),
            LETTER_CALL,
            &["rendered", "failed"][..],
        ),
        (
            "notifications.email",
            email(),
            email_form(),
            EMAIL_CALL,
            &["accepted", "refused", "no-recipient"][..],
        ),
    ] {
        operation["outputs"] =
            json!({"status":{"type":"code","codes":&outcomes[..2],"basis":"confirmed"}});
        install(name, &operation, "smtp").unwrap();
        let op = decoded(name, &operation);
        assert!(op.outputs.len() > 1);
        assert_eq!(op.outputs["status"].codes.len(), outcomes.len());
        let problems = project(name, &operation, &form, call, &fork(outcomes));
        assert!(problems.is_empty(), "{problems:?}");
    }
}

/// The values of a template and the address come from anywhere: fixed, perhaps
/// missing, or written by a person.
#[test]
fn a_letter_and_a_message_take_any_value() {
    for (name, whole, form, call) in [
        (
            "document-generation.document",
            letter(),
            letter_form(),
            LETTER_CALL,
        ),
        ("notifications.email", email(), email_form(), EMAIL_CALL),
    ] {
        let mut fixed = whole.clone();
        fixed["inputs"]["notice"] = json!({"type":"string","maximumLength":60,"constant":true});
        fixed["origins"].as_object_mut().unwrap().remove("notice");
        install(name, &fixed, "smtp").unwrap();
        let written = call.replace(r#"from="start.notice""#, r#"value="Come on Monday""#);
        let problems = project(name, &fixed, &form, &written, DONE);
        assert!(problems.is_empty(), "{name}: {problems:?}");

        let mut missing = whole.clone();
        missing["inputs"]["notice"]["optional"] = json!(true);
        install(name, &missing, "smtp").unwrap();
        let mut perhaps = form.clone();
        perhaps["notice"]["optional"] = json!(true);
        let problems = project(name, &missing, &perhaps, call, DONE);
        assert!(problems.is_empty(), "{name}: {problems:?}");
    }
    for (to, transport) in [
        ("office@example.test", "smtp"),
        ("+15555550100", "sms"),
        ("licensing-office", "email"),
    ] {
        let mut fixed = email();
        fixed["inputs"]["to"] = json!({"type":"string","maximumLength":254,"constant":true});
        fixed["origins"].as_object_mut().unwrap().remove("to");
        install("notifications.email", &fixed, transport).unwrap();
        let call = EMAIL_CALL.replace(r#"from="start.to""#, &format!(r#"value="{to}""#));
        let form = json!({"notice":text()});
        let problems = project("notifications.email", &fixed, &form, &call, DONE);
        assert!(problems.is_empty(), "{to}: {problems:?}");
    }
    // A typing mistake would end every run without a message.
    for to in ["office@example", "office@example,test", "+0555550100"] {
        let mut fixed = email();
        fixed["inputs"]["to"] = json!({"type":"string","maximumLength":254,"constant":true});
        fixed["origins"].as_object_mut().unwrap().remove("to");
        let call = EMAIL_CALL.replace(r#"from="start.to""#, &format!(r#"value="{to}""#));
        let form = json!({"notice":text()});
        let said = project("notifications.email", &fixed, &form, &call, DONE).join("\n");
        assert!(said.contains("Make the letter"), "{to}: {said}");
        assert!(said.contains("Write one address"), "{to}: {said}");
    }
    // A message without any value for its template.
    let mut bare = email();
    for part in ["inputs", "origins"] {
        bare[part].as_object_mut().unwrap().remove("notice");
    }
    let call = r#"<flow:input name="to" from="start.to"/>"#;
    let form = json!({"to":address()});
    let problems = project("notifications.email", &bare, &form, call, DONE);
    assert!(problems.is_empty(), "{problems:?}");
}

/// Every single departure from the closed shape, once. The reader, and with
/// it the check, the export and the host, answers from the same rule.
#[test]
fn one_departure_from_a_letter_or_an_email_is_refused_by_the_check_and_the_host() {
    type Change = fn(&mut Value);
    let code = |codes: &[&str]| json!({"type":"code","codes":codes,"basis":"confirmed"});
    let reference = json!({"type":"reference","basis":"confirmed"});
    let digest = json!({"type":"string","maximumLength":71,"basis":"confirmed"});
    let length = json!({"type":"integer","minimum":1,"maximum":16777216,"basis":"confirmed"});
    let mut whole_letter = letter();
    whole_letter["outputs"] = json!({"status":code(&["rendered"]),"content":reference,
        "digest":digest,"length":length,"mediaType":code(&["pdf"])});
    let mut whole_email = email();
    let mut sent = reference.clone();
    sent["on"] = json!(["accepted"]);
    let mut reason = code(&["no-address", "invalid-address"]);
    reason["on"] = json!(["no-recipient"]);
    whole_email["outputs"] =
        json!({"status":code(&["accepted","no-recipient"]),"message":sent,"reason":reason});
    whole_email["recovery"] = one_attempt();
    let both: [Change; 3] = [
        |op| {
            op["inputs"].as_object_mut().unwrap().remove("notice");
            op["origins"].as_object_mut().unwrap().remove("notice");
        },
        |op| op["settings"]["channel"] = json!("print"),
        |op| {
            let codes = &mut op["outputs"]["status"]["codes"];
            codes.as_array_mut().unwrap().push(json!("failed"));
        },
    ];
    let letters: [Change; 6] = [
        |op| op["outputs"]["mediaType"]["codes"] = json!(["html"]),
        |op| {
            op["outputs"].as_object_mut().unwrap().remove("length");
        },
        |op| op["outputs"]["content"]["basis"] = json!("proposed"),
        |op| op["outputs"]["content"]["on"] = json!(["rendered"]),
        |op| op["settings"]["template"] = json!("other"),
        |op| op["settings"]["version"] = json!("01"),
    ];
    let emails: [Change; 8] = [
        |op| {
            op["outputs"].as_object_mut().unwrap().remove("reason");
        },
        |op| {
            op["inputs"].as_object_mut().unwrap().remove("to");
            op["origins"].as_object_mut().unwrap().remove("to");
        },
        |op| op["inputs"]["to"] = json!({"type":"reference","basis":"confirmed"}),
        // An outcome without the rule that the message then does not exist.
        |op| {
            op["outputs"]["message"]
                .as_object_mut()
                .unwrap()
                .remove("on");
        },
        |op| op["settings"]["evidence"] = json!("delivered"),
        |op| op["settings"]["evidence"] = json!("read"),
        |op| {
            op["outputs"].as_object_mut().unwrap().remove("message");
        },
        // One attempt without a key that Notifications can close.
        |op| {
            op["recovery"].as_object_mut().unwrap().remove("settlement");
        },
    ];
    for (name, whole, own, form, call) in [
        (
            "document-generation.document",
            &whole_letter,
            &letters[..],
            letter_form(),
            LETTER_CALL,
        ),
        (
            "notifications.email",
            &whole_email,
            &emails[..],
            email_form(),
            EMAIL_CALL,
        ),
    ] {
        install(name, whole, "smtp").unwrap();
        for (i, change) in both.iter().chain(own).enumerate() {
            let mut operation = whole.clone();
            change(&mut operation);
            assert!(install(name, &operation, "smtp").is_err(), "{name} {i}");
            assert!(
                !project(name, &operation, &form, call, DONE).is_empty(),
                "{name} {i}: the check accepts what the host refuses"
            );
        }
    }
}

#[test]
fn an_sms_follows_the_same_rule_as_an_email() {
    let form = email_form();
    for (evidence, transports, outcomes) in [
        (
            "accepted",
            &["sms", "sms-reports"][..],
            &["accepted", "no-recipient"][..],
        ),
        (
            "delivered",
            &["sms-reports"][..],
            &[
                "delivered",
                "failed",
                "delivery-expired",
                "cancelled",
                "no-recipient",
            ][..],
        ),
    ] {
        let mut sms = email();
        sms["settings"]["evidence"] = json!(evidence);
        let op = decoded("notifications.mobile", &sms);
        assert_eq!(op.recovery.maximum_attempts.get(), 10);
        let codes = op.outputs["status"].codes.iter().map(|c| c.as_str());
        assert!(codes.eq(outcomes.iter().copied()));
        for transport in transports {
            let binding = install("notifications.mobile", &sms, transport).unwrap();
            assert_eq!(binding.maximum_attempts, 10);
            assert!(binding.business_uniqueness);
        }
        if evidence == "accepted" {
            let problems = project("notifications.mobile", &sms, &form, EMAIL_CALL, DONE);
            assert!(problems.is_empty(), "{problems:?}");
        }
    }
}

fn one_attempt() -> Value {
    json!({"method":"lookup","settlement":"by-key","protection":"none","maximumAttempts":1,
        "retryDelaySeconds":1,"windowSeconds":600,"evidenceSeconds":86400})
}

#[test]
fn a_left_out_evidence_means_accepted_for_the_contract_and_the_step() {
    let mut operation = email();
    operation["settings"]
        .as_object_mut()
        .unwrap()
        .remove("evidence");
    let op = decoded("notifications.email", &operation);
    assert_eq!(op.settings["evidence"], "accepted");
    let form = email_form();
    let problems = project("notifications.email", &operation, &form, EMAIL_CALL, DONE);
    assert!(problems.is_empty(), "{problems:?}");
}

#[test]
fn two_contracts_of_one_operation_share_their_retries() {
    let mut slower = email();
    slower["settings"]["template"] = json!("later");
    slower["recovery"] = one_attempt();
    let form = email_form();
    let said = project_with(
        "notifications.email",
        &[email(), slower],
        &form,
        EMAIL_CALL,
        DONE,
    )
    .join("\n");
    assert!(said.contains("different retries"), "{said}");
}

/// The SMS about a formal return keeps the operator's list of recipients.
fn returned() -> Value {
    let reference = json!({"type":"reference","basis":"confirmed"});
    json!({"activity":"send-message","recipient":"initiator","purpose":"correction",
        "settings":{"sender":"office","template":"returned","version":"1","locale":"en",
            "selector":"initiator","evidence":"delivered"},
        "inputs":{"application":reference,
            "reason":{"type":"string","basis":"confirmed","maximumLength":128}},
        "origins":{"application":{"provider":"breg.stock","operation":"read","group":"filing",
                "field":"order"},
            "reason":{"provider":"casework.stock","operation":"review","group":"returned",
                "field":"publicReason"}}})
}

#[test]
fn the_message_about_a_formal_return_may_leave_as_often_as_its_key_allows() {
    let op = decoded("notifications.mobile", &returned());
    assert_eq!(op.recovery.maximum_attempts.get(), 10);
    assert!(op.recovery.settlement.is_some());
    let mut kept = one_attempt();
    kept["protection"] = json!("business-key");
    kept["maximumAttempts"] = json!(3);
    for (recovery, attempts) in [(one_attempt(), 1), (kept, 3)] {
        let mut operation = returned();
        operation["recovery"] = recovery;
        let op = decoded("notifications.mobile", &operation);
        assert_eq!(op.recovery.maximum_attempts.get(), attempts);
    }
    let mut twice = returned();
    twice["recovery"] = one_attempt();
    twice["recovery"]["maximumAttempts"] = json!(2);
    let bytes = provider("notifications.mobile", &twice);
    assert!(decode_export(&bytes, "notifications.mobile", &sha256_uri(&bytes)).is_err());
}

/// What any other message says about a decision is its author's own choice. It
/// takes its address from the flow, so the check refuses what the host refuses.
#[test]
fn only_the_message_about_a_case_takes_its_recipient_from_the_list() {
    let mut operation = email();
    operation["purpose"] = json!("correction");
    operation["origins"]["notice"]["field"] = json!("publicReason");
    install("notifications.email", &operation, "smtp").unwrap();
    operation["settings"]["selector"] = json!("applicant");
    let mut proposed = returned();
    proposed["origins"]["reason"]["field"] = json!("reviewerNote");
    for operation in [operation, proposed] {
        let bytes = provider("notifications.email", &operation);
        assert!(decode_export(&bytes, "notifications.email", &sha256_uri(&bytes)).is_err());
    }
}
