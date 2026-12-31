// SPDX-License-Identifier: Apache-2.0
use super::*;

const REGISTER: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const ACTION: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn field(kind: &str) -> Value {
    json!({"type": kind})
}

/// A register with one action that writes at once, one that opens a proposal
/// and one that changes a record.
fn model() -> Value {
    json!({
        "registryId": "wells",
        "revision": REGISTER,
        "recordTypes": [{"id": "well", "route": "wells", "primaryDataset": "all-wells"}],
        "actions": [
            {
                "id": "add-report", "revision": ACTION, "execution": {"mode": "immediate"},
                "inputs": [{"id": "well-code", "apiName": "wellCode"}],
                "plan": {"effects": [{
                    "id": "well", "operation": "create",
                    "target": {"recordType": "well", "binding": {"kind": "create"}},
                }]},
            },
            {
                "id": "close-well", "revision": ACTION, "execution": {"mode": "immediate"},
                "inputs": [{"id": "well-id", "apiName": "wellId"}],
                "plan": {"effects": [{
                    "id": "closed", "operation": "patch",
                    "target": {
                        "recordType": "well",
                        "binding": {"kind": "existing", "input": "well-id"},
                    },
                }]},
            },
            {
                "id": "approve-well", "revision": ACTION, "execution": {"mode": "proposal"},
                "inputs": [{"id": "well-id", "apiName": "wellId"}],
                "plan": {"effects": []},
            },
        ],
    })
}

fn native(inputs: Value, outputs: Value, effects: Value) -> Value {
    json!({
        "project": "wells", "revision": REGISTER, "actionRevision": ACTION,
        "inputs": inputs, "outputs": outputs, "effects": effects,
    })
}

fn add_report() -> Value {
    json!({
        "activity": "run-registry-action",
        "settings": {"action": "add-report"},
        "inputs": {"code": field("string")},
        "outputs": {"status": field("code"), "well": field("reference")},
        "native": native(json!({"code": "wellCode"}), json!({}), json!(["well"])),
    })
}

fn close_well() -> Value {
    json!({
        "activity": "run-registry-action",
        "settings": {"action": "close-well"},
        "inputs": {"record": field("reference")},
        "outputs": {"status": field("code"), "changed": field("reference"), "version": field("integer")},
        "native": native(json!({"record": "wellId"}), json!({}), json!(["closed"])),
    })
}

fn read_well() -> Value {
    json!({
        "activity": "read-record",
        "settings": {"projection": "well"},
        "inputs": {"well": field("reference")},
        "outputs": {
            "status": {"type": "code", "codes": ["current"]},
            "record": field("reference"),
            "revision": field("integer"),
            "code": field("string"),
        },
        "native": {
            "project": "wells", "revision": REGISTER, "recordType": "well",
            "inputs": {}, "outputs": {"code": "wellCode"}, "effects": [],
        },
    })
}

fn contract(offers: &[&Value]) -> Value {
    let operations: Map<_, _> = offers
        .iter()
        .enumerate()
        .map(|(index, offer)| (format!("step-{index}"), json!([offer])))
        .collect();
    json!({"operations": operations})
}

/// Binds `offer` as the only step of its contract.
fn bind(offer: &Value) -> Result<Value, &'static str> {
    let model = model();
    let facts = StepFacts {
        register: Some(&model),
        ..StepFacts::default()
    };
    flow_variant(offer, &contract(&[offer]), &facts)
}

#[test]
fn a_listener_states_who_ends_tls_from_its_address() {
    let listen = |address: &str| listener(address.parse().unwrap());
    assert_eq!(
        listen("127.0.0.1:8080"),
        json!({"bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext"})
    );
    assert_eq!(
        listen("10.0.0.5:8080"),
        json!({"bind": "10.0.0.5:8080", "tlsTermination": "operator-controlled-upstream"})
    );
    assert_eq!(
        listen("0.0.0.0:8080")["networkExposure"],
        json!("container-private")
    );
}

#[test]
fn an_action_that_writes_is_bound_with_the_names_turned_round() {
    let bound = bind(&add_report()).unwrap();
    assert_eq!(bound["settings"], json!({"action": "add-report"}));
    assert_eq!(
        bound["register"],
        json!({
            "source": "wells",
            "registryRevision": REGISTER,
            "action": {
                "name": "add-report",
                "definitionRevision": ACTION,
                "inputs": {"wellCode": "code"},
                "targets": {},
                "effects": {"well": {"recordType": "well", "recordId": "well"}},
            },
        })
    );
}

#[test]
fn a_change_of_a_record_is_proved_with_a_read_of_the_same_contract() {
    let model = model();
    let (close, read) = (close_well(), read_well());
    let facts = StepFacts {
        register: Some(&model),
        ..StepFacts::default()
    };
    let bound = flow_variant(&close, &contract(&[&close, &read]), &facts).unwrap();
    assert_eq!(
        bound["register"]["action"]["targets"],
        json!({"wellId": {
            "route": "wells", "dataset": "all-wells", "recordType": "well", "field": "wellCode",
        }})
    );
    assert_eq!(
        bound["register"]["action"]["effects"],
        json!({"closed": {
            "recordType": "well", "target": "wellId", "recordId": "changed", "revision": "version",
        }})
    );
    let alone = flow_variant(&close, &contract(&[&close]), &facts);
    assert_eq!(
        alone.unwrap_err(),
        "The action changes a record, and the contract offers no read of it first."
    );
}

#[test]
fn a_read_is_bound_to_where_the_register_serves_the_record() {
    assert_eq!(
        bind(&read_well()).unwrap()["register"]["read"],
        json!({
            "route": "wells", "dataset": "all-wells", "recordType": "well",
            "recordId": "well", "fields": {"code": "wellCode"},
            "identity": "record", "version": "revision", "status": "current",
        })
    );
}

#[test]
fn the_steps_of_a_proposal_are_bound_from_the_contract_alone() {
    let step = |activity: &str, extra: Value| {
        let mut offer = json!({
            "activity": activity,
            "settings": {"action": "approve-well", "version": "1"},
            "native": native(json!({}), json!({}), json!([])),
        });
        if !extra.is_null() {
            offer["proposal"] = extra;
        }
        offer
    };
    for (offer, operation) in [
        (
            step("proposal-operation", json!({"command": "start"})),
            "start",
        ),
        (
            step("proposal-operation", json!({"command": "submit"})),
            "submit",
        ),
        (step("await-proposal", Value::Null), "wait"),
    ] {
        assert_eq!(
            bind(&offer).unwrap(),
            json!({
                "settings": {"action": "approve-well", "version": "1"},
                "commands": {
                    "source": "wells",
                    "registryRevision": REGISTER,
                    "action": "approve-well",
                    "definitionRevision": ACTION,
                    "version": "1",
                    "operation": operation,
                    "maximumBytes": 65_536,
                },
            })
        );
    }
    // A step that forgot its command is refused, not read as a wait.
    assert_eq!(
        bind(&step("proposal-operation", Value::Null)).unwrap_err(),
        "The contract does not say what the step does with the proposal."
    );
}

#[test]
fn a_contract_for_another_version_is_refused() {
    let mut other_register = add_report();
    other_register["native"]["revision"] = json!(ACTION);
    assert_eq!(
        bind(&other_register).unwrap_err(),
        "The contract was written for another version of the register."
    );
    let mut other_action = add_report();
    other_action["native"]["actionRevision"] = json!(REGISTER);
    assert_eq!(
        bind(&other_action).unwrap_err(),
        "The contract was written for another version of the action."
    );
}

#[test]
fn what_the_contract_leaves_open_is_refused_and_not_guessed() {
    let mut unknown_input = add_report();
    unknown_input["inputs"]["filing"] = field("reference");
    assert_eq!(bind(&unknown_input).unwrap_err(), MORE_THAN_THE_CONTRACT);

    let mut unknown_output = add_report();
    unknown_output["outputs"]["note"] = field("string");
    assert_eq!(bind(&unknown_output).unwrap_err(), MORE_THAN_THE_CONTRACT);

    let mut two_records = read_well();
    two_records["outputs"]["second"] = field("reference");
    assert_eq!(bind(&two_records).unwrap_err(), MORE_THAN_THE_CONTRACT);
}

#[test]
fn documents_and_messages_are_bound_to_what_is_installed() {
    let document = json!({"activity": "render-document", "settings": {"documentType": "permit"}});
    let message = json!({"activity": "send-message", "settings": {"sender": "desk"}});
    let facts = StepFacts {
        package_digest: Some(REGISTER),
        channel: Some("email"),
        ..StepFacts::default()
    };
    let contract = json!({"operations": {}});
    assert_eq!(
        flow_variant(&document, &contract, &facts).unwrap(),
        json!({
            "settings": {"documentType": "permit"},
            "delivery": {"type": "render", "packageDigest": REGISTER},
        })
    );
    assert_eq!(
        flow_variant(&message, &contract, &facts).unwrap(),
        json!({
            "settings": {"sender": "desk", "evidence": "accepted"},
            "delivery": {"type": "message", "transport": "smtp"},
        })
    );
    // An author who asks for proof of delivery keeps it.
    let strict = json!({"activity": "send-message", "settings": {"evidence": "delivered"}});
    assert_eq!(
        flow_variant(&strict, &contract, &facts).unwrap()["settings"]["evidence"],
        json!("delivered")
    );
    let listed = json!({"activity": "send-message", "settings": {"selector": "applicant"}});
    assert_eq!(
        flow_variant(&listed, &contract, &facts).unwrap_err(),
        "The step takes the address from a list that the operator keeps."
    );
}

#[test]
fn a_missing_fact_and_an_unknown_step_are_refused() {
    let none = StepFacts::default();
    let contract = json!({"operations": {}});
    for activity in [
        "read-record",
        "run-registry-action",
        "proposal-operation",
        "await-proposal",
        "render-document",
        "send-message",
        "store-document",
        "grant-document-access",
        "ask-an-office",
        "request-decision",
        "notify-a-system",
        "something-else",
    ] {
        let offer = json!({"activity": activity, "settings": {}});
        assert!(
            flow_variant(&offer, &contract, &none).is_err(),
            "{activity} was bound"
        );
    }
}

#[test]
fn a_system_outside_the_service_reaches_a_private_address_only_when_named() {
    let offer = json!({"activity": "call-external", "settings": {"service": "weather"}});
    assert_eq!(
        external_variant(&offer, &[])["external"],
        json!({"maximumResponseBytes": 65_536})
    );
    assert_eq!(
        external_variant(&offer, &["10.0.0.0/8"])["external"]["allowedPrivateCidrs"],
        json!(["10.0.0.0/8"])
    );
}

fn flow(call_context: Option<FlowCallContext<'static>>, person: bool) -> Value {
    flow_runtime(&FlowRuntime {
        institution: "Water office",
        database_id: "wells-flow",
        secrets: Path::new("/srv/keys/flow"),
        database: verified_database("runtime", "migration", Some("ca")),
        package: Path::new("/srv/flow/package"),
        package_digest: REGISTER,
        service: Path::new("/srv/service.yaml"),
        listener: listener("127.0.0.1:8080".parse().unwrap()),
        issuer: "https://sign-in.test",
        audience: "urn:example:flow",
        issuer_keys: "issuer-keys",
        call_context,
        clients: BTreeMap::from([(
            "form-intake",
            FlowClient {
                role: "intake",
                scopes: BTreeMap::from([("flow:start", "start")]),
                may_name_person: person,
            },
        )]),
        recognition_key: person.then_some("recognition"),
        audit_key: "audit",
        audit_file: Path::new("/srv/audit/flow.jsonl"),
        sweep_seconds: 5,
        maximum_delay_seconds: 60,
        retention: FlowRetention {
            payload_seconds: 60,
            history_seconds: 120,
            audit_seconds: 180,
            backup_seconds: 240,
        },
    })
}

#[test]
fn the_flow_installation_uses_its_api_version_alone() {
    let installation = flow_installation(Path::new("/srv/keys/flow"), &BTreeMap::new());
    assert_eq!(
        installation["apiVersion"],
        "id.registrystack.org/formats/flow/installation/v1alpha2"
    );
    assert!(installation.get("capabilityVersion").is_none());
    assert_eq!(installation["providers"], json!({}));
    assert_eq!(installation["hooks"], json!({}));
}

#[test]
fn the_flow_file_names_optional_parts_only_when_given() {
    let plain = flow(None, false);
    assert!(plain["authentication"].get("callContext").is_none());
    assert!(plain.get("recognitionKeyRef").is_none());
    assert_eq!(
        plain["clients"],
        json!({"form-intake": {"role": "intake", "scopes": {"flow:start": "start"}}})
    );
    assert_eq!(plain["database"]["caBundleRef"], json!("secret:file/ca"));

    let context = FlowCallContext {
        trust_domain: "https://session.test",
        keys: "session-keys",
    };
    let person = flow(Some(context), true);
    assert_eq!(
        person["authentication"]["callContext"],
        json!({
            "trustDomain": "https://session.test",
            "jwksSource": {"type": "static", "documentRef": "secret:file/session-keys"},
        })
    );
    assert_eq!(
        person["clients"]["form-intake"]["mayNamePerson"],
        json!(true)
    );
    assert_eq!(
        person["recognitionKeyRef"],
        json!("secret:file/recognition")
    );
}

#[test]
fn a_register_file_states_a_purpose_and_a_field_key_only_when_needed() {
    let file = |requires_purpose, field_key| {
        let shared = ProductRuntime {
            secrets: Path::new("/srv/keys/wells"),
            package: Path::new("/srv/wells/package"),
            database: verified_database("runtime", "migration", None),
            audit_key: "audit",
            audit_file: Path::new("/srv/audit/wells.jsonl"),
            audit_days: 365,
            issuer: "https://sign-in.test",
            audience: "urn:example:wells",
            clients: BTreeSet::from(["flow"]),
            keys: None,
        };
        breg_runtime(
            shared.parts(),
            &BregRuntime {
                listener: listener("127.0.0.1:8081".parse().unwrap()),
                environment: "production",
                instance: "wells",
                database_id: "wells",
                runtime_role: "wells_runtime",
                migration_role: "wells_migration",
                connections: 8,
                algorithm: "EdDSA",
                token_lifetime_seconds: 3600,
                leeway_milliseconds: 30_000,
                principal_claim: "registry_principal",
                requires_purpose,
                cursor_key: "cursor",
                field_key,
            },
        )
    };
    let plain = file(false, None);
    let issuer = &plain["authentication"]["oidc"]["issuers"]["main"];
    assert_eq!(issuer["allowedClients"], json!(["flow"]));
    assert_eq!(issuer["allowedAlgorithm"], json!("EdDSA"));
    assert!(issuer.get("jwksSource").is_none());
    assert_eq!(
        plain["authentication"]["authorityClaims"],
        json!({"principal": "registry_principal"})
    );
    assert!(plain.get("fieldEncryption").is_none());
    assert!(plain["database"].get("caBundleRef").is_none());

    let full = file(true, Some("fields"));
    assert_eq!(
        full["authentication"]["authorityClaims"]["purpose"],
        json!("registry_purpose")
    );
    assert_eq!(
        full["fieldEncryption"]["provider"]["dekRef"],
        json!("secret:file/fields")
    );
}
