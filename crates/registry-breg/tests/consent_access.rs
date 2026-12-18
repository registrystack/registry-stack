// SPDX-License-Identifier: Apache-2.0

//! Compiler rules for consent records, recipients and `requireConsent`
//! permissions. Every rule id has at least one refusal here; the PostgreSQL
//! visibility matrix lives in `postgres_consent_access.rs`.

#[path = "support/consent_fixture.rs"]
mod consent_fixture;

use std::collections::BTreeSet;

use consent_fixture::{compile, refusal_codes, self_issued_project, source};
use registry_breg::contract::FieldTypeSource;
use registry_breg::diagnostics::DiagnosticSeverity;
use registry_breg::evidence_source::{export_evidence_source, EvidenceSourceOptions};
use serde_json::{json, Value};

const PERSON: &str = "person";
const HOUSEHOLD: &str = "household";
const HOUSEHOLD_MEMBER: &str = "household-member";
const ENROLMENT: &str = "enrolment";
const CONSENT: &str = "consent-decision";
const FOOD_TARGETING: &str = "food-targeting";
const FEED: &str = "recipient-feed";
const STEWARD: &str = "steward";

fn assert_refused(value: &Value, code: &str) {
    let codes = refusal_codes(value);
    assert!(
        codes.iter().any(|candidate| candidate == code),
        "expected {code}, got {codes:?}"
    );
}

fn consent_field<'a>(value: &'a mut Value, id: &str) -> &'a mut Value {
    value["recordTypes"][CONSENT]["fields"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|field| field["id"] == id)
        .unwrap()
}

fn vocabulary_values(registry: &registry_breg::CompiledRegistry, field: &str) -> Vec<String> {
    match &registry.entities()["consent-decision"].fields[field].field_type {
        FieldTypeSource::VocabularyCode { values, .. } => values.clone(),
        other => panic!("{field} is not a vocabulary code: {other:?}"),
    }
}

#[test]
fn consent_fixture_compiles_with_synthesized_vocabularies_and_feed_bound() {
    let registry = compile(&source()).expect("consent fixture compiles");
    assert_eq!(
        vocabulary_values(&registry, "recipient"),
        ["ngo-alpha", "ngo-beta", "referral-network", "wfp"]
    );
    assert_eq!(
        vocabulary_values(&registry, "scope"),
        ["food-targeting", "food-targeting-2025"]
    );
    let consent = &registry.entities()["consent-decision"];
    let record = consent.consent_record.as_ref().expect("consent record");
    assert_eq!(record.gives, BTreeSet::from(["given".to_owned()]));
    assert_eq!(record.maximum_duration_days, 365);
    let person = &registry.entities()["person"];
    assert_eq!(person.consent_requirements["food-targeting"].len(), 1);
    assert_eq!(person.consent_requirements["food-targeting"][0].on, "id");
    let enrolment = &registry.entities()["enrolment"];
    assert_eq!(
        enrolment.consent_requirements["food-targeting"][0].on,
        "person"
    );
    // The feed never shows refusals: the compiler adds a decision bound whose
    // value set excludes them.
    let feed = &consent.access_profiles["recipient-feed"];
    let decision_bound = feed
        .row_boundaries
        .iter()
        .find(|boundary| boundary.field == "decision")
        .expect("synthesized decision boundary");
    assert_eq!(
        decision_bound.claim(),
        Some("registry:consent-decisions:consent-decision")
    );
    let recipients = registry.recipients();
    assert_eq!(
        recipients.recipient_set("wfp-scope"),
        BTreeSet::from(["referral-network".to_owned(), "wfp".to_owned()])
    );
    assert!(recipients.recipient_set("unmapped-client").is_empty());
}

#[test]
fn consent_record_must_be_create_only() {
    let mut value = source();
    value["recordTypes"][CONSENT]["mutationMode"] = json!("mutable");
    assert_refused(&value, "breg.consent.record-mutation-mode");
}

#[test]
fn consent_record_fields_have_the_declared_types() {
    let mut value = source();
    value["recordTypes"][CONSENT]["consentRecord"]["subject"] = json!("purpose");
    assert_refused(&value, "breg.consent.record-fields");

    let mut value = source();
    consent_field(&mut value, "recipient")["vocabulary"] = json!("data-use-purpose");
    assert_refused(&value, "breg.consent.record-fields");

    let mut value = source();
    consent_field(&mut value, "scope")["vocabulary"] = json!("data-use-purpose");
    assert_refused(&value, "breg.consent.record-fields");

    let mut value = source();
    value["recordTypes"][CONSENT]["consentRecord"]["decision"]["field"] = json!("effective-at");
    assert_refused(&value, "breg.consent.record-fields");

    let mut value = source();
    value["recordTypes"][CONSENT]["consentRecord"]["validity"]["from"] = json!("decision");
    assert_refused(&value, "breg.consent.record-fields");

    let mut value = source();
    consent_field(&mut value, "effective-at")["required"] = json!(false);
    assert_refused(&value, "breg.consent.record-fields");

    let mut value = source();
    value["recordTypes"][CONSENT]["consentRecord"]["validity"]["until"] = json!("unknown-field");
    assert_refused(&value, "breg.consent.record-fields");
}

#[test]
fn consent_record_decision_sets_are_disjoint_and_within_the_vocabulary() {
    let mut value = source();
    value["recordTypes"][CONSENT]["consentRecord"]["decision"]["gives"] = json!([]);
    assert_refused(&value, "breg.consent.record-values");

    let mut value = source();
    value["recordTypes"][CONSENT]["consentRecord"]["decision"]["revokes"] = json!([]);
    value["recordTypes"][CONSENT]["consentRecord"]["decision"]["refusals"] = json!([]);
    assert_refused(&value, "breg.consent.record-values");

    let mut value = source();
    value["recordTypes"][CONSENT]["consentRecord"]["decision"]["gives"] =
        json!(["given", "withdrawn"]);
    assert_refused(&value, "breg.consent.record-values");

    let mut value = source();
    value["recordTypes"][CONSENT]["consentRecord"]["decision"]["gives"] = json!(["granted"]);
    assert_refused(&value, "breg.consent.record-values");

    let mut value = source();
    value["recordTypes"][CONSENT]["consentRecord"]["decision"]["refusals"] = json!(["given"]);
    assert_refused(&value, "breg.consent.record-values");
}

#[test]
fn consent_record_maximum_duration_is_positive_and_bounded() {
    // Ten years of 365.25 days hold 3652 whole days.
    for invalid in [0, 3653, 36_500, u32::MAX] {
        let mut value = source();
        value["recordTypes"][CONSENT]["consentRecord"]["validity"]["maximumDurationDays"] =
            json!(invalid);
        assert_refused(&value, "breg.consent.record-max-duration");
    }
    for valid in [1, 30, 365, 3652] {
        let mut value = source();
        value["recordTypes"][CONSENT]["consentRecord"]["validity"]["maximumDurationDays"] =
            json!(valid);
        let registry = compile(&value)
            .unwrap_or_else(|failure| panic!("{valid}: {:?}", failure.diagnostics()));
        let record = registry.entities()["consent-decision"]
            .consent_record
            .as_ref()
            .expect("consent record");
        assert_eq!(record.maximum_duration_days, valid);
    }
}

/// A consent key or validity field has a reference, vocabulary-code or
/// timestamp type, none of which the source grammar lets carry `encrypted`.
/// That grammar refuses first; `breg.consent.record-plaintext` restates the rule
/// for the compiled record and is proven directly in `consent::tests`.
fn assert_unparseable(value: &Value) {
    let refusal = registry_breg::parse_project_json(&serde_json::to_vec(value).unwrap())
        .expect_err("an encrypted consent key field must not parse");
    assert!(
        format!("{refusal:?}").contains("encrypted only on"),
        "{refusal:?}"
    );
}

#[test]
fn consent_record_key_and_validity_fields_are_plaintext() {
    for field in [
        "subject",
        "recipient",
        "purpose",
        "scope",
        "decision",
        "effective-at",
        "expires-at",
    ] {
        let mut value = source();
        consent_field(&mut value, field)["encrypted"] = json!(true);
        assert_unparseable(&value);
    }
}

#[test]
fn consent_record_is_a_leaf() {
    // Its own profiles cannot require consent.
    let mut value = source();
    value["accessProfiles"][FEED]["permissions"]["records"][0]["requireConsent"] =
        json!([{"record": "consent-decision", "on": "subject"}]);
    assert_refused(&value, "breg.consent.record-leaf");

    // No incoming read paths.
    let mut value = source();
    value["recordTypes"][PERSON]["readPaths"] = json!([
        {"id": "decisions", "through": "consent-decision", "to": "household", "route": "decisions"}
    ]);
    value["recordTypes"][CONSENT]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "household", "type": "reference", "target": "household", "classification": "internal"}));
    value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"][0]["readPaths"] =
        json!([{"path": "decisions", "readableFields": ["label"]}]);
    assert_refused(&value, "breg.consent.record-leaf");

    // Not the key target of a consent probe.
    let mut value = source();
    let mut second = value["recordTypes"][CONSENT].clone();
    second["route"] = json!("consent-audits");
    second["fields"][0]["target"] = json!("consent-decision");
    value["recordTypes"]["consent-audit"] = second;
    value["accessProfiles"][FEED]["permissions"]["records"][0]["requireConsent"] =
        json!([{"record": "consent-audit", "on": "id"}]);
    assert_refused(&value, "breg.consent.record-leaf");
}

#[test]
fn consent_record_is_never_written_directly() {
    for operation in ["create", "batch"] {
        let mut value = source();
        value["accessProfiles"][STEWARD]["permissions"]["records"][4]["operations"] =
            json!(["get", "list", operation]);
        value["accessProfiles"][STEWARD]["permissions"]["records"][4]["writableFields"] = json!([
            "subject",
            "recipient",
            "purpose",
            "scope",
            "decision",
            "effective-at",
            "expires-at"
        ]);
        if operation == "batch" {
            value["recordTypes"][CONSENT]["batch"] =
                json!({"maximumItems": 10, "maximumBytes": 65536});
        }
        assert_refused(&value, "breg.consent.record-direct-write");
    }
}

#[test]
fn consent_vocabularies_are_reserved() {
    for id in ["registry-recipients", "registry-consent-scopes"] {
        let mut value = source();
        value["vocabularies"]
            .as_object_mut()
            .unwrap()
            .insert(id.to_owned(), json!({"values": ["forged"]}));
        assert_refused(&value, "breg.consent.vocabulary-reserved");
    }

    let mut value = source();
    consent_field(&mut value, "recipient")["values"] = json!(["forged"]);
    assert_refused(&value, "breg.consent.vocabulary-reserved");

    let mut value = source();
    value["retiredConsentScopes"] = json!(["food-targeting"]);
    assert_refused(&value, "breg.consent.vocabulary-reserved");

    let mut value = source();
    value["retiredConsentScopes"] = json!(["Not A Code"]);
    assert_refused(&value, "breg.consent.vocabulary-reserved");
}

#[test]
fn a_consent_record_no_profile_requires_names_the_require_consent_step() {
    let mut value = source();
    value["retiredConsentScopes"] = json!([]);
    for profile in value["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        for permission in profile["permissions"]["records"].as_array_mut().unwrap() {
            permission.as_object_mut().unwrap().remove("requireConsent");
        }
    }
    let failure = compile(&value).expect_err("an unused consent record is refused");
    let unused = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.consent.require-unused")
        .collect::<Vec<_>>();
    // The record's scope field and the issuing action's scope input.
    assert_eq!(unused.len(), 2, "{:?}", failure.diagnostics());
    for diagnostic in unused {
        assert!(
            diagnostic
                .message
                .contains("add 'requireConsent: [{record: consent-decision, on: id}]' to a permission that reads person rows"),
            "{}",
            diagnostic.message
        );
    }
    assert!(!failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code.ends_with("vocabulary.unknown")));
}

#[test]
fn consent_actions_declare_an_issuer() {
    let mut value = source();
    value["actions"]["record-consent"]
        .as_object_mut()
        .unwrap()
        .remove("consentIssuer");
    assert_refused(&value, "breg.consent.issuer-declared");
}

#[test]
fn self_issued_consent_binds_the_subject_through_the_principal_link() {
    compile(&self_issued_project()).unwrap_or_else(|failure| {
        panic!("self-issued action compiles: {:?}", failure.diagnostics())
    });

    // The link must be bound to the caller's principal in every permission.
    let mut value = self_issued_project();
    value["accessProfiles"]["consent-self"]["permissions"]["actions"][0]["targets"][0]
        ["rowBoundaries"] = json!("unrestricted");
    assert_refused(&value, "breg.consent.issuer-self-binding");

    // The subject must come from the input the link requirement checks.
    let mut value = self_issued_project();
    value["actions"]["withdraw-consent"]["commitGuards"]["targets"] =
        json!([{"input": "link", "field": "active", "equals": true}]);
    let failure = compile(&value).expect_err("the link guard must bind the subject");
    let binding = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.consent.issuer-self-binding")
        .expect("the diagnostic names the missing self-issuer binding");
    assert!(
        binding.message.contains("equalsFromInput: S"),
        "{}",
        binding.message
    );

    // The link must be active.
    let mut value = self_issued_project();
    value["actions"]["withdraw-consent"]["commitGuards"]["targets"] =
        json!([{"input": "link", "field": "subject", "equalsFromInput": "subject"}]);
    assert_refused(&value, "breg.consent.issuer-self-binding");

    // The subject must be set from that input.
    let mut value = self_issued_project();
    value["actions"]["withdraw-consent"]["inputs"].as_array_mut().unwrap().push(
        json!({"id": "other", "type": "reference", "target": "person", "required": true, "classification": "restricted"}),
    );
    value["actions"]["withdraw-consent"]["plan"]["effects"][0]["set"]["subject"] =
        json!({"fromInput": "other"});
    assert_refused(&value, "breg.consent.issuer-self-binding");

    // A steward issuer on the same action is accepted without the binding.
    let mut value = self_issued_project();
    value["actions"]["withdraw-consent"]["consentIssuer"] = json!("steward");
    value["actions"]["withdraw-consent"]["commitGuards"]["targets"] = json!([]);
    compile(&value).unwrap_or_else(|failure| panic!("{:?}", failure.diagnostics()));
}

#[test]
fn a_self_issued_actions_link_bound_targets_are_not_registry_wide_findings() {
    let unrestricted = |value: &Value| {
        compile(value)
            .unwrap()
            .findings()
            .iter()
            .filter(|finding| finding.code == "breg.access.target-unrestricted-rows")
            .map(|finding| finding.path.clone())
            .collect::<BTreeSet<_>>()
    };
    let steward = [
        "actions[id=record-consent].permissions[profile=steward].targets[recordType=consent-decision].rowBoundaries",
        "actions[id=record-consent].permissions[profile=steward].targets[recordType=person].rowBoundaries",
    ];
    // The compiler proved the subject is the caller's linked subject and the
    // created row carries it, so neither target reaches every row. Read paths
    // carry their own profile-related-disclosure finding and are not targets.
    assert_eq!(
        unrestricted(&self_issued_project()),
        steward
            .iter()
            .map(|path| path.to_string())
            .collect::<BTreeSet<_>>()
    );

    // A second reference to the subject entity is not bound by the link.
    let mut value = self_issued_project();
    let inputs = value["actions"]["withdraw-consent"]["inputs"]
        .as_array_mut()
        .unwrap();
    inputs.push(json!({"id": "other", "type": "reference", "target": "person", "required": true, "classification": "restricted"}));
    inputs.push(json!({"id": "district", "type": "string", "maximumLength": 80, "required": true, "classification": "internal"}));
    value["actions"]["withdraw-consent"]["plan"]["effects"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "touch", "target": {"fromInput": "other"}, "operation": "patch",
            "set": {"district": {"fromInput": "district"}}
        }));
    let reached = unrestricted(&value);
    assert!(
        reached.contains("actions[id=withdraw-consent].permissions[profile=consent-self].targets[recordType=person].rowBoundaries"),
        "{reached:?}"
    );
    assert!(
        !reached.contains("actions[id=withdraw-consent].permissions[profile=consent-self].targets[recordType=consent-decision].rowBoundaries"),
        "{reached:?}"
    );
}

#[test]
fn gated_permissions_are_read_only() {
    for operation in ["patch", "create", "tombstone"] {
        let mut value = source();
        let permission = &mut value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"][0];
        permission["operations"]
            .as_array_mut()
            .unwrap()
            .push(json!(operation));
        permission["writableFields"] = json!(["given-name"]);
        if operation == "tombstone" {
            value["recordTypes"][PERSON]["tombstone"] = json!(true);
        }
        assert_refused(&value, "breg.consent.require-read-only");
    }

    // An action permission has no requireConsent to write.
    let mut value = source();
    value["accessProfiles"][STEWARD]["permissions"]["actions"][0]["requireConsent"] =
        json!([{"record": "consent-decision", "on": "id"}]);
    let failure = registry_breg::parse_project_yaml(&serde_json::to_vec(&value).unwrap())
        .expect_err("requireConsent on an action permission is refused when the project is read");
    let codes: Vec<_> = failure
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect();
    assert_eq!(codes, ["config.unknown-key"]);

    // A profile gated on an entity cannot target it through an action.
    let mut value = source();
    let action = value["accessProfiles"][STEWARD]["permissions"]["actions"][0].clone();
    assert_eq!(action["action"], "record-consent");
    value["accessProfiles"][FOOD_TARGETING]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(action);
    assert_refused(&value, "breg.consent.require-read-only");
}

#[test]
fn gated_profiles_declare_purposes_from_the_record_vocabulary() {
    let mut value = source();
    value["accessProfiles"][FOOD_TARGETING]
        .as_object_mut()
        .unwrap()
        .remove("requiredPurposes");
    assert_refused(&value, "breg.consent.require-purpose");

    let mut value = source();
    value["accessProfiles"][FOOD_TARGETING]["requiredPurposes"] = json!(["marketing"]);
    assert_refused(&value, "breg.consent.require-purpose");
}

#[test]
fn gated_profiles_declare_mapped_requester_clients() {
    let mut value = source();
    value["accessProfiles"][FOOD_TARGETING]
        .as_object_mut()
        .unwrap()
        .remove("requesterClients");
    value["accessProfiles"][FOOD_TARGETING]
        .as_object_mut()
        .unwrap()
        .remove("actorKind");
    assert_refused(&value, "breg.consent.require-clients");

    let mut value = source();
    value["accessProfiles"][FOOD_TARGETING]["requesterClients"] =
        json!(["wfp-scope", "unmapped-client"]);
    assert_refused(&value, "breg.consent.require-clients");
}

#[test]
fn consent_key_references_the_consent_subject_entity() {
    // on: id on an entity the consent subject does not reference.
    let mut value = source();
    value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"][1]["requireConsent"] =
        json!([{"record": "consent-decision", "on": "id"}]);
    assert_refused(&value, "breg.consent.require-key");

    // A non-reference field.
    let mut value = source();
    value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"][1]["requireConsent"] =
        json!([{"record": "consent-decision", "on": "programme"}]);
    assert_refused(&value, "breg.consent.require-key");

    // A reference to a different entity.
    let mut value = source();
    value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "household-member", "rowBoundaries": "unrestricted", "operations": ["get"],
            "readableFields": ["household"],
            "requireConsent": [{"record": "consent-decision", "on": "household"}]
        }));
    assert_refused(&value, "breg.consent.require-key");

    // An unknown consent record, or an entity that is not one.
    let mut value = source();
    value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"][0]["requireConsent"] =
        json!([{"record": "enrolment", "on": "id"}]);
    assert_refused(&value, "breg.consent.require-key");

    // An encrypted key field never parses; `consent::tests` proves the rule.
    let mut value = source();
    value["recordTypes"][ENROLMENT]["fields"][0]["encrypted"] = json!(true);
    assert_unparseable(&value);
}

#[test]
fn gated_permissions_refuse_spatial_queries() {
    let mut value = source();
    value["recordTypes"][PERSON]["fields"].as_array_mut().unwrap().push(
        json!({"id": "location", "type": "crs84-point", "precision": 4, "classification": "internal"}),
    );
    let permission = &mut value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"][0];
    permission["readableFields"] = json!(["given-name", "district", "location"]);
    permission["spatialQueries"] =
        json!({"bbox": {"maximumLongitudeSpanDegrees": 1, "maximumLatitudeSpanDegrees": 1}});
    assert_refused(&value, "breg.consent.require-spatial-unsupported");
}

#[test]
fn a_consent_scope_requires_explicit_fields_on_direct_reads_and_read_paths() {
    compile(&source()).expect("the explicit direct and path grants remain valid");
    let base = "recordTypes[id=person].accessProfiles[id=food-targeting]";
    for (member, expected) in [
        ("/readableFields", format!("{base}.readableFields")),
        (
            "/readPaths/0/readableFields",
            format!("{base}.readPaths[path=households].readableFields"),
        ),
    ] {
        let mut value = source();
        let grant = &mut value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"][0];
        *grant.pointer_mut(member).unwrap() = json!({"upToClassification": "restricted"});
        let Err(failure) = compile(&value) else {
            panic!("the consent scope must keep explicit fields at {expected}");
        };
        let finding = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "breg.consent.readable-fields-explicit-required")
            .expect("the compiler identifies the ceiling on the consent scope");
        assert_eq!(finding.path, expected);
    }
}

#[test]
fn gated_permissions_refuse_data_export() {
    let mut value = source();
    value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"][0]["allowDataExport"] =
        json!(true);
    assert_refused(&value, "breg.consent.require-export-unsupported");
}

#[test]
fn read_paths_cannot_reach_a_gated_entity() {
    let mut value = source();
    value["recordTypes"][PERSON]
        .as_object_mut()
        .unwrap()
        .remove("readPaths");
    value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"][0]
        .as_object_mut()
        .unwrap()
        .remove("readPaths");
    value["recordTypes"][HOUSEHOLD]["readPaths"] = json!([
        {"id": "members", "through": "household-member", "to": "person", "route": "members"}
    ]);
    value["accessProfiles"][STEWARD]["permissions"]["records"][1]["readPaths"] =
        json!([{"path": "members", "readableFields": ["given-name"]}]);
    assert_refused(&value, "breg.consent.require-read-path-target");

    // Nor pass through one.
    let mut value = source();
    value["recordTypes"][HOUSEHOLD_MEMBER]["fields"][0]["target"] = json!("enrolment");
    value["recordTypes"][HOUSEHOLD]["readPaths"] = json!([
        {"id": "enrolments", "through": "household-member", "to": "enrolment", "route": "enrolments"}
    ]);
    value["recordTypes"][PERSON]
        .as_object_mut()
        .unwrap()
        .remove("readPaths");
    value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"][0]
        .as_object_mut()
        .unwrap()
        .remove("readPaths");
    value["accessProfiles"][FOOD_TARGETING]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "household-member", "rowBoundaries": "unrestricted", "operations": ["get"],
            "readableFields": ["household"],
            "requireConsent": [{"record": "consent-decision", "on": "id"}]
        }));
    value["accessProfiles"][STEWARD]["permissions"]["records"][1]["readPaths"] =
        json!([{"path": "enrolments", "readableFields": ["programme"]}]);
    assert_refused(&value, "breg.consent.require-read-path-target");
}

#[test]
fn evidence_source_export_refuses_a_gated_profile() {
    let registry = compile(&source()).expect("consent fixture compiles");
    let refusal = match export_evidence_source(
        &registry,
        &EvidenceSourceOptions {
            access_profile: "food-targeting".into(),
            entity: "person".into(),
            selectors: vec!["given-name".into()],
            fields: vec!["district".into()],
            source_id: "person-status".into(),
            connection: "registry".into(),
            authentication:
                registry_breg::evidence_source::EvidenceSourceAuthentication::StaticAuthorization,
            required_values: std::collections::BTreeMap::new(),
            optional_fields: Vec::new(),
            public_check: false,
        },
    ) {
        Ok(_) => panic!("a gated profile must not be exported as an Evidence source"),
        Err(refusal) => refusal,
    };
    assert_eq!(
        refusal.code,
        "breg.consent.require-evidence-source-unsupported"
    );
}

#[test]
fn recipient_ids_are_unique_codes() {
    let mut value = source();
    value["recipients"]["groups"][0]["id"] = json!("wfp");
    assert_refused(&value, "breg.recipients.id");

    let mut value = source();
    value["recipients"]["organizations"][1]["id"] = json!("wfp");
    value["recipients"]["organizations"][1]["clients"] = json!([]);
    assert_refused(&value, "breg.recipients.id");

    let mut value = source();
    value["recipients"]["organizations"][2]["id"] = json!("NGO Beta");
    let error = registry_breg::parse_project_json(&serde_json::to_vec(&value).unwrap())
        .expect_err("an identifier outside the grammar is refused where it is read");
    let error = format!("{error:?}");
    assert!(error.contains("a local identifier matching"), "{error}");

    for field in ["name", "contact"] {
        let mut value = source();
        value["recipients"]["organizations"][0][field] = json!("");
        assert_refused(&value, "breg.recipients.id");
    }

    let mut direct = registry_breg::parse_project_yaml(consent_fixture::PROJECT.as_bytes())
        .expect("consent fixture parses");
    direct.recipients.as_mut().unwrap().organizations[0].contact = "safe\u{202e}text".to_owned();
    let failure =
        registry_breg::compile_project(&direct, &[], registry_breg::CompileProfile::Authoring)
            .expect_err("direct construction cannot bypass recipient display-text validation");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.recipients.id"),
        "{failure:?}"
    );
}

#[test]
fn recipient_clients_map_to_one_organization() {
    let mut value = source();
    value["recipients"]["organizations"][2]["clients"] = json!(["wfp-scope"]);
    assert_refused(&value, "breg.recipients.client-unique");
}

#[test]
fn recipient_groups_list_declared_organizations() {
    let mut value = source();
    value["recipients"]["groups"][0]["members"] = json!(["wfp", "unknown"]);
    assert_refused(&value, "breg.recipients.group-members");

    let mut value = source();
    value["recipients"]["groups"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "nested", "name": "Nested", "members": ["referral-network"]}));
    assert_refused(&value, "breg.recipients.group-members");

    let mut value = source();
    value["recipients"]["groups"][0]["members"] = json!(["wfp", "wfp"]);
    assert_refused(&value, "breg.recipients.group-members");
}

#[test]
fn an_organization_belongs_to_at_most_63_groups() {
    let mut value = source();
    let groups = (0..64)
        .map(|index| json!({"id": format!("group-{index}"), "name": "Group", "members": ["wfp"]}))
        .collect::<Vec<_>>();
    value["recipients"]["groups"] = json!(groups);
    assert_refused(&value, "breg.recipients.set-bound");

    let mut value = source();
    let groups = (0..63)
        .map(|index| json!({"id": format!("group-{index}"), "name": "Group", "members": ["wfp"]}))
        .collect::<Vec<_>>();
    value["recipients"]["groups"] = json!(groups);
    compile(&value).unwrap_or_else(|failure| panic!("{:?}", failure.diagnostics()));
}

#[test]
fn the_recipient_claim_binds_only_the_consent_feed() {
    // Not on another field.
    let mut value = source();
    value["accessProfiles"][FEED]["permissions"]["records"][0]["rowBoundaries"] =
        json!([{"field": "purpose", "claim": "registry:recipients", "operator": "in"}]);
    assert_refused(&value, "breg.consent.feed-claim");

    // Not with equals.
    let mut value = source();
    value["accessProfiles"][FEED]["permissions"]["records"][0]["rowBoundaries"] =
        json!([{"field": "recipient", "claim": "registry:recipients", "operator": "equals"}]);
    assert_refused(&value, "breg.consent.feed-claim");

    // Not on a non-consent entity.
    let mut value = source();
    value["accessProfiles"][FEED]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "household", "operations": ["get"], "readableFields": ["label"],
            "rowBoundaries": [{"field": "label", "claim": "registry:recipients", "operator": "in"}]
        }));
    assert_refused(&value, "breg.consent.feed-claim");

    // Not beyond get and list.
    let mut value = source();
    value["accessProfiles"][FEED]["permissions"]["records"][0]["operations"] =
        json!(["get", "list", "lookup"]);
    value["recordTypes"][CONSENT]["lookups"] = json!([{"id": "subject", "fields": ["subject"]}]);
    value["accessProfiles"][FEED]["permissions"]["records"][0]["lookups"] =
        json!([{"selector": "subject", "valueOrigin": "request"}]);
    assert_refused(&value, "breg.consent.feed-claim");

    // Not in an action target.
    let mut value = source();
    value["accessProfiles"][STEWARD]["permissions"]["actions"][0]["targets"][1]["rowBoundaries"] =
        json!([{"field": "recipient", "claim": "registry:recipients", "operator": "in"}]);
    assert_refused(&value, "breg.consent.feed-claim");

    // The synthesized decision claim is never authored.
    let mut value = source();
    value["accessProfiles"][FEED]["permissions"]["records"][0]["rowBoundaries"] = json!([
        {"field": "recipient", "claim": "registry:recipients", "operator": "in"},
        {"field": "decision", "claim": "registry:consent-decisions:consent-decision", "operator": "in"}
    ]);
    assert_refused(&value, "breg.consent.feed-claim");

    // Nor used as the principal claim.
    let mut value = source();
    value["accessProfiles"][FEED]["principalClaim"] = json!("registry:recipients");
    assert_refused(&value, "breg.consent.feed-claim");

    // Nor wherever else a project names a verified claim.
    reserved_claims_never_select_lookup_values();
    reserved_claims_never_bound_action_grants();
}

fn assert_only_reserved_claim_refusal(value: &Value, path: &str) {
    let failure = compile(value).expect_err("the reserved claim is refused");
    let refused = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
        .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        refused,
        [("breg.consent.feed-claim".to_owned(), path.to_owned())]
    );
    assert!(failure.diagnostics().iter().any(|diagnostic| {
        diagnostic.severity == DiagnosticSeverity::Finding
            && diagnostic.code == "breg.package.identity-missing"
            && diagnostic.path == "project.package"
    }));
}

/// A profile that looks consent rows up by one field, with the value taken
/// from a verified claim.
fn consent_claim_lookup(field: &str, claim: &str) -> Value {
    let mut value = source();
    value["recordTypes"][CONSENT]["lookups"] = json!([{"id": field, "fields": [field]}]);
    value["accessProfiles"].as_object_mut().unwrap().insert("claim-lookup".to_owned(), json!({"principalClaim": "principal", "actorKind": "service",
        "requesterClients": ["wfp-scope"], "requiredScopes": ["consent:read"],
        "permissions": {"records": [{
            "recordType": "consent-decision", "operations": ["lookup"],
            "readableFields": ["subject", "recipient", "decision"], "rowBoundaries": "unrestricted",
            "lookups": [{"selector": field, "valueOrigin": "verified-claim", "claimMapping": {field: claim}}]
        }]}
    }));
    value
}

fn reserved_claims_never_select_lookup_values() {
    // The same lookup over an ordinary claim is a valid project.
    compile(&consent_claim_lookup("recipient", "recipient_org"))
        .unwrap_or_else(|failure| panic!("{:?}", failure.diagnostics()));

    // The recipient set would select consent rows by recipient alone,
    // without the feed's decision bound that hides refusals.
    assert_only_reserved_claim_refusal(
        &consent_claim_lookup("recipient", "registry:recipients"),
        "recordTypes[id=consent-decision].accessProfiles[id=claim-lookup].lookups[selector=recipient].claimMapping",
    );
    assert_only_reserved_claim_refusal(
        &consent_claim_lookup("decision", "registry:consent-decisions:consent-decision"),
        "recordTypes[id=consent-decision].accessProfiles[id=claim-lookup].lookups[selector=decision].claimMapping",
    );

    // Nor on an entity that is not a consent record.
    let person_lookup = |claim: &str| {
        let mut value = source();
        let grant = &mut value["accessProfiles"][STEWARD]["permissions"]["records"][0];
        grant["operations"] = json!(["create", "get", "patch", "lookup"]);
        grant["lookups"] = json!([{
            "selector": "given-name", "valueOrigin": "verified-claim",
            "claimMapping": {"given-name": claim}
        }]);
        value
    };
    compile(&person_lookup("given_name"))
        .unwrap_or_else(|failure| panic!("{:?}", failure.diagnostics()));
    assert_only_reserved_claim_refusal(
        &person_lookup("registry:consent-decisions:consent-decision"),
        "recordTypes[id=person].accessProfiles[id=steward].lookups[selector=given-name].claimMapping",
    );
}

/// Action target grants cannot use synthesized consent claims as authority.
fn reserved_claims_never_bound_action_grants() {
    let target = |claim: &str| {
        let mut value = source();
        value["accessProfiles"][STEWARD]["permissions"]["actions"][0]["targets"][0]
            ["rowBoundaries"] = json!([{"field":"district", "claim":claim, "operator":"in"}]);
        value
    };
    compile(&target("districts")).unwrap();
    for claim in [
        "registry:recipients",
        "registry:consent-decisions:consent-decision",
    ] {
        assert_only_reserved_claim_refusal(
            &target(claim),
            "project.accessProfiles[].permissions.actions[record-consent].targets[].rowBoundaries",
        );
    }
}

#[cfg(feature = "runtime")]
mod startup {
    use std::sync::Arc;

    use registry_breg::auth::{
        AuthenticationConfigError, AuthorityClaimConfig, RegistryAuthenticator,
    };
    use registry_platform_httputil::FetchUrlPolicy;
    use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
    use registry_platform_testing::{oidc_verifier_config, MockIdp};
    use serde_json::json;

    use super::consent_fixture::{compile, source};

    fn authenticator(
        registry: &registry_breg::CompiledRegistry,
        idp: &MockIdp,
        allowed_clients: &[&str],
    ) -> Result<RegistryAuthenticator, AuthenticationConfigError> {
        let mut verifier = oidc_verifier_config(idp.issuer(), vec!["consent-api".to_owned()]);
        verifier.allowed_clients = allowed_clients
            .iter()
            .map(|client| (*client).to_owned())
            .collect();
        let key_source = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        ));
        RegistryAuthenticator::new(
            registry,
            verifier,
            key_source,
            AuthorityClaimConfig::new("principal", Some("purpose".to_owned())),
        )
    }

    #[tokio::test]
    async fn every_recipient_client_must_be_an_allowed_client() {
        let registry = compile(&source()).expect("consent fixture compiles");
        let idp = MockIdp::start().await;
        authenticator(&registry, &idp, &["wfp-scope", "ngo-alpha-portal"])
            .expect("every recipient client is allowed");

        // An organization client the issuer never admits could never be mapped.
        let mut value = source();
        value["recipients"]["organizations"][2]["clients"] = json!(["ngo-beta-app"]);
        let registry = compile(&value).expect("consent fixture compiles");
        assert_eq!(
            authenticator(&registry, &idp, &["wfp-scope", "ngo-alpha-portal"]).err(),
            Some(AuthenticationConfigError::NamedClientNotListed)
        );
    }

    /// `allowedClients: unrestricted` reaches the verifier as an empty list,
    /// which lists no client, so a project that names clients is refused with
    /// the cause that says so rather than a generic mapping error.
    #[tokio::test]
    async fn an_unrestricted_client_list_refuses_a_project_that_names_clients() {
        let registry = compile(&source()).expect("consent fixture compiles");
        let idp = MockIdp::start().await;
        assert_eq!(
            authenticator(&registry, &idp, &[]).err(),
            Some(AuthenticationConfigError::NamedClientNotListed)
        );
        let message = AuthenticationConfigError::NamedClientNotListed.to_string();
        for fix in ["allowedClients", "requesterClients", "unrestricted"] {
            assert!(message.contains(fix), "{fix}: {message}");
        }
    }

    #[tokio::test]
    async fn a_trusted_actor_client_must_be_an_allowed_client() {
        use std::collections::BTreeMap;

        let registry = compile(&source()).expect("consent fixture compiles");
        let idp = MockIdp::start().await;
        let mut verifier = oidc_verifier_config(idp.issuer(), vec!["consent-api".to_owned()]);
        verifier.allowed_clients = vec!["wfp-scope".to_owned(), "ngo-alpha-portal".to_owned()];
        let key_source = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        ));
        let claims = AuthorityClaimConfig::new("principal", Some("purpose".to_owned()))
            .with_contextual_claims(
                Default::default(),
                BTreeMap::from([(
                    "unlisted-agent".to_owned(),
                    "00000000-0000-4000-8000-000000000001".to_owned(),
                )]),
            );
        assert_eq!(
            RegistryAuthenticator::new(&registry, verifier, key_source, claims).err(),
            Some(AuthenticationConfigError::NamedClientNotListed)
        );
    }
}

#[test]
fn a_consent_record_needs_declared_recipients() {
    let mut value = source();
    let object = value.as_object_mut().unwrap();
    object.remove("recipients");
    object.remove("retiredConsentScopes");
    assert_refused(&value, "breg.consent.record-fields");
}

#[cfg(feature = "runtime")]
#[test]
fn adding_a_recipient_requires_review_of_the_frozen_issuing_action() {
    use registry_breg::package::{
        change_set_to_applicable_migration_plan, compiled_registry_change_set,
        CompiledRegistryChangeClass, CompiledRegistryChangeCode,
    };
    let before = compile(&source()).unwrap();
    let mut added = source();
    added["recipients"]["organizations"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "ngo-gamma",
            "name": "NGO Gamma",
            "contact": "privacy@ngo-gamma.example.test",
            "clients": []
        }));
    let after = compile(&added).unwrap();
    let changes = compiled_registry_change_set(&before, &after, "prior-package");
    let codes = changes
        .changes
        .iter()
        .map(|change| (change.code, change.class))
        .collect::<Vec<_>>();
    assert!(
        codes.contains(&(
            CompiledRegistryChangeCode::ActionChanged,
            CompiledRegistryChangeClass::AccessOrDisclosureChange
        )),
        "{codes:?}"
    );
    assert!(
        codes.iter().any(|(code, class)| *code
            == CompiledRegistryChangeCode::FieldVocabularyCodesAdded
            && *class == CompiledRegistryChangeClass::CompatibleAdditive),
        "{codes:?}"
    );
    assert!(change_set_to_applicable_migration_plan(&changes).is_err());

    // Changing the authored API name also changes the frozen Action.
    let mut renamed = added.clone();
    renamed["actions"]["record-consent"]["inputs"][6]["apiName"] = json!("expiry");
    let renamed = compile(&renamed).unwrap();
    let changes = compiled_registry_change_set(&before, &renamed, "prior-package");
    assert!(changes
        .changes
        .iter()
        .any(|change| change.code == CompiledRegistryChangeCode::ActionChanged));
    assert!(change_set_to_applicable_migration_plan(&changes).is_err());
}

#[cfg(feature = "runtime")]
fn change_codes(
    before: &Value,
    after: &Value,
) -> (
    registry_breg::package::CompiledRegistryChangeSet,
    Vec<(
        registry_breg::package::CompiledRegistryChangeCode,
        registry_breg::package::CompiledRegistryChangeClass,
        Option<String>,
    )>,
) {
    let changes = registry_breg::package::compiled_registry_change_set(
        &compile(before).unwrap(),
        &compile(after).unwrap(),
        "prior-package",
    );
    let codes = changes
        .changes
        .iter()
        .map(|change| (change.code, change.class, change.target.member_id.clone()))
        .collect();
    (changes, codes)
}

#[cfg(feature = "runtime")]
#[test]
fn a_recipient_client_change_is_a_metadata_only_access_change() {
    use registry_breg::package::{
        change_set_to_applicable_migration_plan, CompiledRegistryChangeClass,
        CompiledRegistryChangeCode, CompiledRegistryChangeTargetKind,
    };
    let mut added = source();
    added["recipients"]["organizations"][2]["clients"] = json!(["ngo-beta-portal"]);
    let (changes, codes) = change_codes(&source(), &added);
    assert_eq!(
        codes,
        vec![(
            CompiledRegistryChangeCode::RecipientOrganizationChanged,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            Some("ngo-beta".to_owned()),
        )]
    );
    assert_eq!(
        changes.changes[0].target.kind,
        CompiledRegistryChangeTargetKind::Recipient
    );
    let plan = change_set_to_applicable_migration_plan(&changes).unwrap();
    assert!(plan.statements.is_empty());
    assert_eq!(plan.changes, changes.changes);
}

#[cfg(feature = "runtime")]
#[test]
fn a_group_membership_change_is_a_metadata_only_access_change() {
    use registry_breg::package::{
        change_set_to_applicable_migration_plan, CompiledRegistryChangeClass,
        CompiledRegistryChangeCode,
    };
    let mut widened = source();
    widened["recipients"]["groups"][0]["members"] = json!(["wfp", "ngo-alpha", "ngo-beta"]);
    let (changes, codes) = change_codes(&source(), &widened);
    assert_eq!(
        codes,
        vec![(
            CompiledRegistryChangeCode::RecipientGroupChanged,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            Some("referral-network".to_owned()),
        )]
    );
    assert!(change_set_to_applicable_migration_plan(&changes)
        .unwrap()
        .statements
        .is_empty());
}

#[cfg(feature = "runtime")]
#[test]
fn added_and_removed_recipients_carry_their_own_codes() {
    use registry_breg::package::CompiledRegistryChangeCode;
    let mut added = source();
    added["recipients"]["groups"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "health-network", "name": "Health network", "members": ["ngo-beta"]}));
    let (_, codes) = change_codes(&source(), &added);
    assert!(codes.iter().any(|(code, _, member)| {
        *code == CompiledRegistryChangeCode::RecipientGroupAdded
            && member.as_deref() == Some("health-network")
    }));
    let (_, codes) = change_codes(&added, &source());
    assert!(codes.iter().any(|(code, _, member)| {
        *code == CompiledRegistryChangeCode::RecipientGroupRemoved
            && member.as_deref() == Some("health-network")
    }));

    let mut removed = source();
    removed["recipients"]["organizations"]
        .as_array_mut()
        .unwrap()
        .remove(2);
    let (_, codes) = change_codes(&source(), &removed);
    assert!(codes.iter().any(|(code, _, member)| {
        *code == CompiledRegistryChangeCode::RecipientOrganizationRemoved
            && member.as_deref() == Some("ngo-beta")
    }));
    let (_, codes) = change_codes(&removed, &source());
    assert!(codes.iter().any(|(code, _, member)| {
        *code == CompiledRegistryChangeCode::RecipientOrganizationAdded
            && member.as_deref() == Some("ngo-beta")
    }));
}

#[cfg(feature = "runtime")]
#[test]
fn a_changed_maximum_duration_is_a_consent_record_change() {
    use registry_breg::package::{CompiledRegistryChangeClass, CompiledRegistryChangeCode};
    let mut raised = source();
    raised["recordTypes"][CONSENT]["consentRecord"]["validity"]["maximumDurationDays"] = json!(730);
    let (_, codes) = change_codes(&source(), &raised);
    assert_eq!(
        codes,
        vec![(
            CompiledRegistryChangeCode::ConsentRecordChanged,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            None,
        )]
    );
}

#[cfg(feature = "runtime")]
#[test]
fn switching_the_consent_issuer_changes_the_action_contract() {
    use registry_breg::package::CompiledRegistryChangeCode;
    let before = self_issued_project();
    let mut after = before.clone();
    let withdraw = &mut after["actions"]["withdraw-consent"];
    withdraw["consentIssuer"] = json!("steward");
    let (_, codes) = change_codes(&before, &after);
    assert_eq!(
        codes
            .iter()
            .map(|(code, _, member)| (*code, member.as_deref()))
            .collect::<Vec<_>>(),
        vec![(
            CompiledRegistryChangeCode::ActionChanged,
            Some("withdraw-consent")
        )]
    );
    let compiled = compile(&after).unwrap();
    let action = compiled
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "withdraw-consent")
        .unwrap();
    assert_eq!(
        action.consent_issuer,
        Some(registry_breg::contract::ConsentIssuerSource::Steward)
    );
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
fn package_request(
    value: &Value,
    from_package_digest: Option<&str>,
    migration_plan: registry_breg::package::PackageMigrationPlanInput,
) -> registry_breg::package::PackageBuildRequest {
    use registry_breg::package::{PackageBuildRequest, PackageSourceFile};
    let mut value = value.clone();
    value["package"] = json!({ "sourceRevision": "consent-source" });
    PackageBuildRequest {
        from_package_digest: from_package_digest.map(str::to_owned),
        compiler_source_revision: "consent-source".to_owned(),
        schema_fingerprint: format!("sha256:{}", "4".repeat(64)),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: serde_json::to_vec(&value).unwrap(),
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: b"apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys: []\n"
                .to_vec(),
        },
        migration_plan,
    }
}

/// A predecessor package keeps its recipients, so a successor that only maps a
/// new client derives a metadata-only plan from it rather than an empty one.
#[cfg(all(feature = "runtime", feature = "tooling"))]
#[test]
fn a_predecessor_package_carries_its_recipients_into_a_metadata_only_successor() {
    use registry_breg::package::{
        load_predecessor_package, prepare_package, CompiledRegistryChangeCode,
        CompiledRegistryMigrationBaseline, PackageLoadContext, PackageMigrationPlanInput,
    };
    let prepared = prepare_package(package_request(
        &source(),
        None,
        PackageMigrationPlanInput::InitialCompiledDdl,
    ))
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    // The package writer refuses symlinked ancestors such as macOS /var.
    let root = directory.path().canonicalize().unwrap().join("package");
    prepared.publish_to_directory(&root).unwrap();
    let revision = prepared.package_digest().unwrap().to_owned();
    let predecessor = load_predecessor_package(
        &root,
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Development,
        },
    )
    .unwrap();
    let baseline = predecessor.migration_baseline();
    assert!(!baseline.recipients.is_empty());
    assert_eq!(
        baseline.recipients,
        CompiledRegistryMigrationBaseline::from_compiled(&revision, prepared.registry()).recipients
    );

    let mut mapped = source();
    mapped["recipients"]["organizations"][2]["clients"] = json!(["ngo-beta-portal"]);
    let successor = prepare_package(package_request(
        &mapped,
        Some(&revision),
        PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(baseline.clone()),
        },
    ))
    .unwrap();
    let plan = &successor.manifest().migration_plan;
    assert!(plan.statements.is_empty());
    assert_eq!(
        plan.changes
            .iter()
            .map(|change| change.code)
            .collect::<Vec<_>>(),
        vec![CompiledRegistryChangeCode::RecipientOrganizationChanged]
    );
}

/// Publish the consent fixture as a package, then seal its consent record
/// with a `maxDuration` member: an ISO 8601 text in the packaged project
/// source, and the parsed components of that text in the governed model.
#[cfg(all(feature = "runtime", feature = "tooling"))]
fn package_sealed_with_an_earlier_duration(
    root: &std::path::Path,
    iso: &str,
    components: [u32; 7],
) {
    use registry_breg::package::{prepare_package, PackageMigrationPlanInput};
    use registry_platform_canonical_json::canonicalize_json;
    use registry_platform_config::package::{write_sum_file, PackageLimits, SUM_FILE};
    use sha2::{Digest, Sha256};
    use std::fs;

    prepare_package(package_request(
        &source(),
        None,
        PackageMigrationPlanInput::InitialCompiledDdl,
    ))
    .unwrap()
    .publish_to_directory(root)
    .unwrap();

    let model_path = "effective-model.json";
    let mut model: Value =
        serde_json::from_slice(&fs::read(root.join(model_path)).unwrap()).unwrap();
    let record = model["recordTypes"]["consent-decision"]["consentRecord"]
        .as_object_mut()
        .unwrap();
    assert_eq!(record.remove("maximumDurationDays"), Some(json!(365)));
    let [years, months, weeks, days, hours, minutes, seconds] = components;
    record.insert(
        "maxDuration".to_owned(),
        json!({
            "iso": iso, "years": years, "months": months, "weeks": weeks, "days": days,
            "hours": hours, "minutes": minutes, "seconds": seconds
        }),
    );

    let source_path = "source/registry.yaml";
    let mut project: Value =
        serde_json::from_slice(&fs::read(root.join(source_path)).unwrap()).unwrap();
    let validity = project["recordTypes"]["consent-decision"]["consentRecord"]["validity"]
        .as_object_mut()
        .unwrap();
    assert_eq!(validity.remove("maximumDurationDays"), Some(json!(365)));
    validity.insert("maxDuration".to_owned(), json!(iso));

    let manifest_path = root.join("package.json");
    let mut envelope: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    for (path, value) in [(model_path, &model), (source_path, &project)] {
        let bytes = canonicalize_json(value).unwrap();
        fs::write(root.join(path), &bytes).unwrap();
        let entry = envelope["manifest"]["files"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["path"] == path)
            .expect("the manifest lists the rewritten file");
        let digest = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        entry["sha256"] = json!(format!("sha256:{digest}"));
        entry["size"] = json!(bytes.len());
    }
    fs::write(&manifest_path, canonicalize_json(&envelope).unwrap()).unwrap();
    fs::remove_file(root.join(SUM_FILE)).unwrap();
    write_sum_file(
        root,
        None,
        &PackageLimits {
            max_files: 1_026,
            max_file_bytes: 16 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
            max_depth: 16,
            max_path_bytes: 512,
        },
        "test package",
    )
    .expect("the rewritten package is closed");
}

/// `maxDuration` is not part of the package format: a package that states it
/// is refused as a current package and as a predecessor.
#[cfg(all(feature = "runtime", feature = "tooling"))]
#[test]
fn a_package_sealed_with_a_max_duration_member_is_refused() {
    use registry_breg::package::{load_package, load_predecessor_package, PackageLoadContext};
    let directory = tempfile::tempdir().unwrap();
    // The package writer refuses symlinked ancestors such as macOS /var.
    let root = directory.path().canonicalize().unwrap().join("package");
    package_sealed_with_an_earlier_duration(&root, "P365D", [0, 0, 0, 365, 0, 0, 0]);
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    assert!(load_package(&root, &context).is_err());
    assert!(load_predecessor_package(&root, &context).is_err());
}

#[test]
fn explain_access_states_each_gated_permission_and_its_recipients() {
    use registry_breg::contract::{Classification, ConsentIssuerSource};
    let registry = compile(&source()).unwrap();
    let explanation = registry_breg::access::explain_access(&registry);
    let consent = explanation.consent.expect("the fixture declares consent");
    assert!(consent.unmapped_clients.contains("fails closed"));
    assert!(consent.trust_model.contains("registry.consent_probe"));
    assert!(consent.ungating.contains("retiredConsentScopes"));

    let beta = consent
        .organizations
        .iter()
        .find(|organization| organization.id == "ngo-beta")
        .unwrap();
    assert!(beta.retired && beta.clients.is_empty());
    let wfp = consent
        .organizations
        .iter()
        .find(|organization| organization.id == "wfp")
        .unwrap();
    assert_eq!(wfp.groups, ["referral-network"]);
    let network = &consent.groups[0];
    assert_eq!(network.members, ["wfp", "ngo-alpha"]);
    assert_eq!(network.clients, ["ngo-alpha-portal", "wfp-scope"]);
    let wfp_scope = consent
        .clients
        .iter()
        .find(|client| client.client == "wfp-scope")
        .unwrap();
    assert_eq!(wfp_scope.organization.as_deref(), Some("wfp"));
    assert_eq!(wfp_scope.recipients, ["referral-network", "wfp"]);

    assert_eq!(consent.records.len(), 1);
    let record = &consent.records[0];
    assert_eq!(record.entity, "consent-decision");
    assert_eq!(record.maximum_duration_days, 365);
    assert_eq!(record.scopes, ["food-targeting", "food-targeting-2025"]);
    assert_eq!(record.indexes.len(), 2);
    assert!(
        record.indexes[0].starts_with("breg_consent_key_"),
        "{record:?}"
    );
    assert!(
        record.indexes[1].starts_with("breg_consent_revoke_"),
        "{record:?}"
    );

    assert_eq!(
        consent
            .permissions
            .iter()
            .map(|permission| (permission.entity.as_str(), permission.on.as_str()))
            .collect::<Vec<_>>(),
        [("enrolment", "person"), ("person", "id")]
    );
    let person = &consent.permissions[1];
    assert_eq!(person.profile, "food-targeting");
    assert_eq!(person.scope, "food-targeting");
    assert_eq!(person.record, "consent-decision");
    assert_eq!(person.purposes, ["food-assistance"]);
    assert_eq!(person.maximum_duration_days, 365);
    assert!(person.probe_function.starts_with("consent_"));
    assert_eq!(person.indexes, record.indexes);
    assert!(
        person.condition.contains("`consent-decision`"),
        "{}",
        person.condition
    );
    assert!(
        person
            .condition
            .contains("must not have passed its until or 365 days after it was given"),
        "{}",
        person.condition
    );
    assert_eq!(
        person
            .readable_fields
            .iter()
            .map(|field| (field.field.as_str(), field.classification))
            .collect::<Vec<_>>(),
        [
            ("district", Some(Classification::Internal)),
            ("given-name", Some(Classification::Restricted)),
        ]
    );
    assert_eq!(
        person
            .clients
            .iter()
            .map(|client| client.client.as_str())
            .collect::<Vec<_>>(),
        ["ngo-alpha-portal", "wfp-scope"]
    );
    assert_eq!(person.issuing_actions.len(), 1);
    assert_eq!(person.issuing_actions[0].action, "record-consent");
    assert_eq!(
        person.issuing_actions[0].issuer,
        ConsentIssuerSource::Steward
    );
    assert_eq!(consent.issuers, person.issuing_actions);
}

#[test]
fn an_ungated_reader_of_a_gated_entity_is_a_finding_and_a_shared_client_is_refused() {
    let findings = |value: &Value| {
        compile(value)
            .unwrap()
            .findings()
            .iter()
            .filter(|finding| finding.code == "breg.access.consent-ungated-client")
            .map(|finding| (finding.path.clone(), finding.message.clone()))
            .collect::<Vec<_>>()
    };
    // The steward profile admits any client, so it reads both gated entities
    // without consent.
    let unrestricted = findings(&source());
    assert_eq!(
        unrestricted
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        [
            "recordTypes[id=enrolment].accessProfiles[id=steward].requesterClients",
            "recordTypes[id=person].accessProfiles[id=steward].requesterClients",
        ]
    );
    assert!(unrestricted[0].1.contains("any client"), "{unrestricted:?}");
    assert!(
        unrestricted[0].1.contains("food-targeting"),
        "{unrestricted:?}"
    );

    // A client the gated profile also admits chooses whether consent
    // applies, so the compiler refuses the project.
    let mut shared = source();
    shared["accessProfiles"][STEWARD]["actorKind"] = json!("service");
    shared["accessProfiles"][STEWARD]["requesterClients"] = json!(["wfp-scope", "steward-console"]);
    let refused = compile(&shared)
        .expect_err("a client shared by a gated and an ungated profile is refused")
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == "breg.consent.require-shared-client")
        .map(|diagnostic| (diagnostic.path.clone(), diagnostic.message.clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        refused
            .iter()
            .map(|(path, _)| path.as_str())
            .collect::<Vec<_>>(),
        [
            "recordTypes[id=enrolment].accessProfiles[id=steward].requesterClients",
            "recordTypes[id=person].accessProfiles[id=steward].requesterClients",
        ]
    );
    assert!(refused[0].1.contains("wfp-scope"), "{refused:?}");
    assert!(!refused[0].1.contains("steward-console"), "{refused:?}");
    assert!(refused[0].1.contains("food-targeting"), "{refused:?}");
    assert!(refused[0].1.contains("its own client"), "{refused:?}");

    let mut separate = source();
    separate["accessProfiles"][STEWARD]["actorKind"] = json!("service");
    separate["accessProfiles"][STEWARD]["requesterClients"] = json!(["steward-console"]);
    assert_eq!(findings(&separate), vec![]);
}

#[test]
fn a_profile_that_only_writes_or_invokes_on_a_gated_entity_is_not_an_ungated_client() {
    let findings = |value: &Value| {
        compile(value)
            .unwrap()
            .findings()
            .iter()
            .filter(|finding| finding.code == "breg.access.consent-ungated-client")
            .map(|finding| finding.path.clone())
            .collect::<Vec<_>>()
    };
    // A create response echoes only the row the caller just wrote, so a
    // create-only permission reads no existing row without consent. Naming a
    // person or an enrolment in a write needs a read of it, so the create-only
    // steward writes persons, and names neither persons nor enrolments.
    let create_only_steward = |project: &mut Value| {
        let records = project["accessProfiles"][STEWARD]["permissions"]["records"]
            .as_array_mut()
            .unwrap();
        records.retain(|permission| permission["recordType"] != "enrolment");
        for permission in records.iter_mut() {
            if permission["recordType"] == "person" {
                permission["operations"] = json!(["create"]);
            }
            if permission["recordType"] == "household-member"
                || permission["recordType"] == "enrolment-household"
            {
                permission["operations"] = json!(["get"]);
                permission.as_object_mut().unwrap().remove("writableFields");
            }
        }
    };
    let mut create_only = source();
    create_only_steward(&mut create_only);
    assert_eq!(findings(&create_only), Vec::<String>::new());

    // A create-only enrolment names a person, so the steward needs a read of
    // persons, which the gated person grant answers only with consent.
    let mut create_only_enrolment = source();
    for permission in create_only_enrolment["accessProfiles"][STEWARD]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
    {
        if permission["recordType"] == "person" || permission["recordType"] == "enrolment" {
            permission["operations"] = json!(["create"]);
        }
    }
    let refused = compile(&create_only_enrolment).expect_err("naming a person needs a read of it");
    assert!(
        refused.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.access.reference-target-ungranted"
                && diagnostic.path
                    == "recordTypes[id=enrolment].accessProfiles[id=steward].writableFields[field=person]"
        }),
        "{:?}",
        refused.diagnostics()
    );

    // A patch answers with an existing row, so it still reads without consent.
    let mut patching = create_only.clone();
    for permission in patching["accessProfiles"][STEWARD]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
    {
        if permission["recordType"] == "person" {
            permission["operations"] = json!(["create", "patch"]);
        }
    }
    assert_eq!(
        findings(&patching),
        ["recordTypes[id=person].accessProfiles[id=steward].requesterClients"]
    );

    // An action target with empty row boundaries on the gated entity only
    // lets the action reference a row; it reads nothing through the profile.
    let mut self_issued = self_issued_project();
    create_only_steward(&mut self_issued);
    assert_eq!(findings(&self_issued), Vec::<String>::new());
}
