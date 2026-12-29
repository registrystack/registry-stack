// SPDX-License-Identifier: Apache-2.0

#![cfg(all(feature = "runtime", feature = "tooling"))]

use registry_breg::compiler::{
    compile_project, compile_project_with_assets, module_digest, CompileProfile,
};
use registry_breg::contract::{parse_module_yaml, parse_project_json, parse_project_yaml};
use registry_breg::fixtures::{validate_fixture_journeys, FixtureError, StepRefusal};
use serde_json::{json, Value};

const PROJECT_TEMPLATE: &[u8] = include_bytes!("fixtures/fixture-tooling/project.yaml");
const MODULE_SOURCE: &[u8] = include_bytes!("fixtures/fixture-tooling/module.yaml");
const JOURNEY_SOURCE: &[u8] = include_bytes!("fixtures/fixture-tooling/journeys.yaml");

const SPATIAL_JOURNEY_SOURCE: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: spatial-query
    steps:
      - id: declared-bbox
        recordType: site
        accessProfile: map-reader
        claims: {principal: synthetic-reader, scopes: [sites.read]}
        request:
          type: query
          bbox: {west: "100.0", south: "13.0", east: "100.1", north: "13.1"}
          select: [code, location]
        expect: {outcome: success, status: 200, count: 0}
      - id: undeclared-bbox-runtime-refusal
        recordType: site
        accessProfile: directory-reader
        claims: {principal: synthetic-reader, scopes: [sites.read]}
        request:
          type: query
          bbox: {west: "100.0", south: "13.0", east: "100.1", north: "13.1"}
          select: [code]
        expect: {outcome: refusal, status: 400, problemCode: request.invalid}
"#;

const ACTION_JOURNEY_SOURCE: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: immediate-action-flow
    steps:
      - id: create-household
        recordType: household
        accessProfile: household-seed
        claims:
          principal: fixture-seed
          scopes: [household:write]
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request:
          type: create
          data: {jurisdiction: zone-a, household-code: HH-001}
        expect:
          outcome: success
          status: 201
          fields: {jurisdiction: zone-a, household-code: HH-001}
        capture: household-before-action
      - id: read-action-condition
        action: register-household-contact
        accessProfile: contact-registrar
        claims:
          principal: fixture-registrar
          scopes: [registry:contact:register]
          purpose: contact-registration
          directClaims: {jurisdiction: zone-a}
        request:
          type: target-conditions
          input:
            householdId: {recordCapture: household-before-action}
        expect: {outcome: success, status: 200}
        capture: household-action-condition
      - id: invoke-contact-action
        action: register-household-contact
        accessProfile: contact-registrar
        claims:
          principal: fixture-registrar
          scopes: [registry:contact:register]
          purpose: contact-registration
          directClaims: {jurisdiction: zone-a}
        request:
          type: invoke
          idempotencyKey: register-contact
          input:
            householdId: {recordCapture: household-before-action}
            jurisdiction: zone-a
            personCode: P-001
            legalName: Alex Example
          preconditions:
            householdId: {conditionCapture: household-action-condition}
        expect: {outcome: success, status: 200}
        capture: contact-application
        captureResults:
          person: contact-person
          household: contact-household
      - id: replay-contact-action
        action: register-household-contact
        accessProfile: contact-registrar
        claims:
          principal: fixture-registrar
          scopes: [registry:contact:register]
          purpose: contact-registration
          directClaims: {jurisdiction: zone-a}
        request:
          type: invoke
          idempotencyKey: register-contact
          input:
            householdId: {recordCapture: household-before-action}
            jurisdiction: zone-a
            personCode: P-001
            legalName: Alex Example
          preconditions:
            householdId: {conditionCapture: household-action-condition}
        expect: {outcome: success, status: 200}
      - id: get-created-person
        recordType: person
        accessProfile: person-reader
        claims:
          principal: fixture-reader
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request: {type: get, recordCapture: contact-person}
        expect: {outcome: success, status: 200}
"#;

#[test]
fn fixture_tooling_strict_parser_refuses_unclosed_authority_and_source_shapes() {
    let registry = compiled_fixture();
    let suite = validate_fixture_journeys(JOURNEY_SOURCE, &registry).expect("strict suite");
    assert_eq!(suite.journey_ids(), ["widget-lifecycle"]);

    let unknown_key = String::from_utf8(JOURNEY_SOURCE.to_vec())
        .expect("fixture is UTF-8")
        .replacen("journeys:", "unknownFixtureKey: refused\njourneys:", 1);
    let error = validate_fixture_journeys(unknown_key.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [("config.unknown-key", "/unknownFixtureKey")]
    );

    let duplicate = String::from_utf8(JOURNEY_SOURCE.to_vec())
        .expect("fixture is UTF-8")
        .replacen("id: get-widget", "id: create-widget", 1);
    let error = validate_fixture_journeys(duplicate.as_bytes(), &registry).unwrap_err();
    assert_eq!(step_refusal(&error).code, "breg.journeys.step-id-duplicate");

    let source = String::from_utf8(JOURNEY_SOURCE.to_vec()).expect("fixture is UTF-8");
    let (_, first_journey) = source
        .split_once("  - id: widget-lifecycle")
        .expect("fixture contains a journey");
    let duplicated_step_ids_in_another_journey =
        format!("{source}  - id: widget-lifecycle-copy{}", first_journey);
    assert_eq!(
        validate_fixture_journeys(duplicated_step_ids_in_another_journey.as_bytes(), &registry)
            .expect("step identifiers are scoped to one journey")
            .journey_ids(),
        ["widget-lifecycle", "widget-lifecycle-copy"]
    );

    for (from, to) in [
        ("accessProfile: operator", "accessProfile: administrator"),
        ("type: create", "type: tombstone"),
        ("label: first", "record_id: first"),
        ("recordType: widget", "recordType: registry_data"),
    ] {
        let changed = String::from_utf8(JOURNEY_SOURCE.to_vec())
            .expect("fixture is UTF-8")
            .replacen(from, to, 1);
        let error = validate_fixture_journeys(changed.as_bytes(), &registry)
            .expect_err("undeclared logical or physical reference is refused");
        assert!(matches!(
            underlying_fixture_error(&error),
            FixtureError::JourneyDocument(_) | FixtureError::StepRefused(_)
        ));
        assert!(!format!("{error:?}").contains(to));
    }

    let oversized = vec![b'x'; 1024 * 1024 + 1];
    assert_eq!(
        validate_fixture_journeys(&oversized, &registry).unwrap_err(),
        FixtureError::JourneyTooLarge
    );
}

#[test]
fn fixture_tooling_refused_logical_references_name_their_cause() {
    let registry = compiled_fixture();
    let source = String::from_utf8(JOURNEY_SOURCE.to_vec()).expect("fixture is UTF-8");

    for (label, from, to, code) in [
        (
            "field the entity does not declare",
            "data: {jurisdiction: zone-a, label: first, note: initial, quantity: 1}",
            "data: {jurisdiction: zone-a, label: first, canary-field: initial, quantity: 1}",
            "breg.journeys.field-unknown",
        ),
        (
            "request body without a field",
            "data: {jurisdiction: zone-a, label: first, note: initial, quantity: 1}",
            "data: {}",
            "breg.journeys.request-empty",
        ),
        (
            "step identifier outside the stable subset",
            "- id: create-widget",
            "- id: create_widget_canary",
            "breg.journeys.step-id-invalid",
        ),
        (
            "step naming an entity and an action",
            "recordType: widget\n        accessProfile: operator",
            "recordType: widget\n        action: canary-action\n        accessProfile: operator",
            "breg.journeys.step-target",
        ),
        (
            "capture no earlier step declares",
            "recordCapture: first-widget}",
            "recordCapture: canary-widget}",
            "breg.journeys.capture-unknown",
        ),
    ] {
        let changed = source.replacen(from, to, 1);
        assert_ne!(changed, source, "{label} mutation did not apply");
        let error = validate_fixture_journeys(changed.as_bytes(), &registry)
            .expect_err("a refused logical reference is reported");
        assert_eq!(
            step_refusal(&error).code,
            code,
            "{label} returned {error:?}"
        );
        // The pointer names the member to edit; no sentence repeats it.
        let refusal = step_refusal(&error);
        assert!(
            !format!("{} {}", refusal.message, refusal.suggested_action).contains("canary"),
            "{label} echoed an authored value: {error:?}"
        );
    }

    let concealed = compiled_fixture_without_writable_note();
    let error = validate_fixture_journeys(JOURNEY_SOURCE, &concealed)
        .expect_err("a field the grant cannot write is refused");
    let refusal = step_refusal(&error);
    assert_eq!(
        refusal.code, "breg.journeys.field-not-writable",
        "{error:?}"
    );
    assert!(
        refusal.suggested_action.contains(
            "If the step only shows that this write is refused, remove the step: this check already shows it."
        ),
        "{}",
        refusal.suggested_action
    );
}

#[test]
fn fixture_tooling_direct_claims_accept_bounded_strings_and_sets_without_widening() {
    let registry = compiled_crud_alias_fixture();
    let journey = |value: &str| {
        format!(
            r#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: claim-set-query
    steps:
      - id: query-people
        recordType: person
        accessProfile: registrar
        claims:
          principal: fixture-registrar
          scopes: [person:write]
          purpose: case-management
          directClaims: {{jurisdiction: {value}}}
        request: {{type: query, select: [personCode]}}
        expect: {{outcome: success, status: 200, count: 0}}
"#
        )
    };
    let maximum_set = serde_json::to_string(
        &(0..64)
            .map(|index| format!("zone-{index}"))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let maximum_value = format!(r#"["{}"]"#, "a".repeat(256));
    for value in [
        "zone-a",
        "[zone-a]",
        "[zone-b, zone-a]",
        &maximum_set,
        &maximum_value,
    ] {
        validate_fixture_journeys(journey(value).as_bytes(), &registry)
            .expect("existing scalar and bounded string-set claims validate");
    }
    let oversized_set = serde_json::to_string(
        &(0..65)
            .map(|index| format!("zone-{index}"))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    for value in [
        "[]".to_owned(),
        "[zone-a, zone-a]".to_owned(),
        r#"[""]"#.to_owned(),
        r#"["zone\na"]"#.to_owned(),
        format!(r#"["{}"]"#, "a".repeat(257)),
        format!(r#"["{}"]"#, "é".repeat(129)),
        "a".repeat(257),
        oversized_set,
    ] {
        let error = validate_fixture_journeys(journey(&value).as_bytes(), &registry)
            .expect_err("invalid or oversized claim values fail before execution");
        assert_eq!(
            step_refusal(&error).code,
            "breg.journeys.claims-direct-value"
        );
    }
    for value in ["[zone-a, 7]", "[true]", "[{}]", "null", "7"] {
        assert!(matches!(
            validate_fixture_journeys(journey(value).as_bytes(), &registry).unwrap_err(),
            FixtureError::JourneyDocument(_)
        ));
    }
    let unknown_claim = journey("[zone-a, zone-b]").replace(
        "directClaims: {jurisdiction:",
        "directClaims: {unknown_claim:",
    );
    let error = validate_fixture_journeys(unknown_claim.as_bytes(), &registry)
        .expect_err("sets do not permit undeclared claim names");
    assert_eq!(
        step_refusal(&error).code,
        "breg.journeys.claims-direct-unexpected"
    );

    let unknown_scope = journey("[zone-a, zone-b]").replace(
        "scopes: [person:write]",
        "scopes: [person:write, registry:extra]",
    );
    let error = validate_fixture_journeys(unknown_scope.as_bytes(), &registry)
        .expect_err("sets do not permit undeclared scopes");
    assert_eq!(
        step_refusal(&error).code,
        "breg.journeys.claims-scope-unexpected"
    );
}

#[test]
fn fixture_tooling_crud_fields_accept_public_names_without_alias_overwrite() {
    let registry = compiled_crud_alias_fixture();
    let valid = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: public-field-crud-flow
    steps:
      - id: create-person
        recordType: person
        accessProfile: registrar
        claims:
          principal: fixture-registrar
          scopes: [person:write]
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request:
          type: create
          data: {jurisdiction: zone-a, personCode: P-001, legalName: Alex Example}
        expect:
          outcome: success
          status: 201
          fields: {jurisdiction: zone-a, personCode: P-001, legalName: Alex Example}
        capture: person
      - id: query-person
        recordType: person
        accessProfile: registrar
        claims:
          principal: fixture-registrar
          scopes: [person:write]
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request: {type: query, select: [personCode, legalName], count: true}
        expect: {outcome: success, status: 200, count: 1}
      - id: patch-person
        recordType: person
        accessProfile: registrar
        claims:
          principal: fixture-registrar
          scopes: [person:write]
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request:
          type: patch
          recordCapture: person
          etagCapture: person
          changes:
            - {field: legalName, value: Alicia Example}
        expect:
          outcome: success
          status: 200
          fields: {jurisdiction: zone-a, personCode: P-001, legalName: Alicia Example}
"#;
    validate_fixture_journeys(valid, &registry)
        .expect("CRUD fixture accepts public API field names");

    for (label, from, to) in [
        (
            "create data duplicate alias",
            "personCode: P-001, legalName",
            "person-code: P-001, personCode: P-001, legalName",
        ),
        (
            "expectation duplicate alias",
            "fields: {jurisdiction: zone-a, personCode: P-001, legalName: Alex Example}",
            "fields: {jurisdiction: zone-a, person-code: P-001, personCode: P-001, legalName: Alex Example}",
        ),
        (
            "query duplicate alias",
            "select: [personCode, legalName]",
            "select: [person-code, personCode]",
        ),
        (
            "patch duplicate alias",
            "- {field: legalName, value: Alicia Example}",
            "- {field: legal-name, value: Alicia Example}\n            - {field: legalName, value: Alicia Example}",
        ),
        (
            "unknown public field",
            "legalName: Alex Example",
            "displayName: Alex Example",
        ),
    ] {
        let changed = String::from_utf8(valid.to_vec())
            .expect("fixture is UTF-8")
            .replacen(from, to, 1);
        let error = match validate_fixture_journeys(changed.as_bytes(), &registry) {
            Ok(_) => panic!("{label} fixture unexpectedly validated"),
            Err(error) => error,
        };
        assert!(
            matches!(
                step_refusal(&error).code,
                "breg.journeys.field-duplicate" | "breg.journeys.field-unknown"
            ),
            "{label} returned {error:?}"
        );
        assert!(!format!("{error:?}").contains(to));
    }
}

#[test]
fn fixture_tooling_immediate_actions_use_action_routes_and_public_input_names() {
    let registry = compiled_action_fixture();
    let valid = ACTION_JOURNEY_SOURCE;
    validate_fixture_journeys(valid, &registry)
        .expect("immediate action fixture validates through compiled action routes");

    let retired_marker = String::from_utf8(valid.to_vec())
        .expect("fixture is UTF-8")
        .replacen(
            "householdId: {recordCapture: household-before-action}",
            "householdId: {recordRef: household-before-action}",
            1,
        );
    let error = validate_fixture_journeys(retired_marker.as_bytes(), &registry)
        .expect_err("the retired record marker is refused");
    assert_eq!(
        step_refusal(&error).code,
        "breg.journeys.record-ref-retired"
    );
    assert!(
        error.to_string().contains("{recordCapture: <capture>}"),
        "the refusal names the replacement marker: {error}"
    );

    for (label, from, to) in [
        (
            "fake entity selector",
            "action: register-household-contact",
            "recordType: register-household-contact",
        ),
        (
            "unknown action selector",
            "action: register-household-contact",
            "action: missing-action",
        ),
        (
            "logical input in condition read",
            "householdId: {recordCapture: household-before-action}",
            "household: {recordCapture: household-before-action}",
        ),
        (
            "logical precondition role",
            "householdId: {conditionCapture: household-action-condition}",
            "household: {conditionCapture: household-action-condition}",
        ),
        (
            "missing boundary claim",
            "directClaims: {jurisdiction: zone-a}",
            "directClaims: {}",
        ),
        (
            "ungranted result capture",
            "person: contact-person",
            "membership: contact-person",
        ),
    ] {
        let changed = String::from_utf8(valid.to_vec())
            .expect("fixture is UTF-8")
            .replacen(from, to, 1);
        let error = match validate_fixture_journeys(changed.as_bytes(), &registry) {
            Ok(_) => panic!("{label} fixture unexpectedly validated"),
            Err(error) => error,
        };
        assert!(
            matches!(
                underlying_fixture_error(&error),
                FixtureError::JourneyDocument(_) | FixtureError::StepRefused(_)
            ),
            "{label} returned {error:?}"
        );
        assert!(!format!("{error:?}").contains(to));
    }
}

#[test]
fn postgres_fixture_runner_has_no_caller_supplied_response_path() {
    let implementation = include_str!("../src/fixtures.rs");
    let runner = implementation
        .split_once("impl PostgresFixtureTestRunner {")
        .and_then(|(_, tail)| tail.split_once("/// Completed result"))
        .map(|(runner, _)| runner)
        .expect("fixture runner implementation remains structurally visible");
    for forbidden in [
        "pub fn next_request",
        "pub async fn accept_response",
        "pub async fn accept_current_response",
        "pub async fn finish",
    ] {
        assert!(
            !runner.contains(forbidden),
            "fixture execution exposed a caller-controlled completion seam"
        );
    }
    let public_methods = runner
        .match_indices("pub async fn ")
        .map(|(offset, _)| {
            runner[offset + "pub async fn ".len()..]
                .split_once('(')
                .map(|(name, _)| name)
                .expect("public async method has an argument list")
        })
        .collect::<Vec<_>>();
    assert_eq!(public_methods, ["prepare", "run_all"]);
    assert!(!runner.contains("pub fn "));
    assert!(runner.contains("prepared: &PreparedServer"));
    let prepare_signature = runner
        .split_once("pub async fn prepare(")
        .and_then(|(_, tail)| tail.split_once(") -> Result<Self, FixtureError>"))
        .map(|(signature, _)| signature)
        .expect("fixture prepare signature remains structurally visible");
    assert!(!prepare_signature.contains("pool: RuntimePool"));
    assert!(!prepare_signature.contains("Router"));
    assert!(!prepare_signature.contains("Response"));
    assert!(runner.contains(".fixture_runtime()"));
    assert!(runner.contains(".call(request)"));
}

#[test]
fn production_schema_test_executor_has_no_raw_server_source_or_receipt_seams() {
    let implementation = include_str!("../src/fixtures.rs");
    let executor = implementation
        .split_once("pub async fn execute_schema_test(")
        .and_then(|(_, tail)| tail.split_once("#[cfg(feature = \"postgres-test\")]"))
        .map(|(executor, _)| executor)
        .expect("production executor implementation remains structurally visible");
    let signature = executor
        .split_once(") -> Result<SchemaTestReceipt, FixtureError>")
        .map(|(signature, _)| signature)
        .expect("production executor signature remains structurally visible");
    for forbidden in [
        "PreparedServer",
        "Router",
        "RuntimePool",
        "Response",
        "SchemaTestSources",
    ] {
        assert!(
            !signature.contains(forbidden),
            "production executor exposed a raw fixture authority seam"
        );
    }
    assert!(signature.contains("database: PreparedSchemaTestDatabase"));
    assert!(signature.contains("package: &PreparedPackage"));
    assert!(signature.contains("credentials: SchemaTestCredentialBindings"));
    let internal_executor = implementation
        .split_once("async fn execute_schema_test_with_issuers(")
        .and_then(|(_, tail)| tail.split_once("struct SchemaTestRuntime"))
        .map(|(executor, _)| executor)
        .expect("private executor implementation remains structurally visible");
    assert!(
        internal_executor
            .find("let credential_map = credentials.into_map(suite)")
            .expect("credentials are closed")
            < internal_executor
                .find("let pool = database.pool()")
                .expect("database is first accessed"),
        "credential shape and mode must fail before database I/O"
    );
    assert!(internal_executor.contains("let final_facts = database_execution_facts(&runtime.pool)"));
    assert!(internal_executor.contains("final_facts != runtime.initial_facts"));
    assert!(internal_executor.contains("!runtime.readiness.is_ready().await"));
    assert!(!implementation.contains("pub fn build_schema_test_receipt"));
    assert!(!implementation.contains("pub struct SuccessfulFixtureJourneys"));
    assert!(implementation.contains("pub fn validate_schema_test_receipt_for_package("));
}

#[test]
fn fixture_query_builder_encodes_closed_options_without_raw_query_escape() {
    let implementation = include_str!("../src/fixtures.rs");
    let request_builder = implementation
        .split_once("fn fixture_request(")
        .and_then(|(_, tail)| tail.split_once("fn fixture_query_options("))
        .map(|(builder, _)| builder)
        .expect("fixture request builder remains structurally visible");
    assert!(request_builder.contains("percent_encode_query_value(&step.access_profile"));
    assert!(request_builder.contains("percent_encode_query_value(&value"));
    assert!(!request_builder.contains("path.push_str(&value);"));
    assert!(!request_builder.contains("path.push_str(&step.access_profile);"));

    let query_builder = implementation
        .split_once("fn fixture_query_options(")
        .and_then(|(_, tail)| tail.split_once("fn json_body("))
        .map(|(builder, _)| builder)
        .expect("fixture query option builder remains structurally visible");
    assert!(query_builder.contains("parse_fixture_bbox(bbox)?.canonical_bbox_value()"));
    assert!(!query_builder.contains("bbox.query_value()"));
}

#[test]
fn fixture_query_dsl_accepts_only_compiled_bounded_bbox_authority() {
    let registry = compiled_spatial_fixture();
    let valid = SPATIAL_JOURNEY_SOURCE;
    validate_fixture_journeys(valid, &registry).expect("declared bbox and refusal preflight");

    let undeclared_success = String::from_utf8(valid.to_vec())
        .expect("fixture is UTF-8")
        .replace(
            "expect: {outcome: refusal, status: 400, problemCode: request.invalid}",
            "expect: {outcome: success, status: 200, count: 0}",
        );
    let error = validate_fixture_journeys(undeclared_success.as_bytes(), &registry).unwrap_err();
    assert_eq!(step_refusal(&error).code, "breg.journeys.bbox-not-granted");

    let malformed = String::from_utf8(valid.to_vec())
        .expect("fixture is UTF-8")
        .replace(r#"east: "100.1""#, r#"east: "bbox-sensitive-canary""#);
    let error = validate_fixture_journeys(malformed.as_bytes(), &registry).unwrap_err();
    assert_eq!(step_refusal(&error).code, "breg.journeys.bbox-invalid");
    assert!(!format!("{error:?}").contains("bbox-sensitive-canary"));
}

#[test]
fn fixture_bbox_does_not_extend_list_or_read_path_shapes() {
    let registry = compiled_spatial_fixture();
    let list_with_bbox = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: list-shape
    steps:
      - id: list-bbox
        recordType: site
        accessProfile: map-reader
        claims: {principal: synthetic-reader, scopes: [sites.read]}
        request:
          type: list
          bbox: {west: "100.0", south: "13.0", east: "100.1", north: "13.1"}
        expect: {outcome: success, status: 200, count: 0}
"#;
    let error = validate_fixture_journeys(list_with_bbox, &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [("config.unknown-key", "/journeys/0/steps/0/request/bbox")],
        "the refusal names the member the list shape does not accept: {error}"
    );
    assert_eq!(document_position(&error), (12, 11));

    let read_path_with_bbox = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: path-shape
    steps:
      - id: path-bbox
        recordType: site
        accessProfile: map-reader
        claims: {principal: synthetic-reader, scopes: [sites.read]}
        request:
          type: read-path
          path: children
          recordCapture: created-site
          bbox: {west: "100.0", south: "13.0", east: "100.1", north: "13.1"}
        expect: {outcome: success, status: 200, count: 0}
"#;
    let error = validate_fixture_journeys(read_path_with_bbox, &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [("config.unknown-key", "/journeys/0/steps/0/request/bbox")],
        "the refusal names the member the read-path shape does not accept: {error}"
    );
    assert_eq!(document_position(&error), (14, 11));
}

/// Dropping the row boundary field from `writableFields` leaves every create
/// unable to name the column the INSERT policy pins to the caller's claim, so
/// the refusal has to say that rather than report an anonymous reference.
#[test]
fn fixture_tooling_names_the_row_boundary_when_a_create_cannot_write_its_field() {
    let registry = compiled_fixture_with_project(|source| {
        source.replace(
            "writableFields: [jurisdiction, label, note, quantity]",
            "writableFields: [label, note, quantity]",
        )
    });
    let error = validate_fixture_journeys(JOURNEY_SOURCE, &registry)
        .expect_err("a create naming an unwritable row boundary field is refused");
    assert_eq!(
        step_refusal(&error).code,
        "breg.journeys.boundary-field-not-writable"
    );
    let message = error.to_string();
    assert!(
        message.contains("row boundary") && message.contains("writableFields"),
        "the refusal names the cause and the fix: {message}"
    );
    assert!(
        message.starts_with("journeys[0].steps[0]:"),
        "the refusal keeps its step location: {message}"
    );
}

fn compiled_fixture() -> registry_breg::CompiledRegistry {
    compiled_fixture_with_project(|source| source)
}

fn compiled_fixture_with_project(
    edit: impl FnOnce(String) -> String,
) -> registry_breg::CompiledRegistry {
    let module = parse_module_yaml(MODULE_SOURCE).expect("module fixture parses");
    let project_source = edit(
        String::from_utf8(PROJECT_TEMPLATE.to_vec())
            .expect("project fixture is UTF-8")
            .replace("MODULE_DIGEST", &module_digest(&module))
            .replace(
                "canonicalBaseIri: https://fixture.invalid",
                "canonicalBaseIri: https://fixture.example.test",
            ),
    )
    .into_bytes();
    let project = parse_project_yaml(&project_source).expect("project fixture parses");
    compile_project(&project, &[module], CompileProfile::Production)
        .expect("fixture project compiles in Production")
}

fn compiled_fixture_without_writable_note() -> registry_breg::CompiledRegistry {
    let module = parse_module_yaml(MODULE_SOURCE).expect("module fixture parses");
    let project_source = String::from_utf8(PROJECT_TEMPLATE.to_vec())
        .expect("project fixture is UTF-8")
        .replace("MODULE_DIGEST", &module_digest(&module))
        .replace(
            "canonicalBaseIri: https://fixture.invalid",
            "canonicalBaseIri: https://fixture.example.test",
        )
        .replace(
            "writableFields: [jurisdiction, label, note, quantity]",
            "writableFields: [jurisdiction, label, quantity]",
        )
        .into_bytes();
    let project = parse_project_yaml(&project_source).expect("project fixture parses");
    compile_project(&project, &[module], CompileProfile::Production)
        .expect("fixture project without a writable note compiles in Production")
}

fn compiled_crud_alias_fixture() -> registry_breg::CompiledRegistry {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"fixture-crud-aliases","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"person": {"primaryDataset":"test-dataset","route":"people","mutationMode":"mutable","classification":"restricted",
            "fields":[
              {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"restricted"},
              {"id":"person-code","apiName":"personCode","type":"string","maximumLength":64,"required":true,"classification":"restricted"},
              {"id":"legal-name","apiName":"legalName","type":"string","maximumLength":160,"required":true,"classification":"restricted"}
            ],
            "constraints":[{"type":"unique","fields":["person-code"]}]
          }},
          "accessProfiles":{"registrar": {"default":true,"principalClaim":"registry_principal","requiredScopes":["person:write"],"requiredPurposes":["case-management"],
            "permissions":{"records":[{
              "recordType":"person","operations":["create","get","list","patch"],
              "readableFields":["jurisdiction","person-code","legal-name"],
              "writableFields":["jurisdiction","person-code","legal-name"],
              "filterableFields":["jurisdiction","person-code"],
              "sortableFields":["person-code"],
              "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}],
              "allowCount":true
            }]}
          }}
        }"#,
    )
    .expect("CRUD alias fixture source parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("CRUD alias fixture compiles")
}

fn compiled_action_fixture() -> registry_breg::CompiledRegistry {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"fixture-immediate-actions","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"person": {"primaryDataset":"test-dataset","route":"people","mutationMode":"mutable","classification":"restricted",
            "fields":[
              {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"restricted"},
              {"id":"person-code","apiName":"personCode","type":"string","maximumLength":64,"required":true,"classification":"restricted"},
              {"id":"legal-name","apiName":"legalName","type":"string","maximumLength":160,"required":true,"classification":"restricted"}
            ],
            "constraints":[{"type":"unique","fields":["person-code"]}]
          },"household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable","classification":"restricted",
            "fields":[
              {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"restricted"},
              {"id":"household-code","type":"string","maximumLength":64,"required":true,"classification":"restricted"},
              {"id":"contact-person","apiName":"contactPerson","type":"reference","target":"person","classification":"restricted"}
            ]
          },"group-membership": {"primaryDataset":"test-dataset","route":"group-memberships","mutationMode":"mutable","classification":"restricted",
            "fields":[
              {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"restricted"},
              {"id":"person","type":"reference","target":"person","required":true,"classification":"restricted"},
              {"id":"household","type":"reference","target":"household","required":true,"classification":"restricted"}
            ]
          }},
          "actions":{"register-household-contact": {"execution":{"mode":"immediate"},
            "inputs":[
              {"id":"household","apiName":"householdId","type":"reference","target":"household","required":true,"classification":"restricted"},
              {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"restricted"},
              {"id":"person-code","apiName":"personCode","type":"string","maximumLength":64,"required":true,"classification":"restricted"},
              {"id":"legal-name","apiName":"legalName","type":"string","maximumLength":160,"required":true,"classification":"restricted"}
            ],
            "plan":{"type":"fixed","effects":[
              {"id":"person","target":{"recordType":"person"},"operation":"create",
                "set":{"jurisdiction":{"fromInput":"jurisdiction"},"person-code":{"fromInput":"person-code"},"legal-name":{"fromInput":"legal-name"}}},
              {"id":"membership","target":{"recordType":"group-membership"},"operation":"create",
                "set":{"jurisdiction":{"fromInput":"jurisdiction"},"person":{"fromEffect":"person"},"household":{"fromInput":"household"}}},
              {"id":"household","target":{"fromInput":"household"},"operation":"patch",
                "set":{"contact-person":{"fromEffect":"person"}}}
            ]}
          }},
          "accessProfiles":{"household-seed": {"default":true,"principalClaim":"registry_principal","requiredScopes":["household:write"],"requiredPurposes":["case-management"],
            "permissions":{"records":[{
              "recordType":"household","operations":["create","get"],"readableFields":["jurisdiction","household-code","contact-person"],
              "writableFields":["jurisdiction","household-code"],"rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
            }]}
          },"contact-registrar": {"default":true,"principalClaim":"registry_principal",
            "requiredScopes":["registry:contact:register"],"requiredPurposes":["contact-registration"],
            "permissions":{"actions":[{
              "action":"register-household-contact","operations":["invoke"],
              "targets":[
                {"recordType":"household","rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]},
                {"recordType":"person","rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]},
                {"recordType":"group-membership","rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}
              ],
              "results":["person","household"]
            }]}
          },"person-reader": {"default":true,"principalClaim":"registry_principal","requiredScopes":"unrestricted","requiredPurposes":["case-management"],
            "permissions":{"records":[{
              "recordType":"person","operations":["get"],"readableFields":["jurisdiction","person-code","legal-name"],
              "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
            }]}
          }}
        }"#,
    )
    .expect("action fixture source parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("action fixture compiles")
}

fn compiled_proposal_fixture() -> registry_breg::CompiledRegistry {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/examples/facility");
    let project = parse_project_yaml(&std::fs::read(root.join("registry.yaml")).unwrap()).unwrap();
    let assets = project
        .functions
        .iter()
        .map(|function| registry_breg::contract::ModuleAssetSource {
            module: None,
            path: function.source.clone(),
            bytes: std::fs::read(root.join(&function.source)).unwrap(),
        })
        .collect::<Vec<_>>();
    compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring)
        .expect("facility Proposal fixture compiles")
}

fn proposal_journey_source() -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/examples/facility");
    std::fs::read_to_string(root.join("tests/journeys.yaml")).unwrap()
}

fn proposal_journey_document() -> Value {
    registry_platform_yaml::Reader::new("journeys.yaml")
        .scan(proposal_journey_source().as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn proposal_journey_steps(journey: &mut Value) -> &mut Vec<Value> {
    journey["journeys"][0]["steps"].as_array_mut().unwrap()
}

/// The shared reader's `(code, path)` pairs for a refused journeys document.
fn document_diagnostics(error: &FixtureError) -> Vec<(&str, &str)> {
    let FixtureError::JourneyDocument(report) = error else {
        panic!("the shared reader refuses the journeys document: {error}");
    };
    report
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect()
}

/// The `(line, column)` the shared reader reports for its only diagnostic.
fn document_position(error: &FixtureError) -> (usize, usize) {
    let FixtureError::JourneyDocument(report) = error else {
        panic!("the shared reader refuses the journeys document: {error}");
    };
    let [diagnostic] = report.diagnostics() else {
        panic!("one diagnostic: {error}");
    };
    let source = diagnostic
        .source
        .as_ref()
        .expect("the diagnostic has a position");
    (
        source.line.expect("the diagnostic has a line"),
        source.column.expect("the diagnostic has a column"),
    )
}

/// The cause of a refused step.
fn step_refusal(error: &FixtureError) -> &StepRefusal {
    let FixtureError::StepRefused(refusal) = underlying_fixture_error(error) else {
        panic!("the refusal names its cause: {error:?}");
    };
    refusal
}

fn underlying_fixture_error(error: &FixtureError) -> &FixtureError {
    match error {
        FixtureError::StepFailed { error, .. } => error,
        other => other,
    }
}

fn compiled_spatial_fixture() -> registry_breg::CompiledRegistry {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"spatial-fixture","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "package":{"sourceRevision":"spatial-fixture-source"},
          "recordTypes":{"site": {"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable","classification":"public",
            "fields":[
              {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"public"},
              {"id":"location","type":"crs84-point","precision":9,"required":false,"classification":"public"}
            ],
            "geojson":{"geometryField":"location"}
          }},
          "accessProfiles":{
            "map-reader": {"default":true,"principalClaim":"sub","requiredScopes":["sites.read"],"permissions":{"records":[{
              "recordType":"site","operations":["get","list"],"readableFields":["code","location"],
              "spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":1,"maximumLatitudeSpanDegrees":1}},
              "rowBoundaries": "unrestricted"
            }]}},
            "directory-reader": {"principalClaim":"sub","requiredScopes":["sites.read"],"permissions":{"records":[{
              "recordType":"site","operations":["list"],"readableFields":["code"],
              "rowBoundaries": "unrestricted"
            }]}}
          }
        }"#,
    )
    .expect("spatial project parses");
    compile_project(&project, &[], CompileProfile::Production).expect("spatial fixture compiles")
}

#[test]
fn fixture_journey_reader_reports_every_unknown_removed_and_anchored_key_with_its_position() {
    let registry = compiled_fixture();
    let source = String::from_utf8(JOURNEY_SOURCE.to_vec()).expect("fixture is UTF-8");

    let two_unknown = source
        .replacen(
            "        recordType: widget\n",
            "        recordType: widget\n        entityName: canary-one\n",
            1,
        )
        .replacen(
            "          type: create\n",
            "          type: create\n          payload: canary-two\n",
            1,
        );
    let error = validate_fixture_journeys(two_unknown.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [
            ("config.unknown-key", "/journeys/0/steps/0/entityName"),
            ("config.unknown-key", "/journeys/0/steps/0/request/payload"),
        ]
    );
    let FixtureError::JourneyDocument(report) = &error else {
        unreachable!();
    };
    let positions = report
        .diagnostics()
        .iter()
        .map(|diagnostic| {
            let source = diagnostic.source.as_ref().expect("a position");
            (source.line, source.column)
        })
        .collect::<Vec<_>>();
    assert_eq!(positions, [(Some(8), Some(9)), (Some(17), Some(11))]);
    assert!(
        !format!("{error:?}").contains("canary"),
        "the refusal carries no authored value: {error:?}"
    );

    let removed = source.replacen(
        "request: {type: get, recordCapture: first-widget}",
        "request: {type: get, recordRef: first-widget}",
        1,
    );
    let error = validate_fixture_journeys(removed.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [(
            "config.removed-key",
            "/journeys/0/steps/1/request/recordRef"
        )]
    );
    assert!(
        error
            .to_string()
            .contains("Rename `recordRef` to `recordCapture`."),
        "the removed key names its replacement: {error}"
    );

    let operation = source.replacen(
        "          type: create\n",
        "          operation: create\n",
        1,
    );
    let error = validate_fixture_journeys(operation.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [(
            "config.removed-key",
            "/journeys/0/steps/0/request/operation"
        )]
    );
    for replacement in [
        "`type: proposal`",
        "`transition: submit`",
        "`proposalCapture`",
    ] {
        assert!(
            error.to_string().contains(replacement),
            "the removed key names its native Proposal replacement {replacement}: {error}"
        );
    }

    let anchored = source.replacen("        claims:\n", "        claims: &operator\n", 1);
    let error = validate_fixture_journeys(anchored.as_bytes(), &registry).unwrap_err();
    assert_eq!(document_diagnostics(&error)[0].0, "yaml.anchor");
}

#[test]
fn fixture_journey_refusals_name_the_document_path_the_journey_and_the_bound() {
    let registry = compiled_fixture();
    let source = String::from_utf8(JOURNEY_SOURCE.to_vec()).expect("fixture is UTF-8");

    let unknown_key = source.replacen("journeys:", "unknownFixtureKey: refused\njourneys:", 1);
    let error = validate_fixture_journeys(unknown_key.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [("config.unknown-key", "/unknownFixtureKey")]
    );
    assert_eq!(document_position(&error), (3, 1));
    let human = error.to_string();
    assert!(
        human.contains("unknownFixtureKey") && human.contains("journeys"),
        "the refusal names the member and the members the grammar accepts: {human}"
    );

    let wrong_type = source.replacen("recordType: widget", "recordType: [widget]", 1);
    let error = validate_fixture_journeys(wrong_type.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [("config.expected-string", "/journeys/0/steps/0/recordType")]
    );
    assert!(
        !format!("{error:?}").contains("widget"),
        "the refusal carries no authored value: {error:?}"
    );

    let wrong_version = source.replacen(
        "id.registrystack.org/formats/breg/journeys/v1",
        "id.registrystack.org/formats/breg/journeys/v2",
        1,
    );
    let error = validate_fixture_journeys(wrong_version.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [("config.unsupported-api-version", "/apiVersion")]
    );
    assert!(
        error
            .to_string()
            .contains("id.registrystack.org/formats/breg/journeys/v1"),
        "the version refusal names the one version it accepts: {error}"
    );

    // A file written for the retired header has no `kind`: the reader names
    // the current header first, then the retired version names every rename.
    let retired_header = source.replacen(
        "apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys",
        "apiVersion: registry.registrystack.org/breg-journeys/v1",
        1,
    );
    assert_ne!(
        retired_header, source,
        "the retired header mutation applies"
    );
    let error = validate_fixture_journeys(retired_header.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [("config.missing-envelope", "")]
    );
    assert!(
        error.to_string().contains("kind: BRegJourneys"),
        "the missing envelope names the current header: {error}"
    );
    let retired_version = source.replacen(
        "apiVersion: id.registrystack.org/formats/breg/journeys/v1",
        "apiVersion: registry.registrystack.org/breg-journeys/v1",
        1,
    );
    let error = validate_fixture_journeys(retired_version.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [("config.retired-api-version", "/apiVersion")]
    );
    let human = error.to_string();
    assert!(
        human.contains("id.registrystack.org/formats/breg/journeys/v1")
            && human.contains("kind: BRegJourneys"),
        "the retired header names its replacement: {human}"
    );

    let not_local = source.replacen("- id: widget-lifecycle", "- id: Widget-Lifecycle", 1);
    let error = validate_fixture_journeys(not_local.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&error),
        [("config.invalid-value", "/journeys/0/id")]
    );
    assert!(
        !format!("{error:?}").contains("Widget-Lifecycle"),
        "the refusal carries no authored value: {error:?}"
    );

    let unstable_id = source.replacen("- id: widget-lifecycle", "- id: widget_lifecycle", 1);
    let error = validate_fixture_journeys(unstable_id.as_bytes(), &registry).unwrap_err();
    let FixtureError::JourneyRefused {
        journey_index,
        journey_id,
        message,
    } = &error
    else {
        panic!("a journey refusal names the journey it belongs to: {error}");
    };
    assert_eq!(*journey_index, 0);
    assert_eq!(journey_id, "widget_lifecycle");
    assert!(
        message.contains("stable identifier"),
        "the refusal says what an id may contain: {message}"
    );
    assert!(
        error
            .to_string()
            .starts_with("journeys[0] `widget_lifecycle`"),
        "the rendered refusal names the journey: {error}"
    );

    let (_, first_journey) = source
        .split_once("  - id: widget-lifecycle")
        .expect("fixture contains a journey");
    let duplicated_journey = format!("{source}  - id: widget-lifecycle{first_journey}");
    let error = validate_fixture_journeys(duplicated_journey.as_bytes(), &registry).unwrap_err();
    let FixtureError::JourneyRefused {
        journey_index,
        journey_id,
        message,
    } = &error
    else {
        panic!("a duplicate journey id names the journey it repeats: {error}");
    };
    assert_eq!(*journey_index, 1);
    assert_eq!(journey_id, "widget-lifecycle");
    assert!(
        message.contains("already"),
        "the refusal says the id is already declared: {message}"
    );

    let empty = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: empty-journey
    steps: []
"#;
    let error = validate_fixture_journeys(empty, &registry).unwrap_err();
    let FixtureError::JourneyRefused {
        journey_index,
        journey_id,
        message,
    } = &error
    else {
        panic!("a journey without steps names the journey: {error}");
    };
    assert_eq!(*journey_index, 0);
    assert_eq!(journey_id, "empty-journey");
    assert!(
        message.contains("128"),
        "the refusal names the bound it enforces: {message}"
    );
}

#[test]
fn fixture_tooling_handler_refusals_and_negative_inputs_use_the_compiled_contract() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/person-registration-rhai");
    let mut project =
        parse_project_yaml(&std::fs::read(root.join("registry.yaml")).unwrap()).unwrap();
    project
        .entities
        .iter_mut()
        .find(|entity| entity.id == "register")
        .unwrap()
        .fields
        .iter_mut()
        .find(|field| field.id == "register-code")
        .unwrap()
        .pattern = Some(".*".to_owned());
    let assets = project
        .functions
        .iter()
        .map(|function| registry_breg::contract::ModuleAssetSource {
            module: None,
            path: function.source.clone(),
            bytes: std::fs::read(root.join(&function.source)).unwrap(),
        })
        .collect::<Vec<_>>();
    let registry = registry_breg::compiler::compile_project_with_assets(
        &project,
        &[],
        &assets,
        CompileProfile::Authoring,
    )
    .unwrap();
    let source = std::fs::read_to_string(root.join("tests/journeys.yaml")).unwrap();
    validate_fixture_journeys(source.as_bytes(), &registry)
        .expect("the complete authored handler and native-pattern suite preflights");
    for changed in [
        source.replacen("identifier: \"0123456789012\"", "identifier: null", 1),
        source.replace(
            "registerId:\n          recordCapture: active-register",
            "registerId: null",
        ),
        source.replace(
            "recordCapture: active-register",
            "recordCapture: uncaptured-register",
        ),
        source.replace("      recordType: person\n", ""),
        source.replace("      fieldId: identifier\n", ""),
        source.replace("recordType: person", "recordType: unknown"),
        source.replace("fieldId: identifier", "fieldId: unknown"),
        source.replace("fieldId: identifier", "fieldId: display-name"),
        source.replace(
            "recordType: person\n      fieldId: identifier",
            "recordType: register\n      fieldId: register-code",
        ),
        source.replace(
            "status: 422\n      problemCode: field.rule-failed\n      recordType:",
            "status: 400\n      problemCode: request.invalid\n      recordType:",
        ),
        source.replace("      refusalCode: blank-name\n", ""),
        source.replace("refusalCode: blank-name", "refusalCode: unknown"),
        source.replace("status: 422", "status: 400"),
        source.replace(
            "problemCode: action.refused",
            "problemCode: mutation.conflict",
        ),
        source.replace("givenName:", "undeclaredInput:"),
        source.replace(
            "problemCode: request.invalid",
            "problemCode: mutation.conflict",
        ),
    ] {
        assert!(validate_fixture_journeys(changed.as_bytes(), &registry).is_err());
    }
}

#[test]
fn fixture_refusal_code_pair_names_a_missing_key_and_refuses_an_explicit_wrong_value() {
    let registry = compiled_fixture();
    let source = r#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: refusal-pair
    steps:
      - id: refused-create
        recordType: widget
        accessProfile: operator
        claims: {principal: fixture-operator}
        request: {type: create, data: {label: private-input-canary}}
        expect:
          outcome: refusal
          status: 422
          refusalCode: private-refusal-canary
"#;
    let missing = validate_fixture_journeys(source.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&missing),
        [(
            "config.missing-key",
            "/journeys/0/steps/0/expect/problemCode"
        )]
    );
    let FixtureError::JourneyDocument(report) = &missing else {
        unreachable!();
    };
    assert_eq!(
        report.diagnostics()[0].suggested_action,
        "Set expect.problemCode to action.refused beside expect.refusalCode."
    );
    assert!(!format!("{missing:?}").contains("private"));

    let wrong = source.replace(
        "          refusalCode: private-refusal-canary",
        "          problemCode: mutation.conflict\n          refusalCode: private-refusal-canary",
    );
    let wrong = validate_fixture_journeys(wrong.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&wrong),
        [(
            "config.invalid-value",
            "/journeys/0/steps/0/expect/problemCode"
        )]
    );
    assert!(!format!("{wrong:?}").contains("private"));

    let missing_refusal = source.replace(
        "          refusalCode: private-refusal-canary",
        "          problemCode: action.refused",
    );
    let missing_refusal =
        validate_fixture_journeys(missing_refusal.as_bytes(), &registry).unwrap_err();
    assert_eq!(
        document_diagnostics(&missing_refusal),
        [(
            "config.missing-key",
            "/journeys/0/steps/0/expect/refusalCode"
        )]
    );
    let FixtureError::JourneyDocument(report) = &missing_refusal else {
        unreachable!();
    };
    assert_eq!(
        report.diagnostics()[0].suggested_action,
        "Set expect.refusalCode to a refusal declared by the selected Action plan."
    );
    assert!(!format!("{missing_refusal:?}").contains("private"));
}

#[test]
fn fixture_proposal_planner_outcomes_are_submit_only() {
    let registry = compiled_proposal_fixture();
    let mut source = proposal_journey_document();
    let steps = proposal_journey_steps(&mut source);
    for step in steps {
        if step["action"] == "deactivate-facility" {
            step["action"] = json!("correct-address");
        }
    }
    let with_expectation = |id: &str, expect: Value| {
        let mut journey = source.clone();
        let steps = proposal_journey_steps(&mut journey);
        let index = steps.iter().position(|step| step["id"] == id).unwrap();
        steps.truncate(index + 1);
        let step = steps[index].as_object_mut().unwrap();
        assert!(step.remove("capture").is_some());
        assert!(step.insert("expect".to_owned(), expect).is_some());
        serde_norway::to_string(&journey).unwrap()
    };
    for expectation in [
        json!({"outcome": "refusal", "status": 422, "problemCode": "action.refused", "refusalCode": "invalid-postal-code"}),
        json!({"outcome": "refusal", "status": 500, "problemCode": "action.handler-failed"}),
        json!({"outcome": "refusal", "status": 503, "problemCode": "action.evidence-failed"}),
    ] {
        let changed = with_expectation("submit-deactivation", expectation);
        validate_fixture_journeys(changed.as_bytes(), &registry)
            .expect("Proposal Submit admits runtime planner outcomes");
    }

    for id in ["start-deactivation", "edit-deactivation"] {
        let changed = with_expectation(
            id,
            json!({"outcome": "refusal", "status": 500, "problemCode": "action.handler-failed"}),
        );
        let error = validate_fixture_journeys(changed.as_bytes(), &registry).unwrap_err();
        assert_eq!(
            underlying_fixture_error(&error),
            &FixtureError::AuthoringRule {
                code: "fixture.expectation.phase-invalid",
                key: "expect.problemCode",
                message: "planner outcomes require immediate Invoke or Proposal Submit; Start and Edit do not run the plan",
            }
        );
        assert!(!format!("{error:?}").contains("Example facility"));
    }
}

#[test]
fn fixture_proposal_start_accepts_success_and_concealed_not_found() {
    let registry = compiled_proposal_fixture();
    let source = proposal_journey_source();
    validate_fixture_journeys(source.as_bytes(), &registry)
        .expect("the maintained valid Proposal Start remains accepted");

    let concealed = r#"      - id: concealed-start
        action: deactivate-facility
        accessProfile: facility-correction-author
        claims:
          principal: private-principal-canary
          scopes: [registry:facility:correction:submit]
          purpose: facility-administration
          directClaims: {jurisdiction: zone-b}
        request: {type: proposal, transition: start, input: {facilityId: {recordCapture: facility}}}
        expect: {outcome: refusal, status: 404, problemCode: resource.not-found}
"#;
    let changed = source.replacen(
        "      - id: start-deactivation\n",
        &format!("{concealed}      - id: start-deactivation\n"),
        1,
    );
    validate_fixture_journeys(changed.as_bytes(), &registry)
        .expect("Proposal Start admits the disclosure-preserving 404 refusal");
    let retired = changed.replace("resource.not-found", "resource.not_found");
    let error = validate_fixture_journeys(retired.as_bytes(), &registry)
        .expect_err("the retired code is outside the admitted refusal vocabulary");
    assert_eq!(
        step_refusal(&error).code,
        "breg.journeys.expectation-problem"
    );
}

#[test]
fn fixture_authoring_rules_name_status_claim_and_refusal_keys_without_values() {
    let proposal_registry = compiled_proposal_fixture();
    let mut wrong_start_status = proposal_journey_document();
    let start = proposal_journey_steps(&mut wrong_start_status)
        .iter_mut()
        .find(|step| step["id"] == "start-deactivation")
        .unwrap();
    assert_eq!(start["expect"]["status"], 201);
    start["expect"]["status"] = json!(200);
    let wrong_start_status = serde_norway::to_string(&wrong_start_status).unwrap();
    let error =
        validate_fixture_journeys(wrong_start_status.as_bytes(), &proposal_registry).unwrap_err();
    assert_eq!(
        underlying_fixture_error(&error),
        &FixtureError::AuthoringRule {
            code: "fixture.expectation.status-invalid",
            key: "expect.status",
            message: "Proposal Start success requires status: 201",
        }
    );

    let registry = compiled_crud_alias_fixture();
    let claims_journey = |direct_claims: &str| {
        format!(
            r#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: claims-rule
    steps:
      - id: list-people
        recordType: person
        accessProfile: registrar
        claims:
          principal: private-principal-canary
          scopes: [person:write]
          purpose: case-management
          directClaims: {direct_claims}
        request: {{type: list}}
        expect: {{outcome: success, status: 200, count: 0}}
"#
        )
    };
    for (direct_claims, code) in [
        ("{}", "breg.journeys.claims-direct-missing"),
        (
            "{jurisdiction: zone-a, private-claim-canary: value}",
            "breg.journeys.claims-direct-unexpected",
        ),
    ] {
        let error = validate_fixture_journeys(claims_journey(direct_claims).as_bytes(), &registry)
            .unwrap_err();
        assert_eq!(
            (
                step_refusal(&error).code,
                step_refusal(&error).pointer.as_str()
            ),
            (code, "/claims/directClaims")
        );
        assert!(!format!("{error:?}").contains("private"));
    }

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/person-registration-rhai");
    let mut project =
        parse_project_yaml(&std::fs::read(root.join("registry.yaml")).unwrap()).unwrap();
    project
        .entities
        .iter_mut()
        .find(|entity| entity.id == "register")
        .unwrap()
        .fields
        .iter_mut()
        .find(|field| field.id == "register-code")
        .unwrap()
        .pattern = Some(".*".to_owned());
    let assets = project
        .functions
        .iter()
        .map(|function| registry_breg::contract::ModuleAssetSource {
            module: None,
            path: function.source.clone(),
            bytes: std::fs::read(root.join(&function.source)).unwrap(),
        })
        .collect::<Vec<_>>();
    let handler_registry =
        compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring).unwrap();
    let source = std::fs::read_to_string(root.join("tests/journeys.yaml")).unwrap();
    let unknown = source.replacen("refusalCode: blank-name", "refusalCode: private-canary", 1);
    let error = validate_fixture_journeys(unknown.as_bytes(), &handler_registry).unwrap_err();
    assert_eq!(
        underlying_fixture_error(&error),
        &FixtureError::AuthoringRule {
            code: "fixture.expectation.refusal-code-undeclared",
            key: "expect.refusalCode",
            message: "expect.refusalCode must name a refusal declared by the selected Action plan",
        }
    );
    assert!(!format!("{error:?}").contains("private"));
}

/// A registry with journeys it accepts, which a case then breaks once.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Base {
    Widget,
    WidgetBoundaryNotWritable,
    HouseholdAction,
    Facility,
    MapSite,
    Directory,
    Business,
}

impl Base {
    const ACCEPTED: [Self; 6] = [
        Self::Widget,
        Self::HouseholdAction,
        Self::Facility,
        Self::MapSite,
        Self::Directory,
        Self::Business,
    ];

    fn registry(self) -> registry_breg::CompiledRegistry {
        match self {
            Self::Widget => compiled_fixture(),
            Self::WidgetBoundaryNotWritable => compiled_fixture_with_project(|source| {
                source.replace(
                    "writableFields: [jurisdiction, label, note, quantity]",
                    "writableFields: [label, note, quantity]",
                )
            }),
            Self::HouseholdAction => compiled_action_fixture(),
            Self::Facility => compiled_proposal_fixture(),
            Self::MapSite => compiled_spatial_fixture(),
            Self::Directory => compiled_product_project("examples/lookup-only-directory"),
            Self::Business => compiled_product_project("acceptance/business-establishments"),
        }
    }

    fn journeys(self) -> Value {
        let source = match self {
            Self::Widget | Self::WidgetBoundaryNotWritable => JOURNEY_SOURCE.to_vec(),
            Self::HouseholdAction => ACTION_JOURNEY_SOURCE.to_vec(),
            Self::Facility => product_file("examples/facility/tests/journeys.yaml"),
            Self::MapSite => SPATIAL_JOURNEY_SOURCE.to_vec(),
            Self::Directory => product_file("examples/lookup-only-directory/tests/journeys.yaml"),
            Self::Business => {
                product_file("acceptance/business-establishments/tests/journeys.yaml")
            }
        };
        registry_platform_yaml::Reader::new("journeys.yaml")
            .scan(&source)
            .unwrap()
            .unwrap()
            .to_json_value()
    }
}

fn product_path(path: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg")
        .join(path)
}

fn product_file(path: &str) -> Vec<u8> {
    std::fs::read(product_path(path)).unwrap()
}

fn compiled_product_project(root: &str) -> registry_breg::CompiledRegistry {
    let project = parse_project_yaml(&product_file(&format!("{root}/registry.yaml"))).unwrap();
    let mut modules = Vec::new();
    let mut assets = Vec::new();
    for lock in &project.modules {
        let directory = product_path(root).join("modules").join(lock.id.as_str());
        let module = std::fs::read(directory.join("module.yaml")).unwrap();
        modules.push(parse_module_yaml(&module).unwrap());
        let sql = directory.join("sql");
        if sql.is_dir() {
            for entry in std::fs::read_dir(sql).unwrap() {
                let file = entry.unwrap();
                assets.push(registry_breg::contract::ModuleAssetSource {
                    module: Some(lock.id.to_string()),
                    path: format!("sql/{}", file.file_name().to_str().unwrap()),
                    bytes: std::fs::read(file.path()).unwrap(),
                });
            }
        }
    }
    compile_project_with_assets(&project, &modules, &assets, CompileProfile::Authoring).unwrap()
}

/// Set the member at `pointer`, or remove it.
fn change_member(document: &mut Value, pointer: &str, value: Option<Value>) {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    let key = key.replace("~1", "/").replace("~0", "~");
    match document.pointer_mut(parent).expect(pointer) {
        Value::Object(members) => {
            if let Some(value) = value {
                members.insert(key, value);
            } else {
                assert!(members.remove(&key).is_some(), "{pointer}");
            }
        }
        Value::Array(items) => {
            let index = key.parse::<usize>().unwrap();
            match value {
                Some(value) if index == items.len() => items.push(value),
                Some(value) => items[index] = value,
                None => {
                    items.remove(index);
                }
            }
        }
        _ => panic!("{pointer} is not in a mapping or list"),
    }
}

/// One authored mistake, and what the refusal says about it.
struct Mistake {
    base: Base,
    step: &'static str,
    changes: Vec<(&'static str, Option<Value>)>,
    code: &'static str,
    pointer: &'static str,
    message: &'static str,
}

fn mistake<const N: usize>(
    base: Base,
    step: &'static str,
    changes: [(&'static str, Value); N],
    code: &'static str,
    pointer: &'static str,
    message: &'static str,
) -> Mistake {
    Mistake {
        base,
        step,
        // No case writes null, so null stands for a removed member.
        changes: changes
            .into_iter()
            .map(|(pointer, value)| (pointer, (!value.is_null()).then_some(value)))
            .collect(),
        code,
        pointer,
        message,
    }
}

fn authoring_mistakes() -> Vec<Mistake> {
    use Base::*;
    let removed = Value::Null;
    vec![
        mistake(
            Widget,
            "create-widget",
            [("/id", json!("create_widget"))],
            "breg.journeys.step-id-invalid",
            "/id",
            "the step id is not a stable identifier: it starts with a lower-case letter and holds only lower-case letters, digits, and hyphens",
        ),
        mistake(
            Widget,
            "get-widget",
            [("/id", json!("create-widget"))],
            "breg.journeys.step-id-duplicate",
            "/id",
            "an earlier step of this journey already declares this id",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/action", json!("register-widget"))],
            "breg.journeys.step-target",
            "",
            "the step names both a Record type and an Action, or neither",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/recordType", json!("gadget"))],
            "breg.journeys.record-type-unknown",
            "/recordType",
            "the project declares no Record type with this id; it declares: `widget`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/accessProfile", json!("administrator"))],
            "breg.journeys.access-profile-unknown",
            "/accessProfile",
            "no access profile with this id has a permission in the project; these access profiles have one for this request on Record type `widget`: `operator`",
        ),
        mistake(
            Widget,
            "create-widget",
            [(
                "/request",
                json!({"type": "lookup", "selector": "by-label", "values": {"label": "first"}}),
            )],
            "breg.journeys.operation-not-granted",
            "/request/type",
            "access profile `operator` does not grant `lookup` on Record type `widget`; it grants: `create`, `get`, `list`, `patch`, `batch`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/request", json!({"type": "invoke", "input": {}}))],
            "breg.journeys.request-target",
            "/request/type",
            "the step names a Record type, and this request type runs an Action",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/request/data/colour", json!("red"))],
            "breg.journeys.field-unknown",
            "/request/data/colour",
            "Record type `widget` declares no field with this name; its fields are: `jurisdiction`, `label`, `note`, `quantity`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/request/data/revision", json!(1))],
            "breg.journeys.field-not-writable",
            "/request/data/revision",
            "BReg sets field `revision` itself, so no request writes it",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/request/data", json!({}))],
            "breg.journeys.request-empty",
            "/request/data",
            "the request body declares no field",
        ),
        mistake(
            Widget,
            "patch-widget",
            [("/request/changes", json!([]))],
            "breg.journeys.request-empty",
            "/request/changes",
            "the request changes no field",
        ),
        mistake(
            Widget,
            "patch-widget",
            [(
                "/request/changes/1",
                json!({"field": "note", "value": "again"}),
            )],
            "breg.journeys.field-duplicate",
            "/request/changes/1/field",
            "this names a field the same list or mapping already names; a field's id and its API name are the same field",
        ),
        mistake(
            Widget,
            "patch-widget",
            [("/request/changes/0/field", json!("colour"))],
            "breg.journeys.field-unknown",
            "/request/changes/0/field",
            "Record type `widget` declares no field with this name; its fields are: `jurisdiction`, `label`, `note`, `quantity`",
        ),
        mistake(
            Widget,
            "batch-create-widgets",
            [("/request/items", json!([]))],
            "breg.journeys.item-count",
            "/request/items",
            "the request holds 0 items; this one takes from 1 to 4",
        ),
        mistake(
            Widget,
            "batch-create-widgets",
            [("/request/items/1/data/colour", json!("red"))],
            "breg.journeys.field-unknown",
            "/request/items/1/data/colour",
            "Record type `widget` declares no field with this name; its fields are: `jurisdiction`, `label`, `note`, `quantity`",
        ),
        mistake(
            Widget,
            "batch-create-widgets",
            [("/request/items/1/data/note", json!("n".repeat(20_000)))],
            "breg.journeys.request-too-large",
            "/request",
            "the request body is larger than 16384 bytes",
        ),
        mistake(
            Widget,
            "get-widget",
            [("/request/recordCapture", json!("second-widget"))],
            "breg.journeys.capture-unknown",
            "/request/recordCapture",
            "no earlier step of this journey declares this capture; the earlier captures are: `first-widget`",
        ),
        mistake(
            Widget,
            "patch-widget",
            [("/capture", json!("first-widget"))],
            "breg.journeys.capture-duplicate",
            "/capture",
            "this journey already declares a capture with this name, in `capture` or `captureResults`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/capture", json!("first_widget"))],
            "breg.journeys.capture-id-invalid",
            "/capture",
            "the capture name is not a stable identifier: it starts with a lower-case letter and holds only lower-case letters, digits, and hyphens",
        ),
        mistake(
            Widget,
            "list-widgets",
            [("/capture", json!("widgets"))],
            "breg.journeys.capture-unavailable",
            "/capture",
            "this request answers no single Record to capture",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/captureResults", json!({"widget": "created"}))],
            "breg.journeys.capture-results",
            "/captureResults",
            "only a successful `invoke` request, or a successful `get` or `apply` transition of a Proposal, returns results to capture",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/principal", removed.clone())],
            "breg.journeys.claims-principal",
            "/claims/principal",
            "the claims name no principal, or one over 256 bytes",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/scopes/1", json!("fixture:read"))],
            "breg.journeys.claims-scope-unexpected",
            "/claims/scopes/1",
            "access profile `operator` does not require this scope; its requiredScopes are: `fixture:write`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/scopes", json!([]))],
            "breg.journeys.claims-scope-missing",
            "/claims/scopes",
            "a step that expects success holds every scope access profile `operator` requires; missing: `fixture:write`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/actorKind", json!("human"))],
            "breg.journeys.claims-actor-kind",
            "/claims/actorKind",
            "access profile `operator` declares no actorKind, so the claims name none",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/requesterClient", json!("widget-client"))],
            "breg.journeys.claims-requester-client",
            "/claims/requesterClient",
            "the claims name no client that access profile `operator` admits; its requesterClients are: none",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/actorSubject", json!("widget-agent"))],
            "breg.journeys.claims-actor-subject",
            "/claims/actorSubject",
            "access profile `operator` does not admit agents, so the claims name no acting agent",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/purpose", json!("marketing"))],
            "breg.journeys.claims-purpose",
            "/claims/purpose",
            "access profile `operator` does not accept this purpose; its requiredPurposes are: `case-management`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/purpose", removed.clone())],
            "breg.journeys.claims-purpose",
            "/claims/purpose",
            "a step that expects success names a purpose access profile `operator` requires; its requiredPurposes are: `case-management`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/directClaims/office", json!("north"))],
            "breg.journeys.claims-direct-unexpected",
            "/claims/directClaims",
            "the claims hold a direct claim that no row boundary of access profile `operator` reads; its row boundaries read: `jurisdiction`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/directClaims/jurisdiction", json!([]))],
            "breg.journeys.claims-direct-value",
            "/claims/directClaims/jurisdiction",
            "a direct claim is one text value or a list of 1 to 64 distinct text values, each without control characters and of 1 to 256 bytes",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/claims/directClaims", removed.clone())],
            "breg.journeys.claims-direct-missing",
            "/claims/directClaims",
            "a step that expects success holds every claim the row boundaries of access profile `operator` read; missing: `jurisdiction`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/expect/status", json!(200))],
            "breg.journeys.expectation-status",
            "/expect/status",
            "BReg answers 201 when this request succeeds",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/expect/problemCode", json!("request.invalid"))],
            "breg.journeys.expectation-member",
            "/expect/problemCode",
            "a step that expects success receives no problem",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/expect/fields/colour", json!("red"))],
            "breg.journeys.field-unknown",
            "/expect/fields/colour",
            "Record type `widget` declares no field with this name; its fields are: `jurisdiction`, `label`, `note`, `quantity`",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/expect/recordType", json!("widget"))],
            "breg.journeys.expectation-conflict-field",
            "/expect/recordType",
            "`expect.recordType` and `expect.fieldId` together name the field whose pattern refused the write, and only with `status: 422` and `problemCode: field.rule-failed`",
        ),
        mistake(
            Widget,
            "list-widgets",
            [("/expect/count", json!(2))],
            "breg.journeys.expectation-count",
            "/expect/count",
            "`expect.count` differs from the number of Records `expect.members` names, 1",
        ),
        mistake(
            Widget,
            "batch-create-widgets",
            [("/expect/count", removed.clone())],
            "breg.journeys.expectation-count",
            "/expect",
            "a batch step states the number of results it expects",
        ),
        mistake(
            Widget,
            "concealed-without-purpose",
            [("/expect/status", json!(418))],
            "breg.journeys.expectation-problem",
            "/expect/status",
            "BReg answers no refusal a journey can expect with this status; the statuses are: `400`, `403`, `404`, `409`, `412`, `415`, `422`, `428`, `500`, `503`",
        ),
        mistake(
            Widget,
            "concealed-without-purpose",
            [("/expect/status", json!(404))],
            "breg.journeys.expectation-problem",
            "/expect/problemCode",
            "a refusal with this status names one of these problem codes: `lookup.unresolved`, `resource.not-found`",
        ),
        mistake(
            WidgetBoundaryNotWritable,
            "create-widget",
            [("/request/data/label", json!("first"))],
            "breg.journeys.boundary-field-not-writable",
            "/request/data/jurisdiction",
            "a create names a row boundary field this profile cannot write; the row policy pins that field to the caller's claim on insert, so keep it in writableFields",
        ),
        mistake(
            HouseholdAction,
            "read-action-condition",
            [("/accessProfile", json!("household-seed"))],
            "breg.journeys.access-profile-not-granted",
            "/accessProfile",
            "access profile `household-seed` has no permission for this request on Action `register-household-contact`; these access profiles have one: `contact-registrar`",
        ),
        mistake(
            HouseholdAction,
            "read-action-condition",
            [("/action", json!("register-household"))],
            "breg.journeys.action-unknown",
            "/action",
            "the project declares no Action with this id; it declares: `register-household-contact`",
        ),
        mistake(
            HouseholdAction,
            "read-action-condition",
            [(
                "/request",
                json!({"type": "get", "recordCapture": "household-before-action"}),
            )],
            "breg.journeys.request-target",
            "/request/type",
            "the step names an Action, and this request type works on the Records of a Record type",
        ),
        mistake(
            HouseholdAction,
            "read-action-condition",
            [("/request/input/jurisdiction", json!("zone-a"))],
            "breg.journeys.input-not-condition",
            "/request/input/jurisdiction",
            "a `target-conditions` request on Action `register-household-contact` takes only the inputs its preconditions name: `householdId`",
        ),
        mistake(
            HouseholdAction,
            "read-action-condition",
            [(
                "/request/input/householdId",
                json!({"recordRef": "household-before-action"}),
            )],
            "breg.journeys.record-ref-retired",
            "/request/input/householdId",
            "the request data writes the retired `{recordRef: ...}` marker; write a captured record as `{recordCapture: <capture>}`",
        ),
        mistake(
            HouseholdAction,
            "read-action-condition",
            [(
                "/request/input/householdId",
                json!({"recordCapture": "household-before-action", "id": "x"}),
            )],
            "breg.journeys.record-capture-marker",
            "/request/input/householdId",
            "a value that holds `recordCapture` names one capture as text and holds no other member",
        ),
        mistake(
            HouseholdAction,
            "read-action-condition",
            [("/request/input/householdId", json!("HH-001"))],
            "breg.journeys.input-value",
            "/request/input/householdId",
            "this input takes a reference to a `household` Record; the earlier captures that hold one are: `household-before-action`",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [("/request/input/colour", json!("red"))],
            "breg.journeys.input-unknown",
            "/request/input/colour",
            "Action `register-household-contact` declares no input with this name; its inputs are: `householdId`, `jurisdiction`, `legalName`, `personCode`",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [("/request/input/personCode", json!(7))],
            "breg.journeys.input-value",
            "/request/input/personCode",
            "the value does not fit the type and bounds the Action declares for this input",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [("/request/input/personCode", removed.clone())],
            "breg.journeys.input-missing",
            "/request/input/personCode",
            "the request does not send required input `personCode` for Action `register-household-contact`",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [(
                "/request/preconditions/personCode",
                json!({"conditionCapture": "household-action-condition"}),
            )],
            "breg.journeys.precondition-unknown",
            "/request/preconditions/personCode",
            "Action `register-household-contact` takes no precondition with this name; it takes one for each of these inputs: `householdId`",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [("/request/preconditions/householdId", json!({}))],
            "breg.journeys.precondition-form",
            "/request/preconditions/householdId",
            "a precondition holds either `conditionCapture` or `ifMatch`, and this one holds both or neither",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [(
                "/request/preconditions/householdId",
                json!({"ifMatch": "1"}),
            )],
            "breg.journeys.precondition-if-match",
            "/request/preconditions/householdId/ifMatch",
            "`ifMatch` is not a BReg ETag, which starts with `\"breg-` and ends with `\"`, quotation marks included",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [("/request/preconditions", removed.clone())],
            "breg.journeys.precondition-missing",
            "/request/preconditions/householdId",
            "Action `register-household-contact` requires a precondition for input `householdId`, and the request holds none",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [(
                "/request/preconditions/householdId/conditionCapture",
                json!("household-before-action"),
            )],
            "breg.journeys.condition-capture",
            "/request/preconditions/householdId/conditionCapture",
            "this is not the capture of an earlier `target-conditions` step of this journey; those captures are: `household-action-condition`",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [("/request/idempotencyKey", json!("register_contact"))],
            "breg.journeys.idempotency-key-invalid",
            "/request/idempotencyKey",
            "the idempotency key starts with a lower-case letter and holds only lower-case letters, digits, and hyphens, in at most 64 bytes",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [("/captureResults/membership", json!("contact-membership"))],
            "breg.journeys.result-not-granted",
            "/captureResults/membership",
            "access profile `contact-registrar` receives no result with this name from Action `register-household-contact`; it receives: `household`, `person`",
        ),
        mistake(
            HouseholdAction,
            "invoke-contact-action",
            [("/expect/fields", json!({"personCode": "P-001"}))],
            "breg.journeys.expectation-member",
            "/expect/fields",
            "a response to an Action holds no Record data to compare; capture a Record it wrote with `captureResults`, and read it in a later `get` step",
        ),
        mistake(
            HouseholdAction,
            "get-created-person",
            [("/request/recordCapture", json!("household-before-action"))],
            "breg.journeys.capture-record-type",
            "/request/recordCapture",
            "this capture does not hold a `person` Record; the earlier captures that do are: `contact-person`",
        ),
        mistake(
            HouseholdAction,
            "create-household",
            [
                ("/expect/outcome", json!("refusal")),
                ("/expect/status", json!(422)),
                ("/expect/problemCode", json!("action.refused")),
                ("/expect/refusalCode", json!("blank-name")),
                ("/expect/fields", removed.clone()),
                ("/capture", removed.clone()),
            ],
            "breg.journeys.expectation-problem",
            "/expect/problemCode",
            "only an Action answers `action.refused`, and this request works on the Records of a Record type",
        ),
        mistake(
            Facility,
            "register",
            [(
                "/request",
                json!({"type": "target-conditions", "input": {}}),
            )],
            "breg.journeys.target-conditions-unused",
            "/request/type",
            "Action `register-facility` requires no precondition, so it answers no `target-conditions` request",
        ),
        mistake(
            Facility,
            "register",
            [("/action", json!("deactivate-facility"))],
            "breg.journeys.action-execution",
            "/request/type",
            "Action `deactivate-facility` runs as a Proposal, so it is not invoked",
        ),
        mistake(
            Facility,
            "start-deactivation",
            [("/action", json!("register-facility"))],
            "breg.journeys.action-execution",
            "/request/type",
            "Action `register-facility` runs immediately, so it takes no Proposal",
        ),
        mistake(
            Facility,
            "start-deactivation",
            [("/recordType", json!("facility"))],
            "breg.journeys.request-target",
            "/recordType",
            "a `proposal` request runs an Action, and the step names a Record type",
        ),
        mistake(
            Facility,
            "start-deactivation",
            [("/request/proposalCapture", json!("facility"))],
            "breg.journeys.request-member-unused",
            "/request/proposalCapture",
            "transition `start` takes no `proposalCapture`",
        ),
        mistake(
            Facility,
            "submit-deactivation",
            [("/request/text", json!("Please review"))],
            "breg.journeys.request-member-unused",
            "/request/text",
            "transition `submit` takes no `text`",
        ),
        mistake(
            Facility,
            "submit-deactivation",
            [("/request/proposalCapture", removed.clone())],
            "breg.journeys.request-member-missing",
            "/request/proposalCapture",
            "transition `submit` works on a Proposal an earlier step captured, and the request names none",
        ),
        mistake(
            Facility,
            "submit-deactivation",
            [("/request/proposalCapture", json!("facility"))],
            "breg.journeys.capture-proposal",
            "/request/proposalCapture",
            "this is not an earlier capture of a Proposal of Action `deactivate-facility`; those captures are: `deactivation-draft`, `deactivation-edited`",
        ),
        mistake(
            Facility,
            "submit-deactivation",
            [("/request/waitSeconds", json!(5))],
            "breg.journeys.wait-seconds",
            "/request/waitSeconds",
            "only a `get` transition that expects success and states `expect.fields` waits, from 1 to 60 seconds",
        ),
        mistake(
            Facility,
            "submit-deactivation",
            [("/request/transition", json!("apply"))],
            "breg.journeys.transition-not-granted",
            "/request/transition",
            "access profile `facility-correction-author` does not grant `apply` on Action `deactivate-facility`; it grants: `cancel`, `edit`, `get`, `get-review-status`, `list`, `rebase`, `retry`, `revise`, `start`, `submit`. These access profiles grant `apply`: `facility-correction-applier`",
        ),
        mistake(
            Facility,
            "submit-deactivation",
            [("/accessProfile", json!("facility-reader"))],
            "breg.journeys.access-profile-not-granted",
            "/accessProfile",
            "access profile `facility-reader` has no permission for this request on Action `deactivate-facility`; these access profiles have one: `facility-correction-author`",
        ),
        mistake(
            Facility,
            "submit-deactivation",
            [("/expect/fields/facilityCode", json!("FAC-001"))],
            "breg.journeys.proposal-field",
            "/expect/fields/facilityCode",
            "a `proposal` step compares members of the Proposal, not fields of a Record; the members are: `state`, `submissionVersion`, `effectDigest`, `applicationStatus`, `status`, `turn`",
        ),
        mistake(
            Facility,
            "submit-deactivation",
            [("/capture", json!("deactivation-draft"))],
            "breg.journeys.capture-duplicate",
            "/capture",
            "this journey already declares a capture with this name, in `capture` or `captureResults`",
        ),
        mistake(
            Facility,
            "submit-deactivation",
            [
                ("/request/transition", json!("get-review-status")),
                ("/request/idempotencyKey", removed.clone()),
                ("/expect/fields", removed.clone()),
            ],
            "breg.journeys.capture-unavailable",
            "/capture",
            "transition `get-review-status` answers no Proposal to capture",
        ),
        mistake(
            Facility,
            "submit-deactivation",
            [("/captureResults", json!({"facility-status": "deactivated"}))],
            "breg.journeys.capture-results",
            "/captureResults",
            "only a successful `invoke` request, or a successful `get` or `apply` transition of a Proposal, returns results to capture",
        ),
        mistake(
            Facility,
            "apply-deactivation",
            [("/captureResults", json!({"facility": "deactivated"}))],
            "breg.journeys.result-unknown",
            "/captureResults/facility",
            "Action `deactivate-facility` declares no effect with this id; its effects are: `facility-status`",
        ),
        mistake(
            MapSite,
            "declared-bbox",
            [
                ("/accessProfile", json!("directory-reader")),
                ("/request/select", json!(["code"])),
            ],
            "breg.journeys.bbox-not-granted",
            "/request/bbox",
            "access profile `directory-reader` grants no bounding box query on Record type `site`",
        ),
        mistake(
            MapSite,
            "declared-bbox",
            [("/request/bbox/west", json!("200.0"))],
            "breg.journeys.bbox-invalid",
            "/request/bbox",
            "the bounding box is not four decimal coordinates, with longitudes from -180 to 180, latitudes from -90 to 90, west no greater than east and south no greater than north",
        ),
        mistake(
            MapSite,
            "declared-bbox",
            [("/request/bbox/west", json!("90.0"))],
            "breg.journeys.bbox-too-wide",
            "/request/bbox",
            "the bounding box is wider than access profile `map-reader` allows: longitude spans at most 1 and latitude at most 1, in degrees",
        ),
        mistake(
            MapSite,
            "declared-bbox",
            [("/request/count", json!(true))],
            "breg.journeys.count-not-granted",
            "/request/count",
            "access profile `map-reader` does not allow a count on this request",
        ),
        mistake(
            MapSite,
            "declared-bbox",
            [
                ("/accessProfile", json!("directory-reader")),
                ("/request/bbox", removed.clone()),
            ],
            "breg.journeys.field-not-readable",
            "/request/select/1",
            "access profile `directory-reader` cannot read field `location` here; the fields it reads are: `code`",
        ),
        mistake(
            Business,
            "read-establishments-from-north-business",
            [("/request/path", json!("/v1/businesses"))],
            "breg.journeys.read-path-unknown",
            "/request/path",
            "Record type `business` declares no read path with this id; its read paths are: `establishments`",
        ),
        mistake(
            Business,
            "lookup-north-business",
            [("/request/selector", json!("by-name"))],
            "breg.journeys.lookup-unknown",
            "/request/selector",
            "Record type `business` declares no lookup with this id; its lookups are: `by-business-code`, `by-local-reference`",
        ),
        mistake(
            Business,
            "lookup-north-business",
            [("/request/values/local-registration-number", removed.clone())],
            "breg.journeys.lookup-values",
            "/request/values",
            "lookup `by-local-reference` takes exactly one value for each of its fields: `administrative-area`, `local-registration-number`",
        ),
        mistake(
            Business,
            "lookup-north-business",
            [
                ("/accessProfile", json!("business-viewer")),
                ("/claims/scopes", json!(["registry:business:view"])),
                ("/claims/purpose", json!("business-view")),
                ("/claims/directClaims", json!({"business_id": "x"})),
            ],
            "breg.journeys.lookup-not-granted",
            "/request/selector",
            "access profile `business-viewer` does not grant lookup `by-local-reference`; it grants: `by-business-code`",
        ),
        mistake(
            Business,
            "query-establishment-summary",
            [
                ("/request/select", json!(["business-code"])),
                ("/expect/count", removed.clone()),
            ],
            "breg.journeys.expectation-count",
            "/expect",
            "a step that lists Records states the number of Records it expects, or the Records",
        ),
        mistake(
            Directory,
            "lookup-person",
            [("/claims/requesterClient", json!("directory-seeder"))],
            "breg.journeys.claims-requester-client",
            "/claims/requesterClient",
            "the claims name no client that access profile `directory-lookup` admits; its requesterClients are: `directory-provider`",
        ),
        mistake(
            Facility,
            "read-facility",
            [
                (
                    "/request",
                    json!({"type": "read-path", "path": "operators", "recordCapture": "facility"}),
                ),
                ("/accessProfile", json!("facility-reader")),
                ("/expect/fields", json!({"name": "x"})),
            ],
            "breg.journeys.field-unknown",
            "/expect/fields/name",
            "Record type `operator` declares no field with this name; its fields are: `operatorCode`, `status`, `jurisdiction`",
        ),
        mistake(
            Widget,
            "list-widgets",
            [("/request", json!({"type": "query", "select": ["label"]}))],
            "breg.journeys.expected-field-not-readable",
            "/expect/members/first-widget/fields/quantity",
            "step `list-widgets` expects field `quantity`, which the response under access profile `operator` does not carry; it carries: `label`",
        ),
        mistake(
            Business,
            "query-establishment-summary",
            [("/expect/fields", json!({"business-code": "B"}))],
            "breg.journeys.expectation-member",
            "/expect/fields",
            "this request answers no single Record to compare; for a list, `expect.members` compares the fields of each Record an earlier step captured",
        ),
        mistake(
            Business,
            "read-establishments-from-north-business",
            [("/accessProfile", json!("business-viewer"))],
            "breg.journeys.read-path-not-granted",
            "/request/path",
            "access profile `business-viewer` does not grant this read path on Record type `business`; it grants: none",
        ),
        mistake(
            Widget,
            "create-widget",
            [("/expect/fields/note", json!("n".repeat(600_000)))],
            "breg.journeys.expectation-too-large",
            "/expect",
            "the expected fields are larger than 524288 bytes",
        ),
        mistake(
            HouseholdAction,
            "get-created-person",
            [(
                "/request",
                json!({"type": "patch", "recordCapture": "contact-person", "etagCapture": "contact-person", "changes": [{"field": "legalName", "value": "Alicia"}]}),
            )],
            "breg.journeys.capture-without-etag",
            "/request/etagCapture",
            "this capture holds no ETag: a result captured by `captureResults` holds only the Record's identifier",
        ),
    ]
}

#[test]
fn each_authored_mistake_names_its_class_member_and_cause() {
    let mut registries = std::collections::BTreeMap::new();
    let mut covered = std::collections::BTreeSet::new();
    let mut differences = Vec::new();
    for mistake in authoring_mistakes() {
        let registry = registries
            .entry(mistake.base)
            .or_insert_with(|| mistake.base.registry());
        let mut document = mistake.base.journeys();
        let steps = document["journeys"][0]["steps"].as_array_mut().unwrap();
        let index = steps
            .iter()
            .position(|step| step["id"] == mistake.step)
            .unwrap();
        for (pointer, value) in &mistake.changes {
            change_member(&mut steps[index], pointer, value.clone());
        }
        let source = serde_json::to_vec(&document).unwrap();
        let result = validate_fixture_journeys(&source, registry);
        let refusal = match &result {
            Err(FixtureError::StepFailed {
                step_index, error, ..
            }) if *step_index == index => match error.as_ref() {
                FixtureError::StepRefused(refusal) => refusal,
                error => panic!("{}: {error:?}", mistake.code),
            },
            result => {
                differences.push(format!(
                    "{} {:?}: {:?}",
                    mistake.code,
                    mistake.pointer,
                    result.as_ref().err()
                ));
                continue;
            }
        };
        let actual = (
            refusal.code,
            refusal.pointer.as_str(),
            refusal.message.as_str(),
        );
        if actual != (mistake.code, mistake.pointer, mistake.message) {
            differences.push(format!("{actual:#?} -> {}", refusal.suggested_action));
        }
        assert!(
            refusal.suggested_action.ends_with(['.', '`']),
            "{}",
            refusal.suggested_action
        );
        covered.insert(refusal.code);
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));

    // Every class a journeys document can meet has a case above.
    let implementation = concat!(
        include_str!("../src/fixtures.rs"),
        include_str!("../src/fixtures/proposals.rs")
    );
    let declared = implementation
        .match_indices("\"breg.journeys.")
        .map(|(start, _)| {
            let code = &implementation[start + 1..];
            &code[..code.find('"').unwrap()]
        })
        .collect::<std::collections::BTreeSet<_>>();
    let uncovered = declared.difference(&covered).copied().collect::<Vec<_>>();
    assert_eq!(
        uncovered,
        // The runner raises the first when a step's bearer token does not
        // match its claims. A unit test beside the Proposal steps covers the
        // second.
        [
            "breg.journeys.credential-claims",
            "breg.journeys.result-ambiguous"
        ]
    );
}

/// Break every member of one step of each request form and outcome in turn. Whatever the author wrote, the
/// refusal states a cause and repeats no value.
#[test]
fn no_authored_mistake_is_refused_without_a_cause() {
    const CANARY: &str = "authored-canary";
    let without_cause = [
        FixtureError::LogicalReferenceRefused,
        FixtureError::AuthorityWideningRefused,
        FixtureError::JourneyShapeRefused,
        FixtureError::JourneyBoundsRefused,
    ];
    let mut refused = 0;
    for base in Base::ACCEPTED {
        let registry = base.registry();
        let document = base.journeys();
        validate_fixture_journeys(&serde_json::to_vec(&document).unwrap(), &registry)
            .expect("the unchanged journeys are accepted");
        let mut pointers = Vec::new();
        let mut forms = std::collections::BTreeSet::new();
        for (index, step) in document["journeys"][0]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            let form = ["/request/type", "/request/transition", "/expect/outcome"]
                .map(|member| step.pointer(member).map(Value::to_string));
            if forms.insert(form) {
                collect_pointers(step, &format!("/journeys/0/steps/{index}"), &mut pointers);
            }
        }
        for pointer in pointers {
            for value in [
                None,
                Some(json!(CANARY)),
                Some(json!(7)),
                Some(json!({})),
                Some(json!([])),
                Some(json!({CANARY: CANARY})),
            ] {
                let mut changed = document.clone();
                change_member(&mut changed, &pointer, value.clone());
                let source = serde_json::to_vec(&changed).unwrap();
                let Err(error) = validate_fixture_journeys(&source, &registry) else {
                    continue;
                };
                refused += 1;
                let cause = underlying_fixture_error(&error);
                assert!(
                    !without_cause.contains(cause),
                    "{base:?} {pointer} = {value:?} is refused without a cause: {error:?}"
                );
                // A later step may list a capture this change declares.
                let declares_a_name = pointer.ends_with("/id") || pointer.contains("/capture");
                if let FixtureError::StepRefused(refusal) = cause {
                    assert!(
                        !refusal.message.contains(CANARY)
                            && !refusal.suggested_action.contains(CANARY)
                            || declares_a_name,
                        "{base:?} {pointer} = {value:?} repeats an authored value: {error:?}"
                    );
                }
            }
        }
    }
    assert!(refused > 1000, "only {refused} changes were refused");
}

fn collect_pointers(value: &Value, pointer: &str, pointers: &mut Vec<String>) {
    let children = match value {
        Value::Object(members) => members
            .iter()
            .map(|(key, value)| (key.replace('~', "~0").replace('/', "~1"), value))
            .collect::<Vec<_>>(),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(index, value)| (index.to_string(), value))
            .collect(),
        _ => return,
    };
    for (key, value) in children {
        let pointer = format!("{pointer}/{key}");
        collect_pointers(value, &pointer, pointers);
        pointers.push(pointer);
    }
}

/// Members of the rstack dev journeys format, or of another request form, get
/// a sentence that says where this format holds them.
#[test]
fn a_member_of_another_journeys_format_says_where_this_one_holds_it() {
    let registry = compiled_fixture();
    let accepted = Base::Widget.journeys();
    for (member, hint) in [
        ("client", "`claims.requesterClient` the client"),
        ("path", "a step here writes no HTTP request"),
        ("idempotencyKey", "Write `idempotencyKey` inside `request`"),
        ("data", "Write the body inside `request`"),
        ("request/op", "`request.type` names the operation"),
        ("request/idempotencyKey", "The test sends its own key"),
        ("expect/absentFields", "no member lists absent fields"),
        (
            "expect/json",
            "`expect.fields` holds the expected field values",
        ),
    ] {
        let mut document = accepted.clone();
        let pointer = format!("/journeys/0/steps/0/{member}");
        change_member(&mut document, &pointer, Some(json!("authored-canary")));
        let error = validate_fixture_journeys(&serde_json::to_vec(&document).unwrap(), &registry)
            .unwrap_err();
        assert_eq!(
            document_diagnostics(&error),
            [("config.unknown-key", pointer.as_str())]
        );
        let FixtureError::JourneyDocument(report) = &error else {
            unreachable!("asserted above");
        };
        let action = &report.diagnostics()[0].suggested_action;
        assert!(action.contains(hint), "{member}: {action}");
        assert!(!format!("{error:?}").contains("authored-canary"));
    }

    // `data` belongs to a create request, so another request form names its own.
    let mut document = accepted;
    change_member(
        &mut document,
        "/journeys/0/steps/3/request/data",
        Some(json!({"note": "revised"})),
    );
    let error =
        validate_fixture_journeys(&serde_json::to_vec(&document).unwrap(), &registry).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("a `patch` request takes `changes`"),
        "{error}"
    );
}

/// The refusal of one changed step in a product example's own journeys. A null
/// value removes the member.
fn refused_example_step(root: &str, step: &str, changes: &[(&str, Value)]) -> Option<StepRefusal> {
    let mut document = registry_platform_yaml::Reader::new("journeys.yaml")
        .scan(&product_file(&format!("{root}/tests/journeys.yaml")))
        .unwrap()
        .unwrap()
        .to_json_value();
    let changed = document["journeys"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .flat_map(|journey| journey["steps"].as_array_mut().unwrap())
        .find(|candidate| candidate["id"] == step)
        .unwrap();
    for (pointer, value) in changes {
        change_member(
            changed,
            pointer,
            Some(value.clone()).filter(|v| !v.is_null()),
        );
    }
    let source = serde_json::to_vec(&document).unwrap();
    let registry = if root == "examples/facility" {
        compiled_proposal_fixture()
    } else {
        compiled_product_project(root)
    };
    match validate_fixture_journeys(&source, &registry) {
        Ok(_) => None,
        Err(FixtureError::StepFailed { error, .. }) => match *error {
            FixtureError::StepRefused(refusal) => Some(*refusal),
            error => panic!("{error:?}"),
        },
        Err(error) => panic!("{error:?}"),
    }
}

#[test]
fn an_invalid_input_offers_an_expected_refusal_only_where_one_is_accepted() {
    for (root, step, pointer, value, offered) in [
        (
            "examples/facility",
            "register",
            "/request/input/name",
            json!(7),
            true,
        ),
        (
            "examples/facility",
            "register",
            "/request/input/name",
            json!(["x"]),
            false,
        ),
        (
            "examples/minimal",
            "start-registration",
            "/request/input/name",
            json!(7),
            false,
        ),
    ] {
        let refusal = refused_example_step(root, step, &[(pointer, value.clone())]).unwrap();
        assert_eq!(refusal.code, "breg.journeys.input-value");
        assert_eq!(
            refusal.suggested_action.contains("`status: 400`"),
            offered,
            "{step} {value}: {}",
            refusal.suggested_action
        );
        if offered {
            let followed = [
                (pointer, value),
                (
                    "/expect",
                    json!({"outcome": "refusal", "status": 400, "problemCode": "request.invalid"}),
                ),
            ];
            let after = refused_example_step(root, step, &followed);
            assert!(
                after
                    .as_ref()
                    .is_none_or(|refusal| refusal.code != "breg.journeys.input-value"),
                "{after:?}"
            );
        }
    }
}

#[test]
fn an_invoke_that_no_access_profile_may_send_is_not_told_to_send_an_invoke() {
    let refusal = refused_example_step(
        "examples/future-activation",
        "create-scheduled-service",
        &[
            ("/recordType", Value::Null),
            ("/action", json!("activate-service")),
            ("/request", json!({"type": "invoke", "input": {}})),
        ],
    )
    .unwrap();
    assert_eq!(refusal.code, "breg.journeys.access-profile-not-granted");
    assert_eq!(refusal.pointer, "/accessProfile");
    assert_eq!(
        refusal.message,
        "access profile `service-editor` has no permission for this request on Action `activate-service`; these access profiles have one: none"
    );
}
