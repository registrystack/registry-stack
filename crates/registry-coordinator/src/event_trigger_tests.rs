// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_platform_authcommon::RefusalNote;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_crypto::delivery_signature::sign;
use serde_json::json;
use std::time::{Duration, UNIX_EPOCH};
use uuid::Uuid;

const KEY: &[u8] = &[0x5a; 32];
const BREG_SOURCE: &str = "urn:registrystack:registry:synthetic:instance:local";
const EVENT_TYPE: &str = "contact-created-v1";
const DATA_SCHEMA: &str = "urn:example:contact-created:v1";

fn source() -> EventSourceConfig {
    EventSourceConfig {
        source: ExternalId::new(BREG_SOURCE).unwrap(),
        triggers: BTreeMap::new(),
    }
}
fn trigger() -> EventTrigger {
    EventTrigger {
        source: "registry".into(),
        event_type: EVENT_TYPE.into(),
        data_schema: DATA_SCHEMA.into(),
        event: json!({"type":"object"}),
        input: Mapping::Fields {
            fields: BTreeMap::from([(
                "recordId".into(),
                crate::definition::Member::Reference(crate::definition::Reference::Input {
                    path: Some("/data/recordId".into()),
                }),
            )]),
        },
    }
}
fn event() -> Value {
    let id = Uuid::new_v4().to_string();
    json!({
        "id":id,"type":EVENT_TYPE,"source":BREG_SOURCE,"time":"2020-01-01T00:00:00.123Z",
        "subject":{"recordReference":"sha256:synthetic-record","recordRevision":1},
        "dataschema":DATA_SCHEMA,
        "data":{"recordType":"contact","recordId":"00000000-0000-4000-8000-000000000001","revision":1,
            "trigger":"created","packageRevision":"sha256:synthetic","values":{"name":"Synthetic name"}},
        "causation":{"root":id,"hop":0}
    })
}
fn keys(current: &[u8], previous: Option<&[u8]>) -> DeliveryKeys {
    DeliveryKeys::new(
        DeliveryKey::new(current).unwrap(),
        previous.map(|key| DeliveryKey::new(key).unwrap()),
    )
    .unwrap()
}

fn signed(value: &Value) -> (Vec<u8>, HeaderMap) {
    let body = canonicalize_json(value).unwrap();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let headers = signed_headers(
        &keys(KEY, None),
        value["id"].as_str().unwrap(),
        timestamp,
        &body,
    );
    (body, headers)
}

fn signed_headers(keys: &DeliveryKeys, id: &str, timestamp: u64, body: &[u8]) -> HeaderMap {
    let signature = sign(keys, id, timestamp, body).unwrap();
    let mut headers = HeaderMap::new();
    for (name, value) in [
        ("content-type", "application/json"),
        ("webhook-id", id),
        ("webhook-timestamp", &timestamp.to_string()),
        ("webhook-signature", &signature),
    ] {
        headers.insert(name, HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn verify(body: &[u8], headers: &HeaderMap) -> Result<VerifiedEvent> {
    verify_delivery(
        &source(),
        &trigger(),
        "record-saved",
        headers,
        body,
        &keys(KEY, None),
        SystemTime::now(),
    )
}

#[test]
fn an_event_signed_with_its_trigger_key_is_admitted() {
    let value = event();
    let (body, headers) = signed(&value);
    assert_eq!(verify(&body, &headers).unwrap().value, value);
}

#[test]
fn signed_posture_members_are_refused_after_authentication() {
    let original = event();
    let mut marked = original.clone();
    marked["posture"] = json!("development");
    let (body, headers) = signed(&marked);
    let (_, wrong_signature) = signed(&original);
    let Err(error) = verify(&body, &headers) else {
        panic!("an event with an unknown posture member was admitted");
    };
    assert_eq!(error.code, "event-invalid");
    let Err(error) = verify(&body, &wrong_signature) else {
        panic!("an event with a bad signature was admitted");
    };
    assert_eq!(error.code, "event-unauthenticated");
    assert_eq!(error.check, Some(FailedCheck::DeliverySignature));
}

#[test]
fn event_authentication_challenges_the_signature_transport() {
    let response = event_problem(unauthenticated(FailedCheck::DeliverySignature));
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers()[axum::http::header::WWW_AUTHENTICATE],
        "Registry-Signature scheme=\"standard-webhooks\", version=\"v1\""
    );
    let bearer = crate::http::problem(CoordinatorError::new("access.unauthenticated", "synthetic"));
    assert_eq!(
        bearer.headers()[axum::http::header::WWW_AUTHENTICATE],
        "Bearer"
    );
}

#[test]
fn exact_event_identity_survives_retry_replay_and_old_commit_time() {
    let value = event();
    let (body, headers) = signed(&value);
    let first = verify(&body, &headers).unwrap();
    let (replay_body, replay_headers) = signed(&value);
    let replay = verify(&replay_body, &replay_headers).unwrap();
    assert_eq!(first.key, replay.key);
    assert_eq!(first.digest, replay.digest);
    let mut alias = value.clone();
    alias["id"] = json!(value["id"].as_str().unwrap().to_ascii_uppercase());
    alias["causation"]["root"] = alias["id"].clone();
    let (alias_body, alias_headers) = signed(&alias);
    let alias = verify(&alias_body, &alias_headers).unwrap();
    assert_eq!(
        first.key, alias.key,
        "UUID spelling cannot manufacture a new logical event"
    );
    assert_eq!(
        first.actor.issuer,
        "urn:registrystack:coordinator:event-source"
    );
    assert!(!first.actor.operator);
    let mut changed = value;
    changed["data"]["values"]["name"] = json!("Changed ignored projection");
    let (body, headers) = signed(&changed);
    let changed = verify(&body, &headers).unwrap();
    assert_eq!(changed.key, first.key);
    assert_ne!(
        changed.digest, first.digest,
        "full envelope is bound even if mapping ignores changed values"
    );
}

#[test]
fn event_ownership_follows_the_authenticated_producer_across_source_aliases() {
    let value = event();
    let (body, headers) = signed(&value);
    let first = verify(&body, &headers).unwrap();
    let mut renamed = trigger();
    renamed.source = "renamed-registry".into();
    let replay = verify_delivery(
        &source(),
        &renamed,
        "record-saved",
        &headers,
        &body,
        &keys(KEY, None),
        SystemTime::now(),
    )
    .unwrap();
    assert_eq!(first.key, replay.key);
    assert_eq!(first.actor.issuer, replay.actor.issuer);
    assert_eq!(first.actor.subject, replay.actor.subject);
    assert_eq!(first.actor.client_id, replay.actor.client_id);
    assert!(!replay.actor.operator);

    let mut other = value;
    other["source"] = json!("urn:example:another-authenticated-producer");
    let mut other_source = source();
    other_source.source = ExternalId::new(other["source"].as_str().unwrap()).unwrap();
    let (body, headers) = signed(&other);
    let other = verify_delivery(
        &other_source,
        &trigger(),
        "record-saved",
        &headers,
        &body,
        &keys(KEY, None),
        SystemTime::now(),
    )
    .unwrap();
    assert_ne!(first.key, other.key);
    assert_ne!(first.actor.subject, other.actor.subject);
    assert_ne!(first.actor.client_id, other.actor.client_id);
    assert!(
        verify(&body, &headers).is_err(),
        "another producer cannot use the original source binding"
    );
}

#[test]
fn a_conforming_alternate_product_uses_the_same_verifier() {
    let mut value = event();
    value["source"] = json!("urn:registrystack:scheduling:synthetic:local");
    value["type"] = json!("appointment-confirmed-v1");
    value["dataschema"] = json!("urn:example:appointment-confirmed:v1");
    value["subject"] = json!({"recordReference":"/v1/appointments/00000000-0000-4000-8000-000000000002","recordRevision":1});
    value["data"] =
        json!({"appointmentId":"00000000-0000-4000-8000-000000000002","state":"confirmed"});
    let mut source = source();
    source.source = ExternalId::new(value["source"].as_str().unwrap()).unwrap();
    let mut trigger = trigger();
    trigger.source = "appointments".into();
    trigger.event_type = value["type"].as_str().unwrap().into();
    trigger.data_schema = value["dataschema"].as_str().unwrap().into();
    let (body, headers) = signed(&value);
    let verified = verify_delivery(
        &source,
        &trigger,
        "appointment-saved",
        &headers,
        &body,
        &keys(KEY, None),
        SystemTime::now(),
    )
    .unwrap();
    assert_eq!(verified.value["data"]["state"], "confirmed");
}

#[test]
fn a_delivery_for_another_trigger_is_refused_by_that_triggers_key() {
    let (body, headers) = signed(&event());
    let error = verify_delivery(
        &source(),
        &trigger(),
        "other-trigger",
        &headers,
        &body,
        &keys(&[0x78; 32], None),
        SystemTime::now(),
    )
    .err()
    .unwrap();
    assert_eq!(error.check, Some(FailedCheck::DeliverySignature));
}

#[test]
fn a_webhook_id_that_differs_from_the_envelope_id_is_refused() {
    let (body, _) = signed(&event());
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let headers = signed_headers(
        &keys(KEY, None),
        &Uuid::new_v4().to_string(),
        timestamp,
        &body,
    );
    assert_eq!(
        verify(&body, &headers).err().unwrap().check,
        Some(FailedCheck::DeliveryBinding)
    );
}

#[test]
fn the_event_window_is_300_seconds_in_both_directions() {
    let timestamp = 1_800_000_000_u64;
    let now = UNIX_EPOCH + Duration::from_secs(timestamp);
    let value = event();
    let body = canonicalize_json(&value).unwrap();
    let keys = keys(KEY, None);
    for delta in [-301, -300, 300, 301] {
        let headers = signed_headers(
            &keys,
            value["id"].as_str().unwrap(),
            timestamp.checked_add_signed(delta).unwrap(),
            &body,
        );
        let result = verify_delivery(
            &source(),
            &trigger(),
            "record-saved",
            &headers,
            &body,
            &keys,
            now,
        );
        if delta.abs() == 301 {
            assert_eq!(
                result.err().unwrap().check,
                Some(FailedCheck::DeliveryFreshness)
            );
        } else {
            result.unwrap();
        }
    }
}

#[test]
fn a_refused_delivery_names_the_check_that_failed() {
    let value = event();
    let (body, original) = signed(&value);
    let refusal = |headers: &HeaderMap| verify(&body, headers).err().expect("refused");
    for (name, replacement, check) in [
        (
            "webhook-signature",
            "v1,invalid",
            FailedCheck::DeliverySignature,
        ),
        ("webhook-timestamp", "01", FailedCheck::DeliveryFreshness),
        (
            "content-type",
            "application/json; charset=utf-8",
            FailedCheck::DeliveryBinding,
        ),
    ] {
        let mut headers = original.clone();
        headers.insert(name, HeaderValue::from_static(replacement));
        let error = refusal(&headers);
        assert_eq!(error.code, "event-unauthenticated", "{name}");
        assert_eq!(error.check, Some(check), "{name}");
    }
    for name in ["webhook-id", "webhook-timestamp", "webhook-signature"] {
        let mut duplicate = original.clone();
        duplicate.append(name, original[name].clone());
        let mut missing = original.clone();
        missing.remove(name);
        for headers in [missing, duplicate] {
            assert_eq!(
                refusal(&headers).check,
                Some(FailedCheck::DeliverySignature),
                "{name}"
            );
        }
    }
    for (name, replacement) in [
        ("source", "urn:example:another-source"),
        ("type", "another-event-v1"),
        ("dataschema", "urn:example:another-schema"),
    ] {
        let mut other = value.clone();
        other[name] = json!(replacement);
        let (body, headers) = signed(&other);
        assert_eq!(
            verify(&body, &headers).err().unwrap().check,
            Some(FailedCheck::DeliveryBinding),
            "{name}"
        );
    }
}

#[test]
fn an_event_refusal_carries_its_check_in_the_response_extensions() {
    for check in [
        FailedCheck::DeliverySignature,
        FailedCheck::DeliveryFreshness,
        FailedCheck::DeliveryBinding,
    ] {
        let response = event_problem(unauthenticated(check));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.extensions().get::<RefusalNote>().map(|n| n.check),
            Some(check)
        );
    }
}

#[test]
fn an_authentic_release_subject_is_refused_by_name() {
    let mut value = event();
    value["subject"] = json!({"releaseReference":"births/2026-11","releaseVersion":3});
    let (body, headers) = signed(&value);
    let error = verify(&body, &headers).err().unwrap();
    assert_eq!(error.code, "event-invalid");
    assert!(
        error.message.contains("statistical release subject"),
        "the refusal names the subject family: {}",
        error.message
    );
}

#[test]
fn an_authentic_noncanonical_body_is_refused() {
    let value = event();
    let (mut body, _) = signed(&value);
    body.push(b' ');
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let headers = signed_headers(
        &keys(KEY, None),
        value["id"].as_str().unwrap(),
        timestamp,
        &body,
    );
    assert_eq!(verify(&body, &headers).err().unwrap().code, "event-invalid");
}

#[test]
fn the_intake_bound_is_one_mib_and_its_refusal_names_the_limit() {
    assert_eq!(
        MAXIMUM_EVENT_BYTES,
        registry_platform_crypto::delivery_signature::MAX_BODY_BYTES
    );
    // A signed event above the former 64 KiB intake bound and within the
    // structured-value profile is admitted.
    let mut value = event();
    for index in 0..6 {
        value["data"]["values"][format!("field{index}")] = json!("x".repeat(15_000));
    }
    let (body, headers) = signed(&value);
    assert!(body.len() > 65_536);
    verify(&body, &headers).unwrap();
    let error = verify(&vec![b' '; MAXIMUM_EVENT_BYTES + 1], &headers)
        .err()
        .unwrap();
    assert_eq!(error.code, "request.body-too-large");
    assert!(error.message.contains("1048576"), "{}", error.message);
}

#[test]
fn a_signed_event_over_the_value_profile_is_refused_naming_the_bound_and_fix() {
    // The body fits the intake bound and exceeds the 131,072-byte value profile.
    let mut value = event();
    for index in 0..20 {
        value["data"]["values"][format!("field{index}")] = json!("x".repeat(15_000));
    }
    let (body, headers) = signed(&value);
    assert!(body.len() > crate::functions::MAXIMUM_VALUE_BYTES);
    assert!(body.len() <= MAXIMUM_EVENT_BYTES);
    let error = verify(&body, &headers).err().unwrap();
    assert_eq!(error.code, "event-too-large");
    let message = error.message.clone();

    let response = event_problem(error);
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let problem = crate::problem::ProblemCode::EventTooLarge;
    assert_eq!(problem.code(), "event.too-large");
    let detail = problem.detail();
    for bound in [
        format!("{} canonical bytes", crate::functions::MAXIMUM_VALUE_BYTES),
        format!(
            "{} levels of nesting",
            crate::functions::MAXIMUM_VALUE_DEPTH
        ),
        format!("{} values", crate::functions::MAXIMUM_VALUE_NODES),
        format!(
            "{} items per array",
            crate::functions::MAXIMUM_VALUE_ARRAY_ITEMS
        ),
        format!(
            "{} members per object",
            crate::functions::MAXIMUM_VALUE_OBJECT_MEMBERS
        ),
        format!(
            "{} bytes per string",
            crate::functions::MAXIMUM_VALUE_STRING_BYTES
        ),
    ] {
        assert!(detail.contains(&bound), "{bound}: {detail}");
        assert!(message.contains(&bound), "{bound}: {message}");
    }
    assert!(
        detail.contains("project fewer or smaller fields into the event"),
        "{detail}"
    );
}

fn project_text() -> &'static str {
    r#"
apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: record-follow-up, version: v1}
types:
  event:
    type: object
    required: [data]
    properties:
      data:
        type: object
        required: [recordId]
        properties:
          recordId: {type: string, format: uuid}
workflow:
  input:
    type: object
    additionalProperties: false
    required: [recordId]
    properties:
      recordId: {type: string, format: uuid}
  eventTriggers:
    record-saved:
      source: registry
      eventType: contact-created-v1
      dataSchema: urn:example:contact-created:v1
      event: {typeRef: event}
      input:
        type: fields
        fields:
          recordId: {type: input, path: /data/recordId}
  deadlineSeconds: 3600
  start: complete
  steps:
    complete:
      type: finish
      outcome: handled
      output: {type: input}
  outcomes:
    handled:
      type: object
      additionalProperties: false
      required: [recordId]
      properties:
        recordId: {type: string, format: uuid}
"#
}
fn definition(text: &str) -> Definition {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("workflow.yaml"), text).unwrap();
    Definition::load(project.path()).unwrap()
}

fn project_value() -> Value {
    registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(project_text().as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn read_definitions() -> [Definition; 3] {
    let mut project = project_value();
    project["operations"] = json!({"read":{"uses":"breg.read-record/v1","connection":"source"}});
    project["workflow"]["start"] = json!("read");
    project["workflow"]["steps"]["read"] = json!({
        "type":"call","operation":"read","next":"complete",
        "input":{"type":"fields","fields":{
            "collection":{"type":"literal","value":"contacts"},
            "recordId":{"type":"input","path":"/recordId"}
        }}
    });
    let service = definition(&project.to_string());
    project["workflow"]["steps"]["read"]["as"] = json!("party");
    project["workflow"]["actingFor"] = json!({"type":"starter","party":{"input":"/recordId"}});
    let starter = definition(&project.to_string());
    project["workflow"]["actingFor"] = json!({"type":"context"});
    [service, starter, definition(&project.to_string())]
}

#[test]
fn signed_event_maps_a_valid_party_id_but_identifies_the_producer() {
    let (body, headers) = signed(&event());
    let delivery = verify(&body, &headers).unwrap();
    let mut other = event();
    other["data"]["recordId"] = json!(Uuid::new_v4());
    let (body, headers) = signed(&other);
    let other = verify(&body, &headers).unwrap();
    assert_eq!(delivery.actor.subject, other.actor.subject);
    for definition in read_definitions() {
        let trigger = &definition.workflow.event_triggers["record-saved"];
        let input = trigger.map(&definition, &delivery.value).unwrap();
        assert_eq!(input["recordId"], delivery.value["data"]["recordId"]);
    }
}

#[test]
fn authored_event_mapping_is_typed_and_part_of_the_workflow_revision() {
    let first = definition(project_text());
    let trigger = &first.workflow.event_triggers["record-saved"];
    let input = trigger.map(&first, &event()).unwrap();
    assert_eq!(
        input,
        json!({"recordId":"00000000-0000-4000-8000-000000000001"})
    );
    let changed = definition(&project_text().replace("contact-created-v1", "contact-patched-v1"));
    assert_ne!(first.digest, changed.digest);
    let mut invalid = event();
    invalid["data"]["recordId"] = json!("not-a-uuid");
    assert!(trigger.map(&first, &invalid).is_err());
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("workflow.yaml"),
        project_text().replace("path: /data/recordId", "path: /data/missing"),
    )
    .unwrap();
    assert!(
        Definition::load(project.path()).is_err(),
        "the existing typed mapping validator checks event paths"
    );
}

#[test]
fn owner_generated_breg_event_schema_is_validated_without_changing_source_or_revision() {
    let owner_schema: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/product-events/breg-application-created-v1.schema.json"
    ))
    .unwrap();
    let original = canonicalize_json(&owner_schema).unwrap();
    let mut authored = project_value();
    authored["workflow"]["eventTriggers"]["record-saved"]["event"] = json!({
        "type":"object","required":["data"],"properties":{"data":owner_schema}
    });
    let loaded = definition(&authored.to_string());
    let trigger = &loaded.workflow.event_triggers["record-saved"];
    assert_eq!(
        canonicalize_json(&trigger.event["properties"]["data"]).unwrap(),
        original,
        "the governed snapshot retains the exact imported schema shape"
    );
    let mut value = event();
    value["data"]["recordType"] = json!("application");
    value["data"]["values"] = json!({"tenant":"tenant-a"});
    trigger.map(&loaded, &value).unwrap();
    for revision in [
        json!(0),
        json!(1.5),
        json!("1"),
        json!(9_007_199_254_740_992u64),
    ] {
        value["data"]["revision"] = revision;
        assert!(
            trigger.map(&loaded, &value).is_err(),
            "invalid or unsafe producer revisions cannot enter a Run"
        );
    }
    authored["workflow"]["eventTriggers"]["record-saved"]["event"]["properties"]["data"]
        ["properties"]["revision"]["format"] = json!("int32");
    assert_ne!(
        loaded.digest,
        definition(&authored.to_string()).digest,
        "the original numeric annotation stays covered by the Workflow revision"
    );
}

#[cfg(feature = "schema")]
#[test]
fn optional_event_maps_match_parser_and_generated_schema_bounds() {
    fn value(text: &str) -> Value {
        registry_platform_yaml::Reader::new("fixture.yaml")
            .scan(text.as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value()
    }
    fn validator(schema: &Value) -> jsonschema::JSONSchema {
        jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(schema)
            .unwrap()
    }
    let mut runtime = value(include_str!(
        "../../../products/coordinator/examples/delayed-follow-up/runtime.yaml"
    ));
    runtime["eventSources"] = json!({});
    let schema: Value = serde_json::from_str(&crate::runtime::runtime_schema().unwrap()).unwrap();
    assert!(
        validator(&schema).is_valid(&runtime),
        "an explicit empty optional source map means no sources"
    );
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("runtime.yaml");
    std::fs::write(&path, runtime.to_string()).unwrap();
    assert!(crate::runtime::RuntimeConfig::load(&path)
        .unwrap()
        .event_sources
        .is_empty());

    let schema: Value = serde_json::from_str(&crate::authoring::project_schema().unwrap()).unwrap();
    let validator = validator(&schema);
    let mut project = value(project_text());
    let trigger = project["workflow"]["eventTriggers"]["record-saved"].clone();
    let triggers = project["workflow"]["eventTriggers"]
        .as_object_mut()
        .unwrap();
    triggers.clear();
    for index in 0..16 {
        triggers.insert(format!("record-saved-{index}"), trigger.clone());
    }
    assert!(validator.is_valid(&project));
    definition(&project.to_string());
    project["workflow"]["eventTriggers"]
        .as_object_mut()
        .unwrap()
        .insert("record-saved-16".into(), trigger);
    assert!(
        !validator.is_valid(&project),
        "the schema rejects a seventeenth trigger"
    );
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
    assert!(
        Definition::load(root.path()).is_err(),
        "the parser/compiler enforces the same trigger bound"
    );
}

/// A package that is installed already, with this schema at `place`.
fn installed(package: &Definition, place: &str, schema: Value) -> Definition {
    let mut snapshot: Value = serde_json::from_str(&package.snapshot().unwrap()).unwrap();
    *snapshot.pointer_mut(&format!("/workflow/{place}")).unwrap() = schema;
    // A package names the revision of each of its Transforms.
    let sources = snapshot["sources"].clone();
    let transforms = snapshot["workflow"]["functions"].as_object_mut().unwrap();
    for transform in transforms.values_mut() {
        let declared = serde_json::from_value(transform.clone()).unwrap();
        let source = sources[transform["source"].as_str().unwrap()]
            .as_str()
            .unwrap();
        transform["revision"] = json!(crate::functions::revision(&declared, source).unwrap());
    }
    Definition::from_snapshot(&snapshot.to_string()).unwrap()
}

/// A workflow that starts from an event through a Transform, and whose first
/// step waits for a time that another Transform names.
fn transforms_during_a_start() -> Value {
    let mut project = project_value();
    let transform = |entrypoint: &str, input: &Value, output: Value| {
        json!({"runtime":"rhai","source":"functions.rhai","entrypoint":entrypoint,
            "inputs":{"value":input},"output":output})
    };
    let mapping = |transform: &str| json!({"type":"transform","transform":transform,"inputs":{"value":{"type":"input"}}});
    let input = project["workflow"]["input"].clone();
    project["transforms"] = json!({
        "event-input":transform("event_input", &project["types"]["event"], input.clone()),
        "first-due":transform("first_due", &input, json!({"type":"string","format":"date-time"})),
    });
    let workflow = &mut project["workflow"];
    workflow["eventTriggers"]["record-saved"]["input"] = mapping("event-input");
    workflow["start"] = json!("due");
    workflow["steps"]["due"] =
        json!({"type":"wait-until","next":"complete","waitUntil":mapping("first-due")});
    project
}

fn load_with_transforms(project: &Value) -> Result<Definition> {
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("workflow.yaml"), project.to_string()).unwrap();
    let source = r#"
        fn event_input(args) { #{recordId: args.value.data.recordId} }
        fn first_due(args) { "2026-01-01T00:00:00Z" }
    "#;
    std::fs::write(folder.path().join("functions.rhai"), source).unwrap();
    Definition::load(folder.path())
}

/// A workflow like `transforms_during_a_start` that also asks an outside service
/// and waits for a time that comes from the answer.
fn a_schema_in_every_place() -> Value {
    let mut project = transforms_during_a_start();
    let answer = json!({"type":"object","additionalProperties":false,
        "required":["status","body"],"properties":{
            "status":{"type":"integer"},
            "body":{"type":"object","additionalProperties":false,"properties":{}}}});
    project["operations"] = json!({"ask":{
        "uses":"external.get/v1","connection":"directory","responseSchema":answer}});
    let mut later = project["transforms"]["first-due"].clone();
    later["inputs"]["value"] = json!({"operationOutput":"ask"});
    project["transforms"]["later-due"] = later;
    let steps = &mut project["workflow"]["steps"];
    let mut wait = steps["due"].clone();
    wait["waitUntil"]["transform"] = json!("later-due");
    wait["waitUntil"]["inputs"]["value"] = json!({"type":"step","step":"ask"});
    steps["later"] = wait;
    steps["due"]["next"] = json!("ask");
    steps["ask"] = json!({"type":"call","operation":"ask","next":"later",
        "input":{"type":"literal","value":{"path":"entry"}}});
    project
}

/// Every schema of a new package has to be quick to check for every text.
#[test]
fn a_new_package_has_no_word_with_a_slow_check() {
    let slow = [
        (
            json!({"type":"string","pattern":r"^(a|b)\1$"}),
            "pattern",
            "characters around it",
        ),
        (
            json!({"type":"object","patternProperties":{"^(?!x)":{"type":"string"}}}),
            "patternProperties",
            "characters around it",
        ),
        (
            json!({"type":"object","unevaluatedProperties":false}),
            "unevaluatedProperties",
            "additionalProperties",
        ),
        (
            json!({"type":"string","format":"regex"}),
            "format: regex",
            "maxLength",
        ),
        (json!({"$ref":"#/$defs/node"}), "$ref", "levels"),
    ];
    let package = load_with_transforms(&a_schema_in_every_place()).unwrap();
    // Where the author writes the schema, where the package has it, and which
    // place the refusal names.
    for (authored, part, field) in [
        (
            "/types/event",
            "eventTriggers/record-saved/event",
            "/workflow/eventTriggers/record-saved/event",
        ),
        ("/workflow/input", "input", "/workflow/input"),
        (
            "/transforms/event-input/inputs/value",
            "functions/event-input/inputs/value",
            "/transforms/event-input/inputs/value",
        ),
        (
            "/transforms/event-input/output",
            "functions/event-input/output",
            "/transforms/event-input/output",
        ),
        (
            "/transforms/first-due/inputs/value",
            "functions/first-due/inputs/value",
            "/transforms/first-due/inputs/value",
        ),
        (
            "/operations/ask/responseSchema",
            "operations/ask/output",
            "/operations/ask/responseSchema",
        ),
        (
            "/workflow/outcomes/handled",
            "outcomes/handled",
            "/workflow/outcomes/handled",
        ),
    ] {
        let start = !field.starts_with("/operations") && !field.starts_with("/workflow/outcomes");
        for (schema, word, instead) in &slow {
            let mut project = a_schema_in_every_place();
            let checked = project.pointer_mut(authored).unwrap();
            checked["properties"]["note"] = schema.clone();
            if *word == "$ref" {
                checked["$defs"] = json!({"node":{
                    "type":"object","properties":{"next":{"$ref":"#/$defs/node"}}
                }});
            }
            let checked = checked.clone();
            if *word == "$ref" && !start {
                // An ordinary tree, whose `$ref` is below a field.
                let tree = load_with_transforms(&project).unwrap();
                Definition::from_snapshot(&tree.snapshot().unwrap()).unwrap();
                continue;
            }
            let Err(refused) = load_with_transforms(&project) else {
                panic!("a new package accepts {schema} in {field}");
            };
            assert_eq!(
                refused.code, "coordinator.definition.slow-check",
                "{field}: {schema}"
            );
            assert_eq!(refused.field.as_deref(), Some(field));
            let place = if *word == "$ref" {
                "/next"
            } else {
                "/properties/note"
            };
            for named in [*word, place] {
                assert!(refused.message.contains(named), "{}", refused.message);
            }
            let action = refused.suggested_action.as_deref().unwrap();
            assert!(action.contains(instead), "{action}");
            // The Transform that reads the answer has the same schema.
            assert_eq!(refused.diagnostics.len(), 1, "{field}: {schema}");

            // An installed package and its open cases go on.
            if start || part.starts_with("outcomes") {
                installed(&package, part, checked);
            }
        }
    }
    // A Transform later in the case counts as well.
    let mut project = a_schema_in_every_place();
    project["transforms"]["later-due"]["output"]["pattern"] = slow[0].0["pattern"].clone();
    let refused = load_with_transforms(&project).err().unwrap();
    assert_eq!(refused.code, "coordinator.definition.slow-check");
    assert_eq!(
        refused.field.as_deref(),
        Some("/transforms/later-due/output")
    );
    // A list has at most 256 entries here, so `uniqueItems` ends soon. The
    // contract of a review request has it.
    let mut project = project_value();
    project["workflow"]["input"]["properties"]["notes"] =
        json!({"type":"array","uniqueItems":true,"items":{"type":"string","pattern":"^[a-z]+$"}});
    definition(&project.to_string());
}

/// A `$ref` that leads back to itself with the same value, or that cannot be
/// followed. An installed package with one is refused when it is loaded, too.
#[test]
fn no_package_has_a_circular_reference() {
    let text = json!({"type":"string"});
    let load = |schema: &Value| {
        let mut project = project_value();
        // `check` itself looks whether an ending without an output takes `null`.
        let last = &mut project["workflow"]["steps"]["complete"];
        last.as_object_mut().unwrap().remove("output");
        project["workflow"]["outcomes"]["handled"] = schema.clone();
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(folder.path().join("workflow.yaml"), project.to_string()).unwrap();
        Definition::load(folder.path())
    };
    let package = load(&json!({"type":"null"})).unwrap();
    let with = |schema: &Value| {
        let mut snapshot: Value = serde_json::from_str(&package.snapshot().unwrap()).unwrap();
        snapshot["workflow"]["outcomes"]["handled"] = schema.clone();
        snapshot.to_string()
    };
    for (schema, place) in [
        (json!({"anyOf":[text,{"$ref":"# "}]}), "/anyOf/1"),
        (json!({"anyOf":[text,{"$ref":"#"}]}), "/anyOf/1"),
        (json!({"not":{"$ref":"#"}}), "/not"),
        (
            json!({"$ref":"#/$defs/one","$defs":{
                "one":{"anyOf":[text,{"$ref":"#/$defs/two"}]},"two":{"$ref":"#/$defs/one"}}}),
            "/$defs/two",
        ),
        (
            json!({"$ref":"#/$defs/one ","$defs":{"one":{"anyOf":[text,{"$ref":"#/$defs/one "}]}}}),
            "its top level",
        ),
        (
            json!({"$ref":"#/$defs/one","$defs":{"one":{"anyOf":[text,{"$ref":"#/$de\tfs/one"}]}}}),
            "/$defs/one/anyOf/1",
        ),
        (
            json!({"$ref":"#/more","more":{"anyOf":[text,{"$ref":""}]}}),
            "/more/anyOf/1",
        ),
        (
            json!({"$ref":"#/more","more":{"$id":"#one","anyOf":[text,{"$ref":"#one"}]}}),
            "its top level",
        ),
        (
            json!({"$ref":"#/$defs/node","$defs":{"node":{"type":"object","properties":{
                "next":{"$ref":"#/$defs/node","unevaluatedProperties":false}}}}}),
            "/$defs/node/properties/next",
        ),
    ] {
        let Err(refused) = load(&schema) else {
            panic!("a new package accepts {schema}");
        };
        let snapshot = with(&schema);
        let Err(loaded) = Definition::from_snapshot(&snapshot) else {
            panic!("an installed package accepts {schema}");
        };
        for refused in [&refused, &loaded] {
            assert_eq!(
                refused.code, "coordinator.definition.circular-reference",
                "{schema}"
            );
            assert!(refused.message.contains(place), "{}", refused.message);
            assert!(refused.field.as_deref().unwrap().contains("handled"));
        }
        // An operator reads the place and what to write instead.
        let refused = Definition::package_refused(loaded, "sha256:00", &snapshot);
        for named in ["sha256:00", "outcomes.handled", place] {
            assert!(refused.message.contains(named), "{}", refused.message);
        }
        let action = refused.suggested_action.unwrap();
        for named in ["Remove this $ref", "then package and apply it"] {
            assert!(action.contains(named), "{action}");
        }
    }
    // The message also finds an `$id` that is far from the `$ref`.
    let refused =
        load(&json!({"$ref":"#/$defs/one","$defs":{"one":{}},"examples":[{"$id":"one"}]}))
            .err()
            .unwrap();
    let action = refused.suggested_action.unwrap();
    assert!(action.contains("also not in an example"), "{action}");
    // A tree, under a name that a path has to escape.
    let tree = json!({"anyOf":[{"type":"null"},{"$ref":"#/$defs/a~1node"}],"$defs":{"a/node":{
        "type":"object","properties":{"next":{"$ref":"#/$defs/a~1node"}}}}});
    load(&tree).unwrap();
    Definition::from_snapshot(&with(&tree)).unwrap();
}

/// The inputs of a Transform are checked as the fields of one object, so a path
/// can lead to another place there.
#[test]
fn a_transform_has_no_circular_reference() {
    let mut project = transforms_during_a_start();
    let input = &mut project["transforms"]["first-due"]["inputs"]["value"];
    input["properties"]["value"] = json!({"type":"string"});
    input["dependencies"] = json!({"recordId":{"$ref":"#/properties/value"}});
    crate::definition::compile_schema(input).expect("alone it leads to the field");
    let refused = load_with_transforms(&project).err().unwrap();
    assert_eq!(refused.code, "coordinator.definition.circular-reference");
    assert_eq!(
        refused.field.as_deref(),
        Some("/transforms/first-due/inputs")
    );
    let mut project = transforms_during_a_start();
    project["transforms"]["first-due"]["output"] = json!({"not":{"$ref":"#"}});
    let refused = load_with_transforms(&project).err().unwrap();
    assert_eq!(refused.code, "coordinator.definition.circular-reference");
    assert_eq!(
        refused.field.as_deref(),
        Some("/transforms/first-due/output")
    );
}

/// Each of these patterns takes a while with `SLOW_TEXT`. The last branch then
/// takes the text.
fn slow_type(patterns: usize) -> Value {
    let mut branches = vec![json!({"type":"string","pattern":r"^((a|aa)\2?)+$"}); patterns];
    branches.push(json!({"type":"string"}));
    json!({"type":"string","anyOf":branches})
}
const SLOW_TEXT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!";
/// Enough to act during the check.
const LONG: usize = 10;

/// One thread serves everything here. The check of a value in a later step
/// leaves it to the others too.
#[test]
fn others_go_on_during_the_check_of_a_later_step() {
    use crate::contracts::{CompletionContract, OperationContract};
    let package = load_with_transforms(&transforms_during_a_start()).unwrap();
    let slow = slow_type(LONG);
    let transform = |part: &str, schema: Value| {
        let package = installed(&package, &format!("functions/first-due/{part}"), schema);
        move || {
            let inputs = BTreeMap::from([("value".into(), json!(SLOW_TEXT))]);
            package.evaluate("due", &json!(SLOW_TEXT), &inputs).is_ok()
        }
    };
    let outcome = installed(&package, "outcomes/handled", slow.clone());
    let command = OperationContract::new(slow.clone(), json!({}), None, None).unwrap();
    let completion = CompletionContract::new(&slow).unwrap();
    let text = || json!(SLOW_TEXT);
    type Check = Box<dyn FnOnce() -> bool + Send>;
    let checks: [(&str, Check); 4] = [
        ("a Transform", Box::new(transform("inputs/value", slow))),
        (
            "an outcome",
            Box::new(move || outcome.validate_outcome("handled", &text()).is_ok()),
        ),
        (
            "a command",
            Box::new(move || command.check_input(&text()).is_ok()),
        ),
        (
            "a completion",
            Box::new(move || completion.check(&text()).is_ok()),
        ),
    ];
    for (name, check) in checks {
        let service = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let (accepted, other_ended) = service
            .block_on(service.spawn(async move {
                let other = tokio::spawn(async {});
                (check(), other.is_finished())
            }))
            .unwrap();
        assert!(accepted, "{name}");
        assert!(other_ended, "the check of {name} keeps the thread");
    }
}

#[test]
fn a_function_used_only_by_an_event_trigger_is_hash_covered() {
    let project = tempfile::tempdir().unwrap();
    let workflow = project_text()
        .replace(
            "workflow:\n  input:",
            r#"transforms:
  event-input:
    runtime: rhai
    source: functions.rhai
    entrypoint: event_input
    inputs: {event: {typeRef: event}}
    output:
      type: object
      additionalProperties: false
      required: [recordId]
      properties:
        recordId: {type: string, format: uuid}
workflow:
  input:"#,
        )
        .replace(
            r#"      input:
        type: fields
        fields:
          recordId: {type: input, path: /data/recordId}"#,
            r#"      input:
        type: transform
        transform: event-input
        inputs:
          event: {type: input}"#,
        );
    std::fs::write(project.path().join("workflow.yaml"), workflow).unwrap();
    std::fs::write(
        project.path().join("functions.rhai"),
        "fn event_input(args) { #{recordId: args.event.data.recordId} }",
    )
    .unwrap();
    let first = Definition::load(project.path()).unwrap();
    assert!(first.workflow.event_triggers["record-saved"]
        .map(&first, &event())
        .is_ok());
    std::fs::write(
        project.path().join("functions.rhai"),
        "fn event_input(args) { let value = args.event.data.recordId; #{recordId: value} }",
    )
    .unwrap();
    let second = Definition::load(project.path()).unwrap();
    assert_ne!(first.digest, second.digest);
}

#[cfg_attr(not(feature = "postgres-test"), allow(dead_code))]
#[path = "../tests/support/own_database.rs"]
mod own_database;

#[cfg(feature = "postgres-test")]
mod postgres {
    use super::{own_database::OwnDatabase, *};
    use crate::{
        case_reference::CaseReferenceValue,
        protocol::{AdapterSet, CallOutcome, CallRequest},
        runtime::RuntimeConfig,
        store::{Actor, CalendarCheck, Job, RunListFilter, Store},
        worker::Worker,
    };
    use registry_platform_dispatch::postgres::LeasedJob;
    use std::{
        collections::BTreeSet,
        sync::{Arc, Mutex},
    };

    /// Enough for the others to end first.
    const LONGER: usize = 20;

    fn runtime(namespace: &str) -> RuntimeConfig {
        serde_json::from_value(json!({
            "secretProviders":{"environment":{},"file":{"root":"/private/tmp"}},
            "database":{"runtimeUrlRef":"secret:env/COORDINATOR_TEST_DATABASE_URL","migrationUrlRef":"secret:env/COORDINATOR_TEST_DATABASE_URL"},
            "namespace":namespace,
            "eventSources":{"registry":{"source":BREG_SOURCE,"triggers":{"record-follow-up":{"record-saved":{"hmacSha256KeyRef":"secret:file/event-key"}}}}},
            "connections":{"source":{"type":"breg","baseUrl":"http://127.0.0.1:9999","profile":"synthetic-reader",
                "authorization":{"tokenEndpoint":"http://127.0.0.1:9998/token","clientId":"synthetic-client",
                    "clientAssertionAudience":"http://127.0.0.1:9998",
                    "signingKeyRef":"secret:file/client-key","resource":"urn:example:registry","scopes":["records:read"]}}}
        })).unwrap()
    }
    async fn admit(
        store: &Store,
        definition: &Definition,
        runtime: &RuntimeConfig,
        event: VerifiedEvent,
    ) -> Result<Uuid> {
        let trigger = &definition.workflow.event_triggers["record-saved"];
        let binding = runtime.binding_digest_for(&definition.workflow)?;
        store
            .admit_event_owned(
                definition,
                event.value,
                trigger,
                &event.actor,
                &event.key,
                &binding,
                runtime,
                &event.digest,
            )
            .await
    }

    #[tokio::test]
    async fn unverified_start_by_plain_producer_or_signed_event_cannot_admit_or_replay() {
        let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("a disposable PostgreSQL database is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Store::connect(&database, &namespace).await.unwrap();
        store.migrate().await.unwrap();
        let client = store.client().await.unwrap();
        let runtime = runtime(&namespace);
        let [service, starter, context] = read_definitions();
        let binding = runtime.binding_digest_for(&service.workflow).unwrap();
        let (body, headers) = signed(&event());
        let replay = || verify(&body, &headers).unwrap();
        let input = service.workflow.event_triggers["record-saved"]
            .map(&service, &replay().value)
            .unwrap();
        store
            .admit(&service, input.clone(), "producer", "used", &binding)
            .await
            .unwrap();
        // Exact event replay can recover a run across a workflow revision.
        let run = admit(&store, &service, &runtime, replay()).await.unwrap();
        assert_eq!(
            admit(&store, &service, &runtime, replay()).await.unwrap(),
            run
        );

        let mut refusals = Vec::new();
        for (source, definition) in [("starter", &starter), ("context", &context)] {
            runtime.validate_workflow(&definition.workflow).unwrap();
            let plain = |key| store.admit(definition, input.clone(), "producer", key, &binding);
            refusals.push((
                source,
                "producer",
                plain("fresh").await,
                plain("used").await,
            ));
            let (fresh_body, fresh_headers) = signed(&event());
            let fresh = verify(&fresh_body, &fresh_headers).unwrap();
            refusals.push((
                source,
                "event",
                admit(&store, definition, &runtime, fresh).await,
                admit(&store, definition, &runtime, replay()).await,
            ));
        }
        let counts = client
            .query_one(
                "SELECT (SELECT count(*) FROM runs), (SELECT count(*) FROM jobs)",
                &[],
            )
            .await
            .unwrap();
        client
            .batch_execute(&format!("DROP SCHEMA {namespace} CASCADE"))
            .await
            .unwrap();
        assert_eq!(counts.get::<_, i64>(0), 2);
        assert_eq!(counts.get::<_, i64>(1), 2);
        for (source, path, fresh, replay) in refusals {
            let fresh = fresh.expect_err("an unverified start must not create a run");
            let replay = replay.expect_err("an unverified start must not recover a run");
            assert_ne!(
                fresh.code, "definition.abi",
                "{path} must refuse {source} before snapshot"
            );
            assert_eq!(
                fresh.code, replay.code,
                "{path} must refuse {source} before duplicate lookup"
            );
        }
    }

    struct NoEffects {
        runtime: RuntimeConfig,
        digest: String,
    }
    #[async_trait::async_trait]
    impl crate::protocol::AdapterSet for NoEffects {
        fn binding_digest(&self) -> &str {
            &self.digest
        }
        fn binding_digest_for(&self, workflow: &crate::definition::Workflow) -> String {
            self.runtime.binding_digest_for(workflow).unwrap()
        }
        async fn call(&self, _: &crate::protocol::CallRequest) -> crate::protocol::CallOutcome {
            panic!("the synthetic queued Run only finishes locally")
        }
    }

    #[tokio::test]
    async fn removing_event_ingress_preserves_historical_run_inspection_and_dispatch() {
        let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("a disposable real PostgreSQL database is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Store::connect(&database, &namespace).await.unwrap();
        store.migrate().await.unwrap();
        let mut runtime = runtime(&namespace);
        let historical = definition(project_text());
        runtime.validate_workflow(&historical.workflow).unwrap();
        let original_binding = runtime.binding_digest_for(&historical.workflow).unwrap();
        let value = event();
        let (body, headers) = signed(&value);
        let verified = verify(&body, &headers).unwrap();
        let actor = verified.actor.clone();
        let run = admit(&store, &historical, &runtime, verified)
            .await
            .unwrap();
        drop(store);

        runtime.event_sources.clear();
        assert!(
            runtime.validate_workflow(&historical.workflow).is_err(),
            "an active trigger still requires its declared source"
        );
        let mut active = historical.workflow.clone();
        active.event_triggers.clear();
        runtime.validate_workflow(&active).unwrap();
        assert_eq!(
            runtime.binding_digest_for(&historical.workflow).unwrap(),
            original_binding,
            "source removal does not alter the original effect binding identity"
        );
        let reopened = std::sync::Arc::new(Store::connect(&database, &namespace).await.unwrap());
        reopened.check_runtime_bindings(&runtime).await.unwrap();
        reopened
            .inspect_runtime_owned(run, &runtime, &actor)
            .await
            .unwrap();
        let adapters = std::sync::Arc::new(NoEffects {
            digest: runtime.binding_digest().unwrap(),
            runtime,
        });
        let worker = crate::worker::Worker::new(reopened.clone(), adapters);
        assert!(worker.tick().await.unwrap());
        assert_eq!(
            reopened.status(run).await.unwrap().state,
            "finished",
            "the original pinned Run drains after its ingress has been removed"
        );
        let (client, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        client
            .batch_execute(&format!("DROP SCHEMA {namespace} CASCADE"))
            .await
            .unwrap();
    }

    /// One command to an outside service, with what started the run as its
    /// content. A program, an event and the calendar can start it.
    fn command_project() -> Definition {
        let mut project = registry_platform_yaml::Reader::new("workflow.yaml")
            .scan(include_bytes!(
                "../tests/fixtures/external-command/workflow.yaml"
            ))
            .unwrap()
            .unwrap()
            .to_json_value();
        let started_by_event = project_value();
        project["project"]["id"] = json!("record-follow-up");
        project["types"]["event"] = started_by_event["types"]["event"].clone();
        project["types"]
            .as_object_mut()
            .unwrap()
            .remove("fee-input");
        project["transforms"]
            .as_object_mut()
            .unwrap()
            .remove("bill-request");
        let workflow = &mut project["workflow"];
        workflow["eventTriggers"] = started_by_event["workflow"]["eventTriggers"].clone();
        workflow["calendarTriggers"] = json!({"month-start":{"cron":"0 0 1 * *","timezone":"UTC"}});
        workflow["input"] = json!({
            "type":"object","additionalProperties":false,
            "properties":{
                "recordId":{"type":"string","format":"uuid","pattern":"^[0-9a-f-]{36}$","maxLength":36},
                "scheduledAt":{"type":"string","format":"date-time"}
            }
        });
        workflow["caseReference"] = json!({"path":"/recordId","label":"Record number"});
        workflow["steps"]["create"]["input"] = json!({"type":"input"});
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
        std::fs::write(
            root.path().join("functions.rhai"),
            include_str!("../tests/fixtures/external-command/functions.rhai"),
        )
        .unwrap();
        Definition::load(root.path()).unwrap()
    }

    /// An outside service that keeps the key and the content of each command.
    struct Service {
        binding: String,
        commands: Mutex<Vec<(String, Value)>>,
    }
    #[async_trait::async_trait]
    impl AdapterSet for Service {
        fn binding_digest(&self) -> &str {
            &self.binding
        }
        async fn call(&self, request: &CallRequest) -> CallOutcome {
            let key = request.idempotency_key.clone().unwrap();
            let command = (key, request.input.clone());
            self.commands.lock().unwrap().push(command);
            CallOutcome::Success(json!({"status":201,"body":{"billId":"bill-001"}}))
        }
    }

    /// The backup is older than three of the starts, so the restored database
    /// does not know them. The same start makes another run there, but it sends
    /// the command that the service has already, under the same key.
    #[tokio::test]
    async fn a_start_that_comes_again_after_a_restore_sends_the_same_command() {
        let database = OwnDatabase::create().await;
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let definition = command_project();
        let mut runtime = runtime(&namespace);
        let payments = serde_json::from_value(json!({
            "type":"external-http","baseUrl":"http://127.0.0.1:9","paths":["bills/status"],
            "commandPath":"bills","responseSchema":{"type":"object"}
        }))
        .unwrap();
        runtime.connections.insert("payments".into(), payments);
        let binding = runtime.binding_digest_for(&definition.workflow).unwrap();
        let person = json!({"recordId":"00000000-0000-4000-8000-000000000002"});

        let store = Store::connect(&database.url, &namespace).await.unwrap();
        store.migrate().await.unwrap();
        let saved = store
            .admit(&definition, person.clone(), "producer", "saved", &binding)
            .await
            .unwrap();
        store
            .admit_calendar_due(&definition, "month-start", &runtime)
            .await
            .unwrap();
        let client = store.client().await.unwrap();
        client
            .batch_execute("UPDATE calendar_cursors SET cursor_at=cursor_at-interval '40 days'")
            .await
            .unwrap();
        drop((client, store));
        let restored = database.copy().await;

        let (body, headers) = signed(&event());
        let mut before_and_after = Vec::new();
        for url in [&database.url, &restored.url] {
            let store = Arc::new(Store::connect(url, &namespace).await.unwrap());
            let started = store
                .admit(&definition, person.clone(), "producer", "lost", &binding)
                .await
                .unwrap();
            let delivered = verify(&body, &headers).unwrap();
            let by_event = admit(&store, &definition, &runtime, delivered)
                .await
                .unwrap();
            let CalendarCheck::Admitted(planned) = store
                .admit_calendar_due(&definition, "month-start", &runtime)
                .await
                .unwrap()
            else {
                panic!("one planned time is due")
            };
            let service = Arc::new(Service {
                binding: binding.clone(),
                commands: Mutex::default(),
            });
            let worker = Worker::new(store.clone(), service.clone());
            let runs = [started, by_event, planned.run_id];
            for _ in 0..20 {
                if !worker.tick().await.unwrap() {
                    break;
                }
            }
            for run in runs.into_iter().chain([saved]) {
                assert_eq!(store.status(run).await.unwrap().state, "finished");
            }
            // The start of the calendar has no field that an operator knows a
            // case by. Every other start has one, also after the restore.
            let of_person = person["recordId"].as_str();
            let of_event = event()["data"]["recordId"].as_str().map(str::to_owned);
            for (run, reference) in [
                (saved, of_person),
                (started, of_person),
                (by_event, of_event.as_deref()),
                (planned.run_id, None),
            ] {
                let status = store.status(run).await.unwrap();
                assert_eq!(
                    json!(status.case_reference),
                    json!({"label":"Record number","value":reference})
                );
            }
            let operator = Actor {
                issuer: "https://issuer.example.invalid".into(),
                subject: "operator".into(),
                client_id: "operator".into(),
                operator: true,
            };
            let filter = RunListFilter {
                case_reference: CaseReferenceValue::parse(of_person.unwrap()),
                ..RunListFilter::default()
            };
            let workflows = [definition.workflow.id.clone()];
            let page = store
                .list_owned_page(10, None, filter, &operator, &workflows)
                .await
                .unwrap();
            let found: BTreeSet<_> = page.runs.iter().map(|run| run.run_id).collect();
            assert_eq!(found, BTreeSet::from([saved, started]));
            let mut commands = std::mem::take(&mut *service.commands.lock().unwrap());
            commands.sort_by(|one, other| one.0.cmp(&other.0));
            before_and_after.push((runs, commands));
        }
        restored.drop().await;
        database.drop().await;

        let [(runs, commands), (runs_again, commands_again)] = &before_and_after[..] else {
            unreachable!("two databases")
        };
        let keys: BTreeSet<_> = commands.iter().map(|command| &command.0).collect();
        assert_eq!((commands.len(), keys.len()), (4, 4));
        assert_eq!(commands, commands_again);
        for (run, again) in runs.iter().zip(runs_again) {
            assert_ne!(run, again, "the restored database did not know this start");
        }
    }

    #[tokio::test]
    async fn source_alias_rename_recovers_one_original_run_after_restart() {
        let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("a disposable real PostgreSQL database is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Store::connect(&database, &namespace).await.unwrap();
        store.migrate().await.unwrap();
        let mut runtime = runtime(&namespace);
        let original = definition(project_text());
        runtime.validate_workflow(&original.workflow).unwrap();
        let value = event();
        let (body, headers) = signed(&value);
        let run = admit(
            &store,
            &original,
            &runtime,
            verify(&body, &headers).unwrap(),
        )
        .await
        .unwrap();
        drop(store);

        let source = runtime.event_sources.remove("registry").unwrap();
        runtime
            .event_sources
            .insert("renamed-registry".into(), source);
        let renamed = definition(
            &project_text()
                .replace("source: registry", "source: renamed-registry")
                .replace(
                    "{type: input, path: /data/recordId}",
                    "{type: literal, value: '00000000-0000-4000-8000-000000000099'}",
                ),
        );
        runtime.validate_workflow(&renamed.workflow).unwrap();
        assert_ne!(original.digest, renamed.digest);
        let store = Store::connect(&database, &namespace).await.unwrap();
        store.check_runtime_bindings(&runtime).await.unwrap();
        let (body, headers) = signed(&value);
        let trigger = &renamed.workflow.event_triggers["record-saved"];
        let verify_renamed = || {
            verify_delivery(
                &runtime.event_sources[&trigger.source],
                trigger,
                "record-saved",
                &headers,
                &body,
                &keys(KEY, None),
                SystemTime::now(),
            )
            .unwrap()
        };
        let (replay, retry) = tokio::join!(
            admit(&store, &renamed, &runtime, verify_renamed()),
            admit(&store, &renamed, &runtime, verify_renamed()),
        );
        assert_eq!(
            run,
            replay.unwrap(),
            "renaming a local source alias recovers the original Run"
        );
        assert_eq!(
            run,
            retry.unwrap(),
            "concurrent exact retries cannot admit more work"
        );
        assert_eq!(store.list_runs(100).await.unwrap().len(), 1);
        let actor = verify_renamed().actor;
        assert_eq!(
            store.definition_owned(run, &actor).await.unwrap().digest,
            original.digest
        );
        let mut conflict = value.clone();
        conflict["data"]["values"]["name"] = json!("Changed ignored projection");
        let (conflict_body, conflict_headers) = signed(&conflict);
        let conflict = verify_delivery(
            &runtime.event_sources[&trigger.source],
            trigger,
            "record-saved",
            &conflict_headers,
            &conflict_body,
            &keys(KEY, None),
            SystemTime::now(),
        )
        .unwrap();
        assert_eq!(
            admit(&store, &renamed, &runtime, conflict)
                .await
                .unwrap_err()
                .code,
            "start-conflict"
        );

        let mut other = value.clone();
        other["source"] = json!("urn:example:another-authenticated-producer");
        let mut other_source = runtime.event_sources[&trigger.source].clone();
        other_source.source = ExternalId::new(other["source"].as_str().unwrap()).unwrap();
        let (other_body, other_headers) = signed(&other);
        let other = verify_delivery(
            &other_source,
            trigger,
            "record-saved",
            &other_headers,
            &other_body,
            &keys(KEY, None),
            SystemTime::now(),
        )
        .unwrap();
        assert_eq!(
            store
                .status_owned(run, &other.actor)
                .await
                .unwrap_err()
                .code,
            "run-absent",
            "another authenticated URI cannot inspect the original producer's Run"
        );

        let (client, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        let counts = client.query_one(&format!("SELECT (SELECT count(*) FROM {namespace}.runs),(SELECT count(*) FROM {namespace}.jobs)"), &[]).await.unwrap();
        assert_eq!(counts.get::<_, i64>(0), 1);
        assert_eq!(
            counts.get::<_, i64>(1),
            1,
            "alias replay creates no second dispatch job"
        );
        let replay = verify_renamed();
        let store = std::sync::Arc::new(store);
        let adapters = std::sync::Arc::new(NoEffects {
            digest: runtime.binding_digest().unwrap(),
            runtime: runtime.clone(),
        });
        let worker = crate::worker::Worker::new(store.clone(), adapters);
        assert!(worker.tick().await.unwrap());
        let status = store.status_owned(run, &actor).await.unwrap();
        assert_eq!(status.state, "finished");
        assert_eq!(
            status.output,
            Some(json!({"recordId":"00000000-0000-4000-8000-000000000001"})),
            "renamed ingress preserves the original mapped input despite active mapping changes"
        );
        assert_eq!(
            admit(&store, &renamed, &runtime, replay).await.unwrap(),
            run
        );
        assert_eq!(store.list_runs(100).await.unwrap().len(), 1);
        client
            .batch_execute(&format!("DROP SCHEMA {namespace} CASCADE"))
            .await
            .unwrap();
    }

    async fn assert_one_run_for_deliveries(stages: &[(&DeliveryKeys, &[&DeliveryKeys])]) {
        let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("a disposable real PostgreSQL database is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Store::connect(&database, &namespace).await.unwrap();
        store.migrate().await.unwrap();
        let runtime = runtime(&namespace);
        let definition = definition(project_text());
        let value = event();
        let body = canonicalize_json(&value).unwrap();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut prior = None;
        for (receiver, senders) in stages {
            for sender in *senders {
                let headers =
                    signed_headers(sender, value["id"].as_str().unwrap(), timestamp, &body);
                let verified = verify_delivery(
                    &source(),
                    &trigger(),
                    "record-saved",
                    &headers,
                    &body,
                    receiver,
                    SystemTime::now(),
                )
                .unwrap();
                let run = admit(&store, &definition, &runtime, verified)
                    .await
                    .unwrap();
                assert_eq!(*prior.get_or_insert(run), run);
            }
        }
        if stages.len() > 1 {
            let receiver = stages.last().unwrap().0;
            let retired = stages.first().unwrap().0;
            let headers = signed_headers(retired, value["id"].as_str().unwrap(), timestamp, &body);
            let error = verify_delivery(
                &source(),
                &trigger(),
                "record-saved",
                &headers,
                &body,
                receiver,
                SystemTime::now(),
            )
            .err()
            .expect("the retired key must be refused");
            assert_eq!(error.check, Some(FailedCheck::DeliverySignature));
        }
        assert_eq!(store.list_runs(100).await.unwrap().len(), 1);
        let (client, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        client
            .batch_execute(&format!("DROP SCHEMA {namespace} CASCADE"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_repeated_webhook_id_admits_one_run() {
        let initial = keys(KEY, None);
        assert_one_run_for_deliveries(&[(&initial, &[&initial, &initial])]).await;
    }

    #[tokio::test]
    async fn an_event_from_a_rotating_source_is_admitted_once_through_all_three_steps() {
        let initial = keys(KEY, None);
        let overlap = keys(&[0x71; 32], Some(KEY));
        let rotated = keys(&[0x71; 32], None);
        assert_one_run_for_deliveries(&[
            (&initial, &[&initial]),
            (&overlap, &[&initial, &overlap]),
            (&rotated, &[&rotated]),
        ])
        .await;
    }

    fn slow_input(patterns: usize) -> Definition {
        let package = definition(&takes("slow-input").to_string());
        installed(&package, "input/properties/recordId", slow_type(patterns))
    }

    /// A workflow that takes any text, and does not start from an event.
    fn takes(id: &str) -> Value {
        let mut project = project_value();
        project["project"]["id"] = json!(id);
        project.as_object_mut().unwrap().remove("types");
        let workflow = &mut project["workflow"];
        workflow.as_object_mut().unwrap().remove("eventTriggers");
        workflow["input"]["properties"]["recordId"] = json!({"type":"string"});
        workflow["outcomes"]["handled"]["properties"]["recordId"] = json!({"type":"string"});
        project
    }

    /// The same, but its first step waits for a time that a Transform names.
    fn waits_first() -> Definition {
        let mut project = takes("slow-wait");
        project["transforms"] = json!({"first-due":{
            "runtime":"rhai","source":"functions.rhai","entrypoint":"first_due",
            "inputs":{"text":{"type":"string"}},
            "output":{"type":"string","format":"date-time"}
        }});
        project["workflow"]["start"] = json!("due");
        project["workflow"]["steps"]["due"] = json!({
            "type":"wait-until","next":"complete","waitUntil":{
                "type":"transform","transform":"first-due",
                "inputs":{"text":{"type":"input","path":"/recordId"}}
            }
        });
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(folder.path().join("workflow.yaml"), project.to_string()).unwrap();
        let source = "fn first_due(args) { \"2026-01-01T00:00:00Z\" }";
        std::fs::write(folder.path().join("functions.rhai"), source).unwrap();
        let package = Definition::load(folder.path()).unwrap();
        let slow = slow_type(LONGER);
        installed(&package, "functions/first-due/inputs/text", slow)
    }

    async fn empty_store() -> (Arc<Store>, String) {
        let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("a disposable PostgreSQL database is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Store::connect(&database, &namespace).await.unwrap();
        store.migrate().await.unwrap();
        (Arc::new(store), namespace)
    }

    async fn drop_store(store: &Store, namespace: &str) {
        let client = store.client().await.unwrap();
        client
            .batch_execute(&format!("DROP SCHEMA {namespace} CASCADE"))
            .await
            .unwrap();
    }

    type Start = tokio::task::JoinHandle<Result<Uuid>>;

    fn slow_start(store: &Arc<Store>, definition: &Arc<Definition>, key: &str) -> Start {
        let (store, definition, key) = (store.clone(), definition.clone(), key.to_owned());
        tokio::spawn(async move {
            let input = json!({"recordId":SLOW_TEXT});
            store
                .admit(&definition, input, "producer", &key, "synthetic")
                .await
        })
    }

    /// Start `definition` with the slow text, and come back during its check,
    /// which takes at least one second.
    async fn start_slowly(store: &Arc<Store>, definition: &Arc<Definition>, key: &str) -> Start {
        let start = slow_start(store, definition, key);
        tokio::time::sleep(Duration::from_millis(200)).await;
        start
    }

    /// The service has one thread here. During the check it answers the others
    /// and saves a start of another workflow.
    /// `binding` is that of the running service.
    async fn others_go_on_beside(store: Arc<Store>, slow: Start, binding: String) {
        let others = tokio::spawn({
            let store = store.clone();
            async move {
                assert!(store.list_runs(100).await.unwrap().is_empty());
                let quick = definition(&takes("quick").to_string());
                let input = json!({"recordId":"one"});
                store
                    .admit(&quick, input, "producer", "quick", &binding)
                    .await
            }
        })
        .await;
        let overtaken = slow.is_finished();
        slow.await.unwrap().unwrap();
        others.unwrap().expect("the other start is saved");
        assert!(!overtaken, "the others end before the check");
        // The time of a case starts after its check.
        let runs = store.list_runs(100).await.unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[1].workflow, "quick");
        assert!(runs[1].admitted_at < runs[0].admitted_at);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn other_starts_go_on_during_the_check_of_an_input() {
        for slow in [slow_input(LONGER), waits_first()] {
            let (store, namespace) = empty_store().await;
            let start = start_slowly(&store, &Arc::new(slow), "slow").await;
            others_go_on_beside(store.clone(), start, "synthetic".into()).await;
            drop_store(&store, &namespace).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn other_starts_go_on_during_the_check_of_an_event_and_of_its_input() {
        let mut project = project_value();
        let text = json!({"type":"string"});
        project["types"]["event"]["properties"]["data"]["properties"]["recordId"] = text.clone();
        project["workflow"]["input"]["properties"]["recordId"] = text.clone();
        project["workflow"]["outcomes"]["handled"]["properties"]["recordId"] = text;
        for place in ["eventTriggers/record-saved/event/properties/data", "input"] {
            let (store, namespace) = empty_store().await;
            let runtime = runtime(&namespace);
            let place = format!("{place}/properties/recordId");
            let package = definition(&project.to_string());
            let slow = installed(&package, &place, slow_type(LONGER));
            let mut value = event();
            value["data"]["recordId"] = json!(SLOW_TEXT);
            let (body, headers) = signed(&value);
            let delivery = verify(&body, &headers).unwrap();
            let quick = definition(&takes("quick").to_string());
            let binding = runtime.binding_digest_for(&quick.workflow).unwrap();
            let start = tokio::spawn({
                let store = store.clone();
                async move { admit(&store, &slow, &runtime, delivery).await }
            });
            tokio::time::sleep(Duration::from_millis(200)).await;
            others_go_on_beside(store.clone(), start, binding).await;
            drop_store(&store, &namespace).await;
        }
    }

    /// A person sends a held wait on its way again. Its time comes from a
    /// Transform whose check takes a while.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn other_starts_go_on_during_the_retry_of_a_wait() {
        let (store, namespace) = empty_store().await;
        let slow = Arc::new(waits_first());
        let run = slow_start(&store, &slow, "slow").await.unwrap().unwrap();
        store
            .client()
            .await
            .unwrap()
            .batch_execute(&format!(
                "UPDATE {namespace}.jobs SET state='dead-lettered',attempt=1,next_attempt_at=NULL,
                 attempt_started_at=NULL,lease_expires_at=NULL,lease_token=NULL,delivered_at=NULL,
                 dead_lettered_at=transaction_timestamp(),expired_at=NULL WHERE run_id='{run}'"
            ))
            .await
            .unwrap();
        let retry = tokio::spawn({
            let store = store.clone();
            async move { store.retry_same(run, "synthetic").await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let quick = Arc::new(definition(&takes("quick").to_string()));
        let started = slow_start(&store, &quick, "quick").await.unwrap();
        let overtaken = retry.is_finished();
        retry.await.unwrap().unwrap();
        started.expect("the other start is saved");
        assert!(!overtaken, "the other start ends before the check");
        assert_eq!(store.status(run).await.unwrap().state, "running");
        drop_store(&store, &namespace).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_check_of_a_start_keeps_no_connection() {
        let (store, namespace) = empty_store().await;
        let slow = Arc::new(slow_input(LONG));
        // The pool has ten connections, and a check keeps none of them.
        let starts: Vec<_> = (0..10)
            .map(|n| slow_start(&store, &slow, &format!("slow-{n}")))
            .collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(store.is_ready().await.unwrap());
        let saved = store.list_runs(100).await.unwrap().len();
        for start in starts {
            start.await.unwrap().unwrap();
        }
        assert!(saved < 10, "the service answers during the checks");
        assert_eq!(store.list_runs(100).await.unwrap().len(), 10);
        drop_store(&store, &namespace).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_equal_starts_that_are_checked_at_once_are_one_case() {
        let (store, namespace) = empty_store().await;
        let slow = Arc::new(slow_input(LONG));
        let first = start_slowly(&store, &slow, "same").await;
        let second = start_slowly(&store, &slow, "same").await;
        let run = first.await.unwrap().unwrap();
        assert_eq!(second.await.unwrap().unwrap(), run);
        assert_eq!(store.list_runs(100).await.unwrap().len(), 1);
        drop_store(&store, &namespace).await;
    }

    /// The state of the service is read under the lock, after the check.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_is_refused_when_the_service_changes_during_its_check() {
        let slow = Arc::new(slow_input(LONG));
        for (change, code) in [
            ("active_flows_digest='replacement'", "store-unavailable"),
            ("restore_hold=true", "restore-hold"),
            ("admissions_hold=true", "restore-admissions-held"),
        ] {
            let (store, namespace) = empty_store().await;
            let client = store.client().await.unwrap();
            let set = |change| format!("UPDATE {namespace}.control SET {change} WHERE id");
            client
                .batch_execute(&set("active_flows_digest='current'"))
                .await
                .unwrap();
            let current = Store::clone(&store).with_workflows_digest("current".into());
            let start = start_slowly(&Arc::new(current), &slow, "slow").await;
            client.batch_execute(&set(change)).await.unwrap();
            assert_eq!(start.await.unwrap().unwrap_err().code, code);
            assert!(store.list_runs(100).await.unwrap().is_empty());
            drop_store(&store, &namespace).await;
        }
    }

    /// Only the lookup under the lock says whether the service takes a start.
    #[tokio::test]
    async fn a_hold_is_named_before_an_input_that_does_not_fit() {
        let (store, namespace) = empty_store().await;
        let definition = definition(&takes("quick").to_string());
        let start = || store.admit(&definition, json!({}), "producer", "key", "synthetic");
        assert_eq!(start().await.unwrap_err().code, "definition.input");
        let client = store.client().await.unwrap();
        client
            .batch_execute(&format!(
                "UPDATE {namespace}.control SET admissions_hold=true WHERE id"
            ))
            .await
            .unwrap();
        assert_eq!(start().await.unwrap_err().code, "restore-admissions-held");
        drop_store(&store, &namespace).await;
    }

    #[tokio::test]
    async fn a_refused_input_and_a_refused_event_leave_both_entries_in_the_journal() {
        use crate::{
            protected_state::StateKeys,
            store::{parse_audit_entry, StoreSecurity},
        };
        use registry_platform_audit::{AuditPhase, AuditProfile, AuditWriter};

        let journal = tempfile::NamedTempFile::new().unwrap();
        let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("a disposable PostgreSQL database is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let security = StoreSecurity {
            database_id: namespace.clone(),
            keys: StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x22; 32]).unwrap(),
            audit: AuditWriter::from_line_sink(
                Box::new(journal.reopen().unwrap()),
                registry_platform_config::Posture::Production,
            ),
            audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
                vec![0x33; 32],
            ))
            .unwrap(),
        };
        let store = Store::open(&database, &namespace, security, None)
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let definition = definition(project_text());
        let mut value = event();
        value["data"]["recordId"] = json!("input-canary");
        let (body, headers) = signed(&value);
        let delivery = verify(&body, &headers).unwrap();
        let input = json!({"recordId":"input-canary"});
        let refused = store
            .admit_owned(&definition, input, &delivery.actor, "key", "synthetic")
            .await;
        assert_eq!(refused.unwrap_err().code, "definition.input");
        let refused = admit(&store, &definition, &runtime(&namespace), delivery).await;
        assert_eq!(refused.unwrap_err().code, "event-invalid");

        let content = std::fs::read_to_string(journal.path()).unwrap();
        assert!(!content.contains("input-canary"));
        let entries: Vec<_> = content
            .lines()
            .map(|line| parse_audit_entry(line.as_bytes()).unwrap())
            .map(|entry| (entry.record["action"].clone(), entry.phase))
            .collect();
        let expected = ["admit", "event-admit"].map(|action| {
            [
                (json!(action), AuditPhase::Request),
                (json!(action), AuditPhase::Response),
            ]
        });
        assert_eq!(entries, expected.concat());
        drop_store(&store, &namespace).await;
    }

    #[tokio::test]
    async fn a_known_event_returns_its_case_although_its_schema_refuses_it_now() {
        let (store, namespace) = empty_store().await;
        let runtime = runtime(&namespace);
        let value = event();
        let deliver = |value: &Value| {
            let (body, headers) = signed(value);
            verify(&body, &headers).unwrap()
        };
        let first = definition(project_text());
        let run = admit(&store, &first, &runtime, deliver(&value))
            .await
            .unwrap();
        let mut project = project_value();
        project["types"]["event"]["properties"]["data"]["properties"]["recordId"] =
            json!({"type":"string","maxLength":1});
        let stricter = definition(&project.to_string());
        assert_eq!(
            admit(&store, &stricter, &runtime, deliver(&value))
                .await
                .unwrap(),
            run
        );
        admit(&store, &stricter, &runtime, deliver(&event()))
            .await
            .expect_err("the schema refuses a new event");
        assert_eq!(store.list_runs(100).await.unwrap().len(), 1);
        drop_store(&store, &namespace).await;
    }

    #[tokio::test]
    async fn event_admission_is_atomic_deduplicated_and_recovers_after_restart_and_activation() {
        let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("a disposable real PostgreSQL database is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Store::connect(&database, &namespace).await.unwrap();
        store.migrate().await.unwrap();
        let runtime = runtime(&namespace);
        let first = definition(project_text());
        let value = event();
        let (body, headers) = signed(&value);
        let (run, duplicate) = tokio::join!(
            admit(&store, &first, &runtime, verify(&body, &headers).unwrap()),
            admit(&store, &first, &runtime, verify(&body, &headers).unwrap())
        );
        let run = run.unwrap();
        assert_eq!(
            run,
            duplicate.unwrap(),
            "concurrent deliveries atomically admit one Run"
        );
        assert_eq!(store.list_runs(100).await.unwrap().len(), 1);
        drop(store);
        let reopened = Store::connect(&database, &namespace).await.unwrap();
        let (body, headers) = signed(&value);
        let replay = admit(
            &reopened,
            &first,
            &runtime,
            verify(&body, &headers).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(run, replay);
        let changed_definition = definition(&project_text().replace(
            "{type: input, path: /data/recordId}",
            "{type: literal, value: '00000000-0000-4000-8000-000000000099'}",
        ));
        assert_ne!(first.digest, changed_definition.digest);
        let replay = admit(
            &reopened,
            &changed_definition,
            &runtime,
            verify(&body, &headers).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            run, replay,
            "exact historical event returns its original pinned Run across mapping activation"
        );
        let mut conflict = value.clone();
        conflict["data"]["values"]["name"] = json!("Changed ignored projection");
        let (body, headers) = signed(&conflict);
        let refused = admit(
            &reopened,
            &first,
            &runtime,
            verify(&body, &headers).unwrap(),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code, "start-conflict");
        let mut invalid = event();
        invalid["data"]["recordId"] = json!("synthetic-invalid-input");
        let (body, headers) = signed(&invalid);
        assert!(admit(
            &reopened,
            &first,
            &runtime,
            verify(&body, &headers).unwrap()
        )
        .await
        .is_err());
        assert_eq!(
            reopened.list_runs(100).await.unwrap().len(),
            1,
            "refusals create no Run or dispatch job"
        );
        let (client, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        let counts = client.query_one(&format!("SELECT (SELECT count(*) FROM {namespace}.runs),(SELECT count(*) FROM {namespace}.jobs)"),&[]).await.unwrap();
        assert_eq!(counts.get::<_, i64>(0), 1);
        assert_eq!(
            counts.get::<_, i64>(1),
            1,
            "Run and initial job commit once together"
        );
        client.batch_execute(&format!("CREATE FUNCTION {namespace}.reject_event_job() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic job insertion failure'; END $$; CREATE TRIGGER reject_event_job BEFORE INSERT ON {namespace}.jobs FOR EACH ROW EXECUTE FUNCTION {namespace}.reject_event_job();")).await.unwrap();
        let later = event();
        let (body, headers) = signed(&later);
        assert!(admit(
            &reopened,
            &first,
            &runtime,
            verify(&body, &headers).unwrap()
        )
        .await
        .is_err());
        let count = client
            .query_one(&format!("SELECT count(*) FROM {namespace}.runs"), &[])
            .await
            .unwrap()
            .get::<_, i64>(0);
        assert_eq!(
            count, 1,
            "failed job insertion rolls back Run admission in real PostgreSQL"
        );
        client.batch_execute(&format!("DROP TRIGGER reject_event_job ON {namespace}.jobs; DROP FUNCTION {namespace}.reject_event_job();")).await.unwrap();
        let fresh = admit(
            &reopened,
            &first,
            &runtime,
            verify(&body, &headers).unwrap(),
        )
        .await
        .unwrap();
        assert_ne!(fresh, run, "the rolled-back event identity was not spent");
        let verified = verify(&body, &headers).unwrap();
        reopened
            .cancel_owned(
                fresh,
                &verified.actor,
                &crate::reason::CoordinatorReason {
                    reason_code: crate::reason::CoordinatorReasonCode::RequestWithdrawn,
                    operator_reference: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            admit(&reopened, &first, &runtime, verified).await.unwrap(),
            fresh,
            "replay cannot undo cancellation or admit new work"
        );
        client
            .batch_execute(&format!("DROP SCHEMA {namespace} CASCADE"))
            .await
            .unwrap();
    }

    fn proposal_submitted(proposal: Uuid, version: u32, revision: u64) -> Value {
        let id = Uuid::new_v4().to_string();
        json!({
            "id":id,"type":"proposal.submitted","source":BREG_SOURCE,
            "time":"2020-01-01T00:00:00.123Z",
            "subject":{"proposalReference":format!("/v1/proposals/{proposal}"),"proposalRevision":revision},
            "dataschema":"https://id.registrystack.org/contracts/breg/proposal-event/v1",
            "data":{"actionId":"held-application","actionRevision":format!("sha256:{}", "1".repeat(64)),
                "proposalId":proposal,"submissionVersion":version,"revision":revision,
                "fromState":"draft","state":"submitted","transition":"submitted",
                "effectDigest":format!("sha256:{}", "2".repeat(64)),"authorityKind":"caller",
                "systemApplyGrantRevision":null,"turn":"official"},
            "causation":{"root":id,"hop":0}
        })
    }

    fn proposal_hold_definition() -> Definition {
        let mut data: Value = serde_json::from_str(include_str!(
            "../../../products/breg/generated/event-schemas/proposal-lifecycle.schema.json"
        ))
        .unwrap();
        data.as_object_mut().unwrap().remove("$id");
        data.as_object_mut().unwrap().remove("$schema");
        let mut project = project_value();
        let event = &mut project["workflow"]["eventTriggers"]["record-saved"];
        event["eventType"] = json!("proposal.submitted");
        event["dataSchema"] =
            json!("https://id.registrystack.org/contracts/breg/proposal-event/v1");
        event["event"] = json!({"type":"object","required":["data"],"properties":{"data":data}});
        event["input"]["fields"]["recordId"]["path"] = json!("/data/proposalId");
        definition(&project.to_string())
    }

    async fn release_held_submission(
        store: &Store,
        client: &mut tokio_postgres::Client,
        namespace: &str,
        proposal: Uuid,
        version: i64,
        job: &LeasedJob<Job>,
        attempt: Uuid,
    ) -> std::result::Result<Uuid, &'static str> {
        if store.before_io(job, None).await.unwrap().is_err() {
            return Err("run-lease-not-current");
        }
        let tx = client.transaction().await.unwrap();
        // Only the host's leased job supplies identity to the proof. The
        // workflow input does not participate in admission provenance.
        let run = job.key.id();
        let provenance = tx
            .query_opt(
                &format!(
                    "SELECT event_binding FROM {namespace}.runs
                     WHERE run_id=$1 AND start_identity=$2"
                ),
                &[&run, &job.job.start_identity],
            )
            .await
            .unwrap()
            .and_then(|row| row.get::<_, Option<String>>(0))
            .ok_or("run-not-event-admitted")?;
        let row = tx
            .query_opt(
                &format!(
                    "SELECT expected_run_id,expected_event_binding,release_attempt,review_receipt
                     FROM {namespace}.synthetic_held_submissions
                     WHERE proposal_id=$1 AND submission_version=$2 FOR UPDATE"
                ),
                &[&proposal, &version],
            )
            .await
            .unwrap()
            .ok_or("hold-absent")?;
        if row.get::<_, Uuid>(0) != run || row.get::<_, String>(1) != provenance {
            return Err("run-does-not-own-hold");
        }
        if let Some(release_attempt) = row.get::<_, Option<Uuid>>(2) {
            return if release_attempt == attempt {
                Ok(row.get::<_, Option<Uuid>>(3).unwrap())
            } else {
                Err("hold-already-released")
            };
        }
        let receipt = Uuid::new_v4();
        tx.execute(
            &format!(
                "INSERT INTO {namespace}.synthetic_open_reviews
                 (receipt_id,proposal_id,submission_version) VALUES ($1,$2,$3)"
            ),
            &[&receipt, &proposal, &version],
        )
        .await
        .unwrap();
        let updated = tx
            .execute(
                &format!(
                    "UPDATE {namespace}.synthetic_held_submissions SET release_attempt=$3,review_receipt=$4
                     WHERE proposal_id=$1 AND submission_version=$2"
                ),
                &[&proposal, &version, &attempt, &receipt],
            )
            .await
            .unwrap();
        assert_eq!(updated, 1);
        tx.commit().await.unwrap();
        Ok(receipt)
    }

    /// This proves live Coordinator signature verification, durable event admission and a
    /// PostgreSQL release invariant. The BReg hold, command handoff, Casework request and UX are
    /// deliberately simulated; this is not a production BReg release implementation or claim.
    #[tokio::test]
    async fn held_proposal_release_requires_the_exact_event_run_and_version_and_opens_once() {
        let database = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("a disposable real PostgreSQL database is required");
        let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
        let store = Store::connect(&database, &namespace).await.unwrap();
        store.migrate().await.unwrap();
        let runtime = runtime(&namespace);
        let definition = proposal_hold_definition();
        let trigger = &definition.workflow.event_triggers["record-saved"];
        let verify = |value: &Value| {
            let (body, headers) = signed(value);
            verify_delivery(
                &source(),
                trigger,
                "record-saved",
                &headers,
                &body,
                &keys(KEY, None),
                SystemTime::now(),
            )
            .unwrap()
        };
        let proposal = Uuid::new_v4();
        let current = proposal_submitted(proposal, 2, 2);
        let input = trigger.map(&definition, &current).unwrap();
        let run = admit(&store, &definition, &runtime, verify(&current))
            .await
            .unwrap();
        let (mut client, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            connection.await.unwrap();
        });
        client
            .batch_execute(&format!(
                "CREATE TABLE {namespace}.synthetic_held_submissions (
                    proposal_id uuid NOT NULL, submission_version bigint NOT NULL,
                    expected_run_id uuid NOT NULL, expected_event_binding text NOT NULL,
                    release_attempt uuid, review_receipt uuid,
                    PRIMARY KEY(proposal_id,submission_version)
                 );
                 CREATE TABLE {namespace}.synthetic_open_reviews (
                    receipt_id uuid PRIMARY KEY, proposal_id uuid NOT NULL,
                    submission_version bigint NOT NULL, UNIQUE(proposal_id,submission_version)
                 );"
            ))
            .await
            .unwrap();
        let event_binding: String = client
            .query_one(
                &format!("SELECT event_binding FROM {namespace}.runs WHERE run_id=$1"),
                &[&run],
            )
            .await
            .unwrap()
            .get::<_, Option<String>>(0)
            .unwrap();
        client
            .execute(
                &format!(
                    "INSERT INTO {namespace}.synthetic_held_submissions
                     (proposal_id,submission_version,expected_run_id,expected_event_binding)
                     VALUES ($1,2,$2,$3)"
                ),
                &[&proposal, &run, &event_binding],
            )
            .await
            .unwrap();
        drop(store);

        let reopened = Store::connect(&database, &namespace).await.unwrap();
        assert_eq!(
            admit(&reopened, &definition, &runtime, verify(&current))
                .await
                .unwrap(),
            run,
            "exact redelivery after reopening keeps the original Run"
        );
        let older = proposal_submitted(proposal, 1, 1);
        assert_eq!(
            trigger.map(&definition, &older).unwrap(),
            input,
            "the signed versions intentionally have identical authored Workflow input"
        );
        let older_run = admit(&reopened, &definition, &runtime, verify(&older))
            .await
            .unwrap();
        let binding = runtime.binding_digest_for(&definition.workflow).unwrap();
        let manual_run = reopened
            .admit(
                &definition,
                input,
                "same-service-connection",
                "manual-run",
                &binding,
            )
            .await
            .unwrap();
        let dispatcher = reopened.dispatcher().unwrap();
        let mut jobs = BTreeMap::new();
        for _ in 0..3 {
            let job = dispatcher.claim().await.unwrap().leased().unwrap();
            assert!(jobs.insert(job.key.id(), job).is_none());
        }
        let owner = &jobs[&run];
        let attempt = Uuid::new_v4();
        let release =
            async |client: &mut tokio_postgres::Client, version, job: &LeasedJob<Job>, attempt| {
                release_held_submission(
                    &reopened, client, &namespace, proposal, version, job, attempt,
                )
                .await
            };
        assert_eq!(
            release(&mut client, 2, &jobs[&manual_run], attempt).await,
            Err("run-not-event-admitted")
        );
        assert_eq!(
            release(&mut client, 2, &jobs[&older_run], attempt).await,
            Err("run-does-not-own-hold")
        );
        assert_eq!(
            release(&mut client, 1, owner, attempt).await,
            Err("hold-absent")
        );
        let mut replaced_lease = owner.clone();
        replaced_lease.lease_token = Uuid::new_v4();
        assert_eq!(
            release(&mut client, 2, &replaced_lease, attempt).await,
            Err("run-lease-not-current")
        );
        let receipt = release(&mut client, 2, owner, attempt).await.unwrap();
        assert_eq!(
            release(&mut client, 2, owner, attempt).await.unwrap(),
            receipt
        );
        assert_eq!(
            release(&mut client, 2, owner, Uuid::new_v4()).await,
            Err("hold-already-released")
        );
        assert_eq!(
            client
                .query_one(
                    &format!("SELECT count(*) FROM {namespace}.synthetic_open_reviews"),
                    &[]
                )
                .await
                .unwrap()
                .get::<_, i64>(0),
            1
        );
        client
            .batch_execute(&format!("DROP SCHEMA {namespace} CASCADE"))
            .await
            .unwrap();
    }
}
