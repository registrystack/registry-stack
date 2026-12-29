// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::{BTreeMap, BTreeSet};

use registry_breg::api::VerifiedRequestClaims;
use registry_breg::compiler::{compile_project, compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_project_json, ModuleAssetSource};
use registry_breg_client::{
    BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey, BRegListRequest, BRegProblemCode,
    BRegRecordFormat, BRegRecordOptions, BRegRelationshipListRequest,
};
use serde_json::{json, Value};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sdk_relationship_continuation_keeps_source_path_authority_and_target_projection() {
    let fixture = client_http::ClientFixture::start(compiled_registry(), claims()).await;
    let client = &fixture.http.client;
    let contract = client.registry_contract(Some("operator")).await.unwrap();
    let household_create = create_binding(&contract.value, "records.household.create", "operator");
    let person_create = create_binding(&contract.value, "records.person.create", "operator");
    let membership_create =
        create_binding(&contract.value, "records.membership.create", "operator");

    let household = client
        .create_record(
            &household_create,
            &create(json!({"householdCode":"HH-1"})),
            &key("relationship-household"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let mut linked_ids = BTreeSet::new();
    for index in 1..=3 {
        let person = client
            .create_record(
                &person_create,
                &create(json!({
                    "personCode": format!("P-{index}"),
                    "sensitiveNote": format!("private-{index}")
                })),
                &key(&format!("relationship-person-{index}")),
                BRegRecordFormat::Json,
            )
            .await
            .unwrap();
        linked_ids.insert(person.value.data.record_id.clone());
        client
            .create_record(
                &membership_create,
                &create(json!({
                    "household": household.value.data.record_id,
                    "person": person.value.data.record_id
                })),
                &key(&format!("relationship-membership-{index}")),
                BRegRecordFormat::Json,
            )
            .await
            .unwrap();
    }
    let unlinked = client
        .create_record(
            &person_create,
            &create(json!({
                "personCode":"P-4",
                "sensitiveNote":"private-4"
            })),
            &key("relationship-unlinked-person"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();

    let direct = client
        .list_records(
            "people",
            &BRegListRequest::default().options(
                BRegRecordOptions::default()
                    .access_profile("operator")
                    .unwrap()
                    .select(["sensitiveNote"])
                    .unwrap(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(direct.value.value.items.len(), 4);
    assert!(direct.value.value.items.iter().any(|record| {
        record.record_id == unlinked.value.data.record_id
            && record.domain_data == BTreeMap::from([("sensitiveNote".into(), json!("private-4"))])
    }));
    assert!(direct
        .value
        .value
        .items
        .iter()
        .all(|record| !record.domain_data.contains_key("personCode")));

    let openapi: Value = serde_json::from_slice(
        &fixture
            .registry
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let selectable = openapi["paths"]["/v1/records/households/{record_id}/people"]["get"]
        ["x-registry-queryProfiles"]["operator"]["selectableProperties"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field.as_str().unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(selectable, BTreeSet::from(["personCode"]));
    let default_page = client
        .list_relationship_records(
            "households",
            &household.value.data.record_id,
            "people",
            &BRegRelationshipListRequest::default().options(
                BRegRecordOptions::default()
                    .access_profile("operator")
                    .unwrap(),
            ),
        )
        .await
        .unwrap();
    let mut default_ids = BTreeSet::new();
    for record in default_page.value.value.items {
        assert!(default_ids.insert(record.record_id));
        assert_eq!(
            record
                .domain_data
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            selectable,
        );
    }
    assert_eq!(default_ids, linked_ids);

    let request = BRegRelationshipListRequest::default()
        .options(
            BRegRecordOptions::default()
                .access_profile("operator")
                .unwrap()
                .select(["personCode"])
                .unwrap(),
        )
        .orderby("personCode")
        .unwrap()
        .count(true)
        .limit(1)
        .unwrap();
    let mut page = client
        .list_relationship_records(
            "households",
            &household.value.data.record_id,
            "people",
            &request,
        )
        .await
        .unwrap();
    let first_continuation = page
        .value
        .continuation
        .as_ref()
        .expect("one-row relationship page has a continuation")
        .projection();
    assert_eq!(first_continuation.collection.route, "households");
    assert_eq!(first_continuation.path_route, "people");
    assert_eq!(
        first_continuation.root_record_identifier,
        household.value.data.record_id
    );
    assert_eq!(
        first_continuation.collection.record_type_identifier,
        "person"
    );
    assert_eq!(
        first_continuation.collection.access_profile.as_deref(),
        Some("operator")
    );
    assert_eq!(page.value.value.extensions.get("count"), Some(&json!(3)));

    let mut seen = BTreeSet::new();
    loop {
        assert_eq!(page.value.value.meta.record_type_id, "person");
        assert_eq!(page.value.value.items.len(), 1);
        let record = &page.value.value.items[0];
        assert!(seen.insert(record.record_id.clone()));
        assert_eq!(record.domain_data.len(), 1);
        assert!(record.domain_data.contains_key("personCode"));
        assert!(!record.domain_data.contains_key("sensitiveNote"));
        let Some(continuation) = page.value.continuation.as_ref() else {
            break;
        };
        page = client
            .continue_relationship_list(continuation)
            .await
            .unwrap();
    }
    assert_eq!(seen, linked_ids);
    assert!(!seen.contains(&unlinked.value.data.record_id));
    let refused = client
        .list_relationship_records(
            "households",
            &household.value.data.record_id,
            "people",
            &relationship_request("operator", "sensitiveNote"),
        )
        .await
        .expect_err("an explicit select cannot exceed the path's classification ceiling");
    assert_eq!(refused.status(), Some(400));
    fixture.finish().await;
}

/// A list permission without a readable field answers no list. It still admits
/// its profile to the read paths it names, and its Record type to the metadata.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_path_answers_under_a_list_permission_without_a_readable_field() {
    let mut project: Value = serde_json::from_str(UNGRANTED_TARGET_PROJECT).unwrap();
    project["accessProfiles"]["path-reader"] = json!({
        "principalClaim": "registry_principal",
        "requiredScopes": ["registry.read"], "requiredPurposes": ["case-management"],
        "permissions": {"records": [{
            "recordType": "household", "rowBoundaries": "unrestricted", "operations": ["list"],
            "readPaths": [{"path": "people", "readableFields": ["person-code"]}]
        }]}
    });
    let fixture = client_http::ClientFixture::start(
        compile(&project.to_string(), "path-reader project"),
        claims(),
    )
    .await;
    let client = &fixture.http.client;
    let operator = client.registry_contract(Some("operator")).await.unwrap();
    let writer = client.registry_contract(Some("writer")).await.unwrap();
    let household = client
        .create_record(
            &create_binding(&operator.value, "records.household.create", "operator"),
            &create(json!({"householdCode":"HH-1"})),
            &key("path-reader-household"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let person = client
        .create_record(
            &create_binding(&writer.value, "records.person.create", "writer"),
            &create(json!({"personCode":"P-1"})),
            &key("path-reader-person"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    client
        .create_record(
            &create_binding(&writer.value, "records.membership.create", "writer"),
            &create(json!({
                "household": household.value.data.record_id,
                "person": person.value.data.record_id
            })),
            &key("path-reader-membership"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();

    let page = client
        .list_relationship_records(
            "households",
            &household.value.data.record_id,
            "people",
            &relationship_request("path-reader", "personCode"),
        )
        .await
        .expect("the path grant alone authorizes the read");
    assert_eq!(page.value.value.items.len(), 1);
    assert_eq!(
        page.value.value.items[0].record_id,
        person.value.data.record_id
    );

    let refused = client
        .list_records(
            "households",
            &BRegListRequest::default().options(
                BRegRecordOptions::default()
                    .access_profile("path-reader")
                    .unwrap(),
            ),
        )
        .await
        .expect_err("a list that can return no field is refused");
    assert_eq!(refused.status(), Some(400));
    assert_eq!(refused.problem_code(), Some(BRegProblemCode::QueryInvalid));

    let metadata = client.registry_contract(Some("path-reader")).await.unwrap();
    assert_eq!(
        metadata.value.record_surface("household"),
        Some(("households", "test-dataset"))
    );
    fixture.finish().await;
}

/// #1391: a read path answers on the source profile's path grant, so a
/// profile with no permission entry at all for the path's target entity
/// still reads what the generated target policy authorizes. A profile that
/// does not declare the path is concealed as an unknown path (BREG-SEC-21).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_path_answers_when_the_profile_has_no_entry_for_its_target_entity() {
    let fixture = client_http::ClientFixture::start(
        compile(UNGRANTED_TARGET_PROJECT, "ungranted-target project"),
        claims(),
    )
    .await;
    let client = &fixture.http.client;
    let operator = client.registry_contract(Some("operator")).await.unwrap();
    let writer = client.registry_contract(Some("writer")).await.unwrap();
    let household = client
        .create_record(
            &create_binding(&operator.value, "records.household.create", "operator"),
            &create(json!({"householdCode":"HH-1"})),
            &key("ungranted-household"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let person = client
        .create_record(
            &create_binding(&writer.value, "records.person.create", "writer"),
            &create(json!({"personCode":"P-1"})),
            &key("ungranted-person"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    client
        .create_record(
            &create_binding(&writer.value, "records.membership.create", "writer"),
            &create(json!({
                "household": household.value.data.record_id,
                "person": person.value.data.record_id
            })),
            &key("ungranted-membership"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let unlinked = client
        .create_record(
            &create_binding(&writer.value, "records.person.create", "writer"),
            &create(json!({"personCode":"P-2"})),
            &key("ungranted-unlinked-person"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();

    let page = client
        .list_relationship_records(
            "households",
            &household.value.data.record_id,
            "people",
            &relationship_request("operator", "personCode"),
        )
        .await
        .expect("the path grant alone authorizes the target read");
    assert_eq!(page.value.value.meta.record_type_id, "person");
    assert_eq!(page.value.value.items.len(), 1);
    let record = &page.value.value.items[0];
    assert_eq!(record.record_id, person.value.data.record_id);
    assert_ne!(record.record_id, unlinked.value.data.record_id);
    assert_eq!(
        record.domain_data,
        BTreeMap::from([("personCode".into(), json!("P-1"))])
    );

    let undeclared = client
        .list_relationship_records(
            "households",
            &household.value.data.record_id,
            "people",
            &relationship_request("viewer", "personCode"),
        )
        .await
        .expect_err("a profile without the path grant is refused");
    assert_eq!(undeclared.status(), Some(403));
    assert_eq!(
        undeclared.problem_code(),
        Some(BRegProblemCode::ProfileNotAuthorized)
    );
    let unknown = client
        .list_relationship_records(
            "households",
            &household.value.data.record_id,
            "no-such-path",
            &relationship_request("operator", "personCode"),
        )
        .await
        .expect_err("an unknown path is refused");
    assert_eq!(unknown.status(), Some(404));
    assert_eq!(
        unknown.problem_code(),
        Some(BRegProblemCode::ResourceNotFound)
    );
    fixture.finish().await;
}

fn relationship_request(profile: &str, field: &str) -> BRegRelationshipListRequest {
    BRegRelationshipListRequest::default().options(
        BRegRecordOptions::default()
            .access_profile(profile)
            .unwrap()
            .select([field])
            .unwrap(),
    )
}

fn compile(source: &str, label: &str) -> registry_breg::CompiledRegistry {
    let project = parse_project_json(source.as_bytes())
        .unwrap_or_else(|error| panic!("{label} parses: {error:?}"));
    compile_project(&project, &[], CompileProfile::Authoring)
        .unwrap_or_else(|error| panic!("{label} compiles: {error:?}"))
}

const UNGRANTED_TARGET_PROJECT: &str = r#"{"datasets":{"test-dataset": {}},
  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
  "kind":"BRegProject",
  "project":{"id":"ungranted-read-path-target","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://fixture.example.test"},
  "recordTypes":{
    "household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable","classification":"restricted",
      "fields":[{"id":"household-code","type":"string","required":true,"maximumLength":64,"classification":"restricted"}],
      "readPaths":[{"id":"people","through":"membership","to":"person","route":"people"}]
    },
    "membership": {"primaryDataset":"test-dataset","route":"memberships","mutationMode":"mutable","classification":"restricted",
      "fields":[
        {"id":"household","type":"reference","target":"household","required":true,"classification":"restricted"},
        {"id":"person","type":"reference","target":"person","required":true,"classification":"restricted"}
      ]
    },
    "person": {"primaryDataset":"test-dataset","route":"people","mutationMode":"mutable","classification":"restricted",
      "fields":[{"id":"person-code","type":"string","required":true,"maximumLength":64,"classification":"restricted"}]
    }
  },
  "accessProfiles":{
    "operator": {"default":true,"principalClaim":"registry_principal",
      "requiredScopes":["registry.read"],"requiredPurposes":["case-management"],
      "permissions":{
        "records":[
          {
            "recordType":"household","rowBoundaries":"unrestricted","operations":["create","get","list"],
            "readableFields":["household-code"],"writableFields":["household-code"],
            "readPaths":[{"path":"people","readableFields":["person-code"]}]
          }
        ]
      }
    },
    "writer": {"principalClaim":"registry_principal",
      "requiredScopes":["registry.read"],"requiredPurposes":["case-management"],
      "permissions":{
        "records":[
          {"recordType":"person","rowBoundaries":"unrestricted","operations":["create","get","list"],"readableFields":["person-code"],"writableFields":["person-code"]},
          {"recordType":"household","rowBoundaries":"unrestricted","operations":["get"],"readableFields":[]},
          {"recordType":"membership","rowBoundaries":"unrestricted","operations":["create"],"readableFields":["household","person"],"writableFields":["household","person"]}
        ]
      }
    },
    "viewer": {"principalClaim":"registry_principal",
      "requiredScopes":["registry.read"],"requiredPurposes":["case-management"],
      "permissions":{
        "records":[
          {"recordType":"household","rowBoundaries":"unrestricted","operations":["get","list"],"readableFields":["household-code"]}
        ]
      }
    }
  }
}"#;

fn create_binding(
    metadata: &registry_breg_client::BRegMetadata,
    operation_id: &str,
    access_profile: &str,
) -> registry_breg_client::BRegCreateBinding {
    let BRegDirectWrite::Create(binding) = metadata
        .select_direct_write(operation_id, access_profile)
        .unwrap()
    else {
        panic!("{operation_id} is a create binding")
    };
    binding
}

fn create(value: Value) -> BRegCreateRequest {
    let Value::Object(data) = value else {
        unreachable!("test create payload is an object")
    };
    BRegCreateRequest::new(data).unwrap()
}

fn key(value: &str) -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(value).unwrap()
}

fn claims() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "relationship-reader",
        BTreeSet::from(["registry.read".to_owned()]),
        Some("case-management".into()),
        BTreeMap::new(),
    )
    .unwrap()
}

fn compiled_registry() -> registry_breg::CompiledRegistry {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"client-relationships","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://fixture.example.test"},
          "recordTypes":{
            "household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable","classification":"restricted",
              "fields":[{"id":"household-code","type":"string","required":true,"maximumLength":64,"classification":"restricted"}],
              "readPaths":[{"id":"people","through":"membership","to":"person","route":"people"}]
            },
            "membership": {"primaryDataset":"test-dataset","route":"memberships","mutationMode":"mutable","classification":"restricted",
              "fields":[
                {"id":"household","type":"reference","target":"household","required":true,"classification":"restricted"},
                {"id":"person","type":"reference","target":"person","required":true,"classification":"restricted"}
              ]
            },
            "person": {"primaryDataset":"test-dataset","route":"people","mutationMode":"mutable","classification":"restricted",
              "derived":[{"id":"population","sql":"population.sql","key":"id","fields":[{"id":"population","type":"int64","classification":"restricted"}]}],
              "fields":[
                {"id":"person-code","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                {"id":"sensitive-note","type":"string","required":true,"maximumLength":64,"classification":"restricted"}
              ]
            }
          },
          "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal",
            "requiredScopes":["registry.read"],"requiredPurposes":["case-management"],
            "permissions":{
              "records":[
                {
                  "recordType":"household","rowBoundaries":"unrestricted","operations":["create","get","list"],
                  "readableFields":["household-code"],"writableFields":["household-code"],
                  "readPaths":[{"path":"people","readableFields":{"upToClassification":"internal"},"sortableFields":["person-code"],"allowCount":true}]
                },
                {"recordType":"membership","rowBoundaries":"unrestricted","operations":["create"],"readableFields":["household","person"],"writableFields":["household","person"]},
                {
                  "recordType":"person","rowBoundaries":"unrestricted","operations":["create","get","list"],
                  "readableFields":["sensitive-note"],"writableFields":["person-code","sensitive-note"]
                }
              ]
            }
          }}
        }"#,
    )
    .expect("relationship SDK project parses");
    // The relationship projection, ordering, and count only need stored
    // columns. An unrelated derived relation must not run its cardinality check.
    let assets = [ModuleAssetSource {
        module: None,
        path: "population.sql".to_owned(),
        bytes: b"SELECT p.id AS id, 1::bigint AS population FROM registry_source.person p CROSS JOIN registry_source.person AS other".to_vec(),
    }];
    compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring)
        .expect("relationship SDK project compiles")
}
