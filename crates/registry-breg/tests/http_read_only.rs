// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "runtime")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header::CONTENT_TYPE, Method, Request, StatusCode};
use registry_breg::api::{
    router, HeldReadResponse, HttpService, ReadRuntimeIdentity, ReadServiceError, ReadinessProbe,
    RecordReadKind, RecordReadRequest, RecordReadService, RevisionReadRefusal, RevisionReadRequest,
    RevisionReadService, ServiceFuture, SnapshotReadRequest, SnapshotReadService,
    VerifiedClaimValue, VerifiedRequestClaims,
};
use registry_breg::artifacts::REGISTRY_METADATA_ARTIFACT_PATH;
use registry_breg::contract::{ModuleAssetSource, Operation};
use registry_breg::cursor::CursorCodec;
use registry_breg::cursor::{CursorAdapter, CursorRepresentation};
use registry_breg::problem::ProblemCode;
use registry_breg::query;
use registry_breg::runtime_config::PublicOrigin;
use registry_breg::{
    compile_project, compile_project_with_assets, parse_project_yaml, CompileProfile,
};
use registry_platform_canonical_json::parse_json_strict;
use serde_json::{json, Value};
use tower::Service as _;
use zeroize::Zeroizing;

#[path = "../src/query.rs"]
mod strict_query;

// Exercise the crate-private ingestion and task-context enumerations without
// exposing them through the library's public API.
#[path = "../src/logical_names.rs"]
pub mod logical_names;
#[path = "../src/problem_location.rs"]
pub mod problem_location;

#[path = "support/required_filters.rs"]
mod required_filters_support;

const PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: read-surface
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
recordTypes:
  case:
    primaryDataset: test-dataset
    route: cases
    mutationMode: mutable
    tombstone: true
    batch: {maximumItems: 10, maximumBytes: 65536}
    classification: public
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
      - {id: secret, type: string, required: true, maximumLength: 100, classification: restricted}
      - {id: jurisdiction, type: string, required: true, maximumLength: 32, classification: internal}
  protected-note:
    primaryDataset: test-dataset
    route: notes
    mutationMode: create-only
    classification: restricted
    fields:
      - {id: text, type: text, required: true, maximumLength: 200, classification: restricted}
datasets:
  test-dataset: {}

accessProfiles:
  public:
    default: true
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: case
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [label]
          filterableFields: [label]
          sortableFields: [label]
  caseworker:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management]
    permissions:
      records:
        - recordType: case
          operations: [create, get, list, patch, tombstone, batch, revisions]
          allowCount: true
          readableFields: [label, secret, jurisdiction]
          writableFields: [label, secret, jurisdiction]
          filterableFields: [label, jurisdiction]
          sortableFields: [label]
          rowBoundaries:
            - {field: jurisdiction, claim: jurisdictions, operator: in}
        - recordType: protected-note
          rowBoundaries: unrestricted
          operations: [create, get, list]
          readableFields: [text]
          writableFields: [text]
"#;

const LOOKUP_PATH_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: lookup-path-surface
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
recordTypes:
  household:
    primaryDataset: test-dataset
    route: households
    mutationMode: mutable
    tombstone: true
    classification: restricted
    fields:
      - {id: household-code, type: string, required: true, maximumLength: 64, classification: restricted}
      - {id: administrative-area, type: string, required: true, maximumLength: 64, classification: restricted}
      - {id: local-household-number, type: int64, required: true, classification: restricted}
      - {id: private-note, type: string, required: false, maximumLength: 64, classification: restricted}
    lookups:
      - {id: by-household-code, fields: [household-code]}
      - {id: by-local-reference, fields: [administrative-area, local-household-number]}
      - {id: by-private-note, fields: [private-note]}
    readPaths:
      - {id: people, through: membership, to: person, route: people}
  membership:
    primaryDataset: test-dataset
    route: memberships
    mutationMode: mutable
    classification: restricted
    fields:
      - {id: household, type: reference, target: household, required: true, classification: restricted}
      - {id: person, type: reference, target: person, required: true, classification: restricted}
  person:
    primaryDataset: test-dataset
    route: people
    mutationMode: mutable
    classification: restricted
    fields:
      - {id: person-code, type: string, required: true, maximumLength: 64, classification: restricted}
      - {id: sensitive-note, type: string, required: false, maximumLength: 64, classification: restricted}
datasets:
  test-dataset: {}

accessProfiles:
  operator:
    default: true
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management]
    permissions:
      records:
        - recordType: household
          rowBoundaries: unrestricted
          operations: [get, lookup, list]
          readableFields: [household-code, administrative-area, local-household-number]
          filterableFields: [household-code, administrative-area, local-household-number]
          sortableFields: [household-code]
          lookups:
            - {selector: by-household-code, valueOrigin: request}
            - {selector: by-local-reference, valueOrigin: request}
          readPaths:
            - path: people
              readableFields: [person-code]
              filterableFields: [person-code]
              sortableFields: [person-code]
              allowCount: true
        - recordType: person
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [sensitive-note]
          filterableFields: [sensitive-note]
          sortableFields: [sensitive-note]
  viewer:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management]
    permissions:
      records:
        - recordType: household
          operations: [get, lookup]
          readableFields: [household-code]
          rowBoundaries:
            - {field: id, claim: household_id, operator: equals}
          lookups:
            - selector: by-household-code
              valueOrigin: verified-claim
              claimMapping: {household-code: household_code}
"#;

const DERIVED_DISCOVERY_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: derived-discovery
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
recordTypes:
  benefit-record:
    primaryDataset: test-dataset
    route: benefit-records
    mutationMode: mutable
    classification: restricted
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: restricted}
    derived:
      - id: eligibility
        sql: sql/eligibility.sql
        key: id
        fields:
          - id: eligibility-score
            type: int64
            classification: restricted
            label: Reviewed eligibility score
            description: Calculated eligibility points.
datasets:
  test-dataset: {}

accessProfiles:
  operator:
    default: true
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management]
    permissions:
      records:
        - recordType: benefit-record
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [label, eligibility-score]
"#;

const DISCOVERY_MATRIX_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: discovery-matrix
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
  timezone: UTC
recordTypes:
  public-record:
    primaryDataset: test-dataset
    route: public-records
    mutationMode: mutable
    classification: public
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
      - {id: restricted-canary-field, type: string, maximumLength: 100, classification: restricted}
  protected-ledger:
    primaryDataset: test-dataset
    route: classified-records
    mutationMode: mutable
    classification: restricted
    fields:
      - {id: classified-status, type: vocabulary-code, vocabulary: classified-status-vocabulary, required: true, classification: restricted}
      - {id: valid-from, type: date, required: true, classification: restricted}
      - {id: valid-to, type: date, classification: restricted}
    temporal:
      startField: valid-from
      endField: valid-to
    constraints:
      - {type: temporal-non-overlap, scopeFields: [classified-status], startField: valid-from, endField: valid-to}
    hooks:
      - id: classified-created-event
        phase: after
        trigger: created
        projection: [classified-status, valid-from]
        handler:
          type: url
          destinationId: classified-operations-destination
datasets:
  test-dataset: {}

accessProfiles:
  public:
    default: true
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: public-record
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [label]
          filterableFields: [label]
          sortableFields: [label]
  caseworker:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management]
    permissions:
      records:
        - recordType: public-record
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [label, restricted-canary-field]
          filterableFields: [label]
          sortableFields: [label]
        - recordType: protected-ledger
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [classified-status, valid-from, valid-to]
          filterableFields: [classified-status]
          sortableFields: [valid-from]
vocabularies:
  classified-status-vocabulary:
    values: [sealed-canary-value, retired-canary-value]
"#;

const LOGICAL_SCHEMA_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: logical-schema-surface
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
recordTypes:
  logical-record:
    primaryDataset: test-dataset
    route: logical-records
    mutationMode: mutable
    classification: public
    fields:
      - {id: household-code, type: string, required: true, maximumLength: 64, classification: public}
      - {id: household-kind-code, apiName: householdKind, type: vocabulary-code, vocabulary: household-kind, required: true, classification: public}
      - {id: private-canary-field, apiName: privateCanary, type: string, required: true, maximumLength: 64, classification: restricted}
datasets:
  test-dataset: {}

accessProfiles:
  public:
    default: true
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: logical-record
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [household-code, household-kind-code]
vocabularies:
  household-kind:
    values: [single, extended]
"#;

const METADATA_LABEL_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: metadata-labels
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
  timezone: UTC
manifestProjection:
  accessProfile: operator
  classificationCeiling: public
  catalog:
    baseUrl: https://metadata-labels.example.test
    title: Metadata Labels
    publisher: {id: metadata-labels-authority, name: Publisher}
  datasets:
    - {id: test-dataset, title: Metadata Labels, owner: Publisher, status: active}
  dataServices:
    - id: metadata-labels-data-service
      title: Metadata Labels
      endpointUrl: https://metadata-labels.example.test
      servesDatasets: [test-dataset]
  authorities: [{id: metadata-labels-authority, name: Publisher}]
  publicServices: [{id: metadata-labels-service, title: Metadata Labels, competentAuthority: metadata-labels-authority}]
  distributions: []
  entities:
    - id: permit
      identifiers:
        - {field: display-token, kind: display}
recordTypes:
  permit:
    primaryDataset: test-dataset
    route: permits
    mutationMode: mutable
    classification: public
    fields:
      - {id: import-source, type: string, required: true, maximumLength: 64, classification: public}
      - {id: source-record-id, type: string, required: true, maximumLength: 64, classification: public}
      - {id: permit-number, type: string, required: true, maximumLength: 64, classification: public}
      - {id: display-token, type: string, required: true, maximumLength: 64, classification: public}
      - {id: hidden-permit-key, type: string, required: true, maximumLength: 64, classification: public}
      - {id: valid-from, type: date, required: true, classification: public}
      - {id: valid-to, type: date, classification: public}
    temporal:
      startField: valid-from
      endField: valid-to
    constraints:
      - {type: unique, fields: [hidden-permit-key]}
      - {type: unique, fields: [permit-number, valid-from]}
      - {type: unique, fields: [import-source, source-record-id]}
      - {type: temporal-non-overlap, scopeFields: [permit-number], startField: valid-from, endField: valid-to}
  inspection:
    primaryDataset: test-dataset
    route: inspections
    mutationMode: mutable
    classification: public
    fields:
      - {id: import-source, type: string, required: true, maximumLength: 64, classification: public}
      - {id: source-record-id, type: string, required: true, maximumLength: 64, classification: public}
      - {id: inspection-code, type: text, required: true, maximumLength: 64, classification: public}
      - {id: hidden-inspection-key, type: string, required: true, maximumLength: 64, classification: public}
      - {id: valid-from, type: date, required: true, classification: public, validTimeRole: valid-from}
      - {id: valid-to, type: date, classification: public, validTimeRole: valid-to}
    temporal:
      startField: valid-from
      endField: valid-to
    constraints:
      - {type: unique, fields: [hidden-inspection-key, valid-from]}
      - {type: unique, fields: [inspection-code, valid-from]}
      - {type: unique, fields: [import-source, source-record-id]}
      - {type: temporal-non-overlap, scopeFields: [inspection-code], startField: valid-from, endField: valid-to}
  finding:
    primaryDataset: test-dataset
    route: findings
    mutationMode: mutable
    classification: public
    fields:
      - {id: inspection, type: reference, target: inspection, required: true, classification: public}
  certificate:
    primaryDataset: test-dataset
    route: certificates
    mutationMode: mutable
    classification: public
    fields:
      - {id: import-source, type: string, required: true, maximumLength: 64, classification: public}
      - {id: certificate-code, type: text, required: true, maximumLength: 64, classification: public}
      - {id: hidden-certificate-key, type: string, required: true, maximumLength: 64, classification: public}
    constraints:
      - {type: unique, fields: [hidden-certificate-key]}
      - {type: unique, fields: [certificate-code]}
datasets:
  test-dataset: {}

accessProfiles:
  operator:
    default: true
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: permit
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [import-source, source-record-id, permit-number, display-token, valid-from, valid-to]
        - recordType: inspection
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [import-source, source-record-id, inspection-code, valid-from, valid-to]
          filterableFields: [inspection-code]
          sortableFields: [inspection-code]
        - recordType: finding
          rowBoundaries: unrestricted
          operations: [get]
          readableFields: [inspection]
        - recordType: certificate
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [import-source, certificate-code]
  redacted-reader:
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: inspection
          rowBoundaries: unrestricted
          operations: [get]
          readableFields: [import-source, valid-from]
        - recordType: finding
          rowBoundaries: unrestricted
          operations: [get]
          readableFields: [inspection]
"#;

const SPATIAL_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: spatial-read-surface
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
recordTypes:
  site:
    primaryDataset: test-dataset
    route: sites
    mutationMode: mutable
    classification: public
    fields:
      - {id: code, type: string, required: true, maximumLength: 64, classification: public}
      - {id: location, type: crs84-point, precision: 6, required: false, classification: public}
    geojson:
      geometryField: location
datasets:
  test-dataset: {}

accessProfiles:
  map-reader:
    default: true
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: site
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [code, location]
          filterableFields: [code]
          spatialQueries:
            bbox:
              maximumLongitudeSpanDegrees: 2
              maximumLatitudeSpanDegrees: 2
  tabular:
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: site
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [code]
"#;

#[derive(Default)]
struct RecordingReadService {
    calls: AtomicUsize,
    refusals: AtomicUsize,
    refusal_fails: AtomicBool,
    requests: Mutex<Vec<RecordReadRequest>>,
}

#[derive(Default)]
struct RecordingRevisionReadService {
    calls: AtomicUsize,
    refusals: AtomicUsize,
    refusal_fails: AtomicBool,
    requests: Mutex<Vec<RevisionReadRequest>>,
}

#[derive(Default)]
struct RecordingSnapshotReadService {
    requests: Mutex<Vec<SnapshotReadRequest>>,
    refusals: AtomicUsize,
    refusal_fails: AtomicBool,
}

impl SnapshotReadService for RecordingSnapshotReadService {
    fn list(
        &self,
        request: SnapshotReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
        self.requests.lock().unwrap().push(request);
        Box::pin(async { Ok(held(json!({"items": [], "snapshot": "test-reference"}))) })
    }

    fn refusal(
        &self,
        _: registry_breg::api::RecordReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        self.refusals.fetch_add(1, Ordering::SeqCst);
        let fails = self.refusal_fails.load(Ordering::SeqCst);
        Box::pin(async move {
            if fails {
                Err(ReadServiceError::Unavailable)
            } else {
                Ok(())
            }
        })
    }
}

const SNAPSHOT_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: snapshot-surface, version: "1", defaultLanguage: en, canonicalBaseIri: https://authoring.example.test, timezone: UTC}
recordTypes:
  assignment:
    primaryDataset: test-dataset
    route: assignments
    mutationMode: mutable
    tombstone: true
    classification: restricted
    temporal: {startField: starts, endField: ends}
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: restricted}
      - {id: jurisdiction, type: string, required: true, maximumLength: 32, classification: restricted}
      - {id: starts, type: date, required: true, classification: restricted}
      - {id: ends, type: date, classification: restricted}
datasets:
  test-dataset: {}

accessProfiles:
  history:
    default: true
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management]
    permissions:
      records:
        - recordType: assignment
          operations: [snapshot]
          readableFields: [label, starts, ends]
          filterableFields: [label]
          sortableFields: [label]
          allowCount: true
          rowBoundaries:
            - {field: jurisdiction, claim: jurisdictions, operator: in}
  live-only:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    permissions:
      records:
        - recordType: assignment
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [label, starts, ends]
  revision-only:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    permissions:
      records:
        - recordType: assignment
          rowBoundaries: unrestricted
          operations: [revisions]
          revisionAccess: true
          readableFields: [label]
"#;

fn snapshot_harness(
    source: &str,
    assets: &[ModuleAssetSource],
) -> (
    axum::Router,
    Arc<RecordingReadService>,
    Arc<RecordingSnapshotReadService>,
) {
    let project = parse_project_yaml(source.as_bytes()).unwrap();
    let registry = Arc::new(
        compile_project_with_assets(&project, &[], assets, CompileProfile::Authoring)
            .expect("snapshot project compiles"),
    );
    let records = Arc::new(RecordingReadService::default());
    let snapshots = Arc::new(RecordingSnapshotReadService::default());
    let service = HttpService::new(
        registry,
        read_identity(),
        records.clone(),
        Arc::new(ControlledReadiness(AtomicBool::new(true))),
        cursor_codec(),
    )
    .with_snapshots(snapshots.clone());
    (router(Arc::new(service)), records, snapshots)
}

#[tokio::test]
async fn snapshot_route_requires_its_own_current_authority_and_never_calls_live_reads() {
    let (app, records, snapshots) = snapshot_harness(SNAPSHOT_PROJECT, &[]);
    let metadata = body_json(
        send_to(
            &app,
            Method::GET,
            "/v1/registry?accessProfile=history",
            Some(caseworker_claims("case-management")),
        )
        .await,
    )
    .await;
    let operation = metadata_operation(&metadata, "records.assignment.snapshot");
    assert_eq!(operation["query"]["temporal"]["mode"], "snapshot");
    assert_eq!(
        operation["query"]["temporal"]["snapshot"],
        json!({
            "parameter": "snapshot",
            "required": false,
            "schema": {"type": "string", "maxLength": registry_breg::query::MAX_OPAQUE_VALUE_BYTES},
        })
    );
    assert_eq!(
        operation["query"]["temporal"]["validAt"],
        json!({
            "parameter": "validAt",
            "required": false,
            "schema": {"type": "string", "format": "date"},
        })
    );
    assert_eq!(
        operation["request"]["queryParameters"],
        json!([
            "$count", "$filter", "$orderby", "$select", "cursor", "limit", "snapshot", "validAt"
        ])
    );
    for (suffix, claims) in [
        ("", Some(public_claims())),
        ("", Some(caseworker_claims("wrong-purpose"))),
        (
            "?accessProfile=live-only",
            Some(caseworker_claims("case-management")),
        ),
        (
            "?accessProfile=revision-only",
            Some(caseworker_claims("case-management")),
        ),
        ("?snapshot=private-canary", Some(public_claims())),
    ] {
        let response = send_to(
            &app,
            Method::GET,
            &format!("/v1/records/assignments:snapshot{suffix}"),
            claims,
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(!String::from_utf8(body_bytes(response).await)
            .unwrap()
            .contains("canary"));
    }
    assert!(snapshots.requests.lock().unwrap().is_empty());
    let response = send_to(&app, Method::GET,
        "/v1/records/assignments:snapshot?validAt=2026-06-05&$select=label&$filter=label%20eq%20'A'&limit=3&$count=true",
        Some(caseworker_claims("case-management"))).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    {
        let requests = snapshots.requests.lock().unwrap();
        let request = requests.last().unwrap();
        assert_eq!(
            request.plan.kind,
            registry_breg::model::CompiledQueryKind::Snapshot
        );
        assert_eq!(request.plan.temporal_instant.as_deref(), Some("2026-06-05"));
        assert_eq!(
            request.selected_fields,
            BTreeSet::from(["label".to_owned()])
        );
        assert_eq!(request.maximum_records, 4);
        assert!(request.plan.include_count);
        assert_eq!(request.context.row_boundaries().len(), 1);
    }
    assert_eq!(records.calls.load(Ordering::SeqCst), 0);
    assert_eq!(records.refusals.load(Ordering::SeqCst), 0);
    snapshots.refusal_fails.store(true, Ordering::SeqCst);
    let response = send_to(
        &app,
        Method::GET,
        "/v1/records/assignments:snapshot",
        Some(caseworker_claims("wrong-purpose")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    // A caller that presents no credential is refused as unauthenticated
    // before any access profile is consulted, so its refusal never reaches the
    // refusal audit.
    let before = snapshots.refusals.load(Ordering::SeqCst);
    let response = send_to(&app, Method::GET, "/v1/records/assignments:snapshot", None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(snapshots.refusals.load(Ordering::SeqCst), before);
}

#[tokio::test]
async fn discovery_conceals_the_registry_from_callers_without_a_visible_surface() {
    // A profile that admits every authenticated principal gives each of them
    // the discovery surface, and a caller without a credential none of it.
    let open = Harness::new(true);
    for uri in ["/openapi.json", "/v1/registry"] {
        let response = open.send(Method::GET, uri, Some(public_claims())).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert!(
            body_json(response)
                .await
                .to_string()
                .contains("read-surface"),
            "{uri}"
        );
        let response = open.send(Method::GET, uri, None).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        assert!(
            !body_json(response)
                .await
                .to_string()
                .contains("read-surface"),
            "{uri}"
        );
    }

    // A caller no profile admits is refused a record route with 403 and
    // receives the concealed 404 on discovery surfaces.
    let (app, records, snapshots) = snapshot_harness(SNAPSHOT_PROJECT, &[]);
    let record_route = send_to(
        &app,
        Method::GET,
        "/v1/records/assignments:snapshot",
        Some(public_claims()),
    )
    .await;
    assert_eq!(record_route.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        problem_shape(record_route).await["code"],
        "profile.not-authorized"
    );
    let mut concealed_shape = None;
    for uri in ["/openapi.json", "/v1/registry", "/v1/schemas/assignment"] {
        let response = send_to(&app, Method::GET, uri, Some(public_claims())).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        let shape = problem_shape(response).await;
        assert_eq!(shape["code"], "resource.not-found", "{uri}");
        if let Some(expected) = &concealed_shape {
            assert_eq!(&shape, expected, "{uri}");
        } else {
            concealed_shape = Some(shape);
        }
    }

    // A caller with a visible surface still receives both discovery documents.
    let claims = Some(caseworker_claims("case-management"));
    let metadata = send_to(
        &app,
        Method::GET,
        "/v1/registry?accessProfile=history",
        claims.clone(),
    )
    .await;
    assert_eq!(metadata.status(), StatusCode::OK);
    assert_eq!(body_json(metadata).await["id"], "snapshot-surface");
    let openapi = send_to(
        &app,
        Method::GET,
        "/openapi.json?accessProfile=history",
        claims,
    )
    .await;
    assert_eq!(openapi.status(), StatusCode::OK);
    assert_eq!(
        body_json(openapi).await["info"]["title"],
        "snapshot-surface"
    );
    assert_eq!(records.calls.load(Ordering::SeqCst), 0);
    assert!(snapshots.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn snapshot_validity_is_typed_optional_and_has_no_clock_default() {
    for (source, accepted, rejected) in [
        (
            SNAPSHOT_PROJECT.to_owned(),
            "2026-06-05",
            "2026-06-05T00:00:00Z",
        ),
        (
            SNAPSHOT_PROJECT.replace("type: date", "type: timestamp"),
            "2026-06-05T00:00:00Z",
            "2026-06-05",
        ),
    ] {
        let (app, _, snapshots) = snapshot_harness(&source, &[]);
        for value in [Some(accepted), None] {
            let uri = value.map_or_else(
                || "/v1/records/assignments:snapshot".to_owned(),
                |value| format!("/v1/records/assignments:snapshot?validAt={value}"),
            );
            let response = send_to(
                &app,
                Method::GET,
                &uri,
                Some(caseworker_claims("case-management")),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                snapshots
                    .requests
                    .lock()
                    .unwrap()
                    .last()
                    .unwrap()
                    .plan
                    .temporal_instant
                    .as_deref(),
                value
            );
        }
        for invalid in [rejected, "2026-02-30", "2026-06-05T00:00:00%2B07:00"] {
            let response = send_to(
                &app,
                Method::GET,
                &format!("/v1/records/assignments:snapshot?validAt={invalid}"),
                Some(caseworker_claims("case-management")),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        assert_eq!(snapshots.requests.lock().unwrap().len(), 2);
    }
    let non_temporal =
        SNAPSHOT_PROJECT.replace("    temporal: {startField: starts, endField: ends}\n", "");
    let (app, _, snapshots) = snapshot_harness(&non_temporal, &[]);
    let response = send_to(
        &app,
        Method::GET,
        "/v1/records/assignments:snapshot?validAt=2026-06-05",
        Some(caseworker_claims("case-management")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(snapshots.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn retired_snapshot_paging_is_disclosed_only_to_the_selected_profile() {
    let (app, records, snapshots) = snapshot_harness(SNAPSHOT_PROJECT, &[]);
    for query in [
        "$top=1",
        "%24top=private-canary&limit=1",
        "cursor=opaque&%24skiptoken=private-canary",
        "$top=1&$top=2",
    ] {
        for (profile, claims, expected) in [
            ("history", public_claims(), StatusCode::FORBIDDEN),
            (
                "live-only",
                caseworker_claims("case-management"),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let response = send_to(
                &app,
                Method::GET,
                &format!("/v1/records/assignments:snapshot?accessProfile={profile}&{query}"),
                Some(claims),
            )
            .await;
            assert_eq!(response.status(), expected, "{query}");
            assert_ne!(body_json(response).await["code"], "query.invalid");
        }
        let response = send_to(
            &app,
            Method::GET,
            &format!("/v1/records/assignments:snapshot?{query}"),
            Some(caseworker_claims("case-management")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "query.invalid");
        assert_eq!(problem["fieldPath"], "query");
        assert!(!problem.to_string().contains("private-canary"));
    }
    assert!(snapshots.requests.lock().unwrap().is_empty());
    assert_eq!(records.calls(), 0);
}

#[tokio::test]
async fn retired_get_paging_waits_for_admission_and_audit() {
    assert_retired_exact_paging(
        Method::GET,
        "/v1/records/households/00000000-0000-4000-8000-000000000001",
    )
    .await;
}

#[tokio::test]
async fn retired_lookup_paging_waits_for_admission_and_audit() {
    assert_retired_exact_paging(Method::POST, "/v1/records/households:lookup").await;
}

async fn assert_retired_exact_paging(method: Method, route: &str) {
    let harness = Harness::from_project(LOOKUP_PATH_PROJECT, true);
    for (profile, claims, status, code) in [
        (
            "accessProfile=unknown&",
            caseworker_claims("case-management"),
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
        (
            "accessProfile=operator&",
            caseworker_claims("wrong-purpose"),
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
        (
            "",
            caseworker_claims("case-management"),
            StatusCode::BAD_REQUEST,
            "query.invalid",
        ),
        (
            "%61ccessProfile=operator&",
            caseworker_claims("case-management"),
            StatusCode::BAD_REQUEST,
            "query.invalid",
        ),
    ] {
        let before = harness.records.refusal_calls();
        let response = harness
            .send_json(
                method.clone(),
                &format!("{route}?{profile}%24top=private-canary"),
                Some(claims),
                json!({"selector": "by-household-code", "values": {"householdCode": "example"}}),
            )
            .await;
        assert_eq!(response.status(), status, "{route} {profile}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], code);
        if code == "query.invalid" {
            assert_eq!(problem["fieldPath"], "query");
        }
        assert!(!problem.to_string().contains("private-canary"));
        assert_eq!(harness.records.refusal_calls(), before + 1);
    }
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn retired_paging_refuses_malformed_explicit_profile_selection() {
    let harness = Harness::from_project(LOOKUP_PATH_PROJECT, true);
    let (snapshots_app, snapshot_records, snapshots) = snapshot_harness(SNAPSHOT_PROJECT, &[]);
    for selector in [
        "accessProfile",
        "%61ccessProfile=%ff",
        "accessProfile=",
        "accessProfile=badProfile",
        "accessProfile=operator&%61ccessProfile=operator",
        "accessProfile=history&%61ccessProfile=history",
    ] {
        let claims = Some(caseworker_claims("case-management"));
        let response = harness
            .send(
                Method::GET,
                &format!("/v1/records/households?$top=1&{selector}"),
                claims.clone(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{selector}");
        assert_eq!(body_json(response).await["code"], "profile.not-authorized");

        let response = send_to(
            &snapshots_app,
            Method::GET,
            &format!("/v1/records/assignments:snapshot?$top=1&{selector}"),
            claims,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{selector}");
        assert_eq!(body_json(response).await["code"], "resource.not-found");
    }
    assert_eq!(harness.records.calls(), 0);
    assert_eq!(snapshot_records.calls(), 0);
    assert!(snapshots.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn retired_record_paging_has_a_fixed_location_after_admission() {
    let harness = Harness::new(true);
    for accept in [Some("application/json"), Some("application/ld+json")] {
        for query in [
            "$top=1",
            "limit=1&%24top=private-canary",
            "%24skiptoken=private-canary&cursor=opaque",
            "$skiptoken=one&$skiptoken=two",
        ] {
            let response = harness
                .send_with_accept(
                    Method::GET,
                    &format!("/v1/records/cases?{query}"),
                    Some(public_claims()),
                    accept,
                )
                .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
            let problem = body_json(response).await;
            assert_eq!(problem["code"], "query.invalid");
            assert_eq!(problem["fieldPath"], "query");
            assert!(!problem.to_string().contains("private-canary"));
        }
    }
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn snapshot_conceals_an_undecodable_limit_before_admission() {
    let (app, records, snapshots) = snapshot_harness(SNAPSHOT_PROJECT, &[]);
    let response = send_to(
        &app,
        Method::GET,
        "/v1/records/assignments:snapshot?limit=%FF",
        Some(caseworker_claims("case-management")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let problem = body_json(response).await;
    assert_eq!(problem["code"], "resource.not-found");
    assert!(problem.get("fieldPath").is_none());
    assert!(!problem.to_string().contains("%FF"));
    assert!(snapshots.requests.lock().unwrap().is_empty());
    assert_eq!(records.calls(), 0);
}

#[tokio::test]
async fn snapshot_rejects_ambiguous_time_and_cursor_overrides_before_history_io() {
    let (app, records, snapshots) = snapshot_harness(SNAPSHOT_PROJECT, &[]);
    for query in [
        "recordedAsOf=2026-06-05",
        "asOf=2026-06-05",
        "snapshot=forged-canary",
        "snapshot=a&snapshot=b",
        "validAt=2026-06-05&validAt=2026-07-05",
        "cursor=canary&validAt=2026-06-05",
        "cursor=canary&snapshot=canary",
        "$expand=household",
        "$select=hidden",
        "limit=101",
    ] {
        let response = send_to(
            &app,
            Method::GET,
            &format!("/v1/records/assignments:snapshot?{query}"),
            Some(caseworker_claims("case-management")),
        )
        .await;
        assert!(response.status().is_client_error(), "{query}");
        assert!(!String::from_utf8(body_bytes(response).await)
            .unwrap()
            .contains("canary"));
    }
    assert!(snapshots.requests.lock().unwrap().is_empty());
    assert_eq!(records.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn snapshot_default_projection_excludes_live_derived_fields() {
    let source = DERIVED_DISCOVERY_PROJECT.replace(
        "operations: [get, list]",
        "operations: [get, list, snapshot]",
    );
    let (app, records, snapshots) = snapshot_harness(&source, &[ModuleAssetSource {
        module: None,
        path: "sql/eligibility.sql".to_owned(),
        bytes: b"SELECT benefit.id AS id, 0::bigint AS eligibility_score FROM registry_source.benefit_record benefit".to_vec(),
    }]);
    let metadata = send_to(
        &app,
        Method::GET,
        "/v1/registry",
        Some(caseworker_claims("case-management")),
    )
    .await;
    assert_eq!(metadata.status(), StatusCode::OK);
    let metadata = body_json(metadata).await;
    assert!(metadata["recordTypes"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|entity| entity["operations"].as_array().unwrap())
        .any(|operation| operation["operation"] == "snapshot"));
    let response = send_to(
        &app,
        Method::GET,
        "/v1/records/benefit-records:snapshot",
        Some(caseworker_claims("case-management")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        snapshots.requests.lock().unwrap()[0].selected_fields,
        BTreeSet::from(["label".to_owned()])
    );
    for query in [
        "$select=eligibilityScore",
        "$filter=eligibilityScore%20eq%200",
        "$orderby=eligibilityScore",
    ] {
        let response = send_to(
            &app,
            Method::GET,
            &format!("/v1/records/benefit-records:snapshot?{query}"),
            Some(caseworker_claims("case-management")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(snapshots.requests.lock().unwrap().len(), 1);
    assert_eq!(records.calls.load(Ordering::SeqCst), 0);
}

impl RevisionReadService for RecordingRevisionReadService {
    fn detail(
        &self,
        request: RevisionReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().expect("request lock").push(request);
        Box::pin(async {
            Ok(Some(held(json!({
                "id": "00000000-0000-4000-8000-000000000001",
                "revision": 1,
                "data": {"label": "Visible label"}
            }))))
        })
    }

    fn list(
        &self,
        request: RevisionReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().expect("request lock").push(request);
        Box::pin(async { Ok(Some(held(json!({"items": []})))) })
    }

    fn refusal(
        &self,
        _request: RevisionReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        self.refusals.fetch_add(1, Ordering::SeqCst);
        let fail = self.refusal_fails.load(Ordering::SeqCst);
        Box::pin(async move {
            if fail {
                Err(ReadServiceError::Unavailable)
            } else {
                Ok(())
            }
        })
    }
}

#[tokio::test]
async fn closed_query_grammar_reaches_record_service_as_compiled_query() {
    let harness = Harness::new(true);
    let accepted = harness
        .send(
            Method::GET,
            "/v1/records/cases?$select=label&$filter=startswith(label,'Visible')&$orderby=label&limit=25",
            Some(public_claims()),
        )
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(accepted.headers()["cache-control"], "no-store");
    let request = harness.records.last_request();
    let query = request_query(&request);
    assert_eq!(query.route_id, "records.case.list");
    assert_eq!(query.query_operation_id, "records.case.public.list");
    assert_eq!(query.page_size, 25);
    assert_eq!(request.maximum_records, 26);
    assert_eq!(
        query.order.as_ref().map(|order| order.field_id.as_str()),
        Some("label")
    );
    let predicate = single_filter_predicate(query);
    assert_eq!(predicate.field_id, "label");
    assert_eq!(
        predicate.operator,
        registry_breg::api::ReadFilterOperator::StartsWith
    );

    let before = harness.records.calls();
    let bad_operator = harness
        .send(
            Method::GET,
            "/v1/records/cases?$filter=label%20approximately%20'a'",
            Some(public_claims()),
        )
        .await;
    assert_eq!(bad_operator.status(), StatusCode::BAD_REQUEST);
    let problem = body_json(bad_operator).await;
    assert_eq!(problem["code"], "query.invalid");
    assert_eq!(problem["fieldPath"], "$filter");

    let mis_cased_filter = harness
        .send(
            Method::GET,
            "/v1/records/cases?$Filter=label%20eq%20'Visible'",
            Some(public_claims()),
        )
        .await;
    assert_eq!(mis_cased_filter.status(), StatusCode::BAD_REQUEST);
    let problem = body_json(mis_cased_filter).await;
    assert_eq!(problem["code"], "query.invalid");
    assert!(problem.get("fieldPath").is_none());
    assert_eq!(harness.records.calls(), before);
}

#[tokio::test]
async fn registry_record_links_preserve_the_configured_deployment_prefix() {
    let harness = Harness::from_project_with_public_origin(
        PROJECT,
        true,
        Some("https://registry.example.test/registry-a"),
    );
    let response = harness
        .send(Method::GET, "/v1/records/cases", Some(public_claims()))
        .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["link"],
        "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </registry-a/v1/schemas/case>; rel=\"describedby\""
    );

    let openapi = body_json(
        harness
            .send(Method::GET, "/openapi.json", Some(public_claims()))
            .await,
    )
    .await;
    assert_eq!(openapi["servers"], json!([{"url": "/registry-a"}]));
}

#[tokio::test]
async fn bbox_reaches_record_service_only_with_declared_spatial_grant() {
    let harness = Harness::from_project(SPATIAL_PROJECT, true);
    let accepted = harness
        .send_with_accept(
            Method::GET,
            "/v1/records/sites?bbox=100,10,101,11&$filter=code%20eq%20'SITE-A'&limit=25",
            Some(public_claims()),
            Some("application/geo+json"),
        )
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(accepted.headers()["content-type"], "application/geo+json");
    assert_eq!(accepted.headers()["cache-control"], "no-store");
    assert_eq!(accepted.headers()["vary"], "authorization, accept");
    assert!(
        accepted.headers().get("link").is_none(),
        "GeoJSON is outside the Registry Record profile"
    );
    let body = body_json(accepted).await;
    assert_eq!(body["numberReturned"], 1);
    assert_eq!(body["features"][0]["geometry"]["type"], "Point");
    let request = harness.records.last_request();
    assert_eq!(request.representation, CursorRepresentation::GeoJson);
    assert_eq!(request.adapter, CursorAdapter::Native);
    let query = request_query(&request);
    assert_eq!(query.query_operation_id, "records.site.map-reader.list");
    let spatial = query.spatial.as_ref().expect("bbox plan is present");
    assert_eq!(spatial.bbox.geometry_field, "location");
    assert_eq!(spatial.bbox.west, "100");
    assert_eq!(spatial.bbox.south, "10");
    assert_eq!(spatial.bbox.east, "101");
    assert_eq!(spatial.bbox.north, "11");
    assert!(query.filter.is_some(), "scalar filter composes with bbox");

    for media_type in ["application/json", "application/ld+json"] {
        let registry_record = harness
            .send_with_accept(
                Method::GET,
                "/v1/records/sites?$select=code,location",
                Some(public_claims()),
                Some(media_type),
            )
            .await;
        assert_eq!(registry_record.status(), StatusCode::OK, "{media_type}");
        assert_eq!(
            registry_record.headers()["content-type"],
            media_type,
            "{media_type}"
        );
        assert_eq!(
            registry_record.headers()["link"],
            "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/site>; rel=\"describedby\"",
            "{media_type}"
        );
    }
    let openapi = body_json(
        harness
            .send(Method::GET, "/openapi.json", Some(public_claims()))
            .await,
    )
    .await;
    let spatial_success = &openapi["paths"]["/v1/records/sites"]["get"]["responses"]["200"];
    assert!(spatial_success["content"]
        .get("application/geo+json")
        .is_some());
    assert_eq!(
        spatial_success["headers"]["Link"]["description"],
        "Emitted only for application/json and application/ld+json Registry Record responses and omitted for application/geo+json. Carries the Registry Record profile and caller-visible record type schema. The describedby target includes the configured deployment prefix and is never derived from Host or forwarded headers."
    );
    assert_eq!(
        spatial_success["headers"]["Link"]["schema"]["example"],
        "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/site>; rel=\"describedby\""
    );

    let before = harness.records.calls();
    let undeclared = harness
        .send(
            Method::GET,
            "/v1/records/sites?accessProfile=tabular&bbox=100,10,101,11",
            Some(public_claims()),
        )
        .await;
    assert_eq!(undeclared.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(undeclared).await["code"], "query.invalid");
    assert_eq!(harness.records.calls(), before);

    let malformed = harness
        .send(
            Method::GET,
            "/v1/records/sites?bbox=100,10,99,11",
            Some(public_claims()),
        )
        .await;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(malformed).await["code"], "query.invalid");
    assert_eq!(harness.records.calls(), before);
}

#[tokio::test]
async fn geojson_requires_readable_primary_point_but_select_can_omit_geometry() {
    let harness = Harness::from_project(SPATIAL_PROJECT, true);
    let without_geometry = harness
        .send_with_accept(
            Method::GET,
            "/v1/records/sites?$select=code",
            Some(public_claims()),
            Some("application/geo+json"),
        )
        .await;
    assert_eq!(without_geometry.status(), StatusCode::OK);
    let body = body_json(without_geometry).await;
    assert_eq!(body["features"][0]["geometry"], Value::Null);
    assert_eq!(body["features"][0]["properties"], json!({"code": "SITE-A"}));
    let request = harness.records.last_request();
    assert_eq!(request.selected_fields, BTreeSet::from(["code".to_owned()]));

    let before = harness.records.calls();
    let unreadable_geometry = harness
        .send_with_accept(
            Method::GET,
            "/v1/records/sites?accessProfile=tabular",
            Some(public_claims()),
            Some("application/geo+json"),
        )
        .await;
    assert_eq!(unreadable_geometry.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(unreadable_geometry).await["code"],
        "profile.not-authorized"
    );
    assert_eq!(harness.records.calls(), before);
}

#[tokio::test]
async fn geojson_accept_negotiation_honors_quality_and_json_preference() {
    let harness = Harness::from_project(SPATIAL_PROJECT, true);
    let geojson_disabled = harness
        .send_with_accept(
            Method::GET,
            "/v1/records/sites",
            Some(public_claims()),
            Some("application/geo+json;q=0, application/json;q=0.5"),
        )
        .await;
    assert_eq!(geojson_disabled.status(), StatusCode::OK);
    assert_eq!(
        geojson_disabled.headers()["content-type"],
        "application/json"
    );
    assert_eq!(
        harness.records.last_request().representation,
        CursorRepresentation::Json
    );

    let json_preferred = harness
        .send_with_accept(
            Method::GET,
            "/v1/records/sites",
            Some(public_claims()),
            Some("application/geo+json;q=0.8, application/json;q=0.9"),
        )
        .await;
    assert_eq!(json_preferred.status(), StatusCode::OK);
    assert_eq!(json_preferred.headers()["content-type"], "application/json");
    assert_eq!(
        harness.records.last_request().representation,
        CursorRepresentation::Json
    );

    let geojson_preferred = harness
        .send_with_accept(
            Method::GET,
            "/v1/records/sites",
            Some(public_claims()),
            Some("application/json;q=0.1, */*;q=0.2, application/geo+json;q=0.9"),
        )
        .await;
    assert_eq!(geojson_preferred.status(), StatusCode::OK);
    assert_eq!(
        geojson_preferred.headers()["content-type"],
        "application/geo+json"
    );
    assert_eq!(
        harness.records.last_request().representation,
        CursorRepresentation::GeoJson
    );
}

#[tokio::test]
async fn bbox_span_grants_use_decimal_semantics_for_fractional_limits() {
    let project = SPATIAL_PROJECT
        .replace(
            "maximumLongitudeSpanDegrees: 2",
            "maximumLongitudeSpanDegrees: 0.3",
        )
        .replace(
            "maximumLatitudeSpanDegrees: 2",
            "maximumLatitudeSpanDegrees: 0.2",
        );
    let harness = Harness::from_project(&project, true);
    let exact_limit = harness
        .send_with_accept(
            Method::GET,
            "/v1/records/sites?bbox=0,13.65,0.3,13.85",
            Some(public_claims()),
            Some("application/geo+json"),
        )
        .await;
    assert_eq!(exact_limit.status(), StatusCode::OK);
    let request = harness.records.last_request();
    let query = request_query(&request);
    let spatial = query.spatial.as_ref().expect("bbox query reaches service");
    assert_eq!(spatial.bbox.east, "0.3");
    assert_eq!(spatial.bbox.maximum_longitude_span_degrees, "0.3");
    assert_eq!(spatial.bbox.maximum_latitude_span_degrees, "0.2");

    let before = harness.records.calls();
    let just_over_rounds_down_as_f64 = harness
        .send(
            Method::GET,
            "/v1/records/sites?bbox=0,13.65,0.30000000000000000000000000000000000001,13.85",
            Some(public_claims()),
        )
        .await;
    assert_eq!(
        just_over_rounds_down_as_f64.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        body_json(just_over_rounds_down_as_f64).await["code"],
        "query.invalid"
    );
    assert_eq!(harness.records.calls(), before);

    let just_over = harness
        .send(
            Method::GET,
            "/v1/records/sites?bbox=0,13.65,0.3,13.851",
            Some(public_claims()),
        )
        .await;
    assert_eq!(just_over.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(just_over).await["code"], "query.invalid");
    assert_eq!(harness.records.calls(), before);
}

#[test]
fn strict_bbox_decimal_helpers_are_exact_and_bounded() {
    assert_eq!(
        strict_query::canonical_positive_decimal_within("3e-1", "360")
            .expect("grant decimal canonicalizes"),
        "0.3"
    );
    assert!(strict_query::decimal_difference_within("0.4", "0.1", "0.3")
        .expect("span compares exactly"));
    assert!(!strict_query::decimal_difference_within(
        "0.30000000000000000000000000000000000001",
        "0",
        "0.3",
    )
    .expect("just-over span compares exactly"));
    assert_eq!(
        strict_query::parse_read_query([("bbox", "0,0,1e-1000,1")]),
        Err(strict_query::QueryParseError::InvalidValue)
    );
}

#[tokio::test]
async fn in_filter_values_are_one_deterministic_finite_set() {
    let harness = Harness::new(true);
    let accepted = harness
        .send(
            Method::GET,
            "/v1/records/cases?accessProfile=caseworker&$filter=jurisdiction%20in%20('area-b','area-a')",
            Some(caseworker_claims("case-management")),
        )
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    let last = harness.records.last_request();
    let query = request_query(&last);
    let predicate = single_filter_predicate(query);
    assert_eq!(predicate.field_id, "jurisdiction");
    assert_eq!(
        predicate.values,
        vec!["area-a".to_owned(), "area-b".to_owned()]
    );

    let mixed = harness
        .send(
            Method::GET,
            "/v1/records/cases?accessProfile=caseworker&$filter=secret%20eq%20'DO-NOT-LEAK'",
            Some(caseworker_claims("case-management")),
        )
        .await;
    assert_eq!(mixed.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(mixed).await["code"], "query.invalid");
}

#[tokio::test]
async fn lookup_body_exactness_origin_types_and_unresolved_equivalence_are_value_free() {
    let harness = Harness::from_project(LOOKUP_PATH_PROJECT, true);
    let operator_claims = Some(caseworker_claims("case-management"));
    let metadata = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=operator",
                operator_claims.clone(),
            )
            .await,
    )
    .await;
    let lookup = metadata_operation(&metadata, "records.household.lookup");
    let projection_parameter = lookup["request"]["queryParameters"][0]
        .as_str()
        .expect("lookup permits projection");
    assert_eq!(projection_parameter, "$select");
    let projected_lookup = format!(
        "{}?accessProfile=operator&{projection_parameter}=householdCode",
        lookup["path"].as_str().unwrap()
    );
    let accepted = harness
        .send_json(
            Method::POST,
            &projected_lookup,
            operator_claims.clone(),
            json!({
                "selector": "by-local-reference",
                "values": {
                    "administrativeArea": "area-a",
                    "localHouseholdNumber": 7
                }
            }),
        )
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    let request = harness.records.last_request();
    assert_eq!(request.maximum_records, 2);
    assert_eq!(
        request.selected_fields,
        BTreeSet::from(["household-code".to_owned()])
    );
    let RecordReadKind::Lookup { selector } = request.kind else {
        panic!("lookup route must reach the service as a lookup request")
    };
    assert_eq!(selector.selector_id, "by-local-reference");
    assert_eq!(
        selector.query_operation_id,
        "records.household.operator.lookup"
    );
    assert_eq!(
        selector
            .values
            .iter()
            .map(|value| (value.field_id.as_str(), value.value.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("administrative-area", "area-a"),
            ("local-household-number", "7")
        ]
    );

    for (case, body, expected_field_path) in [
        ("missing selector", json!({}), Some("/selector")),
        ("empty selector", json!({"selector": ""}), Some("/selector")),
        (
            "wrong selector type",
            json!({"selector": ["DO-NOT-LEAK"]}),
            Some("/selector"),
        ),
        (
            "wrong values type",
            json!({"selector": "by-local-reference", "values": ["DO-NOT-LEAK"]}),
            Some("/values"),
        ),
        (
            "missing values",
            json!({"selector": "by-local-reference"}),
            Some("/values"),
        ),
        (
            "missing selector field",
            json!({"selector": "by-local-reference", "values": {"administrativeArea": "area-a"}}),
            Some("/values"),
        ),
        (
            "wrong selector value type",
            json!({"selector": "by-local-reference", "values": {"administrativeArea": "area-a", "localHouseholdNumber": "7"}}),
            Some("/values"),
        ),
        (
            "withheld selector field",
            json!({"selector": "by-local-reference", "values": {"administrativeArea": "area-a", "localHouseholdNumber": 7, "privateNote": "DO-NOT-LEAK"}}),
            Some("/values"),
        ),
        (
            "extra top-level field",
            json!({"selector": "by-local-reference", "values": {"administrativeArea": "area-a", "localHouseholdNumber": 7}, "extra": "DO-NOT-LEAK"}),
            None,
        ),
        (
            "kebab-case selector fields",
            json!({"selector": "by-local-reference", "values": {"administrative-area": "area-a", "local-household-number": 7}}),
            Some("/values"),
        ),
    ] {
        let before = harness.records.calls();
        let response = harness
            .send_json(
                Method::POST,
                "/v1/records/households:lookup?accessProfile=operator",
                operator_claims.clone(),
                body,
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}");
        let body = body_json(response).await;
        assert_eq!(body["code"], "request.invalid", "{case}");
        match expected_field_path {
            Some(field_path) => assert_eq!(body["fieldPath"], field_path, "{case}"),
            None => assert!(body.get("fieldPath").is_none(), "{case}"),
        }
        let rendered = body.to_string();
        assert!(!rendered.contains("DO-NOT-LEAK"), "{case}");
        assert!(!rendered.contains("privateNote"), "{case}");
        assert!(!rendered.contains("extra"), "{case}");
        assert_eq!(harness.records.calls(), before, "{case}");
    }

    let oversized_body = format!(
        r#"{{"selector":"by-household-code","values":{{"householdCode":"DO-NOT-LEAK{}"}}}}"#,
        "x".repeat(17 * 1024)
    );
    for (case, raw_body) in [
        ("oversized body", oversized_body),
        ("non-JSON body", r#"{"selector":"DO-NOT-LEAK""#.to_owned()),
    ] {
        let before = harness.records.calls();
        let response = harness
            .send_body(
                Method::POST,
                "/v1/records/households:lookup?accessProfile=operator",
                operator_claims.clone(),
                Some("application/json"),
                Body::from(raw_body),
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}");
        let body = body_json(response).await;
        assert_eq!(body["code"], "request.invalid", "{case}");
        assert!(body.get("fieldPath").is_none(), "{case}");
        assert!(!body.to_string().contains("DO-NOT-LEAK"), "{case}");
        assert_eq!(harness.records.calls(), before, "{case}");
    }

    let before = harness.records.calls();
    let unknown = harness
        .send_json(
            Method::POST,
            "/v1/records/households:lookup?accessProfile=operator",
            operator_claims.clone(),
            json!({"selector": "missing-canary", "values": {"householdCode": "DO-NOT-LEAK"}}),
        )
        .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    let unknown_body = problem_shape(unknown).await;
    let ungranted = harness
        .send_json(
            Method::POST,
            "/v1/records/households:lookup?accessProfile=operator",
            operator_claims.clone(),
            json!({"selector": "by-private-note", "values": {"privateNote": "DO-NOT-LEAK"}}),
        )
        .await;
    assert_eq!(ungranted.status(), StatusCode::NOT_FOUND);
    let ungranted_body = problem_shape(ungranted).await;
    assert_eq!(unknown_body, ungranted_body);
    assert!(!unknown_body.to_string().contains("DO-NOT-LEAK"));
    assert_eq!(unknown_body["code"], "lookup.unresolved");
    assert!(unknown_body.get("fieldPath").is_none());
    assert_eq!(harness.records.calls(), before);

    let claim_origin_claims = Some(caseworker_claims_with_direct(
        "case-management",
        [
            (
                "household_code",
                VerifiedClaimValue::direct_string("hh-001").expect("claim value"),
            ),
            (
                "household_id",
                VerifiedClaimValue::direct_string("00000000-0000-4000-8000-000000000001")
                    .expect("claim value"),
            ),
        ],
    ));
    let claim_origin = harness
        .send_json(
            Method::POST,
            "/v1/records/households:lookup?accessProfile=viewer",
            claim_origin_claims,
            json!({"selector": "by-household-code"}),
        )
        .await;
    assert_eq!(claim_origin.status(), StatusCode::OK);
    let request = harness.records.last_request();
    let RecordReadKind::Lookup { selector } = request.kind else {
        panic!("claim-origin route must reach the service as a lookup request")
    };
    assert_eq!(selector.selector_id, "by-household-code");
    assert_eq!(
        selector.value_origin,
        registry_breg::contract::LookupValueOrigin::VerifiedClaim
    );
    assert_eq!(selector.values[0].value, "hh-001");

    let before = harness.records.calls();
    let claim_values_body = harness
        .send_json(
            Method::POST,
            "/v1/records/households:lookup?accessProfile=viewer",
            Some(caseworker_claims_with_direct(
                "case-management",
                [(
                    "household_id",
                    VerifiedClaimValue::direct_string("00000000-0000-4000-8000-000000000001")
                        .expect("claim value"),
                )],
            )),
            json!({"selector": "by-household-code", "values": {"householdCode": "DO-NOT-LEAK"}}),
        )
        .await;
    assert_eq!(claim_values_body.status(), StatusCode::BAD_REQUEST);
    let claim_values_problem = body_json(claim_values_body).await;
    assert_eq!(claim_values_problem["code"], "request.invalid");
    // The refusal names the fixed `values` member, never the submitted names
    // or values.
    assert_eq!(claim_values_problem["fieldPath"], "/values");
    assert!(!claim_values_problem.to_string().contains("DO-NOT-LEAK"));
    assert_eq!(harness.records.calls(), before);

    let before = harness.records.calls();
    let missing_claim = harness
        .send_json(
            Method::POST,
            "/v1/records/households:lookup?accessProfile=viewer",
            Some(caseworker_claims_with_direct(
                "case-management",
                [(
                    "household_id",
                    VerifiedClaimValue::direct_string("00000000-0000-4000-8000-000000000001")
                        .expect("claim value"),
                )],
            )),
            json!({"selector": "by-household-code"}),
        )
        .await;
    assert_eq!(missing_claim.status(), StatusCode::NOT_FOUND);
    assert_eq!(problem_shape(missing_claim).await, unknown_body);
    assert_eq!(harness.records.calls(), before);
}

#[tokio::test]
async fn lookup_route_conceals_a_substituted_access_profile_selection() {
    // The exported Evidence prepare script carries accessProfile as a query
    // parameter, so a replaced adapter can name any profile on the lookup route.
    // Selection is a request, never an authority: a profile the token does not
    // satisfy and a profile that grants no lookup must both read as an unknown
    // resource.
    let project = format!(
        "{LOOKUP_PATH_PROJECT}  reader:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management]
    permissions:
      records:
        - recordType: household
          rowBoundaries: unrestricted
          operations: [get]
          readableFields: [household-code]
"
    );
    let harness = Harness::from_project(&project, true);
    let claims = Some(caseworker_claims("case-management"));
    let body = json!({"selector": "by-household-code", "values": {"householdCode": "hh-001"}});

    let unknown_resource = harness
        .send_json(
            Method::POST,
            "/v1/records/unknown-canary:lookup?accessProfile=operator",
            claims.clone(),
            body.clone(),
        )
        .await;
    assert_eq!(unknown_resource.status(), StatusCode::NOT_FOUND);
    let concealed = problem_shape(unknown_resource).await;
    assert_eq!(concealed["code"], "resource.not-found");

    let before = harness.records.calls();
    let mut refused_shape = None;
    for profile in ["viewer", "reader", "not-a-profile"] {
        let refused = harness
            .send_json(
                Method::POST,
                &format!("/v1/records/households:lookup?accessProfile={profile}"),
                claims.clone(),
                body.clone(),
            )
            .await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{profile}");
        let shape = problem_shape(refused).await;
        assert_eq!(shape["code"], "profile.not-authorized", "{profile}");
        if let Some(expected) = &refused_shape {
            assert_eq!(&shape, expected, "{profile}");
        } else {
            refused_shape = Some(shape);
        }
    }
    assert_eq!(harness.records.calls(), before);

    let granted = harness
        .send(
            Method::GET,
            "/v1/records/households/00000000-0000-4000-8000-000000000001?accessProfile=reader",
            claims,
        )
        .await;
    assert_eq!(
        granted.status(),
        StatusCode::OK,
        "reader stays usable where it is granted; only the lookup route is closed to it"
    );
}

#[tokio::test]
async fn relationship_route_uses_path_grant_not_direct_target_rights() {
    let harness = Harness::from_project(LOOKUP_PATH_PROJECT, true);
    let root = "00000000-0000-4000-8000-000000000001";
    let accepted = harness
        .send(
            Method::GET,
            &format!(
                "/v1/records/households/{root}/people?accessProfile=operator&$select=personCode&$filter=startswith(personCode,'P-')&$orderby=personCode&limit=5&$count=true"
            ),
            Some(caseworker_claims("case-management")),
        )
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    let request = harness.records.last_request();
    assert_eq!(request.entity_id, "household");
    assert_eq!(request.operation_id, "records.household.path.people");
    assert_eq!(
        request.selected_fields,
        BTreeSet::from(["person-code".to_owned()])
    );
    assert_eq!(request.maximum_records, 6);
    let RecordReadKind::Relationship {
        root_id,
        path_id,
        plan,
    } = request.kind
    else {
        panic!("read-path route must reach the service as a relationship request")
    };
    assert_eq!(root_id, root);
    assert_eq!(path_id, "people");
    assert_eq!(plan.route_id, "records.household.path.people");
    assert_eq!(
        plan.query_operation_id,
        "records.household.operator.path.people"
    );
    assert_eq!(plan.page_size, 5);
    assert!(plan.include_count);
    assert_eq!(
        single_filter_predicate(&plan).field_id,
        "person-code",
        "path filters are target-field filters from the path grant"
    );
    assert_eq!(
        plan.order.as_ref().map(|order| order.field_id.as_str()),
        Some("person-code")
    );

    let before = harness.records.calls();
    let widened = harness
        .send(
            Method::GET,
            &format!(
                "/v1/records/households/{root}/people?accessProfile=operator&$select=sensitiveNote"
            ),
            Some(caseworker_claims("case-management")),
        )
        .await;
    assert_eq!(widened.status(), StatusCode::BAD_REQUEST);
    let widened_body = body_json(widened).await;
    assert_eq!(widened_body["code"], "query.invalid");
    assert!(!widened_body.to_string().contains("sensitiveNote"));
    assert_eq!(harness.records.calls(), before);

    let unknown_path = harness
        .send(
            Method::GET,
            &format!("/v1/records/households/{root}/unknown-path?accessProfile=viewer"),
            Some(caseworker_claims_with_direct(
                "case-management",
                [(
                    "household_id",
                    VerifiedClaimValue::direct_string(root).expect("claim value"),
                )],
            )),
        )
        .await;
    assert_eq!(unknown_path.status(), StatusCode::NOT_FOUND);
    let unknown_path_body = problem_shape(unknown_path).await;

    let ungranted = harness
        .send(
            Method::GET,
            &format!("/v1/records/households/{root}/people?accessProfile=viewer"),
            Some(caseworker_claims_with_direct(
                "case-management",
                [(
                    "household_id",
                    VerifiedClaimValue::direct_string(root).expect("claim value"),
                )],
            )),
        )
        .await;
    assert_eq!(ungranted.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        problem_shape(ungranted).await["code"],
        "profile.not-authorized"
    );
    assert_eq!(unknown_path_body["code"], "resource.not-found");
    assert_eq!(harness.records.calls(), before);
}

#[tokio::test]
async fn relationship_route_conceals_geojson_before_record_service_access() {
    let project = LOOKUP_PATH_PROJECT
        .replace(
            "      - {id: sensitive-note, type: string, required: false, maximumLength: 64, classification: restricted}",
            "      - {id: sensitive-note, type: string, required: false, maximumLength: 64, classification: restricted}\n      - {id: location, type: crs84-point, precision: 6, required: false, classification: restricted}\n    geojson:\n      geometryField: location",
        )
        .replace(
            "              readableFields: [person-code]",
            "              readableFields: [person-code, location]",
        );
    let harness = Harness::from_project(&project, true);
    let root = "00000000-0000-4000-8000-000000000001";
    let route = format!(
        "/v1/records/households/{root}/people?accessProfile=operator&$select=personCode,location"
    );

    for (media_type, representation) in [
        ("application/json", CursorRepresentation::Json),
        ("application/ld+json", CursorRepresentation::JsonLd),
    ] {
        let response = harness
            .send_with_accept(
                Method::GET,
                &route,
                Some(caseworker_claims("case-management")),
                Some(media_type),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{media_type}");
        assert_eq!(
            response.headers()["content-type"],
            media_type,
            "{media_type}"
        );
        assert_eq!(
            harness.records.last_request().representation,
            representation,
            "{media_type}"
        );
    }

    let calls_before = harness.records.calls();
    let refusals_before = harness.records.refusal_calls();
    let response = harness
        .send_with_accept(
            Method::GET,
            &route,
            Some(caseworker_claims("case-management")),
            Some("application/geo+json"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["code"], "profile.not-authorized");
    assert_eq!(harness.records.calls(), calls_before);
    assert_eq!(harness.records.refusal_calls(), refusals_before + 1);
    assert_eq!(
        harness.records.last_request().representation,
        CursorRepresentation::JsonLd,
        "the refused GeoJSON representation never reaches the record service"
    );
}

#[tokio::test]
async fn relationship_discovery_uses_target_entity_and_unions_authorized_operation_fields() {
    let project =
        parse_project_yaml(LOOKUP_PATH_PROJECT.as_bytes()).expect("relationship project parses");
    let registry = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("relationship project compiles");
    let path_entry = registry
        .metadata()
        .entities
        .iter()
        .find(|entity| entity.id == "household")
        .and_then(|entity| {
            entity
                .entries
                .iter()
                .find(|entry| entry.route_id == "records.household.path.people")
        })
        .expect("relationship metadata entry is compiled");
    assert_eq!(path_entry.response_entity_id, "person");
    assert_eq!(
        path_entry.readable_fields,
        BTreeSet::from(["person-code".to_owned()])
    );
    let path_filter = registry
        .queries()
        .operations
        .iter()
        .find(|operation| operation.id == "records.household.operator.path.people")
        .and_then(|operation| {
            operation
                .filter_fields
                .iter()
                .find(|field| field.field == "person-code")
        })
        .expect("relationship string filter capability is compiled");
    assert!(path_filter
        .operators
        .contains(&registry_breg::model::CompiledQueryFilterOperator::Contains));

    let harness = Harness::from_project(LOOKUP_PATH_PROJECT, true);
    let claims = Some(caseworker_claims("case-management"));
    let openapi = body_json(
        harness
            .send(
                Method::GET,
                "/openapi.json?accessProfile=operator",
                claims.clone(),
            )
            .await,
    )
    .await;
    assert_eq!(
        openapi["paths"]["/v1/records/households/{record_id}/people"]["get"]
            ["x-registry-responseRecordType"],
        "person"
    );
    assert_eq!(
        openapi["components"]["schemas"]["person"]["properties"],
        json!({
            "personCode": {"type": "string", "minLength": 0, "maxLength": 64},
            "sensitiveNote": {"anyOf": [{"type": "string", "minLength": 0, "maxLength": 64}, {"type": "null"}]}
        })
    );

    let person_schema = body_json(
        harness
            .send(
                Method::GET,
                "/v1/schemas/person?accessProfile=operator",
                claims.clone(),
            )
            .await,
    )
    .await;
    assert_eq!(
        person_schema["properties"],
        openapi["components"]["schemas"]["person"]["properties"]
    );
    let household_schema = body_json(
        harness
            .send(
                Method::GET,
                "/v1/schemas/household?accessProfile=operator",
                claims.clone(),
            )
            .await,
    )
    .await;
    assert!(household_schema["properties"]
        .get("householdCode")
        .is_some());
    assert!(household_schema["properties"].get("personCode").is_none());

    let metadata = body_json(
        harness
            .send(Method::GET, "/v1/registry?accessProfile=operator", claims)
            .await,
    )
    .await;
    let person = metadata["recordTypes"]
        .as_array()
        .expect("metadata entities")
        .iter()
        .find(|entity| entity["id"] == "person")
        .expect("target entity is discoverable through direct and relationship reads");
    assert_eq!(
        person["readableFields"],
        json!(["person-code", "sensitive-note"])
    );
}

#[tokio::test]
async fn derived_fields_are_discoverable_as_read_only_response_properties() {
    let project = parse_project_yaml(DERIVED_DISCOVERY_PROJECT.as_bytes())
        .expect("derived discovery project parses");
    let registry = Arc::new(
        compile_project_with_assets(
            &project,
            &[],
            &[ModuleAssetSource {
                module: None,
                path: "sql/eligibility.sql".to_owned(),
                bytes: b"SELECT benefit.id AS id, 0::bigint AS eligibility_score FROM registry_source.benefit_record benefit".to_vec(),
            }],
            CompileProfile::Authoring,
        )
        .expect("derived discovery project compiles"),
    );
    assert!(!registry.entities()["benefit-record"]
        .fields
        .contains_key("eligibility-score"));
    let records = Arc::new(RecordingReadService::default());
    let app = router(Arc::new(HttpService::new(
        registry,
        read_identity(),
        records.clone(),
        Arc::new(ControlledReadiness(AtomicBool::new(true))),
        cursor_codec(),
    )));
    let schema = body_json(
        send_to(
            &app,
            Method::GET,
            "/v1/schemas/benefit-record?accessProfile=operator",
            Some(caseworker_claims("case-management")),
        )
        .await,
    )
    .await;
    assert_eq!(
        schema["properties"]["eligibilityScore"],
        json!({"anyOf": [{"type": "integer", "format": "int64"}, {"type": "null"}], "readOnly": true})
    );
    assert_eq!(
        schema["properties"]["label"],
        json!({"type": "string", "minLength": 0, "maxLength": 100})
    );
    assert_eq!(schema["required"], json!(["label"]));

    let metadata = body_json(
        send_to(
            &app,
            Method::GET,
            "/v1/registry?accessProfile=operator",
            Some(caseworker_claims("case-management")),
        )
        .await,
    )
    .await;
    let derived = metadata_operation(&metadata, "records.benefit-record.get")["fields"]
        .as_array()
        .expect("operation fields")
        .last()
        .filter(|field| field["id"] == "eligibility-score")
        .expect("a readable derived field follows the stored fields");
    assert_eq!(derived["label"], "Reviewed eligibility score");
    assert_eq!(
        derived["schema"]["description"],
        "Calculated eligibility points."
    );

    let response = send_to(
        &app,
        Method::GET,
        "/v1/records/benefit-records/00000000-0000-4000-8000-000000000001?accessProfile=operator&$select=eligibilityScore",
        Some(caseworker_claims("case-management")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        records.last_request().selected_fields,
        BTreeSet::from(["eligibility-score".to_owned()])
    );
}

#[tokio::test]
async fn continuation_requests_refuse_query_overrides_before_record_io() {
    let harness = Harness::new(true);
    let before = harness.records.calls();
    for parameter in ["cursor", "%63ursor"] {
        let response = harness
            .send(
                Method::GET,
                &format!("/v1/records/cases?{parameter}=opaque-token&$select=label"),
                Some(public_claims()),
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "query.invalid");
        assert_eq!(problem["fieldPath"], "cursor");
    }
    assert_eq!(harness.records.calls(), before);
}

#[tokio::test]
async fn known_route_malformed_query_is_refusal_audited_before_response() {
    let harness = Harness::new(true);
    harness.records.refusal_fails.store(true, Ordering::SeqCst);
    let response = harness
        .send(
            Method::GET,
            "/v1/records/cases?$filter=label%20eq",
            Some(caseworker_claims("case-management")),
        )
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(response).await["code"], "source.unavailable");
    assert_eq!(harness.records.calls(), 0);
    assert_eq!(harness.records.refusal_calls(), 1);
}

/// The same request from a caller that presents no credential is refused as
/// unauthenticated before its query is read, so it is never appended to the
/// audit journal: an unauthenticated caller cannot grow the journal.
#[tokio::test]
async fn unauthenticated_malformed_query_is_refused_without_a_refusal_audit() {
    let harness = Harness::new(true);
    harness.records.refusal_fails.store(true, Ordering::SeqCst);
    let response = harness
        .send(Method::GET, "/v1/records/cases?$filter=label%20eq", None)
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await["code"], "authentication.refused");
    assert_eq!(harness.records.calls(), 0);
    assert_eq!(harness.records.refusal_calls(), 0);
}

#[tokio::test]
async fn legacy_query_keys_are_not_accepted() {
    let harness = Harness::new(true);
    for uri in [
        "/v1/records/cases?fields=label",
        "/v1/records/cases?filter=label:equals:Visible",
        "/v1/records/cases?sort=label",
        "/v1/records/cases?pageSize=25",
    ] {
        let response = harness.send(Method::GET, uri, Some(public_claims())).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(body_json(response).await["code"], "query.invalid", "{uri}");
    }
    assert_eq!(harness.records.calls(), 0);
}

#[test]
fn retired_proposal_history_query_name_is_not_advertised() {
    assert!(!registry_breg::query::QUERY_PARAMETERS.contains(&"requestHistoryAfterProposalVersion"));
}

#[tokio::test]
async fn record_list_locates_only_known_query_parameters() {
    let harness = Harness::new(true);
    for (query, field_path) in [
        ("limit", None),
        ("limit%FF=value-canary", None),
        ("name-canary=value-canary", None),
        ("name-canary=value-canary%FF", None),
        ("limit=%FF", Some("limit")),
    ] {
        let response = harness
            .send(
                Method::GET,
                &format!("/v1/records/cases?{query}"),
                Some(public_claims()),
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "query.invalid", "{query}");
        match field_path {
            Some(path) => assert_eq!(problem["fieldPath"], path, "{query}"),
            None => assert!(problem.get("fieldPath").is_none(), "{query}"),
        }
        let rendered = problem.to_string();
        assert!(!rendered.contains("canary"), "{query}");
        assert!(!rendered.contains("%FF"), "{query}");
    }
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn record_list_accepts_limit_and_refuses_ambiguous_sizes() {
    let harness = Harness::new(true);
    for query in ["limit=0", "limit=1&%6cimit=1"] {
        let response = harness
            .send(
                Method::GET,
                &format!("/v1/records/cases?{query}"),
                Some(public_claims()),
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "query.invalid", "{problem}");
        assert_eq!(problem["fieldPath"], "limit", "{problem}");
    }
    assert_eq!(harness.records.calls(), 0);

    for query in ["limit=1", "%6cimit=1"] {
        let accepted = harness
            .send(
                Method::GET,
                &format!("/v1/records/cases?{query}"),
                Some(public_claims()),
            )
            .await;
        assert_eq!(accepted.status(), StatusCode::OK, "{query}");
        assert_eq!(harness.records.last_request().maximum_records, 2);
    }
}

#[tokio::test]
async fn count_requires_compiled_permission_and_limit_is_bounded() {
    let harness = Harness::new(true);
    let public_count = harness
        .send(
            Method::GET,
            "/v1/records/cases?$count=true",
            Some(public_claims()),
        )
        .await;
    assert_eq!(public_count.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(public_count).await["code"], "query.invalid");

    let caseworker_count = harness
        .send(
            Method::GET,
            "/v1/records/cases?accessProfile=caseworker&$count=true&limit=1",
            Some(caseworker_claims("case-management")),
        )
        .await;
    assert_eq!(caseworker_count.status(), StatusCode::OK);
    let body = body_json(caseworker_count).await;
    assert_eq!(body["count"], 1);
    assert_eq!(body["pageInfo"]["nextCursor"], Value::Null);
    let request = harness.records.last_request();
    let query = request_query(&request);
    assert!(query.include_count);
    assert_eq!(query.page_size, 1);
    assert_eq!(request.maximum_records, 2);
}

/// The caseworker grant on `cases` may list only with a `label`, or with a
/// `jurisdiction`.
fn required_filters_harness() -> Harness {
    let source = PROJECT.replace(
        "filterableFields: [label, jurisdiction]",
        "filterableFields: [label, jurisdiction]\n          requiredFilters: [{fields: [label]}, {fields: [jurisdiction]}]",
    );
    assert_ne!(source, PROJECT, "the project carries the required filters");
    Harness::from_project(&source, true)
}

const REQUIRED_FILTERS_LIST: &str = "/v1/records/cases?accessProfile=caseworker";

async fn required_filters_list(harness: &Harness, query: &str) -> axum::response::Response {
    harness
        .send(
            Method::GET,
            &format!("{REQUIRED_FILTERS_LIST}{query}"),
            Some(caseworker_claims("case-management")),
        )
        .await
}

#[tokio::test]
async fn metadata_advertises_required_filters_beside_filterable_fields() {
    let harness = required_filters_harness();
    let metadata = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=caseworker",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    let list = metadata_operation(&metadata, "records.case.list");
    assert_eq!(
        list["query"]["requiredFilters"],
        json!([{"fields": ["label"]}, {"fields": ["jurisdiction"]}]),
        "{list}"
    );
    assert!(list["query"]["filterableFields"].is_array());
}

/// `case` gains an optional `memo`, withheld from every profile but
/// `caseworker` when the case is sealed, and withheld whole when it is closed.
fn disclosure_harness() -> Harness {
    let source = PROJECT
        .replace(
            "      - {id: jurisdiction, type: string, required: true, maximumLength: 32, classification: internal}\n  protected-note:",
            "      - {id: jurisdiction, type: string, required: true, maximumLength: 32, classification: internal}\n      - {id: memo, type: string, maximumLength: 100, classification: internal}\n    disclosureConditions:\n      hide-memo:\n        when: {field: label, equals: sealed}\n        withhold: fields\n        fields: [memo]\n        exemptProfiles: [caseworker]\n      hide-case:\n        when: {field: label, equals: closed}\n        withhold: record\n        exemptProfiles: [caseworker]\n  protected-note:",
        )
        .replace(
            "          readableFields: [label]\n          filterableFields: [label]\n          sortableFields: [label]",
            "          readableFields: [label, memo]\n          filterableFields: [label]\n          sortableFields: [label]",
        );
    assert!(
        source.contains("    disclosureConditions:\n")
            && source.contains("readableFields: [label, memo]"),
        "the project carries the conditions and the memo grant"
    );
    Harness::from_project(&source, true)
}

#[tokio::test]
async fn metadata_flags_a_field_that_may_be_withheld_without_the_condition_literals() {
    let harness = disclosure_harness();
    let metadata = body_json(
        harness
            .send(Method::GET, "/v1/registry", Some(public_claims()))
            .await,
    )
    .await;
    let list = metadata_operation(&metadata, "records.case.list");
    let flagged = |id: &str| {
        list["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field["id"] == id)
            .unwrap_or_else(|| panic!("field {id} in {list}"))
            .get("mayBeWithheld")
            .cloned()
    };
    assert_eq!(flagged("memo"), Some(json!(true)));
    assert_eq!(flagged("label"), None);
    assert_eq!(
        list["disclosure"],
        json!([
            {"id": "hide-case", "withhold": "record"},
            {"id": "hide-memo", "withhold": "fields", "fields": ["memo"]}
        ])
    );
    let text = metadata.to_string();
    assert!(
        !text.contains("sealed") && !text.contains("closed"),
        "no `when` literal reaches a caller: {text}"
    );
    let exempt = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=caseworker",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    let exempt_list = metadata_operation(&exempt, "records.case.list");
    assert!(exempt_list.get("disclosure").is_none(), "{exempt_list}");
}

#[tokio::test]
async fn a_list_that_satisfies_an_alternative_runs() {
    for query in [
        "&$filter=label%20eq%20'Visible'",
        "&$filter=jurisdiction%20eq%20'area-a'",
        "&$filter=(label%20eq%20'Visible')",
        "&$filter=((jurisdiction%20eq%20'area-a'))",
        "&$filter=label%20eq%20'Visible'%20and%20jurisdiction%20eq%20'area-a'",
        "&$filter=jurisdiction%20eq%20'area-a'%20and%20startswith(label,'Vis')",
        "&$filter=label%20eq%20'Visible'%20and%20(jurisdiction%20in%20('area-a','area-b')%20or%20label%20ne%20'x')",
    ] {
        let harness = required_filters_harness();
        let response = required_filters_list(&harness, query).await;
        assert_eq!(response.status(), StatusCode::OK, "{query}");
        assert_eq!(harness.records.calls(), 1, "{query}");
        assert_eq!(harness.records.refusal_calls(), 0, "{query}");
    }
}

#[tokio::test]
async fn a_list_that_pins_no_alternative_is_refused_before_any_query() {
    for query in [
        "",
        "&limit=5",
        "&$filter=startswith(label,'Vis')",
        "&$filter=label%20ne%20'x'",
        "&$filter=label%20eq%20null",
        "&$filter=jurisdiction%20in%20('area-a')",
        "&$filter=label%20eq%20'Visible'%20or%20jurisdiction%20eq%20'area-a'",
        "&$filter=not%20label%20eq%20'Visible'",
        "&$filter=not%20(label%20eq%20'Visible')%20and%20label%20ne%20'y'",
        "&$filter=(label%20eq%20'Visible'%20or%20label%20eq%20'Other')",
        "&$filter=label%20eq%20'Visible'%20or%20label%20eq%20'Other'&$count=true",
    ] {
        let harness = required_filters_harness();
        let response = required_filters_list(&harness, query).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let body = body_json(response).await;
        assert_eq!(body["code"], "query.filter-required", "{query}");
        assert_eq!(
            body["type"],
            "https://id.registrystack.org/problems/registry-breg/query/filter-required"
        );
        assert_eq!(
            body["requiredFilters"],
            json!([{"fields": ["label"]}, {"fields": ["jurisdiction"]}]),
            "{query}"
        );
        assert_eq!(
            body["detail"],
            "The list did not carry the search criteria its access profile requires.",
            "{query}"
        );
        assert_eq!(harness.records.calls(), 0, "{query}");
        assert_eq!(harness.records.refusal_calls(), 1, "{query}");
    }
}

#[tokio::test]
async fn each_equality_term_in_a_bounded_alternative_needs_enough_characters() {
    let source = PROJECT.replace(
        "          filterableFields: [label, jurisdiction]",
        "          filterableFields: [label, jurisdiction]\n          requiredFilters:\n            - {fields: [label, jurisdiction], minimumLength: 3}\n            - {fields: [jurisdiction], minimumLength: 6}",
    );
    assert_ne!(source, PROJECT);
    let harness = Harness::from_project(&source, true);
    let metadata = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=caseworker",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    let list = metadata_operation(&metadata, "records.case.list");
    assert_eq!(
        list["query"]["requiredFilters"],
        json!([
            {"fields": ["jurisdiction", "label"], "minimumLength": 3},
            {"fields": ["jurisdiction"], "minimumLength": 6}
        ]),
        "{list}"
    );
    let checked =
        registry_breg_client::BRegMetadata::from_slice(&serde_json::to_vec(&metadata).unwrap())
            .expect("the client accepts metadata for a length-bounded profile");
    let alternatives = &checked
        .operation("records.case.list")
        .unwrap()
        .query()
        .unwrap()
        .required_filters;
    assert_eq!(alternatives[0].fields, ["jurisdiction", "label"]);
    assert_eq!(alternatives[0].minimum_length, Some(3));
    assert_eq!(alternatives[1].fields, ["jurisdiction"]);
    assert_eq!(alternatives[1].minimum_length, Some(6));
    for query in [
        "&$filter=label%20eq%20'%C3%A9%C3%A9'%20and%20jurisdiction%20eq%20'area'",
        "&$filter=label%20eq%20'Label'%20and%20jurisdiction%20eq%20'a'",
        "&$filter=label%20eq%20'Label'%20and%20label%20eq%20'a'%20and%20jurisdiction%20eq%20'area'",
    ] {
        let response = required_filters_list(&harness, query).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(body_json(response).await["code"], "query.filter-required");
    }
    assert_eq!(harness.records.calls(), 0);
    assert_eq!(harness.records.refusal_calls(), 3);

    for query in [
        "&$filter=label%20eq%20'%C3%A9%C3%A9%C3%A9'%20and%20jurisdiction%20eq%20'area'",
        "&$filter=jurisdiction%20eq%20'area-a'",
    ] {
        let response = required_filters_list(&harness, query).await;
        assert_eq!(response.status(), StatusCode::OK, "{query}");
    }
    assert_eq!(harness.records.calls(), 2);
}

#[tokio::test]
async fn required_filters_shape_matches_across_problem_metadata_and_query_profiles() {
    let source = PROJECT
        .replace(
            "      - {id: jurisdiction, type: string, required: true, maximumLength: 32, classification: internal}",
            "      - {id: jurisdiction, type: string, required: true, maximumLength: 32, classification: internal}\n      - {id: national-id, type: string, maximumLength: 32, classification: internal}\n      - {id: family-name, type: string, maximumLength: 64, classification: internal}\n      - {id: home-jurisdiction, type: string, maximumLength: 32, classification: internal}",
        )
        .replace(
            "          readableFields: [label, secret, jurisdiction]\n          writableFields: [label, secret, jurisdiction]\n          filterableFields: [label, jurisdiction]",
            "          readableFields: [label, secret, jurisdiction, national-id, family-name, home-jurisdiction]\n          writableFields: [label, secret, jurisdiction]\n          filterableFields: [label, jurisdiction, national-id, family-name, home-jurisdiction]\n          requiredFilters:\n            - {fields: [national-id, family-name], minimumLength: 4}\n            - {fields: [home-jurisdiction]}",
        );
    assert_ne!(source, PROJECT);
    let expected = json!([
        {"fields": ["familyName", "nationalId"], "minimumLength": 4},
        {"fields": ["homeJurisdiction"]}
    ]);

    let compiled = compile_project(
        &parse_project_yaml(source.as_bytes()).expect("project parses"),
        &[],
        CompileProfile::Authoring,
    )
    .expect("project compiles");
    let static_openapi: Value = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/openapi.json")
            .expect("static OpenAPI is generated")
            .bytes,
    )
    .expect("static OpenAPI is JSON");
    assert_eq!(
        static_openapi["paths"]["/v1/records/cases"]["get"]["x-registry-queryProfiles"]
            ["caseworker"]["requiredFilters"],
        expected,
        "static x-registry-queryProfiles should match metadata shape"
    );
    assert_eq!(
        static_openapi["paths"]["/v1/records/cases"]["get"]["x-registry-queryProfiles"]["public"]
            ["requiredFilters"],
        json!([]),
        "profile without requiredFilters keeps empty list in x-registry-queryProfiles"
    );

    let harness = Harness::from_project(&source, true);
    let metadata = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=caseworker",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    let list_metadata = metadata_operation(&metadata, "records.case.list");
    assert_eq!(list_metadata["query"]["requiredFilters"], expected);

    let public_metadata = body_json(
        harness
            .send(Method::GET, "/v1/registry", Some(public_claims()))
            .await,
    )
    .await;
    let public_list_metadata = metadata_operation(&public_metadata, "records.case.list");
    assert!(
        public_list_metadata["query"]
            .get("requiredFilters")
            .is_none(),
        "profile without requiredFilters omits requiredFilters from metadata"
    );

    let live_openapi = body_json(
        harness
            .send(
                Method::GET,
                "/openapi.json?accessProfile=caseworker",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    assert_eq!(
        live_openapi["paths"]["/v1/records/cases"]["get"]["x-registry-queryProfile"]
            ["requiredFilters"],
        expected
    );
    let example = &live_openapi["paths"]["/v1/records/cases"]["get"]["responses"]["400"]["content"]
        ["application/problem+json"]["examples"]["query.filter-required"]["value"];
    assert_eq!(example["requiredFilters"], expected);

    let response =
        required_filters_list(&harness, "&$filter=nationalId%20eq%20'CANARY-SHORT'").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let problem = body_json(response).await;
    assert_eq!(problem["code"], "query.filter-required");
    assert_eq!(
        problem["type"],
        "https://id.registrystack.org/problems/registry-breg/query/filter-required"
    );
    assert_eq!(problem["requiredFilters"], expected);
    assert!(!problem.to_string().contains("CANARY-SHORT"));

    let schema = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&live_openapi["components"]["schemas"]["Problem"])
        .expect("Problem schema compiles");
    for (name, body) in [("live problem", &problem), ("openapi example", example)] {
        if let Err(errors) = schema.validate(body) {
            let errors = errors.map(|error| error.to_string()).collect::<Vec<_>>();
            panic!("{name} failed Problem schema validation: {errors:?}\n{body}");
        }
    }
}

#[tokio::test]
async fn real_client_preserves_every_fixed_problem_location() {
    use axum::routing::get;
    use registry_breg::problem::ProblemCode::{QueryCursorInvalid, RequestInvalid};
    use registry_breg_client::{
        BRegProposalMessageTarget, BaseRegistryClient, BaseRegistryClientConfig,
    };

    // The thread-list parser needs a real message link bound to this client.
    let fixture: Value = serde_json::from_str(include_str!(
        "../../registry-breg-client/tests/fixtures/proposal-response-tolerance.json"
    ))
    .unwrap();
    let id = fixture["id"].as_str().unwrap();
    let metadata = fixture["metadata"].to_string();
    let proposal = fixture["heldProposal"].as_str().unwrap().to_owned();
    let headers = [
        ("cache-control", "no-store"),
        ("vary", "authorization, accept"),
        (
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ),
    ];
    let json_headers = [("content-type", "application/json")];
    let next = Arc::new(Mutex::new(None::<(ProblemCode, String)>));
    let pending = Arc::clone(&next);
    let problem = get(move || async move {
        let (code, path) = pending.lock().unwrap().take().expect("scripted Problem");
        (
            StatusCode::from_u16(code.status()).unwrap(),
            headers,
            [("content-type", "application/problem+json")],
            json!({
                "type": code.type_uri(), "title": code.title(), "status": code.status(),
                "detail": code.description(), "code": code.code(), "fieldPath": path,
                "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
            })
            .to_string(),
        )
    });
    let app = axum::Router::new()
        .route(
            "/v1/registry",
            get(move || async move { (headers, json_headers, metadata) }),
        )
        .route(
            &format!("/v1/proposals/{id}"),
            get(move || async move { (headers, json_headers, proposal) }),
        )
        .route("/v1/records/cases", problem.clone())
        .route(&format!("/v1/proposals/{id}/messages"), problem);
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client =
        BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(url)).unwrap();
    let contract = client
        .registry_contract(Some("reader"))
        .await
        .unwrap()
        .value;
    let binding = contract.select_proposal_get("reader").unwrap();
    let held = client.get_proposal(&binding, id).await.unwrap().value;

    // All operations share the default Problem parser except thread lists,
    // which also admit these three code and parameter pairs.
    let thread = BTreeSet::from([
        (RequestInvalid, "limit".to_owned()),
        (RequestInvalid, "cursor".to_owned()),
        (QueryCursorInvalid, "cursor".to_owned()),
    ]);
    for (thread_list, cases) in [(false, fixed_problem_locations()), (true, thread)] {
        for (code, path) in cases {
            *next.lock().unwrap() = Some((code, path.clone()));
            let error = if thread_list {
                client
                    .list_proposal_messages(BRegProposalMessageTarget::Proposal(&held), None, 2)
                    .await
                    .map(|_| ())
                    .expect_err("thread Problem")
            } else {
                client
                    .list_records("cases", &Default::default())
                    .await
                    .expect_err("default Problem")
            };
            assert_eq!(
                error.problem_code().map(|value| value.code()),
                Some(code.code()),
                "{path:?}: {error:?}"
            );
            assert_eq!(
                error.field_path().map(|value| value.as_str()),
                Some(path.as_str()),
                "{code:?}"
            );
        }
    }
    task.abort();
}

fn fixed_problem_locations() -> BTreeSet<(ProblemCode, String)> {
    use problem_location::*;
    use registry_breg::problem::ProblemCode::{QueryInvalid, RequestInvalid};

    fn task_members(parent: Option<&RequestLocation>, body: &mut Vec<RequestLocation>) {
        for key in RequestLocation::task_context_members(parent) {
            let child = RequestLocation::task_context_member(parent, key).unwrap();
            task_members(Some(&child), body);
            body.push(child);
        }
    }

    let mut cases = BTreeSet::new();
    for parameters in [
        QUERY_PARAMETERS.as_slice(),
        STATISTICS_QUERY_PARAMETERS,
        PROPOSAL_LIST_QUERY_PARAMETERS,
        INGESTION_LIST_QUERY_PARAMETERS,
        GIS_QUERY_PARAMETERS,
        &[QUERY_CONTAINER],
    ] {
        for &name in parameters {
            cases.insert((QueryInvalid, name.to_owned()));
        }
    }
    cases.insert((
        QueryInvalid,
        format!("{STATISTICS_DIMENSION_PARAMETER_PREFIX}category"),
    ));
    for path in [
        IDEMPOTENCY_KEY_HEADER,
        IF_MATCH_HEADER,
        CONTENT_TYPE_HEADER,
        QUERY_CONTAINER, // Source-change requests refuse the whole query.
        // Fixed Action envelope pointers emitted directly by api/actions.rs.
        "",
        "/preconditions",
        "/targetInput",
        "/attachments",
    ] {
        cases.insert((RequestInvalid, path.to_owned()));
    }
    let mut body = vec![
        RequestLocation::data(),
        RequestLocation::input(),
        RequestLocation::batch_ids(),
        RequestLocation::batch_items(),
        RequestLocation::batch_change_context(),
        RequestLocation::lookup_selector(),
        RequestLocation::lookup_values(),
        RequestLocation::statistics_release_status(),
        RequestLocation::statistics_withdrawal_reason(),
        RequestLocation::external_source_change_projection(),
        RequestLocation::external_source_change_selector(),
        RequestLocation::proposal_answer_text(),
        RequestLocation::proposal_answer_additions(),
        RequestLocation::proposal_answer_form_entries(),
        RequestLocation::proposal_message_text(),
        RequestLocation::proposal_message_through(),
    ];
    body.extend(ProposalApplyMember::ALL.map(RequestLocation::proposal_apply));
    body.extend(ReviewCompletionMember::ALL.map(RequestLocation::review_completion));
    body.extend(IngestionMember::RUN.map(IngestionMember::location));
    body.extend(IngestionMember::CHUNK.map(IngestionMember::location));
    task_members(None, &mut body);
    for location in body {
        cases.insert((RequestInvalid, location.as_str().to_owned()));
    }
    cases
}

#[tokio::test]
async fn real_client_accepts_live_largest_valid_filter_required_problem() {
    use registry_platform_config::Posture;

    let target = required_filters_support::MAXIMUM_FILTER_REQUIRED_BYTES;
    let fixture = required_filters_support::build_exact_problem_size_fixture(target)
        .expect("largest valid requiredFilters fixture builds");
    let project = registry_breg::parse_project_json(&serde_json::to_vec(&fixture.project).unwrap())
        .expect("project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("largest valid requiredFilters compiles"),
    );
    for posture in [Posture::Production, Posture::Development] {
        assert_live_filter_required_problem(registry.clone(), &fixture.required_filters, posture)
            .await;
    }
}

async fn assert_live_filter_required_problem(
    registry: Arc<registry_breg::CompiledRegistry>,
    required_filters: &Value,
    posture: registry_platform_config::Posture,
) {
    let records = Arc::new(RecordingReadService::default());
    let readiness = Arc::new(ControlledReadiness(AtomicBool::new(true)));
    let service = HttpService::new(
        registry,
        read_identity(),
        records.clone(),
        readiness,
        cursor_codec(),
    )
    .with_declared_posture_for_test(registry_platform_config::DeclaredPosture {
        posture,
        source: registry_platform_config::PostureSource::Flag,
    });
    let app = router(Arc::new(service));

    // Verify exact live response bytes (no truncation, no request value disclosure).
    let mut raw_request = Request::builder()
        .method(Method::GET)
        .uri("/v1/records/people?$filter=f0n00aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa%20eq%20'CANARY-SECRET'")
        .body(Body::empty())
        .unwrap();
    raw_request.extensions_mut().insert(public_claims());
    let raw_response = app.clone().call(raw_request).await.unwrap();
    assert_eq!(raw_response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        raw_response.headers().contains_key("registry-posture"),
        posture == registry_platform_config::Posture::Development
    );
    let raw_bytes = to_bytes(raw_response.into_body(), 16 * 1024).await.unwrap();
    assert_eq!(
        raw_bytes.len(),
        required_filters_support::MAXIMUM_FILTER_REQUIRED_BYTES,
        "{posture:?} must serve the largest admitted 400 query.filter-required body without truncation"
    );
    let raw_json: Value = serde_json::from_slice(&raw_bytes).unwrap();
    assert_eq!(&raw_json["requiredFilters"], required_filters);
    assert!(!raw_json.to_string().contains("CANARY-SECRET"));
    let trace_id = raw_json["traceId"]
        .as_str()
        .expect("Problem carries a traceId");
    assert_eq!(
        raw_json,
        required_filters_support::expected_problem(required_filters, trace_id),
        "{posture:?} must not add members to query.filter-required"
    );

    // Drive the real BaseRegistryClient over loopback HTTP against the live BReg router.
    let served = app.layer(axum::middleware::from_fn(
        |mut request: Request<Body>, next: axum::middleware::Next| async move {
            request.extensions_mut().insert(public_claims());
            next.run(request).await
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = url::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
    let client = registry_breg_client::BaseRegistryClient::new(
        registry_breg_client::BaseRegistryClientConfig::new(
            url,
            registry_breg_client::PeerPolicy::from_posture(posture),
        ),
    )
    .unwrap();
    let client_error = client
        .list_records("people", &registry_breg_client::BRegListRequest::default())
        .await
        .expect_err("live largest valid 400 query.filter-required returns a client Problem error");
    task.abort();
    assert!(
        matches!(
            client_error,
            registry_breg_client::BaseRegistryClientError::Problem {
                status: 400,
                code: registry_breg_client::BRegProblemCode::QueryFilterRequired,
                ..
            }
        ),
        "expected 400 query.filter-required Problem from real client, got {client_error:?}"
    );
    assert_eq!(records.calls(), 0);
}

#[tokio::test]
async fn bounded_equality_terms_are_checked_on_first_pages_and_continuations() {
    let source = PROJECT.replace(
        "          filterableFields: [label, jurisdiction]",
        "          filterableFields: [label, jurisdiction]\n          requiredFilters: [{fields: [jurisdiction], minimumLength: 6}]",
    );
    assert_ne!(source, PROJECT);
    let harness = Harness::from_project(&source, true);
    let short = "&$filter=jurisdiction%20eq%20'area'";
    let refuses = required_filters_list(&harness, short).await;
    assert_eq!(refuses.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(refuses).await["code"], "query.filter-required");

    let admitted = required_filters_list(&harness, "&$filter=jurisdiction%20eq%20'area-a'").await;
    assert_eq!(admitted.status(), StatusCode::OK);
    let admitted_request = harness.records.last_request();
    let admitted_query = request_query(&admitted_request);
    let admitted_binding = serde_json::to_value(&admitted_query.cursor_binding).unwrap();
    let admitted_cursor = required_filters_cursor(admitted_query);
    let continues = required_filters_list(&harness, &format!("&cursor={admitted_cursor}")).await;
    assert_eq!(continues.status(), StatusCode::OK);
    assert!(request_query(&harness.records.last_request())
        .continuation
        .is_some());

    // Build an authenticated test fixture under the current registry revision.
    // The test query comes from a fixture that admits it on the first page.
    let unbounded = Harness::new(true);
    let admitted = required_filters_list(&unbounded, short).await;
    assert_eq!(admitted.status(), StatusCode::OK);
    let short_request = unbounded.records.last_request();
    let mut short_query = request_query(&short_request).clone();
    let mut binding = serde_json::to_value(&short_query.cursor_binding).unwrap();
    binding["registryRevision"] = admitted_binding["registryRevision"].clone();
    let mut same_query = binding.clone();
    same_query["queryReference"] = admitted_binding["queryReference"].clone();
    assert_eq!(
        same_query, admitted_binding,
        "the bindings differ only by filter"
    );
    short_query.cursor_binding = serde_json::from_value(binding).unwrap();
    let cursor = required_filters_cursor(&short_query);
    let calls = harness.records.calls();
    let refuses = required_filters_list(&harness, &format!("&cursor={cursor}")).await;
    assert_eq!(refuses.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(refuses).await["code"], "query.cursor-invalid");
    assert_eq!(harness.records.calls(), calls);
}

#[tokio::test]
async fn the_refusal_and_its_example_fit_the_documented_problem_schema() {
    let harness = required_filters_harness();
    let openapi = body_json(
        harness
            .send(
                Method::GET,
                "/openapi.json?accessProfile=caseworker",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    let schema = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&openapi["components"]["schemas"]["Problem"])
        .expect("the Problem schema compiles");
    let example = &openapi["paths"]["/v1/records/cases"]["get"]["responses"]["400"]["content"]
        ["application/problem+json"]["examples"]["query.filter-required"]["value"];
    assert_eq!(
        example["requiredFilters"],
        json!([{"fields": ["label"]}, {"fields": ["jurisdiction"]}]),
        "{example}"
    );
    let body = body_json(required_filters_list(&harness, "").await).await;
    for (name, problem) in [("refusal", &body), ("example", example)] {
        if let Err(errors) = schema.validate(problem) {
            let errors = errors.map(|error| error.to_string()).collect::<Vec<_>>();
            panic!("the {name} breaks the Problem schema: {errors:?}\n{problem}");
        }
    }
}

#[tokio::test]
async fn the_refusal_names_no_value_from_the_request() {
    let harness = required_filters_harness();
    let response = required_filters_list(&harness, "&$filter=label%20ne%20'CANARY-VALUE'").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!body_json(response)
        .await
        .to_string()
        .contains("CANARY-VALUE"));
}

#[tokio::test]
async fn a_profile_without_required_filters_still_lists_unfiltered() {
    let harness = required_filters_harness();
    let response = harness
        .send(Method::GET, "/v1/records/cases", Some(public_claims()))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(harness.records.calls(), 1);
}

#[tokio::test]
async fn count_is_refused_without_the_required_criteria_and_runs_with_them() {
    let harness = required_filters_harness();
    let refused = required_filters_list(&harness, "&$count=true").await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(refused).await["code"], "query.filter-required");
    assert_eq!(harness.records.calls(), 0);

    let allowed =
        required_filters_list(&harness, "&$count=true&$filter=label%20eq%20'Visible'").await;
    assert_eq!(allowed.status(), StatusCode::OK);
    let request = harness.records.last_request();
    let query = request_query(&request);
    assert!(query.include_count);
    assert_eq!(single_filter_predicate(query).field_id, "label");
}

fn required_filters_cursor(query: &registry_breg::api::CompiledReadQuery) -> String {
    let codec = cursor_codec();
    let continuation = serde_json::from_value(json!({
        "lastRecordId": "00000000-0000-4000-8000-000000000001",
        "sortValue": null
    }))
    .expect("continuation shape");
    let payload = codec
        .new_payload(
            registry_breg::cursor::now_unix_seconds(),
            query.cursor_binding.clone(),
            query.cursor_query.clone(),
            continuation,
        )
        .expect("payload builds");
    codec.encode(&payload).expect("cursor encodes")
}

/// A cursor carries the filter its first page was admitted with and is bound
/// to it, so a later page keeps the criteria and cannot drop them.
#[tokio::test]
async fn continuation_keeps_the_criteria_and_cannot_drop_them() {
    let harness = required_filters_harness();
    let first = required_filters_list(&harness, "&$filter=label%20eq%20'Visible'").await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_request = harness.records.last_request();
    let first_query = request_query(&first_request);
    let token = required_filters_cursor(first_query);

    for parameter in ["cursor", "%63ursor"] {
        let next = required_filters_list(&harness, &format!("&{parameter}={token}")).await;
        assert_eq!(next.status(), StatusCode::OK, "{parameter}");
        let next_request = harness.records.last_request();
        let next_query = request_query(&next_request);
        assert!(next_query.continuation.is_some());
        assert_eq!(single_filter_predicate(next_query).field_id, "label");
    }

    let calls = harness.records.calls();
    let retired = required_filters_list(&harness, &format!("&%24skiptoken={token}")).await;
    assert_eq!(retired.status(), StatusCode::BAD_REQUEST);
    let problem = body_json(retired).await;
    assert_eq!(problem["code"], "query.invalid");
    assert_eq!(problem["fieldPath"], "query");
    assert_eq!(harness.records.calls(), calls);

    // The same cursor without its filter no longer matches its own binding.
    let mut stripped = serde_json::to_value(&first_query.cursor_query).expect("query serializes");
    stripped["filter"] = Value::Null;
    let codec = cursor_codec();
    let mut payload = codec
        .new_payload(
            registry_breg::cursor::now_unix_seconds(),
            first_query.cursor_binding.clone(),
            serde_json::from_value(stripped).expect("query shape"),
            serde_json::from_value(json!({
                "lastRecordId": "00000000-0000-4000-8000-000000000001",
                "sortValue": null
            }))
            .expect("continuation shape"),
        )
        .expect("payload builds");
    let _ = &mut payload;
    let forged = codec.encode(&payload).expect("cursor encodes");
    let calls = harness.records.calls();
    let refused = required_filters_list(&harness, &format!("&cursor={forged}")).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(refused).await["code"], "query.cursor-invalid");
    assert_eq!(harness.records.calls(), calls);
}

#[tokio::test]
async fn desc_ordering_and_field_capability_failures_are_value_free() {
    let harness = Harness::new(true);
    for uri in [
        "/v1/records/cases?$orderby=label%20desc",
        "/v1/records/cases?$filter=secret%20eq%20'DO-NOT-LEAK'",
        "/v1/records/cases?$filter=missing%20eq%20'DO-NOT-LEAK'",
    ] {
        let response = harness.send(Method::GET, uri, Some(public_claims())).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["code"], "query.invalid", "{uri}");
        let rendered = body.to_string();
        assert!(!rendered.contains("secret"));
        assert!(!rendered.contains("missing"));
        assert!(!rendered.contains("DO-NOT-LEAK"));
    }
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn select_refuses_envelope_names_and_filter_grouping_reaches_the_plan() {
    let harness = Harness::new(true);
    // The record envelope carries recordId and revisionId, so
    // id and revision are not readable API property names.
    for uri in [
        "/v1/records/cases?$select=id",
        "/v1/records/cases?$select=revision",
        "/v1/records/cases?$select=label,id",
    ] {
        let response = harness.send(Method::GET, uri, Some(public_claims())).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(body_json(response).await["code"], "query.invalid", "{uri}");
    }
    let direct = harness
        .send(
            Method::GET,
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?$select=id",
            Some(public_claims()),
        )
        .await;
    assert_eq!(direct.status(), StatusCode::FORBIDDEN);
    assert_eq!(harness.records.calls(), 0);

    let selected_label = harness
        .send(
            Method::GET,
            "/v1/records/cases?$select=label",
            Some(public_claims()),
        )
        .await;
    assert_eq!(selected_label.status(), StatusCode::OK);
    assert_eq!(
        harness.records.last_request().selected_fields,
        BTreeSet::from(["label".to_owned()])
    );

    let grouped = harness
        .send(
            Method::GET,
            "/v1/records/cases?accessProfile=caseworker&$filter=(label%20eq%20'Visible'%20or%20jurisdiction%20eq%20'area-a')%20and%20not%20jurisdiction%20eq%20'area-b'",
            Some(caseworker_claims("case-management")),
        )
        .await;
    assert_eq!(grouped.status(), StatusCode::OK);
    let last = harness.records.last_request();
    let query = request_query(&last);
    assert!(matches!(
        &query.filter,
        Some(registry_breg::api::ReadFilterExpr::Binary {
            op: registry_breg::api::ReadLogicalOp::And,
            ..
        })
    ));
}

#[test]
fn strict_query_debug_output_redacts_identifiers_literals_and_tokens() {
    let query = strict_query::parse_read_query([
        ("accessProfile", "caseworker-canary"),
        ("$filter", "secret eq 'literal-canary'"),
    ])
    .expect("query parses");
    let rendered = format!("{query:?}");
    assert!(!rendered.contains("caseworker-canary"));
    assert!(!rendered.contains("secret"));
    assert!(!rendered.contains("literal-canary"));

    let token_query =
        strict_query::parse_read_query([("cursor", "cursor-canary")]).expect("cursor query parses");
    assert!(!format!("{token_query:?}").contains("cursor-canary"));
}

impl RecordingReadService {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn refusal_calls(&self) -> usize {
        self.refusals.load(Ordering::SeqCst)
    }

    fn last_request(&self) -> RecordReadRequest {
        self.requests
            .lock()
            .expect("request lock")
            .last()
            .expect("one request")
            .clone()
    }

    fn record(&self, request: RecordReadRequest) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().expect("request lock").push(request);
    }
}

impl RecordReadService for RecordingReadService {
    fn get(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        let selected_fields = request.selected_fields.clone();
        let representation = request.representation;
        self.record(request);
        Box::pin(async move {
            let record = project_fixture(
                json!({
                    "id": "00000000-0000-4000-8000-000000000001",
                    "revision": 1,
                    "data": {
                            "label": "Visible label",
                            "secret": "DO-NOT-LEAK",
                            "jurisdiction": "area-a",
                            "code": "SITE-A",
                            "location": {"type":"Point","coordinates":[100.5,10.5]}
                    }
                }),
                &selected_fields,
            );
            match representation {
                CursorRepresentation::GeoJson => Ok(Some(geojson_feature(record))),
                CursorRepresentation::Json | CursorRepresentation::JsonLd => {
                    Ok(Some(held_json_representation(record, representation)))
                }
            }
        })
    }

    fn list(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
        let selected_fields = request.selected_fields.clone();
        let maximum_records = request.maximum_records;
        let representation = request.representation;
        let include_count = match &request.kind {
            RecordReadKind::List { plan } | RecordReadKind::Relationship { plan, .. } => {
                plan.include_count
            }
            RecordReadKind::Get { .. } | RecordReadKind::Lookup { .. } => false,
        };
        self.record(request);
        Box::pin(async move {
            let mut records = vec![project_fixture(
                json!({
                    "id": "00000000-0000-4000-8000-000000000001",
                    "revision": 1,
                    "data": {
                            "label": "Visible label",
                            "secret": "DO-NOT-LEAK",
                            "jurisdiction": "area-a",
                            "code": "SITE-A",
                            "location": {"type":"Point","coordinates":[100.5,10.5]}
                    }
                }),
                &selected_fields,
            )];
            records.truncate(maximum_records);
            if representation == CursorRepresentation::GeoJson {
                let features = records
                    .into_iter()
                    .map(|record| {
                        let mut properties =
                            record["data"].as_object().cloned().unwrap_or_default();
                        let geometry = properties.remove("location").unwrap_or(Value::Null);
                        json!({
                            "type": "Feature",
                            "id": record["id"],
                            "geometry": geometry,
                            "properties": properties,
                            "registry": {"revision": record["revision"]},
                        })
                    })
                    .collect::<Vec<_>>();
                Ok(HeldReadResponse::from_geojson(&json!({
                    "type": "FeatureCollection",
                    "features": features,
                    "numberReturned": features.len(),
                    "registry": {"pageInfo": {"nextCursor": null}},
                }))
                .expect("fake GeoJSON serializes"))
            } else {
                let mut response = json!({"items": records, "pageInfo": {"nextCursor": null}});
                if include_count {
                    response["count"] = json!(1);
                }
                Ok(held_json_representation(response, representation))
            }
        })
    }

    fn lookup(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        let selected_fields = request.selected_fields.clone();
        self.record(request);
        Box::pin(async move {
            Ok(Some(held(project_fixture(
                json!({
                    "id": "00000000-0000-4000-8000-000000000001",
                    "revision": 1,
                    "data": {
                            "label": "Visible label",
                            "secret": "DO-NOT-LEAK",
                            "jurisdiction": "area-a"
                    }
                }),
                &selected_fields,
            ))))
        })
    }

    fn refusal(
        &self,
        _request: registry_breg::api::RecordReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        let fail = self.refusal_fails.load(Ordering::SeqCst);
        self.refusals.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if fail {
                Err(ReadServiceError::Unavailable)
            } else {
                Ok(())
            }
        })
    }
}

struct ControlledReadiness(AtomicBool);

impl ReadinessProbe for ControlledReadiness {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        let ready = self.0.load(Ordering::SeqCst);
        Box::pin(async move { ready })
    }
}

const EVENT_RECORD_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: event-record-http-registry, version: "1", defaultLanguage: en, canonicalBaseIri: https://event-record-http.example.test}
datasets: {test-dataset: {}}
recordTypes:
  item:
    primaryDataset: test-dataset
    route: items
    mutationMode: mutable
    classification: restricted
    fields:
      - {id: name, type: string, minimumLength: 1, maximumLength: 100, required: true, classification: restricted}
  decision:
    primaryDataset: test-dataset
    route: decisions
    mutationMode: create-only
    classification: restricted
    fields:
      - {id: item, type: reference, target: item, required: true, classification: restricted}
      - {id: decided-on, type: date, required: true, classification: restricted}
      - {id: effective-from, type: date, required: true, classification: restricted}
      - {id: effective-until, type: date, required: false, classification: restricted}
      - {id: basis-reference, type: string, maximumLength: 80, required: false, classification: restricted}
      - {id: summary, type: text, maximumLength: 500, required: false, classification: restricted}
      - {id: corrects, type: reference, target: decision, required: false, classification: restricted}
    eventRecord:
      label: Decision recorded
      subjects:
        - {role: item, field: item, label: Item, target: item}
      summary: summary
      occurredAt: {at: decided-on}
      effective: {start: effective-from, end: effective-until}
      sources:
        - {role: basis, field: basis-reference, label: Basis, external: {namespace: "urn:example:synthetic:notices"}}
      correction: {field: corrects, relation: corrects}
accessProfiles:
  full:
    default: true
    principalClaim: registry_principal
    requiredScopes: unrestricted
    requiredPurposes: [full-review]
    permissions:
      records:
        - recordType: item
          operations: [get, list]
          readableFields: [name]
          rowBoundaries: unrestricted
        - recordType: decision
          operations: [get, list]
          readableFields: [item, decided-on, effective-from, effective-until, basis-reference, summary, corrects]
          rowBoundaries: unrestricted
  narrow:
    principalClaim: registry_principal
    requiredScopes: unrestricted
    requiredPurposes: [narrow-review]
    permissions:
      records:
        - recordType: decision
          operations: [get, list]
          readableFields: [item, decided-on, effective-from]
          rowBoundaries: unrestricted
"#;

#[tokio::test]
async fn event_record_metadata_is_caller_filtered() {
    let app = Harness::from_project(EVENT_RECORD_PROJECT, true).app;

    let full = send_to(
        &app,
        Method::GET,
        "/v1/registry",
        Some(registry_principal_claims("full-review")),
    )
    .await;
    assert_eq!(full.status(), StatusCode::OK);
    let full = body_json(full).await;
    assert_eq!(full["metadataVersion"], "2");
    let full_types = full["recordTypes"].as_array().expect("record types");
    let find = |types: &'_ [Value], id: &str| -> Option<Value> {
        types.iter().find(|record| record["id"] == id).cloned()
    };
    assert!(
        find(full_types, "item")
            .expect("the ordinary record type is visible")
            .get("eventRecord")
            .is_none(),
        "a record type without a descriptor carries no event record member"
    );
    assert_eq!(
        find(full_types, "decision").expect("decision is visible")["eventRecord"],
        json!({
            "descriptorVersion": 1,
            "label": "Decision recorded",
            "subjects": [{"role": "item", "label": "Item", "kind": "native",
                "field": {"id": "item", "apiName": "item", "type": "reference", "target": "item"}}],
            "summary": {"id": "summary", "apiName": "summary", "type": "text"},
            "occurredAt": {"type": "point",
                "at": {"id": "decided-on", "apiName": "decidedOn", "type": "date"}},
            "effective": {"type": "interval", "meaning": "span",
                "start": {"id": "effective-from", "apiName": "effectiveFrom", "type": "date"},
                "end": {"id": "effective-until", "apiName": "effectiveUntil", "type": "date"}},
            "sources": [{"role": "basis", "label": "Basis", "kind": "external",
                "namespace": "urn:example:synthetic:notices",
                "field": {"id": "basis-reference", "apiName": "basisReference", "type": "string"}}],
            "correction": {"relation": "corrects",
                "field": {"id": "corrects", "apiName": "corrects", "type": "reference", "target": "decision"}},
            "recordedTime": {"source": "creation-revision"}
        })
    );

    let narrow = send_to(
        &app,
        Method::GET,
        "/v1/registry?accessProfile=narrow",
        Some(registry_principal_claims("narrow-review")),
    )
    .await;
    assert_eq!(narrow.status(), StatusCode::OK);
    let narrow_bytes = body_bytes(narrow).await;
    let narrow: Value = serde_json::from_slice(&narrow_bytes).expect("JSON response");
    let narrow_types = narrow["recordTypes"].as_array().expect("record types");
    assert!(
        find(narrow_types, "item").is_none(),
        "the narrow caller cannot see the item record type"
    );
    let decision = find(narrow_types, "decision").expect("decision is visible");
    assert_eq!(
        decision["eventRecord"],
        json!({
            "descriptorVersion": 1,
            "label": "Decision recorded",
            "subjects": [{"role": "item", "label": "Item", "kind": "native",
                "field": {"id": "item", "apiName": "item", "type": "reference"}}],
            "occurredAt": {"type": "point",
                "at": {"id": "decided-on", "apiName": "decidedOn", "type": "date"}},
            "sources": [],
            "recordedTime": {"source": "creation-revision"}
        }),
        "unreadable members and invisible targets are absent, never null"
    );
    let narrow_text = String::from_utf8(narrow_bytes).expect("response is UTF-8");
    for withheld in [
        "basis-reference",
        "basisReference",
        "effective-until",
        "effectiveUntil",
        "urn:example:synthetic:notices",
        "\"summary\"",
        "\"corrects\"",
    ] {
        assert!(
            !narrow_text.contains(withheld),
            "{withheld} is not disclosed to the narrow caller"
        );
    }
    let readable: BTreeSet<&str> = decision["readableFields"]
        .as_array()
        .expect("readable fields")
        .iter()
        .map(|field| field.as_str().expect("field id"))
        .collect();
    assert_eq!(
        readable,
        BTreeSet::from(["decided-on", "effective-from", "item"])
    );
}

struct Harness {
    app: axum::Router,
    records: Arc<RecordingReadService>,
    readiness: Arc<ControlledReadiness>,
}

impl Harness {
    fn new(ready: bool) -> Self {
        Self::from_project(PROJECT, ready)
    }

    fn from_project(source: &str, ready: bool) -> Self {
        Self::from_project_with_public_origin(source, ready, None)
    }

    fn from_project_with_public_origin(source: &str, ready: bool, origin: Option<&str>) -> Self {
        let project = parse_project_yaml(source.as_bytes()).expect("project parses");
        let registry = Arc::new(
            compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
        );
        let records = Arc::new(RecordingReadService::default());
        let readiness = Arc::new(ControlledReadiness(AtomicBool::new(ready)));
        let mut service = HttpService::new(
            registry,
            read_identity(),
            records.clone(),
            readiness.clone(),
            cursor_codec(),
        );
        if let Some(origin) = origin {
            service =
                service.with_public_origin(PublicOrigin::parse(origin).expect("public origin"));
        }
        let app = router(Arc::new(service));
        Self {
            app,
            records,
            readiness,
        }
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        claims: Option<VerifiedRequestClaims>,
    ) -> axum::response::Response {
        self.send_with_accept(method, uri, claims, None).await
    }

    async fn send_with_accept(
        &self,
        method: Method,
        uri: &str,
        claims: Option<VerifiedRequestClaims>,
        accept: Option<&str>,
    ) -> axum::response::Response {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        let mut request = request.body(Body::empty()).expect("request");
        if let Some(claims) = claims {
            request.extensions_mut().insert(claims);
        }
        let mut app = self.app.clone();
        app.call(request).await.expect("response")
    }

    async fn send_json(
        &self,
        method: Method,
        uri: &str,
        claims: Option<VerifiedRequestClaims>,
        body: Value,
    ) -> axum::response::Response {
        self.send_body(
            method,
            uri,
            claims,
            Some("application/json"),
            Body::from(serde_json::to_vec(&body).expect("JSON body serializes")),
        )
        .await
    }

    async fn send_body(
        &self,
        method: Method,
        uri: &str,
        claims: Option<VerifiedRequestClaims>,
        content_type: Option<&str>,
        body: Body,
    ) -> axum::response::Response {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(content_type) = content_type {
            request = request.header(CONTENT_TYPE, content_type);
        }
        let mut request = request.body(body).expect("request");
        if let Some(claims) = claims {
            request.extensions_mut().insert(claims);
        }
        let mut app = self.app.clone();
        app.call(request).await.expect("response")
    }
}

fn revision_harness() -> (axum::Router, Arc<RecordingRevisionReadService>) {
    let project = PROJECT.replace(
        "operations: [create, get, list, patch, tombstone, batch, revisions]",
        "operations: [create, get, list, patch, tombstone, batch, revisions]\n          revisionAccess: true",
    );
    let project = parse_project_yaml(project.as_bytes()).expect("revision project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("revision project compiles"),
    );
    let records = Arc::new(RecordingReadService::default());
    let revisions = Arc::new(RecordingRevisionReadService::default());
    let readiness = Arc::new(ControlledReadiness(AtomicBool::new(true)));
    let service = HttpService::new(
        registry,
        read_identity(),
        records,
        readiness,
        cursor_codec(),
    )
    .with_revisions(revisions.clone());
    (router(Arc::new(service)), revisions)
}

async fn send_to(
    app: &axum::Router,
    method: Method,
    uri: &str,
    claims: Option<VerifiedRequestClaims>,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("request");
    if let Some(claims) = claims {
        request.extensions_mut().insert(claims);
    }
    let mut app = app.clone();
    app.call(request).await.expect("response")
}

fn read_identity() -> ReadRuntimeIdentity {
    ReadRuntimeIdentity {
        package_revision: "package-read-test".to_owned(),
        schema_fingerprint: "schema-read-test".to_owned(),
    }
}

fn cursor_codec() -> Arc<CursorCodec> {
    Arc::new(
        CursorCodec::new(
            Zeroizing::new(vec![0x42; 32]),
            std::time::Duration::from_secs(300),
        )
        .expect("test cursor key is valid"),
    )
}

#[test]
fn verified_context_debug_output_redacts_authority_values() {
    let claims = caseworker_claims("case-management");
    let rendered = format!("{claims:?}");
    assert!(!rendered.contains("principal-value-never-rendered"));
    assert!(!rendered.contains("case-management"));
    assert!(!rendered.contains("area-a"));
    assert!(rendered.contains("registry_principal"));
}

#[tokio::test]
async fn health_and_readiness_are_operational_and_independent() {
    let harness = Harness::new(false);
    let health = harness.send(Method::GET, "/health", None).await;
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(body_json(health).await, json!({"status": "alive"}));

    let removed = harness.send(Method::GET, "/healthz", None).await;
    assert_eq!(removed.status(), StatusCode::NOT_FOUND);

    let not_ready = harness.send(Method::GET, "/ready", None).await;
    assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(not_ready).await["code"], "runtime.not-ready");

    harness.readiness.0.store(true, Ordering::SeqCst);
    let ready = harness.send(Method::GET, "/ready", None).await;
    assert_eq!(ready.status(), StatusCode::OK);
    assert!(!ready.headers().contains_key("registry-posture"));
    assert_eq!(
        body_json(ready).await,
        json!({"status": "ready", "posture": "production", "developmentSettings": []})
    );
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn head_is_refused_on_governed_reads_and_answered_only_by_probes() {
    let harness = Harness::new(true);
    harness.readiness.0.store(true, Ordering::SeqCst);
    let record = "/v1/records/cases/00000000-0000-4000-8000-000000000001";
    let served = harness
        .send(Method::GET, record, Some(public_claims()))
        .await;
    assert_eq!(served.status(), StatusCode::OK);
    let reads = harness.records.calls();
    let unaccepted = problem_shape(
        harness
            .send(Method::PUT, record, Some(public_claims()))
            .await,
    )
    .await;
    for uri in [record, "/openapi.json", "/v1/registry", "/v1/schemas/case"] {
        let response = harness.send(Method::GET, uri, Some(public_claims())).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri} is served to GET");
        let response = harness.send(Method::HEAD, uri, Some(public_claims())).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "application/problem+json",
            "{uri} answers HEAD with the concealed refusal"
        );
        assert!(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("body")
                .is_empty(),
            "{uri}"
        );
        let unaccepted_here =
            problem_shape(harness.send(Method::PUT, uri, Some(public_claims())).await).await;
        assert_eq!(
            unaccepted_here, unaccepted,
            "{uri} refuses HEAD as it refuses PUT"
        );
    }
    assert_eq!(
        harness.records.calls(),
        reads + 1,
        "only the GET reached the record service"
    );
    assert_eq!(harness.records.refusal_calls(), 0);

    for uri in ["/health", "/ready"] {
        let response = harness.send(Method::HEAD, uri, None).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri} answers HEAD");
    }
    let removed = harness.send(Method::HEAD, "/healthz", None).await;
    assert_eq!(removed.status(), StatusCode::NOT_FOUND);
}

fn compile_openapi_response_schema(
    openapi: &Value,
    path: &str,
    method: &str,
    status: &str,
    media: &str,
) -> jsonschema::JSONSchema {
    let schema = &openapi["paths"][path][method]["responses"][status]["content"][media]["schema"];
    jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": "#/$defs/response",
            "$defs": {"response": schema},
            "components": openapi["components"].clone(),
        }))
        .unwrap_or_else(|error| panic!("{method} {path} {status} schema compiles: {error}"))
}

async fn load_static_and_runtime_openapi(
    ready: bool,
) -> (Arc<registry_breg::CompiledRegistry>, Harness, Value, Value) {
    let project = parse_project_yaml(PROJECT.as_bytes()).expect("project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
    );
    let static_openapi: Value = serde_json::from_slice(
        &registry
            .artifacts()
            .get("generated/openapi.json")
            .expect("static openapi artifact")
            .bytes,
    )
    .expect("static openapi parses");

    let harness = Harness::new(ready);
    let response = harness
        .send(Method::GET, "/openapi.json", Some(public_claims()))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(response.headers().contains_key("traceparent"));
    let runtime_openapi = body_json(response).await;
    (registry, harness, static_openapi, runtime_openapi)
}

fn assert_openapi_static_runtime_parity(
    static_openapi: &Value,
    runtime_openapi: &Value,
    paths: &[&str],
    schema_names: &[&str],
) {
    for path in paths {
        assert!(
            runtime_openapi["paths"][path].is_object(),
            "runtime OpenAPI includes {path}"
        );
        assert_eq!(
            runtime_openapi["paths"][path], static_openapi["paths"][path],
            "runtime and static OpenAPI match for {path}"
        );
    }
    for schema_name in schema_names {
        assert!(
            runtime_openapi["components"]["schemas"][schema_name].is_object(),
            "runtime OpenAPI includes {schema_name}"
        );
        assert_eq!(
            runtime_openapi["components"]["schemas"][schema_name],
            static_openapi["components"]["schemas"][schema_name],
            "runtime and static OpenAPI match for {schema_name}"
        );
    }
}

async fn assert_response_schema(
    response: axum::response::Response,
    status: StatusCode,
    schema: &jsonschema::JSONSchema,
    context: &str,
) -> Value {
    let media = if status.is_success() {
        "application/json"
    } else {
        "application/problem+json"
    };
    assert_eq!(response.status(), status, "{context}");
    assert_eq!(response.headers()[CONTENT_TYPE], media, "{context}");
    assert_eq!(response.headers()["cache-control"], "no-store", "{context}");
    assert!(
        response.headers().contains_key("traceparent"),
        "{context} missing traceparent"
    );
    let body = body_json(response).await;
    assert!(
        schema.is_valid(&body),
        "{context} body failed schema: {body}"
    );
    body
}

#[tokio::test]
async fn public_probe_openapi_matches_static_runtime_and_live_responses() {
    let (registry, harness, static_openapi, runtime_openapi) =
        load_static_and_runtime_openapi(false).await;
    assert_openapi_static_runtime_parity(
        &static_openapi,
        &runtime_openapi,
        &["/health", "/ready"],
        &["HealthStatus", "ReadyStatus"],
    );

    let health_schema = compile_openapi_response_schema(
        &runtime_openapi,
        "/health",
        "get",
        "200",
        "application/json",
    );
    let ready_schema = compile_openapi_response_schema(
        &runtime_openapi,
        "/ready",
        "get",
        "200",
        "application/json",
    );
    let not_ready_schema = compile_openapi_response_schema(
        &runtime_openapi,
        "/ready",
        "get",
        "503",
        "application/problem+json",
    );

    let health_get = harness.send(Method::GET, "/health", None).await;
    assert_response_schema(health_get, StatusCode::OK, &health_schema, "GET /health").await;

    let health_head = harness.send(Method::HEAD, "/health", None).await;
    assert_eq!(health_head.status(), StatusCode::OK);
    assert_eq!(health_head.headers()["cache-control"], "no-store");
    assert!(health_head.headers().contains_key("traceparent"));
    assert!(to_bytes(health_head.into_body(), usize::MAX)
        .await
        .expect("head health body")
        .is_empty());

    // Readiness transition: not ready -> ready -> not ready.
    for expected_ready in [false, true, false] {
        harness.readiness.0.store(expected_ready, Ordering::SeqCst);
        let (expected_status, expected_schema, label) = if expected_ready {
            (StatusCode::OK, &ready_schema, "GET /ready ready")
        } else {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                &not_ready_schema,
                "GET /ready not-ready",
            )
        };
        let get_response = harness.send(Method::GET, "/ready", None).await;
        assert_response_schema(get_response, expected_status, expected_schema, label).await;

        let head_response = harness.send(Method::HEAD, "/ready", None).await;
        assert_eq!(head_response.status(), expected_status);
        assert_eq!(head_response.headers()["cache-control"], "no-store");
        assert!(head_response.headers().contains_key("traceparent"));
        assert!(
            to_bytes(head_response.into_body(), usize::MAX)
                .await
                .expect("head ready body")
                .is_empty(),
            "HEAD /ready with ready={expected_ready} must have an empty body"
        );
    }

    let dev_service = HttpService::new(
        registry,
        read_identity(),
        Arc::new(RecordingReadService::default()),
        Arc::new(ControlledReadiness(AtomicBool::new(true))),
        cursor_codec(),
    )
    .with_declared_posture_for_test(registry_platform_config::DeclaredPosture {
        posture: registry_platform_config::Posture::Development,
        source: registry_platform_config::PostureSource::Flag,
    });
    let dev_app = router(Arc::new(dev_service));
    let dev_ready = send_to(&dev_app, Method::GET, "/ready", None).await;
    let dev_body = assert_response_schema(
        dev_ready,
        StatusCode::OK,
        &ready_schema,
        "development GET /ready",
    )
    .await;
    assert_eq!(dev_body["posture"], "development");
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn discovery_document_openapi_matches_static_runtime_and_live_responses() {
    let (_registry, harness, static_openapi, runtime_openapi) =
        load_static_and_runtime_openapi(true).await;

    // Only a running engine can advertise settlement. Keep the static
    // artifact free of that promise and compare every other field exactly.
    let mut expected = static_openapi.clone();
    let headers = &mut expected["paths"]["/v1/registry"]["get"]["responses"]["200"]["headers"];
    assert!(headers.get("Registry-Action-Settlement").is_none());
    headers["Registry-Action-Settlement"] = json!({
        "description": "Immediate Actions with receipt lookup support settleReceipt under the original key.",
        "schema": {"type": "string", "const": "by-key-v1"}
    });
    assert_openapi_static_runtime_parity(
        &expected,
        &runtime_openapi,
        &[
            "/openapi.json",
            "/v1/registry",
            "/v1/schemas/{record_type_id}",
        ],
        &["OpenApiDocument", "RegistryMetadata", "RecordTypeSchema"],
    );

    let openapi_200 = compile_openapi_response_schema(
        &runtime_openapi,
        "/openapi.json",
        "get",
        "200",
        "application/json",
    );
    let registry_200 = compile_openapi_response_schema(
        &runtime_openapi,
        "/v1/registry",
        "get",
        "200",
        "application/json",
    );
    let schema_200 = compile_openapi_response_schema(
        &runtime_openapi,
        "/v1/schemas/{record_type_id}",
        "get",
        "200",
        "application/json",
    );
    assert!(openapi_200.is_valid(&runtime_openapi));

    let filtered_openapi = harness
        .send(
            Method::GET,
            "/openapi.json?accessProfile=public",
            Some(public_claims()),
        )
        .await;
    assert_response_schema(
        filtered_openapi,
        StatusCode::OK,
        &openapi_200,
        "GET /openapi.json?accessProfile=public",
    )
    .await;

    for (uri, claims) in [
        ("/v1/registry", public_claims()),
        ("/v1/registry?accessProfile=public", public_claims()),
        (
            "/v1/registry?accessProfile=caseworker",
            caseworker_claims("case-management"),
        ),
    ] {
        let response = harness.send(Method::GET, uri, Some(claims)).await;
        assert_eq!(
            response
                .headers()
                .get("registry-engine-version")
                .and_then(|value| value.to_str().ok()),
            Some(registry_platform_buildinfo::DISPLAY_VERSION),
            "{uri} engine version header"
        );
        assert_eq!(
            response
                .headers()
                .get("registry-action-settlement")
                .and_then(|v| v.to_str().ok()),
            Some("by-key-v1"),
            "{uri} settlement header"
        );
        assert_response_schema(response, StatusCode::OK, &registry_200, uri).await;
    }

    // Validate real disclosure (`mayBeWithheld` + `disclosure`) and `eventRecord` metadata shapes.
    let disclosure_meta = disclosure_harness()
        .send(Method::GET, "/v1/registry", Some(public_claims()))
        .await;
    assert_response_schema(
        disclosure_meta,
        StatusCode::OK,
        &registry_200,
        "disclosure /v1/registry",
    )
    .await;
    let event_record_meta = Harness::from_project(EVENT_RECORD_PROJECT, true)
        .send(
            Method::GET,
            "/v1/registry",
            Some(registry_principal_claims("full-review")),
        )
        .await;
    assert_response_schema(
        event_record_meta,
        StatusCode::OK,
        &registry_200,
        "eventRecord /v1/registry",
    )
    .await;

    for uri in ["/v1/schemas/case", "/v1/schemas/case?accessProfile=public"] {
        let response = harness.send(Method::GET, uri, Some(public_claims())).await;
        assert_response_schema(response, StatusCode::OK, &schema_200, uri).await;
    }

    for (path, uri) in [
        ("/openapi.json", "/openapi.json"),
        ("/v1/registry", "/v1/registry"),
        ("/v1/schemas/{record_type_id}", "/v1/schemas/case"),
    ] {
        let head = harness.send(Method::HEAD, uri, Some(public_claims())).await;
        assert_eq!(head.status(), StatusCode::NOT_FOUND, "HEAD {uri}");
        assert!(head.headers().get("registry-engine-version").is_none());

        let unauth_schema = compile_openapi_response_schema(
            &runtime_openapi,
            path,
            "get",
            "401",
            "application/problem+json",
        );
        let unauth = harness.send(Method::GET, uri, None).await;
        assert_eq!(unauth.headers()["www-authenticate"], "Bearer");
        assert!(unauth.headers().get("registry-engine-version").is_none());
        assert_response_schema(
            unauth,
            StatusCode::UNAUTHORIZED,
            &unauth_schema,
            &format!("{uri} 401"),
        )
        .await;

        let bad_request_schema = compile_openapi_response_schema(
            &runtime_openapi,
            path,
            "get",
            "400",
            "application/problem+json",
        );
        for (header_value, expected_code) in [
            ("not-a-uuid", "request.acting-for-invalid"),
            (
                "00000000-0000-4000-8000-0000000000aa",
                "request.acting-for-not-applicable",
            ),
        ] {
            let mut request = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header("registry-acting-for", header_value)
                .body(Body::empty())
                .expect("acting-for request");
            request.extensions_mut().insert(public_claims());
            let mut app = harness.app.clone();
            let response = app.call(request).await.expect("acting-for response");
            assert!(response.headers().get("registry-engine-version").is_none());
            let body = assert_response_schema(
                response,
                StatusCode::BAD_REQUEST,
                &bad_request_schema,
                &format!("{uri} 400"),
            )
            .await;
            assert_eq!(body["code"], expected_code);
        }

        let not_found_schema = compile_openapi_response_schema(
            &runtime_openapi,
            path,
            "get",
            "404",
            "application/problem+json",
        );
        let invalid_query = harness
            .send(
                Method::GET,
                &format!("{uri}?$select=label"),
                Some(public_claims()),
            )
            .await;
        assert!(invalid_query
            .headers()
            .get("registry-engine-version")
            .is_none());
        assert_response_schema(
            invalid_query,
            StatusCode::NOT_FOUND,
            &not_found_schema,
            &format!("{uri} 404"),
        )
        .await;
    }

    let unknown_profile_registry = harness
        .send(
            Method::GET,
            "/v1/registry?accessProfile=missing",
            Some(public_claims()),
        )
        .await;
    assert!(unknown_profile_registry
        .headers()
        .get("registry-engine-version")
        .is_none());
    let registry_404 = compile_openapi_response_schema(
        &runtime_openapi,
        "/v1/registry",
        "get",
        "404",
        "application/problem+json",
    );
    assert_response_schema(
        unknown_profile_registry,
        StatusCode::NOT_FOUND,
        &registry_404,
        "unknown profile /v1/registry",
    )
    .await;

    let hidden_schema = harness
        .send(Method::GET, "/v1/schemas/note", Some(public_claims()))
        .await;
    let schema_404 = compile_openapi_response_schema(
        &runtime_openapi,
        "/v1/schemas/{record_type_id}",
        "get",
        "404",
        "application/problem+json",
    );
    assert_response_schema(
        hidden_schema,
        StatusCode::NOT_FOUND,
        &schema_404,
        "hidden /v1/schemas/note",
    )
    .await;

    // Caller with only a statistical dataset surface sees /openapi.json without
    // /v1/schemas/{record_type_id} or RecordTypeSchema, while a caller with no
    // visible surface still receives a concealed 404.
    const DATASET_ONLY_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: discovery-surface-split
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://discovery-split.example.test
  timezone: UTC
datasets:
  split-ds: {}
vocabularies:
  bucket:
    values: [alpha, beta]
recordTypes:
  entry:
    primaryDataset: split-ds
    route: entries
    mutationMode: mutable
    fields:
      - {id: active, type: boolean, required: true, classification: internal}
      - {id: bucket, type: vocabulary-code, vocabulary: bucket, required: true, classification: internal}
      - {id: secret-note, type: string, maximumLength: 64, classification: restricted}
      - {id: valid-from, type: date, required: true, classification: internal}
      - {id: valid-to, type: date, classification: internal}
    temporal:
      startField: valid-from
      endField: valid-to
statisticalDatasets:
  entries-by-bucket:
    recordType: entry
    population: {field: active, equals: true}
    period: {type: flow, field: valid-from, granularity: month, firstPeriod: "2025-01"}
    dimensions: [bucket]
    disclosure: {type: minimum-count-and-rounding, minimumCount: 5, roundingBase: 5, contributor: {type: each-record}}
accessProfiles:
  record-reader:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    permissions:
      records:
        - recordType: entry
          operations: [get, list]
          readableFields: [active, bucket, valid-from, valid-to]
          filterableFields: [active, bucket, valid-from, valid-to]
          allowCount: true
          rowBoundaries: unrestricted
      datasets:
        - dataset: entries-by-bucket
          operations: [publish, read-releases]
  dataset-only:
    principalClaim: registry_principal
    requiredScopes: [stats.read]
    permissions:
      datasets:
        - dataset: entries-by-bucket
          operations: [read-releases]
"#;
    let split = Harness::from_project(DATASET_ONLY_PROJECT, true);
    let scoped_claims = |principal: &str, scope: &str| {
        VerifiedRequestClaims::authenticated(
            "registry_principal",
            principal,
            BTreeSet::from([scope.to_owned()]),
            None,
            BTreeMap::new(),
        )
        .expect("scoped claims")
    };

    let dataset_claims = scoped_claims("analyst-1", "stats.read");
    let dataset_openapi = assert_response_schema(
        split
            .send(Method::GET, "/openapi.json", Some(dataset_claims.clone()))
            .await,
        StatusCode::OK,
        &openapi_200,
        "dataset-only /openapi.json",
    )
    .await;
    assert!(dataset_openapi["paths"].get("/openapi.json").is_some());
    assert!(dataset_openapi["paths"].get("/v1/registry").is_some());
    assert!(dataset_openapi["paths"]
        .get("/v1/statistics/entries-by-bucket/releases")
        .is_some());
    assert!(dataset_openapi["paths"]
        .get("/v1/schemas/{record_type_id}")
        .is_none());
    assert!(dataset_openapi["components"]["schemas"]
        .get("OpenApiDocument")
        .is_some());
    assert!(dataset_openapi["components"]["schemas"]
        .get("RegistryMetadata")
        .is_some());
    assert!(dataset_openapi["components"]["schemas"]
        .get("RecordTypeSchema")
        .is_none());
    let rendered_dataset_openapi = dataset_openapi.to_string();
    for hidden in ["secret-note", "secretNote", "\"entry\""] {
        assert!(
            !rendered_dataset_openapi.contains(hidden),
            "dataset-only OpenAPI leaked {hidden}"
        );
    }
    let dataset_metadata_response = split
        .send(Method::GET, "/v1/registry", Some(dataset_claims.clone()))
        .await;
    assert_eq!(
        dataset_metadata_response
            .headers()
            .get("registry-engine-version")
            .and_then(|value| value.to_str().ok()),
        Some(registry_platform_buildinfo::DISPLAY_VERSION),
    );
    let dataset_metadata = assert_response_schema(
        dataset_metadata_response,
        StatusCode::OK,
        &registry_200,
        "dataset-only /v1/registry",
    )
    .await;
    assert_eq!(dataset_metadata["recordTypes"], json!([]));
    assert_eq!(dataset_metadata["operations"], json!([]));
    assert!(dataset_metadata.get("actions").is_none());
    assert!(dataset_metadata.get("proposals").is_none());
    assert!(dataset_metadata["statisticalDatasets"]
        .as_array()
        .is_some_and(|datasets| datasets.len() == 1));
    let rendered_dataset_metadata = dataset_metadata.to_string();
    for hidden in ["secret-note", "secretNote"] {
        assert!(
            !rendered_dataset_metadata.contains(hidden),
            "dataset-only metadata leaked {hidden}"
        );
    }
    let dataset_record_schema = split
        .send(Method::GET, "/v1/schemas/entry", Some(dataset_claims))
        .await;
    assert_eq!(dataset_record_schema.status(), StatusCode::NOT_FOUND);

    let record_claims = scoped_claims("reader-1", "registry.read");
    let record_openapi = body_json(
        split
            .send(Method::GET, "/openapi.json", Some(record_claims.clone()))
            .await,
    )
    .await;
    assert!(record_openapi["paths"].get("/v1/registry").is_some());
    assert!(record_openapi["paths"]
        .get("/v1/schemas/{record_type_id}")
        .is_some());
    assert!(record_openapi["components"]["schemas"]
        .get("RecordTypeSchema")
        .is_some());
    let record_metadata = assert_response_schema(
        split
            .send(Method::GET, "/v1/registry", Some(record_claims.clone()))
            .await,
        StatusCode::OK,
        &registry_200,
        "record+publisher /v1/registry",
    )
    .await;
    let publisher_ops = record_metadata["statisticalDatasets"][0]["operations"]
        .as_array()
        .expect("publisher dataset operations");
    assert!(publisher_ops.contains(&json!("publish-release")));
    assert!(!publisher_ops.contains(&json!("dry-run-release")));
    let temporal_schema = assert_response_schema(
        split
            .send(Method::GET, "/v1/schemas/entry", Some(record_claims))
            .await,
        StatusCode::OK,
        &schema_200,
        "temporal /v1/schemas/entry",
    )
    .await;
    assert!(temporal_schema.get("x-registry-temporal").is_some());

    let empty_claims = scoped_claims("nobody-1", "unrelated.scope");
    let empty_openapi = split
        .send(Method::GET, "/openapi.json", Some(empty_claims.clone()))
        .await;
    let empty_registry = split
        .send(Method::GET, "/v1/registry", Some(empty_claims.clone()))
        .await;
    let empty_schema = split
        .send(Method::GET, "/v1/schemas/entry", Some(empty_claims))
        .await;
    assert_eq!(empty_openapi.status(), StatusCode::NOT_FOUND);
    assert_eq!(empty_registry.status(), StatusCode::NOT_FOUND);
    assert!(empty_registry
        .headers()
        .get("registry-engine-version")
        .is_none());
    assert_eq!(empty_schema.status(), StatusCode::NOT_FOUND);
    let empty_openapi_problem = problem_shape(empty_openapi).await;
    assert_eq!(empty_openapi_problem, problem_shape(empty_registry).await);
    assert_eq!(empty_openapi_problem, problem_shape(empty_schema).await);
    assert_eq!(harness.records.calls(), 0);
    assert_eq!(split.records.calls(), 0);
}

#[tokio::test]
async fn gis_metadata_openapi_matches_static_runtime_and_live_responses() {
    let (_registry, without_origin, static_openapi, runtime_openapi) =
        load_static_and_runtime_openapi(true).await;
    let with_origin = Harness::from_project_with_public_origin(
        PROJECT,
        true,
        Some("https://registry.example.test"),
    );

    assert_openapi_static_runtime_parity(
        &static_openapi,
        &runtime_openapi,
        &[
            "/v1/gis",
            "/v1/gis/api",
            "/v1/gis/conformance",
            "/v1/gis/collections",
        ],
        &[
            "GisLandingDocument",
            "GisServiceDescription",
            "GisConformanceDocument",
            "GisCollectionsDocument",
        ],
    );
    assert!(runtime_openapi["paths"]
        .get("/v1/gis/collections/{collection}")
        .is_none());
    assert!(runtime_openapi["paths"]
        .get("/v1/gis/collections/{collection}/items")
        .is_none());

    for (path, media_type) in [
        ("/v1/gis", "application/json"),
        (
            "/v1/gis/api",
            "application/vnd.oai.openapi+json;version=3.0",
        ),
        ("/v1/gis/conformance", "application/json"),
        ("/v1/gis/collections", "application/json"),
    ] {
        let ok_schema =
            compile_openapi_response_schema(&runtime_openapi, path, "get", "200", media_type);
        for uri in [path.to_owned(), format!("{path}?f=json")] {
            let response = with_origin
                .send(Method::GET, &uri, Some(public_claims()))
                .await;
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            assert_eq!(response.headers()[CONTENT_TYPE], media_type, "{uri}");
            assert_eq!(response.headers()["cache-control"], "no-store", "{uri}");
            assert_eq!(response.headers()["vary"], "authorization, accept", "{uri}");
            assert!(
                response.headers().contains_key("traceparent"),
                "{uri} missing traceparent"
            );
            let body = body_json(response).await;
            assert!(
                ok_schema.is_valid(&body),
                "{uri} body failed schema: {body}"
            );
            if path == "/v1/gis" {
                assert_eq!(body["registry"]["collections"], 0);
            }
            if path == "/v1/gis/api" {
                assert_eq!(body["paths"], json!({}));
            }
            if path == "/v1/gis/conformance" {
                assert_eq!(body, json!({"conformsTo": []}));
            }
            if path == "/v1/gis/collections" {
                assert_eq!(body["collections"], json!([]));
            }
        }

        let unavailable_schema = compile_openapi_response_schema(
            &runtime_openapi,
            path,
            "get",
            "503",
            "application/problem+json",
        );
        let unavailable = without_origin
            .send(Method::GET, path, Some(public_claims()))
            .await;
        let unavailable_body = assert_response_schema(
            unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            &unavailable_schema,
            &format!("{path} without public_origin 503"),
        )
        .await;
        assert_eq!(unavailable_body["code"], "source.unavailable");

        let head = with_origin
            .send(Method::HEAD, path, Some(public_claims()))
            .await;
        assert_eq!(head.status(), StatusCode::NOT_FOUND, "HEAD {path}");

        let unauth_schema = compile_openapi_response_schema(
            &runtime_openapi,
            path,
            "get",
            "401",
            "application/problem+json",
        );
        let unauth = with_origin.send(Method::GET, path, None).await;
        assert_eq!(unauth.headers()["www-authenticate"], "Bearer");
        assert_response_schema(
            unauth,
            StatusCode::UNAUTHORIZED,
            &unauth_schema,
            &format!("{path} 401"),
        )
        .await;

        let bad_request_schema = compile_openapi_response_schema(
            &runtime_openapi,
            path,
            "get",
            "400",
            "application/problem+json",
        );
        for table in [
            GIS_SHARED_INVALID_QUERIES,
            GIS_METADATA_ONLY_INVALID_QUERIES,
        ] {
            for &(case, query, field_path) in table {
                let bad_uri = format!("{path}{query}");
                let bad = with_origin
                    .send(Method::GET, &bad_uri, Some(public_claims()))
                    .await;
                assert_gis_problem(
                    bad,
                    StatusCode::BAD_REQUEST,
                    &bad_request_schema,
                    &format!("{path} {case}"),
                    "query.invalid",
                    Some(field_path),
                )
                .await;
            }
        }

        let unauth_invalid_uri =
            format!("{path}?f=gis-format-canary&unknownParamCanary=unknown-value-canary");
        let unauth_invalid = with_origin
            .send(Method::GET, &unauth_invalid_uri, None)
            .await;
        assert_gis_problem(
            unauth_invalid,
            StatusCode::UNAUTHORIZED,
            &unauth_schema,
            &format!("{path} unauthenticated invalid query"),
            "authentication.refused",
            None,
        )
        .await;

        for (header_value, expected_code) in [
            ("not-a-uuid", "request.acting-for-invalid"),
            (
                "00000000-0000-4000-8000-0000000000aa",
                "request.acting-for-not-applicable",
            ),
        ] {
            let mut request = Request::builder()
                .method(Method::GET)
                .uri(path)
                .header("registry-acting-for", header_value)
                .body(Body::empty())
                .expect("acting-for request");
            request.extensions_mut().insert(public_claims());
            let mut app = with_origin.app.clone();
            let response = app.call(request).await.expect("acting-for response");
            let body = assert_response_schema(
                response,
                StatusCode::BAD_REQUEST,
                &bad_request_schema,
                &format!("{path} acting-for 400"),
            )
            .await;
            assert_eq!(body["code"], expected_code);
        }
    }

    // Zero-surface caller keeps /openapi.json concealed as 404 while unconditional GIS
    // metadata routes still answer 200 (with origin) or 503 (without origin).
    let no_surface_claims = VerifiedRequestClaims::authenticated(
        "unrelated_principal",
        "nobody-gis",
        BTreeSet::from(["unrelated.scope".to_owned()]),
        None,
        BTreeMap::new(),
    )
    .expect("no-surface claims");
    let concealed = with_origin
        .send(
            Method::GET,
            "/openapi.json",
            Some(no_surface_claims.clone()),
        )
        .await;
    assert_eq!(concealed.status(), StatusCode::NOT_FOUND);
    let nobody_gis = with_origin
        .send(Method::GET, "/v1/gis", Some(no_surface_claims.clone()))
        .await;
    assert_eq!(nobody_gis.status(), StatusCode::OK);
    let nobody_gis_no_origin = without_origin
        .send(Method::GET, "/v1/gis", Some(no_surface_claims))
        .await;
    assert_eq!(
        nobody_gis_no_origin.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    assert_eq!(without_origin.records.calls(), 0);
    assert_eq!(with_origin.records.calls(), 0);
}

#[tokio::test]
async fn gis_per_collection_openapi_matches_static_runtime_access_profile_and_live_responses() {
    const SPATIAL_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: spatial-http-read-only, version: "1", defaultLanguage: en, canonicalBaseIri: https://spatial-http.example.test}
datasets: {ds: {}}
recordTypes:
  mapped-record:
    primaryDataset: ds
    route: mapped-records
    mutationMode: create-only
    geojson: {geometryField: location}
    fields:
      - {id: code, type: string, maximumLength: 32, classification: public, required: true}
      - {id: label, type: string, maximumLength: 80, classification: public}
      - {id: hidden-secret, type: string, maximumLength: 80, classification: internal}
      - {id: location, type: crs84-point, precision: 6, classification: public}
accessProfiles:
  map-reader:
    default: true
    principalClaim: principal
    requiredScopes: [mapped.gis.read]
    permissions:
      records:
        - {recordType: mapped-record, rowBoundaries: unrestricted, operations: [get, list], readableFields: [code, label, location], spatialQueries: {bbox: {maximumLongitudeSpanDegrees: 2, maximumLatitudeSpanDegrees: 2}}}
  plain-reader:
    principalClaim: principal
    requiredScopes: unrestricted
    permissions:
      records:
        - {recordType: mapped-record, rowBoundaries: unrestricted, operations: [get, list], readableFields: [code, label, location]}
"#;
    let project = parse_project_yaml(SPATIAL_PROJECT.as_bytes()).expect("spatial project parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("spatial compiles");
    let static_openapi: Value = serde_json::from_slice(
        &registry
            .artifacts()
            .get("generated/openapi.json")
            .expect("static openapi")
            .bytes,
    )
    .expect("static openapi JSON");
    let with_origin = Harness::from_project_with_public_origin(
        SPATIAL_PROJECT,
        true,
        Some("https://registry.example.test"),
    );
    let without_origin = Harness::from_project_with_public_origin(SPATIAL_PROJECT, true, None);
    let claims_for = |claim: &str, subject: &str, scopes: &[&str]| {
        VerifiedRequestClaims::authenticated(
            claim,
            subject,
            scopes.iter().map(|s| (*s).to_owned()).collect(),
            None,
            BTreeMap::new(),
        )
        .expect("claims")
    };
    let gis_claims = claims_for("principal", "gis-caller", &["mapped.gis.read"]);
    let plain_claims = claims_for("principal", "plain-caller", &[]);
    let nobody_claims = claims_for("unrelated_principal", "nobody", &[]);
    let col_path = "/v1/gis/collections/{collection}";
    let items_path = "/v1/gis/collections/{collection}/items";

    let runtime_openapi = body_json(
        with_origin
            .send(Method::GET, "/openapi.json", Some(gis_claims.clone()))
            .await,
    )
    .await;
    assert_openapi_static_runtime_parity(
        &static_openapi,
        &runtime_openapi,
        &[col_path, items_path],
        &["GisCollectionDocument", "GisFeatureCollection"],
    );

    // Caller without GIS scope or narrowed via ?accessProfile=plain-reader omits per-collection
    // GIS routes and never leaks map-reader collection IDs or hidden fields.
    for (label, uri, claims) in [
        ("plain-caller", "/openapi.json", plain_claims.clone()),
        (
            "narrowed-plain",
            "/openapi.json?accessProfile=plain-reader",
            gis_claims.clone(),
        ),
    ] {
        let filtered = body_json(with_origin.send(Method::GET, uri, Some(claims)).await).await;
        for path in [col_path, items_path] {
            assert!(
                filtered["paths"].get(path).is_none(),
                "{label}: must omit {path}"
            );
        }
        assert!(!filtered.to_string().contains("mapped-record.map-reader"));
        assert!(!filtered.to_string().contains("hiddenSecret"));
    }

    // Zero-surface caller remains concealed 404 on /openapi.json.
    assert_eq!(
        with_origin
            .send(Method::GET, "/openapi.json", Some(nobody_claims))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    // Live positive + refusal parity for both per-collection routes.
    let col_uri = "/v1/gis/collections/mapped-record.map-reader";
    let items_uri = "/v1/gis/collections/mapped-record.map-reader/items";
    for (path, uri, media_type) in [
        (col_path, col_uri, "application/json"),
        (
            col_path,
            "/v1/gis/collections/mapped-record.map-reader?f=json",
            "application/json",
        ),
        (items_path, items_uri, "application/geo+json"),
        (
            items_path,
            "/v1/gis/collections/mapped-record.map-reader/items?bbox=100,10,101,11&limit=1000&f=json",
            "application/geo+json",
        ),
    ] {
        let schema =
            compile_openapi_response_schema(&runtime_openapi, path, "get", "200", media_type);
        let resp = with_origin
            .send(Method::GET, uri, Some(gis_claims.clone()))
            .await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        assert_eq!(resp.headers()[CONTENT_TYPE], media_type, "{uri}");
        assert_eq!(resp.headers()["cache-control"], "no-store", "{uri}");
        assert_eq!(resp.headers()["vary"], "authorization, accept", "{uri}");
        assert!(resp.headers().contains_key("traceparent"), "{uri}");
        let body = body_json(resp).await;
        assert!(schema.is_valid(&body), "{uri}: {body}");
    }

    for (path, uri, claims, expected_status, use_origin) in [
        (col_path, col_uri, None, StatusCode::UNAUTHORIZED, true),
        (
            col_path,
            col_uri,
            Some(plain_claims.clone()),
            StatusCode::FORBIDDEN,
            true,
        ),
        (
            col_path,
            "/v1/gis/collections/mapped-record.plain-reader",
            Some(gis_claims.clone()),
            StatusCode::NOT_FOUND,
            true,
        ),
        (
            col_path,
            col_uri,
            Some(gis_claims.clone()),
            StatusCode::SERVICE_UNAVAILABLE,
            false,
        ),
        (
            items_path,
            items_uri,
            Some(plain_claims.clone()),
            StatusCode::FORBIDDEN,
            true,
        ),
        (
            items_path,
            "/v1/gis/collections/mapped-record.map-reader/items?cursor=abc&limit=5",
            Some(gis_claims.clone()),
            StatusCode::BAD_REQUEST,
            true,
        ),
        (
            items_path,
            items_uri,
            Some(gis_claims.clone()),
            StatusCode::SERVICE_UNAVAILABLE,
            false,
        ),
    ] {
        let harness = if use_origin {
            &with_origin
        } else {
            &without_origin
        };
        let status_key = expected_status.as_u16().to_string();
        let schema = compile_openapi_response_schema(
            &runtime_openapi,
            path,
            "get",
            &status_key,
            "application/problem+json",
        );
        let resp = harness.send(Method::GET, uri, claims).await;
        assert_response_schema(resp, expected_status, &schema, uri).await;
    }

    let problem_schema = |path: &str, status: &str| {
        compile_openapi_response_schema(
            &runtime_openapi,
            path,
            "get",
            status,
            "application/problem+json",
        )
    };
    let col_400_schema = problem_schema(col_path, "400");
    let items_400_schema = problem_schema(items_path, "400");

    let calls_before_refusals = with_origin.records.calls();
    for table in [
        GIS_SHARED_INVALID_QUERIES,
        GIS_METADATA_ONLY_INVALID_QUERIES,
    ] {
        for &(case, query, field_path) in table {
            let uri = format!("{col_uri}{query}");
            let response = with_origin
                .send(Method::GET, &uri, Some(gis_claims.clone()))
                .await;
            assert_gis_problem(
                response,
                StatusCode::BAD_REQUEST,
                &col_400_schema,
                &format!("collection {case}"),
                "query.invalid",
                Some(field_path),
            )
            .await;
        }
    }

    let oversized_cursor_query = format!(
        "?cursor=gis-cursor-oversized-canary{}",
        "a".repeat(registry_breg::query::MAX_CURSOR_TOKEN_BYTES)
    );
    let items_only_queries: &[(&str, &str, &str)] = &[
        ("malformed bbox", "?bbox=bad-bbox-canary", "bbox"),
        ("inverted bbox", "?bbox=101,10,100,11", "bbox"),
        ("bbox span exceeded", "?bbox=100,10,105,11", "bbox"),
        (
            "duplicate bbox",
            "?bbox=100,10,101,11&bbox=100,10,101,11",
            "bbox",
        ),
        ("zero limit", "?limit=0", "limit"),
        ("over-max limit", "?limit=10001", "limit"),
        ("non-numeric limit", "?limit=gis-limit-canary", "limit"),
        ("duplicate limit", "?limit=1&limit=2", "limit"),
        ("empty cursor", "?cursor=", "cursor"),
        (
            "control-byte cursor",
            "?cursor=gis-cursor-canary%0A",
            "cursor",
        ),
        (
            "oversized cursor",
            oversized_cursor_query.as_str(),
            "cursor",
        ),
        (
            "duplicate cursor",
            "?cursor=gis-cursor-a&cursor=gis-cursor-b",
            "cursor",
        ),
        (
            "cursor with limit",
            "?cursor=gis-cursor-canary&limit=5",
            "cursor",
        ),
        (
            "cursor with bbox",
            "?cursor=gis-cursor-canary&bbox=100,10,101,11",
            "cursor",
        ),
        (
            "accessProfile parameter",
            "?accessProfile=map-reader",
            "query",
        ),
        (
            "disallowed crs parameter",
            "?crs=http%3A%2F%2Fgis-crs-canary.example%2Fcrs",
            "query",
        ),
        ("disallowed offset parameter", "?offset=10", "query"),
        (
            "limit with retired $top",
            "?limit=1&%24top=gis-retired-canary",
            "query",
        ),
    ];
    for table in [GIS_SHARED_INVALID_QUERIES, items_only_queries] {
        for &(case, query, field_path) in table {
            let refusals_before = with_origin.records.refusal_calls();
            let uri = format!("{items_uri}{query}");
            let response = with_origin
                .send(Method::GET, &uri, Some(gis_claims.clone()))
                .await;
            assert_gis_problem(
                response,
                StatusCode::BAD_REQUEST,
                &items_400_schema,
                &format!("items {case}"),
                "query.invalid",
                Some(field_path),
            )
            .await;
            assert_eq!(
                with_origin.records.refusal_calls(),
                refusals_before + 1,
                "items {case}: refusal audited"
            );
        }
    }

    let refusals_before = with_origin.records.refusal_calls();
    let forged_cursor = with_origin
        .send(
            Method::GET,
            &format!("{items_uri}?cursor=gis-forged-cursor-canary&f=json"),
            Some(gis_claims.clone()),
        )
        .await;
    assert_gis_problem(
        forged_cursor,
        StatusCode::BAD_REQUEST,
        &items_400_schema,
        "items forged cursor keeps query.cursor-invalid",
        "query.cursor-invalid",
        None,
    )
    .await;
    assert_eq!(
        with_origin.records.refusal_calls(),
        refusals_before + 1,
        "forged cursor refusal audited"
    );

    let invalid_probe_query = "?f=gis-format-canary&bbox=bad-bbox-canary&limit=0&%24top=gis-retired-canary&unknownParamCanary=unknown-value-canary";
    for (label, path, target, suffix) in [
        ("collection", col_path, col_uri, ""),
        ("items", items_path, items_uri, "/items"),
    ] {
        let schema_401 = problem_schema(path, "401");
        let schema_403 = problem_schema(path, "403");
        let schema_404 = problem_schema(path, "404");
        let uri = format!("{target}{invalid_probe_query}");
        let unauth = with_origin.send(Method::GET, &uri, None).await;
        assert_gis_problem(
            unauth,
            StatusCode::UNAUTHORIZED,
            &schema_401,
            &format!("{label} unauthenticated invalid query"),
            "authentication.refused",
            None,
        )
        .await;

        let forbidden = with_origin
            .send(Method::GET, &uri, Some(plain_claims.clone()))
            .await;
        assert_gis_problem(
            forbidden,
            StatusCode::FORBIDDEN,
            &schema_403,
            &format!("{label} unauthorized invalid query"),
            "profile.not-authorized",
            None,
        )
        .await;

        let hidden_uri =
            format!("/v1/gis/collections/mapped-record.plain-reader{suffix}{invalid_probe_query}");
        let unknown_uri =
            format!("/v1/gis/collections/unknown.collection{suffix}{invalid_probe_query}");
        let hidden_resp = with_origin
            .send(Method::GET, &hidden_uri, Some(gis_claims.clone()))
            .await;
        let mut hidden_body = assert_gis_problem(
            hidden_resp,
            StatusCode::NOT_FOUND,
            &schema_404,
            &format!("{label} hidden collection invalid query"),
            "resource.not-found",
            None,
        )
        .await;
        let unknown_resp = with_origin
            .send(Method::GET, &unknown_uri, Some(gis_claims.clone()))
            .await;
        let mut unknown_body = assert_gis_problem(
            unknown_resp,
            StatusCode::NOT_FOUND,
            &schema_404,
            &format!("{label} unknown collection invalid query"),
            "resource.not-found",
            None,
        )
        .await;
        hidden_body
            .as_object_mut()
            .expect("problem object")
            .remove("traceId")
            .expect("traceId");
        unknown_body
            .as_object_mut()
            .expect("problem object")
            .remove("traceId")
            .expect("traceId");
        assert!(
            hidden_body == unknown_body,
            "{label}: hidden and unknown collections must stay indistinguishable"
        );
    }
    assert_eq!(with_origin.records.calls(), calls_before_refusals);
    assert_eq!(without_origin.records.calls(), 0);
}

const GIS_SHARED_INVALID_QUERIES: &[(&str, &str, &str)] = &[
    ("invalid f format", "?f=xml", "f"),
    ("invalid f canary", "?f=gis-format-canary", "f"),
    ("empty f format", "?f=", "f"),
    ("duplicate f format", "?f=json&f=gis-format-canary", "f"),
    (
        "unknown parameter",
        "?unknownParamCanary=unknown-value-canary",
        "query",
    ),
    ("retired $top", "?%24top=gis-retired-canary", "query"),
    (
        "retired $skiptoken",
        "?%24skiptoken=gis-retired-canary",
        "query",
    ),
];

const GIS_METADATA_ONLY_INVALID_QUERIES: &[(&str, &str, &str)] = &[
    ("unknown accessProfile", "?accessProfile=public", "query"),
    ("non-accepted bbox", "?bbox=100,10,101,11", "query"),
    ("non-accepted limit", "?limit=1", "query"),
    ("non-accepted cursor", "?cursor=gis-cursor-canary", "query"),
];

const GIS_FORBIDDEN_CANARIES: &[&str] = &[
    "xml",
    "gis-format-canary",
    "bad-bbox-canary",
    "gis-limit-canary",
    "gis-cursor-canary",
    "gis-cursor-oversized-canary",
    "gis-cursor-a",
    "gis-cursor-b",
    "gis-forged-cursor-canary",
    "gis-retired-canary",
    "gis-crs-canary",
    "unknownParamCanary",
    "unknown-value-canary",
    "accessProfile",
    "public",
    "map-reader",
    "plain-reader",
    "hiddenSecret",
    "hidden-secret",
    "offset",
    "$top",
    "$skiptoken",
];

async fn assert_gis_problem(
    response: axum::response::Response,
    status: StatusCode,
    schema: &jsonschema::JSONSchema,
    case: &str,
    expected_code: &str,
    expected_field_path: Option<&str>,
) -> Value {
    assert_eq!(response.status(), status, "{case}: status");
    assert_eq!(
        response.headers()[CONTENT_TYPE],
        "application/problem+json",
        "{case}: content-type"
    );
    assert_eq!(
        response.headers()["cache-control"],
        "no-store",
        "{case}: cache-control"
    );
    assert!(
        response.headers().contains_key("traceparent"),
        "{case}: missing traceparent"
    );
    if status == StatusCode::UNAUTHORIZED {
        assert_eq!(
            response.headers()["www-authenticate"],
            "Bearer",
            "{case}: www-authenticate"
        );
    }
    let body = body_json(response).await;
    let rendered = body.to_string();
    for &canary in GIS_FORBIDDEN_CANARIES {
        assert!(
            !rendered.contains(canary),
            "{case}: response echoed forbidden canary"
        );
    }
    if expected_code == "query.invalid" && expected_field_path == Some("query") {
        for forbidden in ["bbox", "limit", "cursor"] {
            assert!(
                !rendered.contains(forbidden),
                "{case}: response echoed non-accepted parameter"
            );
        }
    }
    assert!(
        schema.is_valid(&body),
        "{case}: problem failed OpenAPI schema"
    );
    let expected_type = format!(
        "https://id.registrystack.org/problems/registry-breg/{}",
        expected_code.replace('.', "/")
    );
    assert_eq!(
        body["type"].as_str(),
        Some(expected_type.as_str()),
        "{case}: type"
    );
    assert_eq!(
        body["status"].as_u64(),
        Some(u64::from(status.as_u16())),
        "{case}: status member"
    );
    assert_eq!(body["code"].as_str(), Some(expected_code), "{case}: code");
    if expected_code == "query.invalid" {
        assert_eq!(body["title"].as_str(), Some("Bad Request"), "{case}: title");
        assert_eq!(
            body["detail"].as_str(),
            Some("The query request is invalid."),
            "{case}: detail"
        );
    }
    assert_eq!(
        body.get("fieldPath").and_then(Value::as_str),
        expected_field_path,
        "{case}: fieldPath"
    );
    if expected_field_path.is_none() {
        assert!(
            body.get("fieldPath").is_none(),
            "{case}: unexpected fieldPath member"
        );
    }
    body
}

#[tokio::test]
async fn profile_and_resource_concealment_complete_before_record_io() {
    let harness = Harness::new(true);
    let public_protected = harness
        .send(
            Method::GET,
            "/v1/records/notes/00000000-0000-4000-8000-000000000001",
            Some(public_claims()),
        )
        .await;
    let wrong_purpose = caseworker_claims("another-purpose");
    let unauthorized = harness
        .send(
            Method::GET,
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
            Some(wrong_purpose),
        )
        .await;
    let unknown_profile = harness
        .send(
            Method::GET,
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=missing",
            Some(caseworker_claims("case-management")),
        )
        .await;
    let unknown_resource = harness
        .send(
            Method::GET,
            "/v1/records/unknown/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
            Some(caseworker_claims("case-management")),
        )
        .await;

    assert_eq!(unauthorized.status(), StatusCode::FORBIDDEN);
    assert_eq!(unknown_profile.status(), StatusCode::FORBIDDEN);
    assert_eq!(unknown_resource.status(), StatusCode::NOT_FOUND);
    assert_eq!(public_protected.status(), StatusCode::FORBIDDEN);
    for response in [
        &public_protected,
        &unauthorized,
        &unknown_profile,
        &unknown_resource,
    ] {
        assert!(response.headers().get("link").is_none());
        assert!(response.headers().get("content-location").is_none());
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        let headers = format!("{:?}", response.headers());
        assert!(!headers.contains("registry-record"));
        assert!(!headers.contains("schemas"));
        assert!(!headers.contains("contexts"));
    }
    let public_protected = problem_shape(public_protected).await;
    let unauthorized = problem_shape(unauthorized).await;
    assert_eq!(public_protected, unauthorized);
    assert_eq!(unauthorized, problem_shape(unknown_profile).await);
    assert_eq!(unauthorized["code"], "profile.not-authorized");
    assert_eq!(
        problem_shape(unknown_resource).await["code"],
        "resource.not-found"
    );
    assert!(!unauthorized.to_string().contains("caseworker"));
    assert!(!unauthorized.to_string().contains("another-purpose"));
    assert_eq!(harness.records.calls(), 0);

    let fallback_claim = VerifiedRequestClaims::authenticated(
        "sub",
        "principal-value-never-rendered",
        BTreeSet::from(["registry.read".to_owned()]),
        Some("case-management".to_owned()),
        BTreeMap::new(),
    )
    .expect("verified claim fixture");
    let fallback = harness
        .send(
            Method::GET,
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
            Some(fallback_claim),
        )
        .await;
    assert_eq!(fallback.status(), StatusCode::FORBIDDEN);
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn projection_can_only_reduce_the_authorized_profile() {
    let harness = Harness::new(true);
    let public = harness
        .send(
            Method::GET,
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?$select=label",
            Some(public_claims()),
        )
        .await;
    assert_eq!(public.status(), StatusCode::OK);
    let public = body_json(public).await;
    assert_eq!(public["data"], json!({"label": "Visible label"}));
    assert!(!public.to_string().contains("DO-NOT-LEAK"));

    let public_list = harness
        .send(
            Method::GET,
            "/v1/records/cases?$select=label",
            Some(public_claims()),
        )
        .await;
    assert_eq!(public_list.status(), StatusCode::OK);
    let public_list = body_json(public_list).await;
    assert_eq!(
        public_list["items"][0]["data"],
        json!({"label": "Visible label"})
    );
    assert!(!public_list.to_string().contains("DO-NOT-LEAK"));
    let list_request = harness.records.last_request();
    assert_eq!(
        list_request.selected_fields,
        BTreeSet::from(["label".to_owned()])
    );
    assert_eq!(list_request.maximum_records, 101);

    let before = harness.records.calls();
    let caller_limit = harness
        .send(
            Method::GET,
            "/v1/records/cases?limit=101",
            Some(public_claims()),
        )
        .await;
    assert_eq!(caller_limit.status(), StatusCode::BAD_REQUEST);
    assert_eq!(harness.records.calls(), before);

    let widening = harness
        .send(
            Method::GET,
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?$select=secret",
            Some(public_claims()),
        )
        .await;
    assert_eq!(widening.status(), StatusCode::FORBIDDEN);
    assert_eq!(harness.records.calls(), before);

    let protected = harness
        .send(
            Method::GET,
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker&$select=label,secret",
            Some(caseworker_claims("case-management")),
        )
        .await;
    assert_eq!(protected.status(), StatusCode::OK);
    assert_eq!(
        body_json(protected).await["data"],
        json!({"label": "Visible label", "secret": "DO-NOT-LEAK"})
    );
    let request = harness.records.last_request();
    assert_eq!(request.context.selected_profile(), "caseworker");
    assert_eq!(request.context.purpose(), Some("case-management"));
    assert_eq!(request.context.row_boundaries().len(), 1);
    assert_eq!(
        request.selected_fields,
        BTreeSet::from(["label".to_owned(), "secret".to_owned()])
    );
    assert_eq!(request.maximum_records, 1);
    assert_eq!(request.context.row_boundaries()[0].field(), "jurisdiction");
    assert_eq!(
        request.context.row_boundaries()[0].values(),
        &BTreeSet::from(["area-a".to_owned(), "area-b".to_owned()])
    );
}

#[tokio::test]
async fn discovery_surfaces_share_caller_filtered_routes_and_fields() {
    let harness = Harness::new(true);
    let public_openapi = body_json(
        harness
            .send(Method::GET, "/openapi.json", Some(public_claims()))
            .await,
    )
    .await;
    assert!(public_openapi["paths"].get("/v1/records/cases").is_some());
    assert!(public_openapi["paths"].get("/v1/records/notes").is_none());
    assert_eq!(
        public_openapi["paths"]["/v1/records/cases:get"]["post"]["x-registry-accessProfile"],
        "public"
    );
    assert!(public_openapi["paths"]
        .get("/v1/records/notes:get")
        .is_none());
    assert_eq!(
        public_openapi["paths"]["/v1/records/cases"]["get"]["x-registry-queryKind"],
        "list"
    );
    assert_eq!(
        query_parameter_names(&public_openapi["paths"]["/v1/records/cases"]["get"]["parameters"]),
        [
            "$count",
            "$filter",
            "$orderby",
            "$select",
            "Accept",
            "accessProfile",
            "cursor",
            "limit",
            "traceparent",
        ]
    );
    assert_eq!(
        public_openapi["paths"]["/v1/records/cases"]["get"]["security"],
        json!([{"bearerAuth": []}])
    );
    assert!(
        public_openapi["paths"]["/v1/records/cases"]["get"]["responses"]["200"]["headers"]
            .get("traceparent")
            .is_some()
    );
    assert!(
        public_openapi["paths"]["/v1/records/cases"]["get"]["responses"]["200"]["content"]
            ["application/json"]["schema"]["properties"]
            .get("count")
            .is_some()
    );
    assert!(
        public_openapi["components"]["schemas"]["Problem"]["required"]
            .as_array()
            .expect("Problem required is an array")
            .contains(&json!("traceId"))
    );
    let page_size = public_openapi["paths"]["/v1/records/cases"]["get"]["parameters"]
        .as_array()
        .expect("query parameters are rendered")
        .iter()
        .find(|parameter| parameter["name"] == "limit")
        .expect("limit parameter is rendered");
    assert_eq!(page_size["required"], false);
    assert_eq!(
        page_size["schema"],
        json!({"type": "integer", "minimum": 1, "maximum": 100})
    );
    assert_eq!(
        public_openapi["components"]["schemas"]["case"]["properties"],
        json!({"label": {"type": "string", "minLength": 0, "maxLength": 100}})
    );
    assert_no_mutation_methods(&public_openapi);

    let public_metadata = body_json(
        harness
            .send(Method::GET, "/v1/registry", Some(public_claims()))
            .await,
    )
    .await;
    assert_eq!(public_metadata["recordTypes"].as_array().unwrap().len(), 1);
    assert_eq!(
        public_metadata["recordTypes"][0]["readableFields"],
        json!(["label"])
    );
    assert_eq!(
        public_metadata["recordTypes"][0]["operations"],
        json!([
            {"operation": "get", "accessProfile": "public", "accessProfiles": ["public"]},
            {"operation": "list", "accessProfile": "public", "accessProfiles": ["public"]}
        ])
    );

    let public_schema = body_json(
        harness
            .send(Method::GET, "/v1/schemas/case", Some(public_claims()))
            .await,
    )
    .await;
    assert!(public_schema["properties"].get("label").is_some());
    assert!(public_schema["properties"].get("secret").is_none());

    let protected_openapi = body_json(
        harness
            .send(
                Method::GET,
                "/openapi.json?accessProfile=caseworker",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    assert!(protected_openapi["paths"]
        .get("/v1/records/notes")
        .is_some());
    assert!(
        protected_openapi["components"]["schemas"]["case"]["properties"]
            .get("secret")
            .is_some()
    );
    assert_eq!(
        protected_openapi["paths"]["/v1/records/cases"]["get"]["security"],
        json!([{"bearerAuth": []}])
    );
    assert_no_mutation_methods(&protected_openapi);
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn discovery_schema_uses_compiled_api_names_without_widening_disclosure() {
    let harness = Harness::from_project(LOGICAL_SCHEMA_PROJECT, true);

    let schema = body_json(
        harness
            .send(
                Method::GET,
                "/v1/schemas/logical-record",
                Some(public_claims()),
            )
            .await,
    )
    .await;
    assert_eq!(
        schema["properties"],
        json!({
            "householdCode": {"type": "string", "minLength": 0, "maxLength": 64},
            "householdKind": {
                "type": "string",
                "enum": ["single", "extended"],
                "x-registry-vocabulary": "household-kind"
            }
        })
    );
    assert_eq!(
        schema["required"],
        json!(["householdCode", "householdKind"])
    );

    let openapi = body_json(
        harness
            .send(Method::GET, "/openapi.json", Some(public_claims()))
            .await,
    )
    .await;
    assert_eq!(openapi["components"]["schemas"]["logical-record"], schema);
    let rendered = openapi.to_string();
    for concealed in [
        "household-code",
        "household-kind-code",
        "private-canary-field",
        "privateCanary",
    ] {
        assert!(
            !rendered.contains(concealed),
            "discovery leaked concealed or internal field name {concealed}"
        );
    }
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn lower_camel_select_resolves_only_compiled_authorized_api_names() {
    let harness = Harness::from_project(LOGICAL_SCHEMA_PROJECT, true);

    let selected = harness
        .send(
            Method::GET,
            "/v1/records/logical-records/00000000-0000-4000-8000-000000000001?$select=householdCode,householdKind",
            Some(public_claims()),
        )
        .await;
    assert_eq!(selected.status(), StatusCode::OK);
    assert_eq!(
        harness.records.last_request().selected_fields,
        BTreeSet::from([
            "household-code".to_owned(),
            "household-kind-code".to_owned(),
        ])
    );

    let before = harness.records.calls();
    for uri in [
        "/v1/records/logical-records/00000000-0000-4000-8000-000000000001?$select=unknownCanary",
        "/v1/records/logical-records/00000000-0000-4000-8000-000000000001?$select=privateCanary",
        "/v1/records/logical-records/00000000-0000-4000-8000-000000000001?$select=household-code",
    ] {
        let refused = harness.send(Method::GET, uri, Some(public_claims())).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{uri}");
        let problem = body_json(refused).await;
        assert_eq!(problem["code"], "profile.not-authorized");
        let rendered = problem.to_string();
        assert!(!rendered.contains("unknownCanary"));
        assert!(!rendered.contains("privateCanary"));
        assert!(!rendered.contains("household-code"));
    }
    assert_eq!(harness.records.calls(), before);

    let duplicate = harness
        .send(
            Method::GET,
            "/v1/records/logical-records/00000000-0000-4000-8000-000000000001?$select=householdCode,householdCode",
            Some(public_claims()),
        )
        .await;
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
    let duplicate = body_json(duplicate).await;
    assert_eq!(duplicate["code"], "query.invalid");
    assert!(!duplicate.to_string().contains("householdCode"));
    assert_eq!(harness.records.calls(), before);
}

#[tokio::test]
async fn caller_filtered_discovery_conceals_counts_vocabularies_events_queries_and_every_metadata_surface(
) {
    let project =
        parse_project_yaml(DISCOVERY_MATRIX_PROJECT.as_bytes()).expect("matrix project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("matrix project compiles"),
    );
    let protected = registry
        .entities()
        .get("protected-ledger")
        .expect("protected entity is compiled");
    match &protected.fields["classified-status"].field_type {
        registry_breg::contract::FieldTypeSource::VocabularyCode { vocabulary, values } => {
            assert_eq!(vocabulary, "classified-status-vocabulary");
            assert_eq!(values, &["sealed-canary-value", "retired-canary-value"]);
        }
        _ => panic!("protected vocabulary field retains its closed type"),
    }
    assert!(protected.hooks.contains_key("classified-created-event"));
    assert_eq!(registry.event_deliveries().deliveries.len(), 1);
    assert_eq!(
        registry.event_deliveries().deliveries[0]
            .destination_id
            .as_deref(),
        Some("classified-operations-destination")
    );
    assert_eq!(
        registry
            .queries()
            .operations
            .iter()
            .filter(|query| query.entity_id == "protected-ledger")
            .map(|query| query.id.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "records.protected-ledger.caseworker.as-of",
            "records.protected-ledger.caseworker.current",
            "records.protected-ledger.caseworker.list",
        ])
    );

    let records = Arc::new(RecordingReadService::default());
    let app = router(Arc::new(HttpService::new(
        registry.clone(),
        read_identity(),
        records.clone(),
        Arc::new(ControlledReadiness(AtomicBool::new(true))),
        cursor_codec(),
    )));

    let public_openapi =
        body_json(send_to(&app, Method::GET, "/openapi.json", Some(public_claims())).await).await;
    assert_eq!(
        public_openapi["paths"]
            .as_object()
            .expect("public paths")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "/health",
            "/openapi.json",
            "/ready",
            "/v1/gis",
            "/v1/gis/api",
            "/v1/gis/collections",
            "/v1/gis/conformance",
            "/v1/records/public-records",
            "/v1/records/public-records/{record_id}",
            "/v1/records/public-records:get",
            "/v1/registry",
            "/v1/schemas/{record_type_id}",
        ])
    );
    assert_eq!(
        public_openapi["components"]["schemas"]
            .as_object()
            .expect("public schemas")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "GisCollectionsDocument",
            "GisConformanceDocument",
            "GisLandingDocument",
            "GisServiceDescription",
            "HealthStatus",
            "OpenApiDocument",
            "Problem",
            "ReadyStatus",
            "RecordTypeSchema",
            "RegistryMetadata",
            "public-record",
        ])
    );
    assert_eq!(
        public_openapi["paths"]["/v1/records/public-records"]["get"]["x-registry-accessProfile"],
        "public"
    );
    assert_eq!(
        public_openapi["components"]["schemas"]["public-record"]["properties"],
        json!({"label": {"type": "string", "minLength": 0, "maxLength": 100}})
    );
    let public_metadata =
        body_json(send_to(&app, Method::GET, "/v1/registry", Some(public_claims())).await).await;
    assert_eq!(public_metadata["recordTypes"].as_array().unwrap().len(), 1);
    let metadata_artifact = registry
        .artifacts()
        .get(REGISTRY_METADATA_ARTIFACT_PATH)
        .expect("compiler emits a canonical metadata artifact");
    let metadata_artifact =
        parse_json_strict(&metadata_artifact.bytes).expect("metadata artifact is strict JSON");
    assert!(metadata_artifact.get("revision").is_none());
    assert_eq!(metadata_artifact["registryId"], "discovery-matrix");
    assert_eq!(public_metadata["revision"], registry.revision());
    assert_eq!(
        public_metadata["recordTypes"][0],
        metadata_response_from_inventory(&registry, "public-record", "public")
    );
    let public_schema = body_json(
        send_to(
            &app,
            Method::GET,
            "/v1/schemas/public-record",
            Some(public_claims()),
        )
        .await,
    )
    .await;
    assert_eq!(public_schema["properties"].as_object().unwrap().len(), 1);
    assert_eq!(
        public_schema["properties"],
        json!({"label": {"type": "string", "minLength": 0, "maxLength": 100}})
    );

    for document in [&public_openapi, &public_metadata, &public_schema] {
        let rendered = serde_json::to_string(document).expect("discovery document serializes");
        for canary in [
            "protected-ledger",
            "classified-records",
            "restricted-canary-field",
            "classified-status-vocabulary",
            "sealed-canary-value",
            "retired-canary-value",
            "classified-created-event",
            "classified-operations-destination",
            "records.protected-ledger.caseworker.list",
            "records.protected-ledger.caseworker.current",
            "records.protected-ledger.caseworker.as-of",
        ] {
            assert!(
                !rendered.contains(canary),
                "public discovery leaked {canary}"
            );
        }
    }

    let authorized_claims = Some(caseworker_claims("case-management"));
    let protected_openapi = body_json(
        send_to(
            &app,
            Method::GET,
            "/openapi.json?accessProfile=caseworker",
            authorized_claims.clone(),
        )
        .await,
    )
    .await;
    assert_eq!(
        protected_openapi["paths"]
            .as_object()
            .expect("caseworker paths")
            .len(),
        17
    );
    for path in [
        "/v1/records/classified-records",
        "/v1/records/classified-records/{record_id}",
        "/v1/records/classified-records:current",
        "/v1/records/classified-records:as-of",
    ] {
        assert!(protected_openapi["paths"].get(path).is_some(), "{path}");
        assert_eq!(
            protected_openapi["paths"][path]["get"]["x-registry-accessProfile"],
            "caseworker"
        );
    }
    for path in [
        "/v1/records/classified-records:get",
        "/v1/records/public-records:get",
    ] {
        assert_eq!(
            protected_openapi["paths"][path]["post"]["x-registry-accessProfile"],
            "caseworker"
        );
    }
    assert_eq!(
        protected_openapi["paths"]["/v1/records/classified-records:current"]["get"]
            ["x-registry-queryKind"],
        "current"
    );
    assert_eq!(
        protected_openapi["paths"]["/v1/records/classified-records:as-of"]["get"]
            ["x-registry-queryKind"],
        "as-of"
    );
    assert_eq!(
        protected_openapi["components"]["schemas"]["protected-ledger"]["properties"]
            ["classifiedStatus"],
        json!({
            "type": "string",
            "enum": ["sealed-canary-value", "retired-canary-value"],
            "x-registry-vocabulary": "classified-status-vocabulary"
        })
    );
    assert!(protected_openapi["paths"]
        .as_object()
        .expect("caseworker paths")
        .iter()
        .filter(|(path, _)| !matches!(
            path.as_str(),
            "/health"
                | "/ready"
                | "/openapi.json"
                | "/v1/registry"
                | "/v1/schemas/{record_type_id}"
                | "/v1/gis"
                | "/v1/gis/api"
                | "/v1/gis/conformance"
                | "/v1/gis/collections"
        ))
        .flat_map(|(_, path)| path.as_object().expect("path methods").values())
        .all(|operation| operation["x-registry-accessProfile"] == "caseworker"));
    let protected_metadata = body_json(
        send_to(
            &app,
            Method::GET,
            "/v1/registry?accessProfile=caseworker",
            authorized_claims.clone(),
        )
        .await,
    )
    .await;
    assert_eq!(
        protected_metadata["recordTypes"].as_array().unwrap().len(),
        2
    );
    assert!(protected_metadata["recordTypes"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|entity| entity["operations"].as_array().unwrap())
        .all(|operation| operation["accessProfile"] == "caseworker"));
    let protected_ledger_metadata = protected_metadata["recordTypes"]
        .as_array()
        .expect("protected metadata entities")
        .iter()
        .find(|entity| entity["id"] == "protected-ledger")
        .expect("protected-ledger metadata is visible to caseworker");
    assert_eq!(
        protected_ledger_metadata,
        &metadata_response_from_inventory(&registry, "protected-ledger", "caseworker")
    );
    let protected_schema = body_json(
        send_to(
            &app,
            Method::GET,
            "/v1/schemas/protected-ledger?accessProfile=caseworker",
            authorized_claims.clone(),
        )
        .await,
    )
    .await;
    assert_eq!(
        protected_schema["properties"]["classifiedStatus"],
        json!({
            "type": "string",
            "enum": ["sealed-canary-value", "retired-canary-value"],
            "x-registry-vocabulary": "classified-status-vocabulary"
        })
    );

    let authorized_rendered =
        serde_json::to_string(&[protected_openapi, protected_metadata, protected_schema])
            .expect("authorized discovery serializes");
    for omitted in [
        "classified-created-event",
        "classified-operations-destination",
        "records.protected-ledger.caseworker.list",
        "records.protected-ledger.caseworker.current",
        "records.protected-ledger.caseworker.as-of",
    ] {
        assert!(
            !authorized_rendered.contains(omitted),
            "unapproved inventory surface exposed {omitted}"
        );
    }

    let missing_profile_response = send_to(
        &app,
        Method::GET,
        "/openapi.json?accessProfile=missing-profile-canary",
        authorized_claims.clone(),
    )
    .await;
    assert_eq!(missing_profile_response.status(), StatusCode::NOT_FOUND);
    let missing_profile = problem_shape(missing_profile_response).await;
    for uri in [
        "/openapi.json?accessProfile=caseworker",
        "/v1/registry?accessProfile=caseworker",
        "/v1/schemas/public-record?accessProfile=caseworker",
        "/v1/schemas/protected-ledger?accessProfile=caseworker",
    ] {
        let response = send_to(
            &app,
            Method::GET,
            uri,
            Some(caseworker_claims("forbidden-purpose-canary")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(problem_shape(response).await, missing_profile, "{uri}");
    }

    for uri in ["/v1/vocabularies", "/v1/events", "/v1/queries"] {
        for claims in [None, authorized_claims.clone()] {
            let response = send_to(&app, Method::GET, uri, claims).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
            assert_eq!(problem_shape(response).await, missing_profile, "{uri}");
        }
    }
    let refusal = serde_json::to_string(&missing_profile).expect("refusal serializes");
    for canary in [
        "missing-profile-canary",
        "forbidden-purpose-canary",
        "protected-ledger",
        "classified-status-vocabulary",
        "classified-created-event",
        "records.protected-ledger.caseworker.list",
    ] {
        assert!(!refusal.contains(canary));
    }
    assert_eq!(records.calls(), 0);
}

#[tokio::test]
async fn real_router_serves_only_authorized_explicit_revision_routes() {
    let (app, revisions) = revision_harness();
    let record_id = "00000000-0000-4000-8000-000000000001";
    let list_path = format!("/v1/records/cases/{record_id}/revisions");
    let detail_path = format!("{list_path}/1");

    // A caller without a credential is refused before any profile is read, so
    // its refusal never reaches the journal.
    let unauthenticated = send_to(&app, Method::GET, &list_path, None).await;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(revisions.refusals.load(Ordering::SeqCst), 0);

    let public = send_to(&app, Method::GET, &list_path, Some(public_claims())).await;
    assert_eq!(public.status(), StatusCode::FORBIDDEN);
    assert_eq!(revisions.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        revisions.refusals.load(Ordering::SeqCst),
        1,
        "an authenticated caller's refusal is journaled"
    );

    let wrong_purpose = send_to(
        &app,
        Method::GET,
        &list_path,
        Some(caseworker_claims("wrong-purpose")),
    )
    .await;
    assert_eq!(wrong_purpose.status(), StatusCode::FORBIDDEN);
    assert_eq!(revisions.calls.load(Ordering::SeqCst), 0);

    let extra_query = send_to(
        &app,
        Method::GET,
        &format!("{list_path}?accessProfile=caseworker&limit=1"),
        Some(caseworker_claims("case-management")),
    )
    .await;
    assert_eq!(extra_query.status(), StatusCode::BAD_REQUEST);
    let extra_query = body_json(extra_query).await;
    assert_eq!(extra_query["code"], "query.invalid");
    // A revision route takes no read query option; the first one sent, in a
    // fixed order, is named.
    assert_eq!(extra_query["fieldPath"], "limit");
    assert_eq!(revisions.calls.load(Ordering::SeqCst), 0);

    // A query string that is not `name=value` pairs has no single parameter
    // at fault, so it names none.
    let malformed_query = send_to(
        &app,
        Method::GET,
        &format!("{list_path}?accessProfile=caseworker&limit"),
        Some(caseworker_claims("case-management")),
    )
    .await;
    assert_eq!(malformed_query.status(), StatusCode::BAD_REQUEST);
    let malformed_query = body_json(malformed_query).await;
    assert_eq!(malformed_query["code"], "query.invalid");
    assert!(
        malformed_query.get("fieldPath").is_none(),
        "{malformed_query}"
    );
    assert_eq!(revisions.calls.load(Ordering::SeqCst), 0);

    let list = send_to(
        &app,
        Method::GET,
        &format!("{list_path}?accessProfile=caseworker"),
        Some(caseworker_claims("case-management")),
    )
    .await;
    assert_eq!(list.status(), StatusCode::OK);
    assert_eq!(list.headers()["cache-control"], "no-store");
    let detail = send_to(
        &app,
        Method::GET,
        &format!("{detail_path}?accessProfile=caseworker"),
        Some(caseworker_claims("case-management")),
    )
    .await;
    assert_eq!(detail.status(), StatusCode::OK);
    assert_eq!(revisions.calls.load(Ordering::SeqCst), 2);
    let request_shapes = {
        let requests = revisions.requests.lock().expect("request lock");
        requests
            .iter()
            .map(|request| (request.maximum_records, request.revision))
            .collect::<Vec<_>>()
    };
    assert_eq!(request_shapes, [(100, None), (1, Some(1))]);

    let public_openapi =
        body_json(send_to(&app, Method::GET, "/openapi.json", Some(public_claims())).await).await;
    assert!(public_openapi["paths"]
        .as_object()
        .expect("paths")
        .keys()
        .all(|path| !path.contains("revisions")));
    let protected_openapi = body_json(
        send_to(
            &app,
            Method::GET,
            "/openapi.json?accessProfile=caseworker",
            Some(caseworker_claims("case-management")),
        )
        .await,
    )
    .await;
    assert!(protected_openapi["paths"]
        .get("/v1/records/cases/{record_id}/revisions")
        .is_some());
    assert!(protected_openapi["paths"]
        .get("/v1/records/cases/{record_id}/revisions/{revision}")
        .is_some());
    let protected_metadata = body_json(
        send_to(
            &app,
            Method::GET,
            "/v1/registry?accessProfile=caseworker",
            Some(caseworker_claims("case-management")),
        )
        .await,
    )
    .await;
    let case = protected_metadata["recordTypes"]
        .as_array()
        .expect("entities")
        .iter()
        .find(|entity| entity["id"] == "case")
        .expect("case metadata");
    assert!(case["operations"]
        .as_array()
        .expect("operations")
        .iter()
        .any(|operation| operation["operation"] == "revisions"));
    assert!(revisions.refusals.load(Ordering::SeqCst) >= 2);

    revisions.refusal_fails.store(true, Ordering::SeqCst);
    let audit_failure = send_to(
        &app,
        Method::GET,
        &format!("{list_path}?limit=2"),
        Some(caseworker_claims("case-management")),
    )
    .await;
    assert_eq!(audit_failure.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(audit_failure).await["code"], "source.unavailable");
    assert_eq!(revisions.calls.load(Ordering::SeqCst), 2);
}

fn query_parameter_names(parameters: &Value) -> Vec<String> {
    let mut names = parameters
        .as_array()
        .expect("parameters are an array")
        .iter()
        .map(|parameter| {
            parameter["name"]
                .as_str()
                .expect("parameter has a name")
                .to_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn metadata_response_from_inventory(
    registry: &registry_breg::CompiledRegistry,
    entity_id: &str,
    access_profile: &str,
) -> Value {
    let metadata_entity = registry
        .metadata()
        .entities
        .iter()
        .find(|entity| entity.id == entity_id)
        .expect("compiled metadata entity exists");
    let dataset_identifier = registry
        .entities()
        .get(entity_id)
        .and_then(|entity| entity.primary_dataset.as_deref())
        .expect("compiled metadata entity has one primary dataset");
    let mut operations = BTreeMap::new();
    let mut readable_fields: Option<BTreeSet<String>> = None;
    for entry in metadata_entity
        .entries
        .iter()
        .filter(|entry| entry.access_profile == access_profile)
    {
        operations.insert(entry.operation, entry.access_profile.clone());
        readable_fields = Some(match readable_fields {
            Some(fields) => fields
                .intersection(&entry.readable_fields)
                .cloned()
                .collect(),
            None => entry.readable_fields.clone(),
        });
    }
    json!({
        "id": metadata_entity.id,
        "apiName": registry.entities()[entity_id].api_name,
        "display": registry.entities()[entity_id].display,
        "revision": registry.entities()[entity_id].definition_revision,
        "datasetIdentifier": dataset_identifier,
        "route": metadata_entity.route,
        "operations": operations.into_iter().map(|(operation, access_profile)| json!({
            "operation": operation_name(operation),
            "accessProfile": access_profile,
            "accessProfiles": [access_profile],
        })).collect::<Vec<_>>(),
        "readableFields": readable_fields.expect("access profile has metadata entries"),
        "schema": metadata_entity.schema_path,
    })
}

fn operation_name(operation: Operation) -> &'static str {
    match operation {
        Operation::Get => "get",
        Operation::List => "list",
        Operation::Lookup => "lookup",
        Operation::Create => "create",
        Operation::Patch => "patch",
        Operation::Tombstone => "tombstone",
        Operation::Batch => "batch",
        Operation::Revisions => "revisions",
        Operation::Invoke => "invoke",
        Operation::Start => "start",
        Operation::Snapshot => "snapshot",
        Operation::Import => "import",
        Operation::Reference => "reference",
    }
}

#[tokio::test]
async fn runtime_openapi_contract_is_filtered_to_the_selected_acceptance_profile() {
    let source =
        include_str!("../../../products/breg/acceptance/asset-site-placement/registry.yaml");
    let harness = Harness::from_project(source, true);
    let openapi = body_json(
        harness
            .send(
                Method::GET,
                "/openapi.json?accessProfile=site-planner",
                Some(
                    VerifiedRequestClaims::authenticated(
                        "registry_principal",
                        "registry-principal",
                        BTreeSet::from(["asset:plan".into()]),
                        Some("site-planning".into()),
                        BTreeMap::new(),
                    )
                    .unwrap(),
                ),
            )
            .await,
    )
    .await;

    assert_eq!(
        openapi["components"]["securitySchemes"]["bearerAuth"],
        json!({"type": "http", "scheme": "bearer", "bearerFormat": "JWT"})
    );
    assert!(openapi["components"]["schemas"]["Problem"]
        .get("properties")
        .is_some());
    assert_eq!(
        openapi["components"]["schemas"]["Problem"]["required"],
        json!(["type", "title", "status", "detail", "code", "traceId"])
    );
    assert_eq!(
        openapi["paths"]["/v1/records/assets"]["get"]["x-registry-accessProfile"],
        "site-planner"
    );
    assert_eq!(
        openapi["paths"]["/v1/records/assets"]["get"]["security"],
        json!([{"bearerAuth": []}])
    );
    assert!(openapi["paths"]["/v1/records/assets"]["get"]
        .get("x-registry-queryProfile")
        .is_some());
    assert!(openapi["paths"]["/v1/records/assets"]["get"]
        .get("x-registry-queryProfiles")
        .is_none());
    assert_eq!(
        openapi["paths"]["/v1/records/assets"]["get"]["x-registry-queryProfile"]
            ["selectableProperties"],
        json!(["assetCode", "label"])
    );
    assert_eq!(
        query_parameter_names(
            &openapi["paths"]["/v1/records/assets/{record_id}"]["get"]["parameters"]
        ),
        [
            "$select",
            "Accept",
            "accessProfile",
            "record_id",
            "traceparent"
        ]
    );
    let record_operation = &openapi["paths"]["/v1/records/assets/{record_id}"]["get"];
    assert_eq!(
        record_operation["x-registry-responseProfile"],
        "https://id.registrystack.org/profiles/registry-record/v1"
    );
    assert_eq!(
        record_operation["x-registry-responseShape"],
        "RegistryRecordSingleV1"
    );
    let ordinary = &record_operation["responses"]["200"]["content"]["application/json"]["schema"];
    let json_ld = &record_operation["responses"]["200"]["content"]["application/ld+json"]["schema"];
    assert!(ordinary["properties"].get("@context").is_none());
    assert_eq!(
        json_ld["properties"]["@context"]["const"],
        "https://id.registrystack.org/contexts/registry-record/v1"
    );
    assert_eq!(
        ordinary["properties"]["meta"]["properties"],
        json!({
            "registryId": {"const": "asset-site-placement"},
            "datasetId": {"const": "asset-site-placement"},
            "recordTypeId": {"const": "asset-item"}
        })
    );
    assert_eq!(
        ordinary["properties"]["data"]["required"],
        json!(["recordId", "revisionId", "domainData"])
    );
    assert!(ordinary.to_string().contains("domainData"));
    assert!(!ordinary.to_string().contains("\"@id\""));
    assert!(!ordinary.to_string().contains("\"@type\""));
    let link = &record_operation["responses"]["200"]["headers"]["Link"];
    assert_eq!(
        link["description"],
        "Emitted only for application/json and application/ld+json Registry Record responses and omitted for application/geo+json. Carries the Registry Record profile and caller-visible record type schema. The describedby target includes the configured deployment prefix and is never derived from Host or forwarded headers."
    );
    assert_eq!(
        link["schema"]["example"],
        "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/asset-item>; rel=\"describedby\""
    );
    assert!(
        openapi["paths"]["/v1/records/assets/{record_id}"]["get"]["responses"]["200"]["headers"]
            .get("ETag")
            .is_some()
    );
    assert!(
        openapi["paths"]["/v1/records/assets/{record_id}"]["get"]["responses"]["200"]["headers"]
            .get("traceparent")
            .is_some()
    );
    assert!(openapi["components"]["schemas"]["asset-item"]["properties"]
        .get("assetClass")
        .is_none());
    assert!(openapi["paths"].get("/v1/records/inspections").is_none());
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn every_compiled_mutation_route_is_absent_from_the_served_router() {
    let harness = Harness::new(true);
    let claims = Some(caseworker_claims("case-management"));
    for (method, uri) in [
        (Method::POST, "/v1/records/cases"),
        (
            Method::PATCH,
            "/v1/records/cases/00000000-0000-4000-8000-000000000001",
        ),
        (
            Method::DELETE,
            "/v1/records/cases/00000000-0000-4000-8000-000000000001",
        ),
        (Method::POST, "/v1/records/cases:batch"),
        (
            Method::GET,
            "/v1/records/cases/00000000-0000-4000-8000-000000000001/revisions",
        ),
        (Method::POST, "/v1/records/notes"),
        (
            Method::PATCH,
            "/v1/records/notes/00000000-0000-4000-8000-000000000001",
        ),
        (
            Method::DELETE,
            "/v1/records/notes/00000000-0000-4000-8000-000000000001",
        ),
    ] {
        let response = harness.send(method, uri, claims.clone()).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(body_json(response).await["code"], "resource.not-found");
    }
    assert_eq!(harness.records.calls(), 0);
}

fn caseworker_claims(purpose: &str) -> VerifiedRequestClaims {
    caseworker_claims_with_direct(
        purpose,
        std::iter::empty::<(&'static str, VerifiedClaimValue)>(),
    )
}

/// A verified caller of a `public` profile: a principal and nothing else.
fn public_claims() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "public-reader",
        BTreeSet::new(),
        None,
        BTreeMap::new(),
    )
    .expect("public reader claims are valid")
}

/// A caller that passes scope and purpose but carries no direct claims.
fn claims_without_jurisdictions() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "principal-value-never-rendered",
        BTreeSet::from(["registry.read".to_owned()]),
        Some("case-management".to_owned()),
        BTreeMap::new(),
    )
    .expect("verified context")
}

fn registry_principal_claims(purpose: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "registry-principal",
        BTreeSet::new(),
        Some(purpose.to_owned()),
        BTreeMap::new(),
    )
    .expect("registry principal claims are valid")
}

fn caseworker_claims_with_direct<I>(purpose: &str, direct_claims: I) -> VerifiedRequestClaims
where
    I: IntoIterator<Item = (&'static str, VerifiedClaimValue)>,
{
    let mut direct = BTreeMap::from([(
        "jurisdictions".to_owned(),
        VerifiedClaimValue::direct_string_set(["area-a", "area-b"]).expect("direct claims"),
    )]);
    for (name, value) in direct_claims {
        direct.insert(name.to_owned(), value);
    }
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "principal-value-never-rendered",
        BTreeSet::from(["registry.read".to_owned()]),
        Some(purpose.to_owned()),
        direct,
    )
    .expect("verified context")
}

fn request_query(request: &RecordReadRequest) -> &registry_breg::api::CompiledReadQuery {
    match &request.kind {
        RecordReadKind::List { plan } | RecordReadKind::Relationship { plan, .. } => plan,
        RecordReadKind::Get { .. } | RecordReadKind::Lookup { .. } => {
            panic!("request did not carry a list query plan")
        }
    }
}

fn single_filter_predicate(
    query: &registry_breg::api::CompiledReadQuery,
) -> &registry_breg::api::ReadFilterPredicate {
    match query.filter.as_ref().expect("query has a filter") {
        registry_breg::api::ReadFilterExpr::Predicate(predicate) => predicate,
        other => panic!("expected one predicate filter, got {other:?}"),
    }
}

fn project_fixture(mut record: Value, selected_fields: &BTreeSet<String>) -> Value {
    record["data"]
        .as_object_mut()
        .expect("fixture data is an object")
        .retain(|field, _| selected_fields.contains(field));
    record
}

fn held(value: Value) -> HeldReadResponse {
    HeldReadResponse::from_json(&value).expect("fake read response serializes")
}

fn held_json_representation(
    value: Value,
    representation: CursorRepresentation,
) -> HeldReadResponse {
    match representation {
        CursorRepresentation::Json => HeldReadResponse::from_json(&value),
        CursorRepresentation::JsonLd => HeldReadResponse::from_json_ld(&value),
        CursorRepresentation::GeoJson => unreachable!("GeoJSON uses its dedicated fake"),
    }
    .expect("fake Registry Record response serializes")
}

fn geojson_feature(record: Value) -> HeldReadResponse {
    let mut properties = record["data"].as_object().cloned().unwrap_or_default();
    let geometry = properties.remove("location").unwrap_or(Value::Null);
    HeldReadResponse::from_geojson(&json!({
        "type": "Feature",
        "id": record["id"],
        "geometry": geometry,
        "properties": properties,
        "registry": {"revision": record["revision"]},
    }))
    .expect("fake GeoJSON feature serializes")
}

async fn body_bytes(response: axum::response::Response) -> Vec<u8> {
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("response body");
    bytes.to_vec()
}

async fn body_json(response: axum::response::Response) -> Value {
    serde_json::from_slice(&body_bytes(response).await).expect("JSON response")
}

async fn problem_shape(response: axum::response::Response) -> Value {
    let mut problem = body_json(response).await;
    problem
        .as_object_mut()
        .expect("problem response is an object")
        .remove("traceId")
        .expect("problem response carries traceId");
    problem
}

fn assert_no_mutation_methods(document: &Value) {
    let paths = document["paths"].as_object().unwrap();
    for (path, operations) in paths {
        let methods = operations.as_object().unwrap();
        if let Some(post) = methods.get("post") {
            let collection = path.strip_suffix(":get").expect("POST is a batch Get");
            let get = &paths[&format!("{collection}/{{record_id}}")]["get"];
            assert_eq!(post["x-registry-operation"], "get_many");
            assert!(get.is_object());
            assert_eq!(
                post["x-registry-accessProfile"],
                get["x-registry-accessProfile"]
            );
        }
        assert!(methods.get("patch").is_none());
        assert!(methods.get("delete").is_none());
    }
}

fn metadata_operation<'a>(document: &'a Value, id: &str) -> &'a Value {
    document["operations"]
        .as_array()
        .expect("operation metadata")
        .iter()
        .find(|operation| operation["id"] == id)
        .expect("authorized operation")
}

#[tokio::test]
async fn workspace_metadata_title_fields_prefer_readable_unique_text_or_string_before_generic_fallback(
) {
    let harness = Harness::from_project(METADATA_LABEL_PROJECT, true);
    let document = body_json(
        harness
            .send(Method::GET, "/v1/registry", Some(public_claims()))
            .await,
    )
    .await;

    let permit_get = metadata_operation(&document, "records.permit.get");
    assert_eq!(
        permit_get["titleFields"],
        json!(["display-token"]),
        "authored manifest identifiers keep precedence over compiled temporal labels"
    );

    let inspection_get = metadata_operation(&document, "records.inspection.get");
    assert_eq!(
        inspection_get["titleFields"],
        json!(["inspection-code"]),
        "readable single-field temporal scopes are preferred over arbitrary readable strings"
    );
    let inspection_current = metadata_operation(&document, "records.inspection.current");
    assert_eq!(inspection_current["query"]["kind"], "current");
    assert_eq!(
        inspection_current["titleFields"],
        json!(["inspection-code"])
    );
    let certificate_get = metadata_operation(&document, "records.certificate.get");
    assert_eq!(
        certificate_get["titleFields"],
        json!(["certificate-code"]),
        "non-temporal readable single-field unique text keys stay above arbitrary readable strings"
    );

    let finding = metadata_operation(&document, "records.finding.get");
    let reference = &finding["fields"][0]["reference"];
    assert_eq!(reference["targetRecordType"], "inspection");
    assert!(reference["operations"]
        .as_array()
        .expect("reference operations")
        .iter()
        .any(|operation| operation["labelFields"] == json!(["inspection-code"])));

    let rendered = document.to_string();
    for hidden in [
        "hidden-permit-key",
        "hidden-inspection-key",
        "hidden-certificate-key",
    ] {
        assert!(!rendered.contains(hidden), "metadata leaked {hidden}");
    }

    let redacted = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=redacted-reader",
                Some(public_claims()),
            )
            .await,
    )
    .await;
    let redacted_inspection = metadata_operation(&redacted, "records.inspection.get");
    assert_eq!(redacted_inspection["titleFields"], json!(["import-source"]));
    assert_eq!(
        redacted_inspection["readableFields"],
        json!(["import-source", "valid-from"])
    );
    let redacted_reference =
        &metadata_operation(&redacted, "records.finding.get")["fields"][0]["reference"];
    assert!(redacted_reference["operations"]
        .as_array()
        .expect("redacted reference operations")
        .iter()
        .all(|operation| operation["labelFields"] == json!(["import-source"])));
    assert!(!redacted.to_string().contains("inspection-code"));
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn workspace_metadata_serves_fields_in_the_order_the_project_declares_them() {
    let harness = Harness::from_project(METADATA_LABEL_PROJECT, true);
    let field_ids = |document: &Value, operation: &str| {
        metadata_operation(document, operation)["fields"]
            .as_array()
            .expect("operation fields")
            .iter()
            .map(|field| field["id"].as_str().expect("field id").to_owned())
            .collect::<Vec<_>>()
    };

    let document = body_json(
        harness
            .send(Method::GET, "/v1/registry", Some(public_claims()))
            .await,
    )
    .await;
    assert_eq!(
        field_ids(&document, "records.permit.get"),
        [
            "import-source",
            "source-record-id",
            "permit-number",
            "display-token",
            "valid-from",
            "valid-to",
        ],
        "a caller lays out a form from this order; the hidden field stays out"
    );

    let redacted = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=redacted-reader",
                Some(public_claims()),
            )
            .await,
    )
    .await;
    assert_eq!(
        field_ids(&redacted, "records.inspection.get"),
        ["import-source", "valid-from"]
    );
}

#[tokio::test]
async fn workspace_metadata_keeps_route_fields_selectors_and_query_capabilities_separate() {
    let harness = Harness::from_project(LOOKUP_PATH_PROJECT, true);
    let response = harness
        .send(
            Method::GET,
            "/v1/registry?accessProfile=operator",
            Some(caseworker_claims("case-management")),
        )
        .await;
    assert_eq!(response.headers()["cache-control"], "no-store");
    let document = body_json(response).await;
    assert_eq!(document["metadataVersion"], "2");
    assert!(document["revision"].is_string());
    let path = metadata_operation(&document, "records.household.path.people");
    assert_eq!(path["sourceRecordType"], "household");
    assert_eq!(path["responseRecordType"], "person");
    assert_eq!(path["readPath"], json!({"id":"people", "label":"People"}));
    assert_eq!(path["readableFields"], json!(["person-code"]));
    assert_eq!(path["fields"][0]["apiName"], "personCode");
    assert_eq!(path["titleFields"], json!(["person-code"]));
    assert_eq!(path["query"]["allowCount"], true);
    assert_eq!(
        path["query"]["filterableFields"][0]["apiName"],
        "personCode"
    );
    assert_eq!(
        path["query"]["sortableFields"][0],
        json!({"id":"person-code","apiName":"personCode","directions":["asc"]})
    );
    assert_eq!(
        path["request"]["queryParameters"],
        json!(["$count", "$filter", "$orderby", "$select", "cursor", "limit"])
    );
    assert_eq!(
        path["query"]["maximumPageSize"],
        path["query"]["defaultPageSize"]
    );
    let direct = metadata_operation(&document, "records.person.get");
    assert_eq!(direct["readableFields"], json!(["sensitive-note"]));
    assert_eq!(
        direct["fields"][0]["schema"]["anyOf"][1],
        json!({"type":"null"})
    );
    assert_eq!(direct["request"]["queryParameters"], json!(["$select"]));
    assert_eq!(direct["createWritableFields"], json!([]));
    assert_eq!(direct["patchWritableFields"], json!([]));
    assert_eq!(direct["requiredCapabilities"], json!([]));
    let lookup = metadata_operation(&document, "records.household.lookup");
    assert_eq!(lookup["selectors"].as_array().unwrap().len(), 2);
    assert_eq!(lookup["selectors"][0]["valueOrigin"], "request");
    assert_eq!(
        lookup["selectors"][0]["requestFields"],
        json!(["householdCode"])
    );
    assert_eq!(
        lookup["selectors"][0]["fields"][0]["schema"],
        json!({"type":"string","minLength":0,"maxLength":64})
    );
    assert_eq!(lookup["request"]["queryParameters"], json!(["$select"]));
    let openapi = body_json(
        harness
            .send(
                Method::GET,
                "/openapi.json?accessProfile=operator",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    let query_parameters = openapi["paths"][lookup["path"].as_str().unwrap()]["post"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|parameter| parameter["in"] == "query" && parameter["name"] != "accessProfile")
        .map(|parameter| parameter["name"].clone())
        .collect::<Vec<_>>();
    assert_eq!(
        lookup["request"]["queryParameters"],
        json!(query_parameters)
    );
    let rendered = document.to_string();
    for hidden in [
        "private-note",
        "privateNote",
        "by-private-note",
        "sourceRef",
        "targetRef",
        "claimMapping",
        "physicalName",
        "processingFields",
    ] {
        assert!(!rendered.contains(hidden), "metadata leaked {hidden}");
    }
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn workspace_metadata_lookup_claim_origin_exposes_no_private_claim_mapping() {
    let harness = Harness::from_project(LOOKUP_PATH_PROJECT, true);
    let claims = caseworker_claims_with_direct(
        "case-management",
        [
            (
                "household_id",
                VerifiedClaimValue::direct_string("00000000-0000-4000-8000-000000000001").unwrap(),
            ),
            (
                "household_code",
                VerifiedClaimValue::direct_string("PRIVATE-SELECTOR-VALUE").unwrap(),
            ),
        ],
    );
    let document = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=viewer",
                Some(claims),
            )
            .await,
    )
    .await;
    let lookup = metadata_operation(&document, "records.household.lookup");
    assert_eq!(lookup["selectors"].as_array().unwrap().len(), 1);
    assert_eq!(lookup["selectors"][0]["valueOrigin"], "verified-claim");
    assert_eq!(lookup["request"]["queryParameters"], json!(["$select"]));
    assert_eq!(lookup["selectors"][0]["requestFields"], json!([]));
    assert_eq!(
        lookup["selectors"][0]["fields"][0]["apiName"],
        "householdCode"
    );
    let rendered = document.to_string();
    for hidden in [
        "household_id",
        "household_code",
        "PRIVATE-SELECTOR-VALUE",
        "administrative-area",
        "by-local-reference",
        "claimMapping",
        "path.people",
    ] {
        assert!(!rendered.contains(hidden), "metadata leaked {hidden}");
    }
    assert_eq!(document["operations"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn workspace_references_require_independent_same_profile_target_operations() {
    let source = LOOKUP_PATH_PROJECT.replace("        - recordType: person\n          rowBoundaries: unrestricted\n          operations: [get, list]", "        - recordType: membership\n          rowBoundaries: unrestricted\n          operations: [get]\n          readableFields: [person]\n        - recordType: person\n          rowBoundaries: unrestricted\n          operations: [get, list]");
    let harness = Harness::from_project(&source, true);
    let document = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=operator",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    let membership = metadata_operation(&document, "records.membership.get");
    assert_eq!(membership["fields"].as_array().unwrap().len(), 1);
    let reference = &membership["fields"][0]["reference"];
    assert_eq!(reference["targetRecordType"], "person");
    assert_eq!(reference["manualEntry"], true);
    assert_eq!(reference["operations"].as_array().unwrap().len(), 2);
    for operation in reference["operations"].as_array().unwrap() {
        assert_eq!(operation["accessProfile"], "operator");
        assert_eq!(operation["labelFields"], json!(["sensitive-note"]));
        assert_ne!(operation["operationId"], "records.household.path.people");
    }
    let path_only = source.replace("        - recordType: person\n          rowBoundaries: unrestricted\n          operations: [get, list]\n          readableFields: [sensitive-note]\n          filterableFields: [sensitive-note]\n          sortableFields: [sensitive-note]\n", "");
    let harness = Harness::from_project(&path_only, true);
    let document = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=operator",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    let reference =
        &metadata_operation(&document, "records.membership.get")["fields"][0]["reference"];
    assert_eq!(reference, &json!({"manualEntry":true,"operations":[]}));
    assert!(document["operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|operation| operation["readPath"]["id"] == "people"));
    // The no-profile request can have different compiled defaults per route.
    // Even a visible direct operation in another profile cannot label this reference.
    let other_profile = format!(
        "{path_only}        - recordType: person\n          rowBoundaries: unrestricted\n          operations: [get, list]\n          readableFields: [sensitive-note]\n"
    );
    let harness = Harness::from_project(&other_profile, true);
    let document = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    assert_eq!(
        metadata_operation(&document, "records.person.get")["accessProfile"],
        "viewer"
    );
    assert_eq!(
        metadata_operation(&document, "records.membership.get")["fields"][0]["reference"],
        json!({"manualEntry":true,"operations":[]})
    );
}

#[tokio::test]
async fn workspace_temporal_capabilities_and_no_store_cover_success_and_refusal() {
    let harness = Harness::from_project(DISCOVERY_MATRIX_PROJECT, true);
    let document = body_json(
        harness
            .send(
                Method::GET,
                "/v1/registry?accessProfile=caseworker",
                Some(caseworker_claims("case-management")),
            )
            .await,
    )
    .await;
    let as_of = document["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|operation| operation["query"]["kind"] == "as-of")
        .unwrap();
    assert_eq!(as_of["query"]["temporal"]["parameter"], "asOf");
    assert_eq!(as_of["query"]["temporal"]["required"], false);
    assert_eq!(as_of["query"]["temporal"]["requiredOnFirstPage"], true);
    assert_eq!(
        as_of["query"]["temporal"]["schema"],
        json!({"type": "string", "format": "date"}),
        "a date interval takes a calendar date asOf"
    );
    assert!(as_of["request"]["queryParameters"]
        .as_array()
        .unwrap()
        .contains(&json!("asOf")));
    for uri in [
        "/v1/registry",
        "/openapi.json",
        "/v1/schemas/public-record",
        "/v1/records/public-records",
        "/v1/records/public-records/00000000-0000-4000-8000-000000000001",
        "/v1/registry?accessProfile=unknown",
        "/v1/schemas/protected-ledger",
        "/v1/records/public-records?limit=0",
        "/missing",
    ] {
        let response = harness.send(Method::GET, uri, Some(public_claims())).await;
        assert_eq!(response.headers()["cache-control"], "no-store", "{uri}");
        assert!(response.headers().contains_key("traceparent"));
    }
}

const TEMPORAL_ROW_BOUNDARY_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: temporal-row-boundary
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
  timezone: UTC
recordTypes:
  licence:
    primaryDataset: test-dataset
    route: licences
    mutationMode: mutable
    classification: restricted
    fields:
      - {id: status, type: string, required: true, maximumLength: 32, classification: restricted}
      - {id: jurisdiction, type: string, required: true, maximumLength: 32, classification: restricted}
      - {id: valid-from, type: date, required: true, classification: restricted}
      - {id: valid-to, type: date, classification: restricted}
    temporal:
      startField: valid-from
      endField: valid-to
    constraints:
      - {type: temporal-non-overlap, scopeFields: [jurisdiction], startField: valid-from, endField: valid-to}
datasets:
  test-dataset: {}

accessProfiles:
  caseworker:
    default: true
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management]
    permissions:
      records:
        - recordType: licence
          operations: [get, list]
          readableFields: [status, jurisdiction, valid-from, valid-to]
          filterableFields: [status]
          sortableFields: [valid-from]
          rowBoundaries:
            - {field: jurisdiction, claim: jurisdictions, operator: in}
"#;

/// A caller whose token lacks the claim a row boundary depends on is refused
/// on every record list read. An empty page would let a workflow read "no
/// record in force" for a caller that was never allowed to see any.
#[tokio::test]
async fn missing_row_boundary_claim_refuses_list_current_and_as_of_reads() {
    let harness = Harness::from_project(TEMPORAL_ROW_BOUNDARY_PROJECT, true);
    let uris = [
        "/v1/records/licences",
        "/v1/records/licences:current",
        "/v1/records/licences:as-of?asOf=2026-06-05",
    ];

    for uri in uris {
        let before = harness.records.calls();
        let response = harness
            .send(
                Method::GET,
                uri,
                Some(caseworker_claims_with_direct("case-management", [])),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK, "control {uri}");
        assert_eq!(harness.records.calls(), before + 1, "control {uri}");
    }

    for uri in uris {
        let before = harness.records.calls();
        let response = harness
            .send(Method::GET, uri, Some(claims_without_jurisdictions()))
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "profile.not-authorized", "{uri}");
        assert!(problem.get("items").is_none(), "{uri}");
        assert_eq!(harness.records.calls(), before, "{uri} reached the store");
    }
}

#[tokio::test]
async fn retired_temporal_page_names_do_not_bypass_row_boundary_admission() {
    let harness = Harness::from_project(TEMPORAL_ROW_BOUNDARY_PROJECT, true);
    for uri in [
        "/v1/records/licences:current?%24top=1",
        "/v1/records/licences:as-of?asOf=2026-06-05&%24skiptoken=opaque",
    ] {
        let response = harness
            .send(Method::GET, uri, Some(claims_without_jurisdictions()))
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
        assert_eq!(body_json(response).await["code"], "profile.not-authorized");
        let response = harness
            .send(
                Method::GET,
                uri,
                Some(caseworker_claims_with_direct("case-management", [])),
            )
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "query.invalid");
        assert_eq!(problem["fieldPath"], "query");
    }
    assert_eq!(harness.records.calls(), 0);
}

#[tokio::test]
async fn retired_related_page_names_follow_path_admission_and_root_format_checks() {
    let harness = Harness::from_project(LOOKUP_PATH_PROJECT, true);
    let root = "00000000-0000-4000-8000-000000000001";
    for (root_id, path, profile, expected) in [
        (root, "people", "operator", StatusCode::BAD_REQUEST),
        (root, "people", "viewer", StatusCode::FORBIDDEN),
        (root, "unknown-path", "operator", StatusCode::NOT_FOUND),
        ("bad-root", "people", "operator", StatusCode::NOT_FOUND),
    ] {
        let response = harness
            .send(
                Method::GET,
                &format!(
                    "/v1/records/households/{root_id}/{path}?accessProfile={profile}&%24top=1"
                ),
                Some(caseworker_claims_with_direct(
                    "case-management",
                    [(
                        "household_id",
                        VerifiedClaimValue::direct_string(root).unwrap(),
                    )],
                )),
            )
            .await;
        assert_eq!(response.status(), expected, "{root_id}/{path} {profile}");
        let problem = body_json(response).await;
        if expected == StatusCode::BAD_REQUEST {
            assert_eq!(problem["code"], "query.invalid");
            assert_eq!(problem["fieldPath"], "query");
        } else {
            assert_ne!(problem["code"], "query.invalid");
        }
    }
    assert_eq!(harness.records.calls(), 0);
}

/// Every public refusal names a problem type on the shared Registry Stack
/// identifier host, so an adopter can resolve the type it was handed. A dot in
/// the code separates path segments under the product prefix.
#[tokio::test]
async fn public_refusals_name_a_resolvable_problem_type() {
    let not_ready = Harness::new(false);
    assert_problem_type(
        not_ready.send(Method::GET, "/ready", None).await,
        "runtime.not-ready",
    )
    .await;

    let harness = Harness::new(true);
    assert_problem_type(
        harness.send(Method::GET, "/missing", None).await,
        "resource.not-found",
    )
    .await;
    assert_problem_type(
        harness
            .send(
                Method::GET,
                "/v1/records/cases?$filter=label%20approximately%20'a'",
                Some(public_claims()),
            )
            .await,
        "query.invalid",
    )
    .await;

    let unavailable = Harness::new(true);
    unavailable
        .records
        .refusal_fails
        .store(true, Ordering::SeqCst);
    assert_problem_type(
        unavailable
            .send(
                Method::GET,
                "/v1/records/cases?$filter=label%20eq",
                Some(caseworker_claims("case-management")),
            )
            .await,
        "source.unavailable",
    )
    .await;

    let lookup = Harness::from_project(LOOKUP_PATH_PROJECT, true);
    let operator_claims = Some(caseworker_claims("case-management"));
    assert_problem_type(
        lookup
            .send_json(
                Method::POST,
                "/v1/records/households:lookup?accessProfile=operator",
                operator_claims.clone(),
                json!({"selector": "by-local-reference"}),
            )
            .await,
        "request.invalid",
    )
    .await;
    assert_problem_type(
        lookup
            .send_json(
                Method::POST,
                "/v1/records/households:lookup?accessProfile=operator",
                operator_claims,
                json!({"selector": "missing-canary", "values": {"householdCode": "7"}}),
            )
            .await,
        "lookup.unresolved",
    )
    .await;
}

async fn assert_problem_type(response: axum::response::Response, code: &str) {
    let body = body_json(response).await;
    assert_eq!(body["code"], code);
    assert_eq!(
        body["type"],
        format!(
            "https://id.registrystack.org/problems/registry-breg/{}",
            code.replace('.', "/")
        ),
        "{code}"
    );
}

const FIELD_ENCRYPTION_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: field-encryption-surface
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
recordTypes:
  holder:
    primaryDataset: test-dataset
    route: holders
    mutationMode: mutable
    tombstone: true
    classification: restricted
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: internal}
      - {id: secret, type: string, required: true, maximumLength: 256, classification: restricted, encrypted: true,
         lookup: {normalization: [trim, uppercase], unique: true}}
  note:
    primaryDataset: test-dataset
    route: notes
    mutationMode: create-only
    classification: restricted
    fields:
      - {id: text, type: string, required: true, maximumLength: 200, classification: restricted}
datasets:
  test-dataset: {}

accessProfiles:
  caseworker:
    default: true
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: holder
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [label, secret]
          filterableFields: [label]
          sortableFields: [label]
        - recordType: note
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [text]
          filterableFields: [text]
          sortableFields: [text]
"#;

#[tokio::test]
async fn encrypted_entities_fail_closed_without_key_state_while_others_serve() {
    let harness = Harness::from_project(FIELD_ENCRYPTION_PROJECT, true);
    let claims = registry_principal_claims("case-management");

    // The encrypted entity's list and get routes answer the field-encryption
    // problem code, because the service holds no usable key state.
    for uri in [
        "/v1/records/holders",
        "/v1/records/holders/00000000-0000-4000-8000-000000000001",
    ] {
        let response = harness.send(Method::GET, uri, Some(claims.clone())).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        let problem = problem_shape(response).await;
        assert_eq!(
            problem["code"], "runtime.field-encryption.unavailable",
            "{uri}"
        );
        assert_eq!(problem["status"], 503, "{uri}");
    }

    // An entity without encrypted fields keeps serving on the same service.
    let served = harness
        .send(
            Method::GET,
            "/v1/records/notes/00000000-0000-4000-8000-000000000001",
            Some(claims),
        )
        .await;
    assert_eq!(served.status(), StatusCode::OK);

    // Every read that reached the source belongs to the unencrypted entity:
    // the encrypted entity was refused before record IO.
    let requests = harness.records.requests.lock().unwrap();
    assert!(!requests.is_empty());
    for request in requests.iter() {
        assert_eq!(request.entity_id, "note");
    }
}

#[tokio::test]
async fn encrypted_entities_serve_once_key_state_is_active() {
    // One owner-only local data-key file, resolved exactly the way the
    // localFile provider resolves it during startup.
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().expect("secret root creates");
    let dek_path = root.path().join("field-dek");
    std::fs::write(
        &dek_path,
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0x42_u8; 32]),
    )
    .expect("data key file writes");
    std::fs::set_permissions(&dek_path, std::fs::Permissions::from_mode(0o600))
        .expect("data key file is owner-only");
    let dek_ref = registry_platform_config::SecretReference::parse("secret:file/field-dek")
        .expect("fixture reference parses");
    let secrets = registry_platform_config::SecretResolver::new(
        [registry_platform_config::SecretProvider::File],
        root.path(),
    )
    .expect("fixture resolver builds");
    let field_encryption = Arc::new(
        registry_breg::field_encryption::FieldEncryptionService::activate(
            &registry_breg::field_encryption::FieldEncryptionProvider::LocalFile { dek_ref },
            "field-encryption-surface",
            "package-read-test",
            &secrets,
            &EmptyFieldKeyStore,
        )
        .await
        .expect("local file key state activates"),
    );

    let project = parse_project_yaml(FIELD_ENCRYPTION_PROJECT.as_bytes()).expect("project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
    );
    let records = Arc::new(RecordingReadService::default());
    let service = HttpService::new(
        registry,
        read_identity(),
        records.clone(),
        Arc::new(ControlledReadiness(AtomicBool::new(true))),
        cursor_codec(),
    )
    .with_field_encryption(field_encryption);
    let app = router(Arc::new(service));

    let response = send_to(
        &app,
        Method::GET,
        "/v1/records/holders/00000000-0000-4000-8000-000000000001",
        Some(registry_principal_claims("case-management")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(records.calls(), 1);
    assert_eq!(
        records.requests.lock().unwrap()[0].entity_id,
        "holder",
        "the encrypted entity reaches the read source once key state is active"
    );
}

/// A key store with no rows, standing in for the empty key table a first
/// local-file activation starts from. The manual future boxing matches the
/// `async_trait` desugaring without taking the macro as a test dependency.
struct EmptyFieldKeyStore;

impl registry_breg::field_encryption::FieldKeyStore for EmptyFieldKeyStore {
    fn latest_field_key<'life0, 'async_trait>(
        &'life0 self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<
                        Option<registry_breg::field_encryption::StoredFieldKey>,
                        registry_breg::field_encryption::FieldEncryptionError,
                    >,
                > + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
    {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn field_key_row_count<'life0, 'async_trait>(
        &'life0 self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<
                        u32,
                        registry_breg::field_encryption::FieldEncryptionError,
                    >,
                > + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
    {
        Box::pin(std::future::ready(Ok(0)))
    }

    fn insert_first_field_key<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _key: &'life1 registry_breg::field_encryption::NewFieldKey,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<
                        bool,
                        registry_breg::field_encryption::FieldEncryptionError,
                    >,
                > + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
    {
        Box::pin(std::future::ready(Ok(true)))
    }
}
