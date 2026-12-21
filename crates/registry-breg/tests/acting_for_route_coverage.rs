// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "runtime")]

//! Route-table coverage proofs for `Registry-Acting-For`.
//!
//! Every governed BReg route must either bind and enforce `Registry-Acting-For`
//! or refuse it explicitly (`400 request.acting-for-invalid` on malformed input,
//! `400 request.acting-for-not-applicable` when not applicable). No route may
//! silently ignore the header.

#[path = "support/acting_for_echo.rs"]
mod acting_for_echo;

use acting_for_echo::send_and_check_echo;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{
    header::{AUTHORIZATION, CONTENT_TYPE},
    Method, Request, StatusCode,
};
use registry_breg::api::{
    authenticated_router, router, ActingForPartiesPage, ActingForPartiesRequest, HeldReadResponse,
    HeldRecordAttachment, HttpService, ReadRuntimeIdentity, ReadServiceError, ReadinessProbe,
    RecordReadKind, RecordReadRefusal, RecordReadRequest, RecordReadService, RevisionReadRefusal,
    RevisionReadRequest, RevisionReadService, ServiceFuture, SnapshotReadRequest,
    SnapshotReadService, VerifiedRequestClaims,
};
use registry_breg::auth::{AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::cursor::CursorCodec;
use registry_breg::model::HttpMethod;
use registry_breg::runtime_config::PublicOrigin;
use registry_breg::{compile_project, parse_project_yaml, CompileProfile, CompiledRegistry};
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::call_context::{ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER};
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{
    fixtures, jwks_from_private_jwk, oidc_verifier_config, sign_ed25519_compact_jwt_with_key,
    MockIdp,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

const PARTY_UUID: &str = "00000000-0000-4000-8000-0000000000aa";
const RECORD_UUID: &str = "00000000-0000-4000-8000-000000000001";

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

#[derive(Default)]
struct RecordingReadService {
    seen_acting_for: Mutex<Vec<Option<Uuid>>>,
    last_get: Mutex<Option<RecordReadRequest>>,
    attachment_reads: Mutex<Vec<(String, RecordReadRequest)>>,
    refusals: AtomicUsize,
    last_refusal: Mutex<Option<RecordReadRefusal>>,
}

impl RecordingReadService {
    fn take_acting_for(&self) -> Vec<Option<Uuid>> {
        std::mem::take(&mut *self.seen_acting_for.lock().unwrap())
    }
}

impl RecordReadService for RecordingReadService {
    fn list_acting_for_parties(
        &self,
        _request: ActingForPartiesRequest,
    ) -> ServiceFuture<'_, Result<ActingForPartiesPage, ReadServiceError>> {
        panic!("refused requests must not enumerate parties")
    }

    fn access_log(
        &self,
        _request: RecordReadRequest,
        _cursor: Option<String>,
        _limit: u16,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        panic!("refused requests must not read the access log")
    }

    fn record_attachment(
        &self,
        request: RecordReadRequest,
        slot_id: String,
    ) -> ServiceFuture<'_, Result<Option<HeldRecordAttachment>, ReadServiceError>> {
        self.attachment_reads
            .lock()
            .unwrap()
            .push((slot_id, request));
        Box::pin(async {
            let bytes = b"held evidence";
            Ok(Some(HeldRecordAttachment {
                response: HeldReadResponse::from_attachment(bytes.to_vec(), "text/plain".into())?,
                sha256: hex::encode(Sha256::digest(bytes)),
            }))
        })
    }

    fn get(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        self.seen_acting_for
            .lock()
            .unwrap()
            .push(request.context.acting_for());
        *self.last_get.lock().unwrap() = Some(request);
        Box::pin(async move {
            Ok(Some(
                HeldReadResponse::from_json(&json!({
                    "id": RECORD_UUID,
                    "revision": 1,
                    "data": {"name": "Clinic A"}
                }))
                .unwrap(),
            ))
        })
    }

    fn list(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
        self.seen_acting_for
            .lock()
            .unwrap()
            .push(request.context.acting_for());
        Box::pin(async move {
            Ok(HeldReadResponse::from_json(&json!({
                "items": [],
                "pageInfo": {"hasMore": false, "nextCursor": null}
            }))
            .unwrap())
        })
    }

    fn lookup(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        self.seen_acting_for
            .lock()
            .unwrap()
            .push(request.context.acting_for());
        Box::pin(async move {
            Ok(Some(
                HeldReadResponse::from_json(&json!({
                    "id": RECORD_UUID,
                    "revision": 1,
                    "data": {"name": "Clinic A"}
                }))
                .unwrap(),
            ))
        })
    }

    fn refusal(
        &self,
        refusal: RecordReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        *self.last_refusal.lock().unwrap() = Some(refusal);
        self.refusals.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

#[derive(Default)]
struct RecordingRevisionService {
    seen_acting_for: Mutex<Vec<Option<Uuid>>>,
    refusals: AtomicUsize,
}

impl RecordingRevisionService {
    fn take_acting_for(&self) -> Vec<Option<Uuid>> {
        std::mem::take(&mut *self.seen_acting_for.lock().unwrap())
    }
}

impl RevisionReadService for RecordingRevisionService {
    fn list(
        &self,
        request: RevisionReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        self.seen_acting_for
            .lock()
            .unwrap()
            .push(request.context.acting_for());
        Box::pin(async move {
            Ok(Some(
                HeldReadResponse::from_json(&json!({
                    "items": [],
                    "pageInfo": {"hasMore": false, "nextCursor": null}
                }))
                .unwrap(),
            ))
        })
    }

    fn detail(
        &self,
        request: RevisionReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        self.seen_acting_for
            .lock()
            .unwrap()
            .push(request.context.acting_for());
        Box::pin(async move {
            Ok(Some(
                HeldReadResponse::from_json(&json!({
                    "id": RECORD_UUID,
                    "revision": 1,
                    "data": {"name": "Clinic A"}
                }))
                .unwrap(),
            ))
        })
    }

    fn refusal(
        &self,
        _refusal: RevisionReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        self.refusals.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

#[derive(Default)]
struct RecordingSnapshotService {
    seen_acting_for: Mutex<Vec<Option<Uuid>>>,
    refusals: AtomicUsize,
}

impl RecordingSnapshotService {
    fn take_acting_for(&self) -> Vec<Option<Uuid>> {
        std::mem::take(&mut *self.seen_acting_for.lock().unwrap())
    }
}

impl SnapshotReadService for RecordingSnapshotService {
    fn list(
        &self,
        request: SnapshotReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
        self.seen_acting_for
            .lock()
            .unwrap()
            .push(request.context.acting_for());
        Box::pin(async move {
            Ok(HeldReadResponse::from_json(&json!({
                "items": [],
                "pageInfo": {"hasMore": false, "nextCursor": null}
            }))
            .unwrap())
        })
    }

    fn refusal(
        &self,
        _refusal: registry_breg::api::RecordReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        self.refusals.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

fn route_coverage_project() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "acting-for-route-coverage",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://route-coverage.example.test",
            "timezone": "UTC"
        },
        "datasets": {
            "core": {"label": "Core"}
        },
        "recordTypes": {
            "organization": {
                "primaryDataset": "core",
                "route": "organizations",
                "mutationMode": "mutable",
                "fields": [
                    {"id": "name", "type": "string", "required": true, "maximumLength": 80, "classification": "internal"}
                ]
            },
            "membership": {
                "primaryDataset": "core",
                "route": "memberships",
                "mutationMode": "mutable",
                "membership": {
                    "key": "organization",
                    "principal": "principal",
                    "active": "active",
                    "profiles": ["member"]
                },
                "fields": [
                    {"id": "organization", "type": "reference", "target": "organization", "required": true, "classification": "internal"},
                    {"id": "principal", "type": "string", "required": true, "maximumLength": 120, "classification": "restricted"},
                    {"id": "active", "type": "boolean", "required": true, "classification": "internal"}
                ]
            },
            "facility": {
                "primaryDataset": "core",
                "route": "facilities",
                "mutationMode": "mutable",
                "tombstone": true,
                "fields": [
                    {"id": "organization", "type": "reference", "target": "organization", "required": true, "classification": "internal"},
                    {"id": "code", "type": "string", "required": true, "maximumLength": 40, "classification": "internal"},
                    {"id": "name", "type": "string", "required": true, "maximumLength": 80, "classification": "internal"},
                    {"id": "active", "type": "boolean", "required": true, "classification": "internal"},
                    {"id": "event-date", "type": "date", "required": true, "classification": "internal"},
                    {"id": "category", "type": "vocabulary-code", "vocabulary": "category", "required": true, "classification": "internal"},
                    {"id": "subject", "type": "string", "required": true, "maximumLength": 120, "classification": "restricted"}
                ],
                "lookups": [
                    {"id": "by-code", "fields": ["code"]}
                ],
                "accessLog": {
                    "subjectField": "subject"
                }
            },
            "site": {
                "primaryDataset": "core",
                "route": "sites",
                "mutationMode": "mutable",
                "fields": [
                    {"id": "code", "type": "string", "required": true, "maximumLength": 40, "classification": "internal"},
                    {"id": "location", "type": "crs84-point", "precision": 6, "required": true, "classification": "internal"}
                ],
                "geojson": {"geometryField": "location"}
            }
        },
        "vocabularies": {
            "category": {"values": ["a", "b"]}
        },
        "statisticalDatasets": {
            "facility-counts": {
                "recordType": "facility",
                "population": {"field": "active", "equals": true},
                "period": {"type": "flow", "field": "event-date", "granularity": "month", "firstPeriod": "2025-01"},
                "dimensions": ["category"],
                "disclosure": {"type": "minimum-count-and-rounding", "minimumCount": 5, "roundingBase": 5,"contributor":{"type":"each-record"}}
            }
        },
        "accessProfiles": {
            "steward": {
                "principalClaim": "sub",
                "actorKind": "human",
                "requiredScopes": ["steward:all"],
                "permissions": {
                    "records": [
                        {
                            "recordType": "facility",
                            "rowBoundaries": "unrestricted",
                            "operations": ["get", "list", "lookup", "revisions", "snapshot"],
                            "revisionAccess": true,
                            "allowCount": true,
                            "readableFields": ["organization", "code", "name", "active", "event-date", "category"],
                            "filterableFields": ["code", "active", "event-date", "category"],
                            "lookups": [{"selector": "by-code", "valueOrigin": "request"}]
                        },
                        {
                            "recordType": "site",
                            "rowBoundaries": "unrestricted",
                            "operations": ["get", "list"],
                            "readableFields": ["code", "location"],
                            "spatialQueries": {"bbox": {"maximumLongitudeSpanDegrees": 90, "maximumLatitudeSpanDegrees": 90}}
                        }
                    ],
                    "datasets": [
                        {
                            "dataset": "facility-counts",
                            "operations": ["read-live", "read-releases", "publish"]
                        }
                    ]
                }
            },
            "member": {
                "principalClaim": "sub",
                "actorKind": "human",
                "requiredScopes": ["member:read"],
                "permissions": {
                    "records": [
                        {
                            "recordType": "facility",
                            "rowBoundaries": [{"field": "organization", "membership": "membership"}],
                            "operations": ["get", "list", "lookup", "revisions", "snapshot"],
                            "revisionAccess": true,
                            "allowCount": true,
                            "readableFields": ["organization", "code", "name", "active", "event-date", "category"],
                            "filterableFields": ["code", "active", "event-date", "category"],
                            "lookups": [{"selector": "by-code", "valueOrigin": "request"}]
                        }
                    ]
                }
            }
        }
    })
}

fn person_claims(scope: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "person-1",
        [scope.to_owned()].into_iter().collect(),
        None,
        BTreeMap::new(),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap()
}

async fn send(
    app: &mut axum::Router,
    method: Method,
    uri: &str,
    claims: VerifiedRequestClaims,
    acting_for: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(header) = acting_for {
        builder = builder.header("Registry-Acting-For", header);
    }
    let body_bytes = match body {
        Some(value) => {
            builder = builder.header(CONTENT_TYPE, "application/json");
            serde_json::to_vec(&value).unwrap()
        }
        None => Vec::new(),
    };
    let mut request = builder.body(Body::from(body_bytes)).unwrap();
    request.extensions_mut().insert(claims);
    let response = send_and_check_echo(app, request).await;
    assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let parsed = parse_json_strict(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, parsed)
}

struct Coverage {
    app: axum::Router,
    registry: Arc<CompiledRegistry>,
    service: Arc<HttpService>,
    records: Arc<RecordingReadService>,
    revisions: Arc<RecordingRevisionService>,
    snapshots: Arc<RecordingSnapshotService>,
}

impl Coverage {
    fn refusals(&self) -> usize {
        self.records.refusals.load(Ordering::SeqCst)
            + self.revisions.refusals.load(Ordering::SeqCst)
            + self.snapshots.refusals.load(Ordering::SeqCst)
    }
}

fn coverage_app() -> Coverage {
    coverage_router(compile_coverage(&route_coverage_project()), router)
}

fn compile_coverage(project: &Value) -> CompiledRegistry {
    let parsed = parse_project_yaml(&serde_json::to_vec(project).unwrap()).expect("project parses");
    compile_project(&parsed, &[], CompileProfile::Authoring).expect("compiles")
}

fn coverage_router(
    compiled: CompiledRegistry,
    build_router: impl FnOnce(Arc<HttpService>) -> axum::Router,
) -> Coverage {
    let records = Arc::new(RecordingReadService::default());
    let revisions = Arc::new(RecordingRevisionService::default());
    let snapshots = Arc::new(RecordingSnapshotService::default());
    let cursors = Arc::new(
        CursorCodec::new(
            Zeroizing::new(vec![0x42; 32]),
            std::time::Duration::from_secs(300),
        )
        .unwrap(),
    );
    let registry = Arc::new(compiled);
    let service = Arc::new(
        HttpService::new(
            Arc::clone(&registry),
            ReadRuntimeIdentity {
                package_revision: "pkg-route-coverage".to_owned(),
                schema_fingerprint: "fp-route-coverage".to_owned(),
            },
            records.clone(),
            Arc::new(AlwaysReady),
            cursors,
        )
        .with_revisions(revisions.clone())
        .with_snapshots(snapshots.clone())
        .with_public_origin(PublicOrigin::parse("https://api.example.test").unwrap()),
    );
    Coverage {
        app: build_router(Arc::clone(&service)),
        registry,
        service,
        records,
        revisions,
        snapshots,
    }
}

fn service_project() -> Value {
    let mut project = route_coverage_project();
    // Both list grants can narrow by organization through a second source.
    let records = &mut project["recordTypes"];
    records["manager"] = records["membership"].clone();
    records["manager"]["route"] = json!("managers");
    records["manager"]["membership"]["profiles"] = json!(["reader", "stating-reader"]);
    let profiles = &mut project["accessProfiles"];
    profiles["member"]["actorKind"] = json!("service");
    profiles["reader"] = json!({
        "principalClaim": "sub",
        "actorKind": "service",
        "requesterClients": ["reader-client"],
        "requiredScopes": ["member:read"],
        "permissions": {"records": [{
            "recordType": "membership",
            "rowBoundaries": [{"field": "organization", "membership": "manager"}],
            "operations": ["get", "list"],
            "readableFields": ["organization", "active"]
        }]}
    });
    profiles["stating-reader"] = profiles["reader"].clone();
    profiles["stating-reader"]["permissions"]["records"][0]["actingFor"] =
        json!({"sourceLabel": "directory"});
    project
}

async fn service_coverage() -> (Coverage, VerifiedRequestClaims) {
    service_coverage_with(
        &service_project(),
        "reader-client",
        "member:read",
        "service",
    )
    .await
}

const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "urn:example:breg";

fn service_authenticator(registry: &CompiledRegistry) -> (RegistryAuthenticator, PrivateJwk) {
    let mut config = oidc_verifier_config(ISSUER.to_owned(), vec![AUDIENCE.to_owned()]);
    config.allowed_clients = vec!["reader-client".to_owned(), "other-client".to_owned()];
    let (key, _) = fixtures::ed25519_pair();
    let source = JwksFetcher::new_static(
        serde_json::from_value(jwks_from_private_jwk(&key)).unwrap(),
        JwksFetcherConfig::defaults(),
    );
    let auth = RegistryAuthenticator::new(
        registry,
        config,
        Arc::new(source),
        AuthorityClaimConfig::new("sub", None),
    )
    .unwrap();
    (auth, key)
}

fn service_bearer_token(key: &PrivateJwk, client: &str, scope: &str, actor_kind: &str) -> String {
    let now = chrono::Utc::now().timestamp();
    sign_ed25519_compact_jwt_with_key(
        key,
        "JWT",
        key.kid.as_deref().unwrap(),
        json!({
            "iss": ISSUER, "aud": AUDIENCE, "sub": "reader-service",
            "client_id": client, "registry_actor_kind": actor_kind,
            "scope": scope, "iat": now, "exp": now + 300
        }),
    )
}

async fn service_coverage_with(
    project: &Value,
    client: &str,
    scope: &str,
    actor_kind: &str,
) -> (Coverage, VerifiedRequestClaims) {
    let registry = compile_coverage(project);
    // Only bearer admission supplies the verified requester client.
    let (auth, key) = service_authenticator(&registry);
    let token = service_bearer_token(&key, client, scope, actor_kind);
    let claims = auth.authenticate(&token).await.unwrap();
    (coverage_router(registry, router), claims)
}

async fn assert_service_statement_refused(uri: &str) {
    let (coverage, claims) = service_coverage().await;
    assert_statement_refused(&coverage, uri, claims).await;
}

async fn assert_statement_refused(coverage: &Coverage, uri: &str, claims: VerifiedRequestClaims) {
    let request = Request::get(uri)
        .extension(claims)
        .header(ACTING_FOR_HEADER, PARTY_UUID)
        .header(ACTING_FOR_ACTOR_HEADER, "person-2")
        .body(Body::empty())
        .unwrap();
    let response = send_and_check_echo(&coverage.app, request).await;
    assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("person-2"));
    let body = parse_json_strict(&bytes).unwrap();
    assert_eq!(status, StatusCode::BAD_REQUEST, "GET {uri}: {body}");
    assert_eq!(
        body["code"], "request.acting-for-statement-not-accepted",
        "GET {uri}: {body}"
    );
    assert_eq!(coverage.refusals(), 1);
    assert!(coverage.records.take_acting_for().is_empty());
}

fn statement_read(
    claims: VerifiedRequestClaims,
    party: Option<&str>,
) -> axum::http::request::Builder {
    let mut request = Request::get(format!(
        "/v1/records/memberships/{RECORD_UUID}?accessProfile=stating-reader"
    ))
    .extension(claims);
    if let Some(party) = party {
        request = request.header(ACTING_FOR_HEADER, party);
    }
    request
}

async fn assert_statement_required(party: Option<&str>) {
    let (coverage, claims) = service_coverage().await;
    assert_read_refusal(
        &coverage,
        statement_read(claims, party),
        StatusCode::BAD_REQUEST,
        "request.acting-for-statement-required",
    )
    .await;
}

async fn assert_read_refusal(
    coverage: &Coverage,
    request: axum::http::request::Builder,
    expected_status: StatusCode,
    expected_code: &str,
) {
    let request = request.body(Body::empty()).unwrap();
    let response = send_and_check_echo(&coverage.app, request).await;
    assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
    assert_no_read_values(&String::from_utf8_lossy(&bytes));
    assert!(coverage.records.take_acting_for().is_empty());
    assert_eq!(coverage.refusals(), 1);
    let problem = parse_json_strict(&bytes).unwrap();
    assert_eq!(
        (status, problem["code"].as_str()),
        (expected_status, Some(expected_code))
    );
}

fn assert_no_read_values(body: &str) {
    for value in [
        PARTY_UUID,
        RECORD_UUID,
        "reader-service",
        "reader-client",
        "other-client",
        "stating-reader",
        "directory",
        "person-2",
    ] {
        assert!(!body.contains(value));
    }
}

#[tokio::test]
async fn a_statement_grant_refuses_a_read_without_either_header() {
    assert_statement_required(None).await;
}

#[tokio::test]
async fn a_statement_grant_refuses_a_party_without_an_actor() {
    assert_statement_required(Some(PARTY_UUID)).await;
}

fn statement_read_project() -> Value {
    let mut project = route_coverage_project();
    let member = &mut project["accessProfiles"]["member"];
    member["actorKind"] = json!("service");
    member["requesterClients"] = json!(["reader-client"]);
    member["permissions"]["records"][0]["actingFor"] = json!({"sourceLabel": "directory"});

    // Both temporal List routes require readable interval boundaries.
    let facility = &mut project["recordTypes"]["facility"];
    facility["temporal"] = json!({"startField": "event-date", "endField": "valid-to"});
    facility["fields"].as_array_mut().unwrap().push(json!({
        "id": "valid-to", "type": "date", "classification": "internal"
    }));
    for profile in ["member", "steward"] {
        project["accessProfiles"][profile]["permissions"]["records"][0]["readableFields"]
            .as_array_mut()
            .unwrap()
            .push(json!("valid-to"));
    }
    project
}

#[tokio::test]
async fn metadata_lists_a_statement_grant_to_its_client_without_a_statement() {
    let project = statement_read_project();
    let uri = "/v1/registry";
    let (mut coverage, claims) =
        service_coverage_with(&project, "reader-client", "member:read", "service").await;
    let (status, metadata) = send(
        &mut coverage.app,
        Method::GET,
        uri,
        claims.clone(),
        None,
        None,
    )
    .await;
    assert!(coverage.records.take_acting_for().is_empty());
    assert_eq!(coverage.refusals(), 0);

    let (mut other, other_claims) =
        service_coverage_with(&project, "other-client", "member:read", "service").await;
    let (other_status, problem) =
        send(&mut other.app, Method::GET, uri, other_claims, None, None).await;
    assert_eq!(other_status, StatusCode::NOT_FOUND);
    assert_eq!(problem["code"], "resource.not-found");
    assert!(problem.get("operations").is_none());
    assert!(other.records.take_acting_for().is_empty());

    // Discovery does not authorize the service to read a Record on its own.
    assert_read_refusal(
        &coverage,
        Request::get(format!("/v1/records/facilities/{RECORD_UUID}")).extension(claims),
        StatusCode::BAD_REQUEST,
        "request.acting-for-statement-required",
    )
    .await;

    assert_eq!(status, StatusCode::OK, "GET {uri}: {}", metadata["code"]);
    let operations = metadata["operations"].as_array().unwrap();
    for (operation, path) in [
        ("get", "/v1/records/facilities/{record_id}"),
        ("list", "/v1/records/facilities"),
    ] {
        assert!(
            operations.iter().any(|entry| {
                entry["operation"] == operation
                    && entry["path"] == path
                    && entry["accessProfile"] == "member"
            }),
            "missing member {operation} at {path}"
        );
    }
}

#[tokio::test]
async fn metadata_refuses_a_statement() {
    let (coverage, claims) = service_coverage_with(
        &statement_read_project(),
        "reader-client",
        "member:read",
        "service",
    )
    .await;
    let request = || Request::get("/v1/registry").extension(claims.clone());
    for (builder, code) in [
        (
            request().header(ACTING_FOR_HEADER, PARTY_UUID),
            "request.acting-for-not-applicable",
        ),
        (
            request().header(ACTING_FOR_ACTOR_HEADER, "person-2"),
            "request.acting-for-invalid",
        ),
        (
            request()
                .header(ACTING_FOR_HEADER, PARTY_UUID)
                .header(ACTING_FOR_ACTOR_HEADER, "person-2"),
            "request.acting-for-statement-not-accepted",
        ),
    ] {
        let response =
            send_and_check_echo(&coverage.app, builder.body(Body::empty()).unwrap()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_no_read_values(&String::from_utf8_lossy(&bytes));
        assert_eq!(parse_json_strict(&bytes).unwrap()["code"], code);
    }
    assert!(coverage.records.take_acting_for().is_empty());
    assert_eq!(coverage.refusals(), 0);
}

#[tokio::test]
async fn statement_reads_require_both_headers() {
    let (mut coverage, claims) = service_coverage_with(
        &statement_read_project(),
        "reader-client",
        "member:read",
        "service",
    )
    .await;
    let records = &coverage.records.refusals;
    let revisions = &coverage.revisions.refusals;
    let snapshots = &coverage.snapshots.refusals;
    let history = format!("/v1/records/facilities/{RECORD_UUID}/revisions");
    let list = format!("{history}?accessProfile=member");
    let detail = format!("{history}/1?accessProfile=member");
    let mut unexpected = Vec::new();
    for (method, uri, body, audit) in [
        (
            Method::GET,
            "/v1/records/facilities?accessProfile=member",
            None,
            records,
        ),
        (
            Method::GET,
            "/v1/records/facilities:current?accessProfile=member",
            None,
            records,
        ),
        (
            Method::GET,
            "/v1/records/facilities:as-of?accessProfile=member&asOf=2026-06-05",
            None,
            records,
        ),
        (
            Method::POST,
            "/v1/records/facilities:lookup?accessProfile=member",
            Some(json!({"selector": "by-code", "values": {"code": "F-1"}})),
            records,
        ),
        (
            Method::POST,
            "/v1/records/facilities:get?accessProfile=member",
            Some(json!({"ids": [RECORD_UUID]})),
            records,
        ),
        (Method::GET, list.as_str(), None, revisions),
        (Method::GET, detail.as_str(), None, revisions),
        (
            Method::GET,
            "/v1/records/facilities:snapshot?accessProfile=member",
            None,
            snapshots,
        ),
    ] {
        for party in [None, Some(PARTY_UUID)] {
            let before = coverage.refusals();
            let audited = audit.load(Ordering::SeqCst);
            let (status, problem) = send(
                &mut coverage.app,
                method.clone(),
                uri,
                claims.clone(),
                party,
                body.clone(),
            )
            .await;
            let response = problem.to_string();
            assert_no_read_values(&response);
            for value in ["member", "by-code", "F-1", "2026-06-05"] {
                assert!(!response.contains(value), "{uri}");
            }
            assert!(coverage.records.take_acting_for().is_empty(), "{uri}");
            assert!(coverage.revisions.take_acting_for().is_empty(), "{uri}");
            assert!(coverage.snapshots.take_acting_for().is_empty(), "{uri}");
            assert_eq!(coverage.refusals(), before + 1, "{uri}");
            assert_eq!(audit.load(Ordering::SeqCst), audited + 1, "{uri}");
            if status != StatusCode::BAD_REQUEST
                || problem["code"] != "request.acting-for-statement-required"
            {
                let code = problem["code"].clone();
                unexpected.push((uri.to_owned(), party.is_some(), status, code));
            }
        }
    }
    assert!(
        unexpected.is_empty(),
        "unexpected (route, party present, status, code): {unexpected:?}"
    );
}

async fn statement_attachment_coverage() -> (Coverage, VerifiedRequestClaims) {
    let mut project = statement_read_project();
    let slot = |id: &str| {
        json!({
            "id": id, "maximumBytes": 64, "contentTypes": ["text/plain"],
            "classification": "restricted", "writeOnce": true
        })
    };
    project["recordTypes"]["facility"]["attachments"] = json!([slot("evidence"), slot("private")]);
    project["accessProfiles"]["member"]["permissions"]["records"][0]["readableAttachments"] =
        json!(["evidence"]);
    service_coverage_with(&project, "reader-client", "member:read", "service").await
}

#[tokio::test]
async fn statement_get_requires_both_headers_on_access_log_and_attachment_routes() {
    let (mut coverage, claims) = statement_attachment_coverage().await;
    let required = (
        StatusCode::BAD_REQUEST,
        "request.acting-for-statement-required",
    );
    let concealed = (StatusCode::FORBIDDEN, "profile.not-authorized");
    let last_refusal = &coverage.records.last_refusal;
    let mut unexpected = Vec::new();
    for (path, operation, expected) in [
        ("access-log", "records.facility.get", required),
        (
            "attachments/evidence",
            "records.facility.get:attachment:evidence",
            required,
        ),
        (
            "attachments/private",
            "records.facility.get:attachment:private",
            concealed,
        ),
        (
            "attachments/unknown",
            "records.facility.get:attachment",
            concealed,
        ),
    ] {
        let uri = format!("/v1/records/facilities/{RECORD_UUID}/{path}?accessProfile=member");
        for party in [None, Some(PARTY_UUID)] {
            let before = coverage.refusals();
            let (status, problem) = send(
                &mut coverage.app,
                Method::GET,
                &uri,
                claims.clone(),
                party,
                None,
            )
            .await;
            let response = problem.to_string();
            assert_no_read_values(&response);
            for value in ["member", "evidence", "private", "unknown"] {
                assert!(!response.contains(value), "{uri}");
            }
            assert!(coverage.records.take_acting_for().is_empty());
            assert!(coverage.records.attachment_reads.lock().unwrap().is_empty());
            assert_eq!(coverage.refusals(), before + 1);
            let audit = last_refusal.lock().unwrap().take().unwrap();
            assert_eq!(audit.operation_id, operation);
            assert!(audit.acting_for.is_none());
            if status != expected.0 || problem["code"] != expected.1 {
                unexpected.push((path, party.is_some(), status, problem["code"].clone()));
            } else if expected == required {
                assert!(audit.target_record.is_none());
                assert!(audit.selected_access_profile.is_none());
            }
        }
    }
    assert!(
        unexpected.is_empty(),
        "unexpected (path, party present, status, code): {unexpected:?}"
    );
}

#[tokio::test]
async fn a_stated_attachment_read_keeps_the_get_binding_and_conceals_unreadable_slots() {
    let (coverage, claims) = statement_attachment_coverage().await;
    let get = async |suffix: &str| {
        let request = Request::get(format!(
            "/v1/records/facilities/{RECORD_UUID}{suffix}?accessProfile=member"
        ))
        .extension(claims.clone())
        .header(ACTING_FOR_HEADER, PARTY_UUID)
        .header(ACTING_FOR_ACTOR_HEADER, "person-2")
        .header("registry-run-id", "run-1")
        .header("registry-run-step", "read")
        .header("registry-run-attempt", "1")
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .body(Body::empty())
        .unwrap();
        let response = send_and_check_echo(&coverage.app, request).await;
        assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
        let status = response.status();
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        (status, body)
    };

    assert_eq!(get("").await.0, StatusCode::OK);
    let record = coverage.records.last_get.lock().unwrap().take().unwrap();
    let (status, body) = get("/attachments/evidence").await;
    let reads = &coverage.records.attachment_reads;
    let count = reads.lock().unwrap().len();
    let last_refusal = &coverage.records.last_refusal;
    let private = get("/attachments/private").await;
    let private_audit = last_refusal.lock().unwrap().take().unwrap();
    let unknown = get("/attachments/unknown").await;
    let unknown_audit = last_refusal.lock().unwrap().take().unwrap();

    assert_eq!(reads.lock().unwrap().len(), count);
    assert_eq!(private, unknown);
    assert_eq!(
        (status, count, private.0),
        (StatusCode::OK, 1, StatusCode::NOT_FOUND)
    );
    assert_eq!(&body[..], b"held evidence");
    let (slot, request) = reads.lock().unwrap().pop().unwrap();
    assert_eq!(slot, "evidence");
    assert_eq!(request.operation_id, "records.facility.get");
    assert_eq!(request.entity_id, "facility");
    assert!(matches!(request.kind, RecordReadKind::Get { id } if id == RECORD_UUID));
    assert_eq!(request.context.selected_profile(), "member");
    assert_eq!(request.context.principal(), Some("reader-service"));
    let party = Some(Uuid::parse_str(PARTY_UUID).unwrap());
    assert_eq!(request.context.acting_for(), party);
    // Context equality includes the stated actor and the grant's audit attribution.
    assert_eq!(request.context, record.context);

    assert_no_read_values(&String::from_utf8_lossy(&private.1));
    assert_eq!(
        parse_json_strict(&private.1).unwrap()["code"],
        "resource.not-found"
    );
    assert_eq!(coverage.refusals(), 2);
    assert_eq!(
        private_audit.operation_id,
        "records.facility.get:attachment:private"
    );
    assert_eq!(
        unknown_audit.operation_id,
        "records.facility.get:attachment"
    );
    for audit in [private_audit, unknown_audit] {
        assert_eq!(audit.acting_for, party);
        assert_eq!(audit.selected_access_profile.as_deref(), Some("member"));
        assert_eq!(audit.principal.as_deref(), Some("reader-service"));
    }
}

fn membership_path_project() -> Value {
    let mut project = service_project();
    project["recordTypes"]["membership"]["readPaths"] = json!([{
        "id": "sites", "through": "assignment", "to": "site", "route": "sites"
    }]);
    project["recordTypes"]["assignment"] = json!({
        "primaryDataset": "core", "route": "assignments", "mutationMode": "mutable",
        "fields": [
            {"id": "membership", "type": "reference", "target": "membership", "classification": "internal"},
            {"id": "site", "type": "reference", "target": "site", "classification": "internal"}
        ]
    });
    for profile in ["reader", "stating-reader"] {
        let grant = &mut project["accessProfiles"][profile]["permissions"]["records"][0];
        grant["operations"] = json!(["get"]);
        grant["readPaths"] = json!([{"path": "sites", "readableFields": ["code"]}]);
    }
    project
}

#[tokio::test]
async fn a_relationship_list_requires_the_statement_without_a_direct_list_grant() {
    let project = membership_path_project();
    let uri = format!("/v1/records/memberships/{RECORD_UUID}/sites?accessProfile=stating-reader");
    for party in [None, Some(PARTY_UUID)] {
        assert_get_statement_required(&project, &uri, party).await;
    }
}

#[tokio::test]
async fn a_path_rooted_at_a_membership_refuses_a_statement_but_keeps_headerless_reads() {
    let (mut coverage, claims) = service_coverage_with(
        &membership_path_project(),
        "reader-client",
        "member:read",
        "service",
    )
    .await;
    let path = format!("/v1/records/memberships/{RECORD_UUID}/sites");
    let (status, body) = send(
        &mut coverage.app,
        Method::GET,
        &format!("{path}?accessProfile=reader"),
        claims.clone(),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(coverage.records.take_acting_for(), vec![None]);
    assert_eq!(coverage.refusals(), 0);

    assert_statement_refused(
        &coverage,
        &format!("{path}?accessProfile=stating-reader"),
        claims,
    )
    .await;
    let refusal = coverage
        .records
        .last_refusal
        .lock()
        .unwrap()
        .take()
        .unwrap();
    assert!(refusal.selected_access_profile.is_none());
    assert!(refusal.target_record.is_none());
}

async fn assert_implicit_statement_required(project: &Value, party: Option<&str>) {
    let uri = format!("/v1/records/memberships/{RECORD_UUID}");
    assert_get_statement_required(project, &uri, party).await;
}

async fn assert_get_statement_required(project: &Value, uri: &str, party: Option<&str>) {
    let (coverage, claims) =
        service_coverage_with(project, "reader-client", "member:read", "service").await;
    let mut request = Request::get(uri).extension(claims);
    if let Some(party) = party {
        request = request.header(ACTING_FOR_HEADER, party);
    }
    assert_read_refusal(
        &coverage,
        request,
        StatusCode::BAD_REQUEST,
        "request.acting-for-statement-required",
    )
    .await;
}

#[tokio::test]
async fn a_sole_statement_grant_requires_the_statement_without_an_explicit_profile() {
    let mut project = service_project();
    project["accessProfiles"]["reader"]["permissions"]["records"][0]["operations"] =
        json!(["list"]);
    for party in [None, Some(PARTY_UUID)] {
        assert_implicit_statement_required(&project, party).await;
    }
}

fn service_project_with_distinct_clients() -> Value {
    let mut project = service_project();
    project["accessProfiles"]["reader"]["requesterClients"] = json!(["other-client"]);
    project
}

#[tokio::test]
async fn a_sole_eligible_statement_grant_refuses_an_implicit_get_without_either_header() {
    assert_implicit_statement_required(&service_project_with_distinct_clients(), None).await;
}

#[tokio::test]
async fn a_sole_eligible_statement_grant_refuses_an_implicit_get_with_only_a_party() {
    assert_implicit_statement_required(&service_project_with_distinct_clients(), Some(PARTY_UUID))
        .await;
}

#[tokio::test]
async fn an_explicit_statement_get_never_falls_back_to_an_eligible_ordinary_profile() {
    let project = service_project_with_distinct_clients();
    for party in [None, Some(PARTY_UUID)] {
        let (coverage, claims) =
            service_coverage_with(&project, "other-client", "member:read", "service").await;
        assert_read_refusal(
            &coverage,
            statement_read(claims, party),
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        )
        .await;
    }
}

#[tokio::test]
async fn a_missing_statement_does_not_reveal_a_grant_to_an_ineligible_caller() {
    for (client, scope, kind) in [
        ("other-client", "member:read", "service"),
        ("reader-client", "other:read", "service"),
        ("reader-client", "member:read", "human"),
    ] {
        let (coverage, claims) =
            service_coverage_with(&service_project(), client, scope, kind).await;
        assert_read_refusal(
            &coverage,
            statement_read(claims, Some(PARTY_UUID)),
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        )
        .await;
    }
}

#[tokio::test]
async fn a_complete_statement_cannot_fall_back_to_an_ordinary_service_read() {
    let project = service_project_with_distinct_clients();
    let (coverage, claims) =
        service_coverage_with(&project, "other-client", "member:read", "service").await;
    assert_read_refusal(
        &coverage,
        statement_read(claims, Some(PARTY_UUID)).header(ACTING_FOR_ACTOR_HEADER, "person-2"),
        StatusCode::FORBIDDEN,
        "profile.not-authorized",
    )
    .await;
}

#[tokio::test]
async fn stated_actor_narrows_and_never_widens() {
    let mut project = service_project();
    // A membership source would refuse List before checking the grant.
    let grant = &mut project["accessProfiles"]["stating-reader"]["permissions"]["records"][0];
    grant["recordType"] = json!("facility");
    grant["operations"] = json!(["get"]);
    grant["readableFields"] = json!(["name"]);
    let (coverage, claims) =
        service_coverage_with(&project, "reader-client", "member:read", "service").await;
    let get = async |uri: &str| {
        let request = Request::get(uri)
            .extension(claims.clone())
            .header(ACTING_FOR_HEADER, PARTY_UUID)
            .header(ACTING_FOR_ACTOR_HEADER, "person-2")
            .header("registry-run-id", "run-1")
            .header("registry-run-step", "read")
            .header("registry-run-attempt", "1")
            .body(Body::empty())
            .unwrap();
        let response = send_and_check_echo(&coverage.app, request).await;
        assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        (status, parse_json_strict(&bytes).unwrap())
    };

    let record = format!("/v1/records/facilities/{RECORD_UUID}?accessProfile=stating-reader");
    let (status, body) = get(&record).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"], json!({"name": "Clinic A"}));
    // The double returns fixed data, so check the projection sent to storage.
    let read = coverage.records.last_get.lock().unwrap().take().unwrap();
    assert_eq!(read.context.selected_profile(), "stating-reader");
    assert_eq!(read.selected_fields, BTreeSet::from(["name".to_owned()]));

    for uri in [
        "/v1/records/facilities?accessProfile=stating-reader",
        &format!("{record}&$select=name,code"),
    ] {
        let (status, problem) = get(uri).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
        assert_eq!(problem["code"], "profile.not-authorized", "{uri}");
        assert_no_read_values(&problem.to_string());
    }
    assert_eq!(
        coverage.records.take_acting_for(),
        vec![Some(Uuid::parse_str(PARTY_UUID).unwrap())]
    );
    assert_eq!(coverage.refusals(), 2);
}

#[tokio::test]
async fn an_explicit_statement_grant_reads_one_membership_bounded_by_another_source() {
    let (coverage, claims) = service_coverage().await;
    let request = statement_read(claims, Some(PARTY_UUID))
        .header(ACTING_FOR_ACTOR_HEADER, "person-2")
        .header("registry-run-id", "run-1")
        .header("registry-run-step", "read")
        .header("registry-run-attempt", "1")
        .body(Body::empty())
        .unwrap();
    // The router echoes the party only after binding both party and actor.
    let response = send_and_check_echo(&coverage.app, request).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
    assert_eq!(coverage.refusals(), 0);
    assert_eq!(
        coverage.records.take_acting_for(),
        vec![Some(Uuid::parse_str(PARTY_UUID).unwrap())]
    );
    let get = coverage.records.last_get.lock().unwrap().take().unwrap();
    assert_eq!(get.entity_id, "membership");
    assert!(matches!(get.kind, RecordReadKind::Get { id } if id == RECORD_UUID));
    assert_eq!(get.context.selected_profile(), "stating-reader");
    assert_eq!(get.context.principal(), Some("reader-service"));
}

#[tokio::test]
async fn membership_lookup_batch_get_and_single_record_history_bind_the_statement() {
    let mut project = service_project();
    let membership = &mut project["recordTypes"]["membership"];
    membership["fields"].as_array_mut().unwrap().push(json!({
        "id": "code", "type": "string", "required": true, "maximumLength": 40, "classification": "internal"
    }));
    membership["lookups"] = json!([{"id": "by-code", "fields": ["code"]}]);
    let grant = &mut project["accessProfiles"]["stating-reader"]["permissions"]["records"][0];
    grant["operations"] = json!(["get", "lookup", "revisions"]);
    grant["revisionAccess"] = json!(true);
    grant["readableFields"] = json!(["organization", "active", "code"]);
    grant["lookups"] = json!([{"selector": "by-code", "valueOrigin": "request"}]);
    let (coverage, claims) =
        service_coverage_with(&project, "reader-client", "member:read", "service").await;
    let party = Some(Uuid::parse_str(PARTY_UUID).unwrap());
    let stated = |request: axum::http::request::Builder| {
        request
            .extension(claims.clone())
            .header(ACTING_FOR_HEADER, PARTY_UUID)
            .header(ACTING_FOR_ACTOR_HEADER, "person-2")
    };
    for (operation, body) in [
        (
            "lookup",
            json!({"selector": "by-code", "values": {"code": "M-1"}}),
        ),
        ("get", json!({"ids": [RECORD_UUID]})),
    ] {
        let uri = format!("/v1/records/memberships:{operation}?accessProfile=stating-reader");
        let request = stated(Request::post(&uri))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = send_and_check_echo(&coverage.app, request).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert_eq!(coverage.records.take_acting_for(), vec![party], "{uri}");
    }
    for suffix in ["revisions", "revisions/1"] {
        let uri =
            format!("/v1/records/memberships/{RECORD_UUID}/{suffix}?accessProfile=stating-reader");
        let request = stated(Request::get(&uri)).body(Body::empty()).unwrap();
        let response = send_and_check_echo(&coverage.app, request).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert_eq!(coverage.revisions.take_acting_for(), vec![party], "{uri}");
    }
    assert_eq!(coverage.refusals(), 0);
}

async fn assert_invalid_actor(
    coverage: &Coverage,
    claims: &VerifiedRequestClaims,
    party: Option<&str>,
    actors: &[&[u8]],
) {
    let mut request = statement_read(claims.clone(), party);
    for actor in actors {
        request = request.header(ACTING_FOR_ACTOR_HEADER, *actor);
    }
    assert_invalid_shape(coverage, request).await;
}

async fn assert_invalid_shape(coverage: &Coverage, request: axum::http::request::Builder) {
    let response = send_and_check_echo(&coverage.app, request.body(Body::empty()).unwrap()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
    let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
    let body = String::from_utf8_lossy(&bytes);
    assert!(!body.contains(PARTY_UUID));
    assert!(!body.contains("person-"));
    assert_eq!(
        parse_json_strict(&bytes).unwrap()["code"],
        "request.acting-for-invalid"
    );
    assert!(coverage.records.take_acting_for().is_empty());
    assert_eq!(coverage.refusals(), 0);
}

#[tokio::test]
async fn invalid_run_headers_are_refused_before_record_lookup() {
    let (coverage, claims) = service_coverage().await;
    let request = statement_read(claims, Some(PARTY_UUID))
        .header(ACTING_FOR_ACTOR_HEADER, "person-2")
        .header("registry-run-id", "run-1")
        .header("registry-run-step", "read")
        .header("registry-run-attempt", "0");
    assert_invalid_shape(&coverage, request).await;
}

#[tokio::test]
async fn run_headers_are_checked_before_bearer_admission() {
    let registry = compile_coverage(&service_project());
    let (auth, _) = service_authenticator(&registry);
    let coverage = coverage_router(registry, |service| {
        registry_breg::api::authenticated_router(service, Arc::new(auth))
    });
    let statement = || {
        Request::get("/v1/acting-for/parties")
            .header(ACTING_FOR_HEADER, PARTY_UUID)
            .header(ACTING_FOR_ACTOR_HEADER, "person-2")
    };
    let longest = "A0-_".repeat(32);
    for request in [
        statement(),
        statement()
            .header("registry-run-id", "a")
            .header("registry-run-step", "b")
            .header("registry-run-attempt", "01"),
        statement()
            .header("registry-run-id", &longest)
            .header("registry-run-step", &longest)
            .header("registry-run-attempt", "4294967295"),
    ] {
        let response =
            send_and_check_echo(&coverage.app, request.body(Body::empty()).unwrap()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert_invalid_shape(
        &coverage,
        Request::get("/v1/acting-for/parties").header(ACTING_FOR_ACTOR_HEADER, "person-2"),
    )
    .await;
    assert_invalid_shape(&coverage, statement().header("registry-run-id", "run-1")).await;
}

#[tokio::test]
async fn run_headers_without_a_statement_are_not_read() {
    let coverage = coverage_app();
    for party in [None, Some(PARTY_UUID)] {
        let mut request = Request::get(format!(
            "/v1/records/facilities/{RECORD_UUID}?accessProfile=member"
        ))
        .extension(person_claims("member:read"))
        .header("registry-run-id", "bad/id")
        .header("registry-run-step", "bad step")
        .header("registry-run-attempt", "0")
        .header("registry-run-attempt", "1");
        if let Some(value) = party {
            request = request.header(ACTING_FOR_HEADER, value);
        }
        let response =
            send_and_check_echo(&coverage.app, request.body(Body::empty()).unwrap()).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            coverage.records.take_acting_for(),
            vec![party.map(|value| Uuid::parse_str(value).unwrap())]
        );
    }
    assert_eq!(coverage.refusals(), 0);
}

#[tokio::test]
async fn malformed_stated_actor_is_invalid_before_record_lookup() {
    let (coverage, claims) = service_coverage().await;
    let oversized = format!("person-{}", "x".repeat(513 - "person-".len()));
    for actor in [
        b"".as_slice(),
        b" ",
        b" person-2",
        b"person-2 ",
        b"person- 2",
        b"person-\t2",
        b"person-\x80",
        oversized.as_bytes(),
    ] {
        assert_invalid_actor(&coverage, &claims, Some(PARTY_UUID), &[actor]).await;
    }
}

#[tokio::test]
async fn repeated_stated_actor_is_invalid_before_record_lookup() {
    let (coverage, claims) = service_coverage().await;
    for second in [b"person-2", b"person-3"] {
        assert_invalid_actor(&coverage, &claims, Some(PARTY_UUID), &[b"person-2", second]).await;
    }
}

#[tokio::test]
async fn a_stated_actor_requires_a_party_on_a_statement_grant() {
    let (coverage, claims) = service_coverage().await;
    assert_invalid_actor(&coverage, &claims, None, &[b"person-2"]).await;
}

#[tokio::test]
async fn party_list_refuses_a_stated_actor() {
    let registry = compile_coverage(&service_project());
    let (auth, key) = service_authenticator(&registry);
    let token = service_bearer_token(&key, "reader-client", "member:read", "service");
    let coverage = coverage_router(registry, |service| {
        authenticated_router(service, Arc::new(auth))
    });
    let uri = "/v1/acting-for/parties";
    let request = || Request::get(uri).header(AUTHORIZATION, format!("Bearer {token}"));
    assert_invalid_shape(
        &coverage,
        request().header(ACTING_FOR_ACTOR_HEADER, "person-2"),
    )
    .await;
    assert_invalid_shape(
        &coverage,
        request()
            .header(ACTING_FOR_HEADER, PARTY_UUID)
            .header(ACTING_FOR_ACTOR_HEADER, "person- 2"),
    )
    .await;
    let response = send_and_check_echo(
        &coverage.app,
        request()
            .header(ACTING_FOR_HEADER, PARTY_UUID)
            .header(ACTING_FOR_ACTOR_HEADER, "person-2")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("person-2"));
    let body = parse_json_strict(&bytes).unwrap();
    assert_eq!(status, StatusCode::BAD_REQUEST, "GET {uri}: {body}");
    assert_eq!(
        body["code"], "request.acting-for-statement-not-accepted",
        "GET {uri}: {body}"
    );
    assert_eq!(coverage.refusals(), 1);
    assert!(coverage.records.take_acting_for().is_empty());
}

#[tokio::test]
async fn membership_list_refuses_a_stated_actor_on_a_statement_grant() {
    assert_service_statement_refused("/v1/records/memberships?accessProfile=stating-reader").await;
}

#[tokio::test]
async fn membership_list_refuses_a_stated_actor_on_an_ordinary_grant() {
    assert_service_statement_refused("/v1/records/memberships?accessProfile=reader").await;
}

#[tokio::test]
async fn membership_snapshot_refuses_a_statement_before_profile_selection_or_read() {
    let mut project = service_project();
    for profile in ["reader", "stating-reader"] {
        let grant = &mut project["accessProfiles"][profile]["permissions"]["records"][0];
        grant["operations"] = json!(["get", "list", "snapshot"]);
        grant["revisionAccess"] = json!(true);
    }
    for profile in ["stating-reader", "reader", "unknown"] {
        let (coverage, claims) =
            service_coverage_with(&project, "reader-client", "member:read", "service").await;
        let uri = format!("/v1/records/memberships:snapshot?accessProfile={profile}");
        assert_invalid_shape(
            &coverage,
            Request::get(&uri)
                .extension(claims.clone())
                .header(ACTING_FOR_HEADER, PARTY_UUID)
                .header(ACTING_FOR_ACTOR_HEADER, "person- 2"),
        )
        .await;
        assert_statement_refused(&coverage, &uri, claims).await;
        assert_eq!(coverage.snapshots.refusals.load(Ordering::SeqCst), 1);
        assert!(coverage.snapshots.take_acting_for().is_empty());
    }
}

#[tokio::test]
async fn ordinary_service_grant_refuses_a_stated_actor() {
    assert_service_statement_refused(&format!(
        "/v1/records/facilities/{RECORD_UUID}?accessProfile=member"
    ))
    .await;
}

#[tokio::test]
async fn person_request_refuses_a_stated_actor() {
    assert_statement_refused(
        &coverage_app(),
        &format!("/v1/records/facilities/{RECORD_UUID}?accessProfile=member"),
        person_claims("member:read"),
    )
    .await;
}

#[tokio::test]
async fn an_actor_alone_cannot_fall_back_to_an_ordinary_read() {
    let coverage = coverage_app();
    for uri in [
        "/v1/records/facilities?accessProfile=member",
        "/v1/registry",
        "/health",
        "/ready",
    ] {
        let request = Request::get(uri)
            .extension(person_claims("member:read"))
            .header(ACTING_FOR_ACTOR_HEADER, "person-2")
            .body(Body::empty())
            .unwrap();
        let response = send_and_check_echo(&coverage.app, request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        assert!(!response.headers().contains_key(ACTING_FOR_ACTOR_HEADER));
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(
            parse_json_strict(&bytes).unwrap()["code"],
            "request.acting-for-invalid"
        );
    }
    assert!(coverage.records.take_acting_for().is_empty());
}

#[tokio::test]
async fn a_statement_cannot_replace_authentication() {
    let coverage = coverage_app();
    let request = Request::get("/v1/acting-for/parties")
        .header(ACTING_FOR_HEADER, PARTY_UUID)
        .header(ACTING_FOR_ACTOR_HEADER, "person-2")
        .body(Body::empty())
        .unwrap();
    let response = send_and_check_echo(&coverage.app, request).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(coverage.refusals(), 0);
}

#[tokio::test]
async fn every_mounted_route_enforces_or_refuses_acting_for_header() {
    let Coverage {
        mut app,
        registry,
        service,
        records,
        revisions,
        snapshots,
    } = coverage_app();

    let steward = person_claims("steward:all");
    let member = person_claims("member:read");

    // 1. Routes that never accept Registry-Acting-For must refuse malformed with
    //    400 request.acting-for-invalid and valid UUID with 400 request.acting-for-not-applicable.
    let refused_routes = not_applicable_routes();

    for (method, path, body) in &refused_routes {
        let (bad_status, bad_body) = send(
            &mut app,
            method.clone(),
            path,
            steward.clone(),
            Some("not-a-uuid"),
            body.clone(),
        )
        .await;
        assert_eq!(
            bad_status,
            StatusCode::BAD_REQUEST,
            "{method} {path} must reject malformed Registry-Acting-For: {bad_body}"
        );
        assert_eq!(
            bad_body["code"], "request.acting-for-invalid",
            "{method} {path} malformed code: {bad_body}"
        );

        let (na_status, na_body) = send(
            &mut app,
            method.clone(),
            path,
            steward.clone(),
            Some(PARTY_UUID),
            body.clone(),
        )
        .await;
        assert_eq!(
            na_status,
            StatusCode::BAD_REQUEST,
            "{method} {path} must refuse Registry-Acting-For as not applicable: {na_body}"
        );
        assert_eq!(
            na_body["code"], "request.acting-for-not-applicable",
            "{method} {path} not-applicable code: {na_body}"
        );
    }

    // 1b. GET /v1/acting-for/parties requires a verified bearer (never bare
    //     synthetic claims) so it is exercised through `authenticated_router`
    //     with a real signed token, while bare claims on `router` fail closed.
    let idp = MockIdp::start().await;
    let audience = "urn:example:breg-route-coverage";
    let authenticator = Arc::new(
        RegistryAuthenticator::new(
            &registry,
            oidc_verifier_config(idp.issuer(), vec![audience.to_owned()]),
            Arc::new(JwksFetcher::new_with_fetch_url_policy(
                idp.jwks_uri(),
                JwksFetcherConfig::defaults(),
                FetchUrlPolicy::https_or_loopback(),
            )),
            AuthorityClaimConfig::new("sub", None),
        )
        .expect("authenticator builds"),
    );
    let auth_app = authenticated_router(Arc::clone(&service), authenticator);
    let bearer_token = idp.mint_token(json!({
        "aud": audience,
        "sub": "person-1",
        "scope": "steward:all",
        "registry_actor_kind": "human"
    }));
    let send_authenticated = |header: &str| {
        let app = auth_app.clone();
        let auth_header = format!("Bearer {bearer_token}");
        let header = header.to_owned();
        async move {
            let request = Request::builder()
                .method(Method::GET)
                .uri("/v1/acting-for/parties")
                .header(AUTHORIZATION, auth_header)
                .header("Registry-Acting-For", header)
                .body(Body::empty())
                .unwrap();
            let response = send_and_check_echo(&app, request).await;
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let parsed = parse_json_strict(&bytes)
                .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
            (status, parsed)
        }
    };
    let refusals_before_invalid = records.refusals.load(Ordering::SeqCst);
    let (bad_status, bad_body) = send_authenticated("not-a-uuid").await;
    assert_eq!(
        bad_status,
        StatusCode::BAD_REQUEST,
        "GET /v1/acting-for/parties must reject malformed Registry-Acting-For: {bad_body}"
    );
    assert_eq!(
        bad_body["code"], "request.acting-for-invalid",
        "GET /v1/acting-for/parties malformed code: {bad_body}"
    );
    assert_eq!(
        records.refusals.load(Ordering::SeqCst),
        refusals_before_invalid,
        "malformed Registry-Acting-For on parties is refused before handler audit"
    );

    let (na_status, na_body) = send_authenticated(PARTY_UUID).await;
    assert_eq!(
        na_status,
        StatusCode::BAD_REQUEST,
        "GET /v1/acting-for/parties must refuse Registry-Acting-For as not applicable: {na_body}"
    );
    assert_eq!(
        na_body["code"], "request.acting-for-not-applicable",
        "GET /v1/acting-for/parties not-applicable code: {na_body}"
    );
    assert_eq!(
        records.refusals.load(Ordering::SeqCst),
        refusals_before_invalid + 1,
        "applicable refusal on parties must record its audit refusal"
    );

    for header in [None, Some(PARTY_UUID)] {
        let (unauth_status, unauth_body) = send(
            &mut app,
            Method::GET,
            "/v1/acting-for/parties",
            steward.clone(),
            header,
            None,
        )
        .await;
        assert_eq!(
            unauth_status,
            StatusCode::UNAUTHORIZED,
            "bare injected claims without a verified bearer must fail closed ({header:?}): {unauth_body}"
        );
        assert_eq!(
            unauth_body["code"], "authentication.refused",
            "bare injected claims refusal code ({header:?}): {unauth_body}"
        );
    }

    // 2. Membership-bounded profile binds Registry-Acting-For on every read surface.
    let expected_party = Uuid::parse_str(PARTY_UUID).unwrap();
    let (st, body) = send(
        &mut app,
        Method::GET,
        "/v1/records/facilities?accessProfile=member",
        member.clone(),
        Some(PARTY_UUID),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "member list failed: {body}");
    assert_eq!(records.take_acting_for(), vec![Some(expected_party)]);

    let (st, body) = send(
        &mut app,
        Method::GET,
        &format!("/v1/records/facilities/{RECORD_UUID}?accessProfile=member"),
        member.clone(),
        Some(PARTY_UUID),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "member get failed: {body}");
    assert_eq!(records.take_acting_for(), vec![Some(expected_party)]);

    let (st, body) = send(
        &mut app,
        Method::POST,
        "/v1/records/facilities:lookup?accessProfile=member",
        member.clone(),
        Some(PARTY_UUID),
        Some(json!({"selector": "by-code", "values": {"code": "F-1"}})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "member lookup failed: {body}");
    assert_eq!(records.take_acting_for(), vec![Some(expected_party)]);

    let (st, body) = send(
        &mut app,
        Method::GET,
        &format!("/v1/records/facilities/{RECORD_UUID}/revisions?accessProfile=member"),
        member.clone(),
        Some(PARTY_UUID),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "member revisions failed: {body}");
    assert_eq!(revisions.take_acting_for(), vec![Some(expected_party)]);

    let (st, body) = send(
        &mut app,
        Method::GET,
        &format!("/v1/records/facilities/{RECORD_UUID}/revisions/1?accessProfile=member"),
        member.clone(),
        Some(PARTY_UUID),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "member revision get failed: {body}");
    assert_eq!(revisions.take_acting_for(), vec![Some(expected_party)]);

    let (st, body) = send(
        &mut app,
        Method::GET,
        "/v1/records/facilities:snapshot?accessProfile=member",
        member.clone(),
        Some(PARTY_UUID),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "member snapshot failed: {body}");
    assert_eq!(snapshots.take_acting_for(), vec![Some(expected_party)]);
}

/// Mounted routes that never accept `Registry-Acting-For` for the steward.
fn not_applicable_routes() -> Vec<(Method, String, Option<Value>)> {
    vec![
        (Method::GET, "/openapi.json".to_owned(), None),
        (Method::GET, "/v1/registry".to_owned(), None),
        (Method::GET, "/v1/schemas/facility".to_owned(), None),
        (Method::POST, "/v1/mandate-checks".to_owned(), None),
        (Method::GET, "/v1/gis".to_owned(), None),
        (Method::GET, "/v1/gis/api".to_owned(), None),
        (Method::GET, "/v1/gis/conformance".to_owned(), None),
        (Method::GET, "/v1/gis/collections".to_owned(), None),
        (Method::GET, "/v1/gis/collections/sites".to_owned(), None),
        (
            Method::GET,
            "/v1/gis/collections/sites/items?bbox=-10,-10,10,10".to_owned(),
            None,
        ),
        (
            Method::GET,
            "/v1/statistics/facility-counts:live".to_owned(),
            None,
        ),
        (
            Method::GET,
            "/v1/statistics/facility-counts/releases".to_owned(),
            None,
        ),
        (
            Method::GET,
            "/v1/statistics/facility-counts/releases:definitions".to_owned(),
            None,
        ),
        (
            Method::GET,
            "/v1/statistics/facility-counts/releases:series".to_owned(),
            None,
        ),
        (
            Method::GET,
            "/v1/statistics/facility-counts/releases/2025-01".to_owned(),
            None,
        ),
        (
            Method::GET,
            "/v1/statistics/facility-counts/releases/2025-01/versions/1".to_owned(),
            None,
        ),
        // Non-membership profile on record routes must refuse with 400 request.acting-for-not-applicable
        (
            Method::GET,
            "/v1/records/facilities?accessProfile=steward".to_owned(),
            None,
        ),
        (
            Method::GET,
            format!("/v1/records/facilities/{RECORD_UUID}?accessProfile=steward"),
            None,
        ),
        (
            Method::POST,
            "/v1/records/facilities:get?accessProfile=steward".to_owned(),
            Some(json!({"ids": [RECORD_UUID]})),
        ),
        (
            Method::POST,
            "/v1/records/facilities:lookup?accessProfile=steward".to_owned(),
            Some(json!({"selector": "by-code", "values": {"code": "F-1"}})),
        ),
        (
            Method::GET,
            format!("/v1/records/facilities/{RECORD_UUID}/revisions?accessProfile=steward"),
            None,
        ),
        (
            Method::GET,
            format!("/v1/records/facilities/{RECORD_UUID}/revisions/1?accessProfile=steward"),
            None,
        ),
        (
            Method::GET,
            "/v1/records/facilities:snapshot?accessProfile=steward&snapshot=dummy".to_owned(),
            None,
        ),
        (
            Method::GET,
            format!("/v1/records/facilities/{RECORD_UUID}/access-log?accessProfile=steward"),
            None,
        ),
    ]
}

/// axum lists no mounted routes, so the Record route kinds come from the
/// compiled route table the router mounts from. A route kind counts as mounted
/// when a request without claims reaches a handler rather than the unknown-route
/// fallback. Every mounted kind must appear in [`not_applicable_routes`], and
/// every kind that table lists must be mounted, so the probe is not vacuous.
#[tokio::test]
async fn every_mounted_record_route_kind_is_in_the_coverage_table() {
    let coverage = coverage_app();
    // `/v1/records/<route>[:<verb>]/...`, with any Record route standing for
    // the facility's and any parameter matching any value.
    let kind = |path: &str| -> Vec<String> {
        let path = path.split('?').next().unwrap();
        path.split('/')
            .enumerate()
            .map(|(index, segment)| match (index, segment.split_once(':')) {
                (3, Some((_, verb))) => format!("*:{verb}"),
                (3, None) => "*".to_owned(),
                _ if segment.starts_with('{') || segment == RECORD_UUID || segment == "1" => {
                    "{}".to_owned()
                }
                _ => segment.to_owned(),
            })
            .collect()
    };
    let listed: BTreeSet<(String, Vec<String>)> = not_applicable_routes()
        .into_iter()
        .filter(|(_, path, _)| path.starts_with("/v1/records/"))
        .map(|(method, path, _)| (method.to_string(), kind(&path)))
        .collect();
    let mut mounted = BTreeSet::new();
    for route in &coverage.registry.routes().routes {
        let method = match route.method {
            HttpMethod::Delete => Method::DELETE,
            HttpMethod::Get => Method::GET,
            HttpMethod::Patch => Method::PATCH,
            HttpMethod::Post => Method::POST,
        };
        let mut paths = vec![(method, route.path.clone())];
        if let Some(collection) = route.path.strip_suffix("/{record_id}") {
            paths.push((Method::POST, format!("{collection}:get")));
        }
        for (method, template) in paths {
            let concrete = template
                .split('/')
                .map(|segment| {
                    if segment.starts_with('{') {
                        RECORD_UUID
                    } else {
                        segment
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            let request = Request::builder()
                .method(method.clone())
                .uri(&concrete)
                .body(Body::empty())
                .unwrap();
            let response = send_and_check_echo(&coverage.app, request).await;
            if response.status() != StatusCode::NOT_FOUND {
                mounted.insert((method.to_string(), kind(&template)));
            }
        }
    }
    let unlisted: Vec<_> = mounted.difference(&listed).collect();
    assert!(
        unlisted.is_empty(),
        "mounted Record route kinds missing from not_applicable_routes: {unlisted:?}"
    );
    let unmounted: Vec<_> = listed
        .iter()
        .filter(|(_, kind)| kind.last().map(String::as_str) != Some("access-log"))
        .filter(|entry| !mounted.contains(*entry))
        .collect();
    assert!(
        unmounted.is_empty(),
        "listed Record route kinds the probe did not find mounted: {unmounted:?}"
    );
}

/// Complete statements whose actor or run group is malformed. Run headers are
/// read only beside an actor, so each case names a party and an actor.
fn malformed_statements() -> Vec<Vec<(&'static str, &'static str)>> {
    let party = (ACTING_FOR_HEADER, PARTY_UUID);
    let actor = (ACTING_FOR_ACTOR_HEADER, "person-2");
    let id = ("registry-run-id", "run-1");
    let step = ("registry-run-step", "read");
    let attempt = ("registry-run-attempt", "1");
    vec![
        vec![party, (ACTING_FOR_ACTOR_HEADER, "person- 2")],
        vec![party, actor, (ACTING_FOR_ACTOR_HEADER, "person-3")],
        vec![party, actor, id],
        vec![party, actor, id, step],
        vec![party, actor, ("registry-run-id", "bad/id"), step, attempt],
        vec![party, actor, id, ("registry-run-step", "bad step"), attempt],
        vec![party, actor, id, step, ("registry-run-attempt", "0")],
        vec![
            party,
            actor,
            id,
            step,
            attempt,
            ("registry-run-attempt", "2"),
        ],
    ]
}

/// Statement shape is checked before any lookup or admission, so a malformed
/// statement gets the same answer on a route that would serve a valid
/// statement and on one that would refuse it.
#[tokio::test]
async fn shape_refusals_precede_every_lookup_on_every_route() {
    let (stating, service) = service_coverage().await;
    let stating_routes = [
        (
            format!("/v1/records/memberships/{RECORD_UUID}?accessProfile=stating-reader"),
            StatusCode::OK,
        ),
        (
            "/v1/records/memberships?accessProfile=stating-reader".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
    ]
    .map(|(path, status)| (Method::GET, path, service.clone(), status));
    let refusing = coverage_app();
    let steward = person_claims("steward:all");
    let refusing_routes = not_applicable_routes()
        .into_iter()
        .map(|(method, path, _)| (method, path, steward.clone(), StatusCode::BAD_REQUEST));
    for (coverage, routes) in [
        (&stating, stating_routes.into_iter().collect::<Vec<_>>()),
        (&refusing, refusing_routes.collect()),
    ] {
        for (method, path, claims, _) in &routes {
            for headers in malformed_statements() {
                let mut request = Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .extension(claims.clone());
                for (name, value) in headers {
                    request = request.header(name, value);
                }
                assert_invalid_shape(coverage, request).await;
            }
        }
        // Control: the same routes serve or refuse a valid statement past the
        // shape step.
        for (method, path, claims, expected) in routes {
            let request = Request::builder()
                .method(method.clone())
                .uri(&path)
                .extension(claims)
                .header(ACTING_FOR_HEADER, PARTY_UUID)
                .header(ACTING_FOR_ACTOR_HEADER, "person-2")
                .body(Body::empty())
                .unwrap();
            let response = send_and_check_echo(&coverage.app, request).await;
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            let body = parse_json_strict(&bytes)
                .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
            assert_eq!(status, expected, "{method} {path}: {body}");
            assert_ne!(
                body["code"], "request.acting-for-invalid",
                "{method} {path}"
            );
        }
    }

    // GET /v1/acting-for/parties requires a verified bearer, so exercise the
    // same shape refusals and valid-statement control through authenticated_router.
    let parties_registry = compile_coverage(&service_project());
    let (parties_auth, parties_key) = service_authenticator(&parties_registry);
    let parties_token =
        service_bearer_token(&parties_key, "reader-client", "member:read", "service");
    let parties_coverage = coverage_router(parties_registry, |service| {
        authenticated_router(service, Arc::new(parties_auth))
    });
    for headers in malformed_statements() {
        let mut request = Request::get("/v1/acting-for/parties")
            .header(AUTHORIZATION, format!("Bearer {parties_token}"));
        for (name, value) in headers {
            request = request.header(name, value);
        }
        assert_invalid_shape(&parties_coverage, request).await;
    }
    let response = send_and_check_echo(
        &parties_coverage.app,
        Request::get("/v1/acting-for/parties")
            .header(AUTHORIZATION, format!("Bearer {parties_token}"))
            .header(ACTING_FOR_HEADER, PARTY_UUID)
            .header(ACTING_FOR_ACTOR_HEADER, "person-2")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let body = parse_json_strict(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "GET /v1/acting-for/parties: {body}"
    );
    assert_ne!(
        body["code"], "request.acting-for-invalid",
        "GET /v1/acting-for/parties"
    );
}

/// A malformed `Registry-Acting-For` is refused at the shared gate before any
/// route runs, as a malformed bearer is. Three callers send seven malformed
/// values, naming two parties, to ten routes. Every answer has the same
/// status, the same header names, the same `Content-Type` and the same body
/// apart from its per-request trace identifier, carries no echo and no
/// `Retry-After`, and no audit record is written. Proposal routes are not
/// mounted without a mutation service, so the PostgreSQL test
/// `real_postgres_acting_for_refuses_auxiliary_reads_it_cannot_narrow` pins
/// the Proposal list case.
#[tokio::test]
async fn a_malformed_header_gets_one_fixed_answer_and_no_audit_record() {
    let coverage = coverage_app();
    const OTHER_PARTY: &str = "00000000-0000-4000-8000-0000000000bb";
    let callers = [
        person_claims("steward:all"),
        person_claims("member:read"),
        person_claims("unrelated:scope"),
    ];
    let malformed: Vec<Vec<String>> = vec![
        vec!["not-a-uuid".to_owned()],
        vec![String::new()],
        vec![PARTY_UUID.to_uppercase()],
        vec![OTHER_PARTY.to_uppercase()],
        vec![format!("{{{PARTY_UUID}}}")],
        vec![PARTY_UUID.to_owned(), PARTY_UUID.to_owned()],
        vec![PARTY_UUID.to_owned(), OTHER_PARTY.to_owned()],
    ];
    let routes: Vec<(Method, String, Option<Value>)> = vec![
        (
            Method::GET,
            "/v1/records/facilities?accessProfile=member".to_owned(),
            None,
        ),
        (
            Method::GET,
            format!("/v1/records/facilities/{RECORD_UUID}?accessProfile=steward"),
            None,
        ),
        (
            Method::POST,
            "/v1/records/facilities:get?accessProfile=member".to_owned(),
            Some(json!({"ids": [RECORD_UUID]})),
        ),
        (
            Method::GET,
            format!("/v1/records/facilities/{RECORD_UUID}/revisions?accessProfile=member"),
            None,
        ),
        (
            Method::GET,
            "/v1/records/facilities:snapshot?accessProfile=member".to_owned(),
            None,
        ),
        (Method::GET, "/v1/acting-for/parties".to_owned(), None),
        (Method::POST, "/v1/mandate-checks".to_owned(), None),
        (Method::GET, "/openapi.json".to_owned(), None),
        (Method::GET, "/v1/gis/collections".to_owned(), None),
        (
            Method::GET,
            "/v1/statistics/facility-counts:live".to_owned(),
            None,
        ),
    ];
    let mut first: Option<(BTreeSet<String>, Option<String>, Value)> = None;
    let mut trace_ids = BTreeSet::new();
    for claims in &callers {
        for values in &malformed {
            for (method, path, body) in &routes {
                let mut builder = Request::builder().method(method.clone()).uri(path);
                for value in values {
                    builder = builder.header("Registry-Acting-For", value);
                }
                let body_bytes = match body {
                    Some(value) => {
                        builder = builder.header(CONTENT_TYPE, "application/json");
                        serde_json::to_vec(value).unwrap()
                    }
                    None => Vec::new(),
                };
                let mut request = builder.body(Body::from(body_bytes)).unwrap();
                request.extensions_mut().insert(claims.clone());
                let response = send_and_check_echo(&coverage.app, request).await;
                assert_eq!(
                    response.status(),
                    StatusCode::BAD_REQUEST,
                    "{method} {path} {values:?}"
                );
                let headers = response.headers();
                assert!(
                    !headers.contains_key("registry-acting-for"),
                    "{method} {path} {values:?}"
                );
                assert!(
                    !headers.contains_key(axum::http::header::RETRY_AFTER),
                    "{method} {path} {values:?}"
                );
                let names = headers
                    .keys()
                    .map(|name| name.as_str().to_owned())
                    .collect::<BTreeSet<_>>();
                let content_type = headers
                    .get(CONTENT_TYPE)
                    .map(|value| value.to_str().unwrap().to_owned());
                let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
                let mut answer = parse_json_strict(&bytes).unwrap();
                let trace_id = answer
                    .as_object_mut()
                    .unwrap()
                    .remove("traceId")
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .unwrap_or_else(|| panic!("{method} {path} {values:?}: no traceId"));
                assert!(trace_ids.insert(trace_id), "{method} {path} {values:?}");
                let observed = (names, content_type, answer);
                match &first {
                    None => first = Some(observed),
                    Some(first) => assert_eq!(&observed, first, "{method} {path} {values:?}"),
                }
            }
        }
    }
    let (_, content_type, answer) = first.unwrap();
    assert_eq!(content_type.as_deref(), Some("application/problem+json"));
    assert_eq!(answer["code"], "request.acting-for-invalid", "{answer}");
    assert_eq!(coverage.refusals(), 0);
}

/// Walks every `.route(` registration in `crates/registry-breg/src/api/` so any
/// newly added BReg route fails this test until it is explicitly wired into the
/// shared `Registry-Acting-For` enforcement or refusal contract.
#[test]
fn every_registered_api_route_has_an_explicit_acting_for_policy() {
    let api_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api");
    let mut found_files_with_routes: BTreeMap<String, usize> = BTreeMap::new();
    for entry in std::fs::read_dir(&api_dir).expect("read src/api") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let source = std::fs::read_to_string(&path).unwrap();
        // Count `.route(` occurrences in non-test code (before `#[cfg(test)]`).
        let prod = source.split("#[cfg(test)]").next().unwrap_or(&source);
        let count = prod.matches(".route(").count();
        if count > 0 {
            found_files_with_routes.insert(name, count);
        }
    }

    // Every module under src/api/ that registers routes, and its exact route count:
    // - mod.rs: 3 discovery + 1 mandate-checks (all via refuse_not_applicable_layer)
    //   + 1 acting-for/parties (refuses) + 10 record operation mounts (including batch get)
    //   + 2 action/proposal-start mounts + 12 proposal routes
    //   + 2 operational probes (/health, /ready) + 1 review-completions (refuse_not_applicable_layer) = 32
    // - access_log.rs: 1 (bind_record_acting_for)
    // - attachments.rs: 2 (authorize_target -> acting-for)
    // - external_views.rs: 4 (3 via root_context -> bind_record_acting_for; 1 via refuse_not_applicable_layer)
    // - gis.rs: 6 (all 6 via refuse_not_applicable_layer)
    // - ingestion.rs: 5 (admit_ingestion -> bind_record_acting_for / Import refuses)
    // - record_attachments.rs: 1 (bind_record_acting_for)
    // - statistics.rs: 4 (dispatch refuses Registry-Acting-For on every statistics route;
    //   batch-read passes the header to each item, which refuses it as its GET does)
    let expected: BTreeMap<String, usize> = [
        ("access_log.rs", 1),
        ("attachments.rs", 2),
        ("external_views.rs", 4),
        ("gis.rs", 6),
        ("ingestion.rs", 5),
        ("mod.rs", 32),
        ("record_attachments.rs", 1),
        ("statistics.rs", 4),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();

    assert_eq!(
        found_files_with_routes, expected,
        "A BReg route registration changed in src/api/. Ensure the new or moved route explicitly binds or refuses Registry-Acting-For and update this route-table inventory."
    );

    // Also verify the shared route-layer fail-closed gate is mounted on route_set.
    let mod_src = std::fs::read_to_string(api_dir.join("mod.rs")).unwrap();
    let prod_mod = mod_src.split("#[cfg(test)]").next().unwrap_or(&mod_src);
    assert!(
        prod_mod.contains("acting_for::enforce_acting_for_header"),
        "route_set must mount acting_for::enforce_acting_for_header"
    );
    let refused_modules: BTreeSet<&str> = ["gis.rs", "external_views.rs", "mod.rs"].into();
    for file in refused_modules {
        let src = std::fs::read_to_string(api_dir.join(file)).unwrap();
        assert!(
            src.contains("refuse_not_applicable_layer"),
            "{file} must mount refuse_not_applicable_layer for routes that never accept Registry-Acting-For"
        );
    }
}
