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
    authenticated_router, router, HeldReadResponse, HttpService, ReadRuntimeIdentity,
    ReadServiceError, ReadinessProbe, RecordReadRequest, RecordReadService, RevisionReadRefusal,
    RevisionReadRequest, RevisionReadService, ServiceFuture, SnapshotReadRequest,
    SnapshotReadService, VerifiedRequestClaims,
};
use registry_breg::auth::{AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::cursor::CursorCodec;
use registry_breg::runtime_config::PublicOrigin;
use registry_breg::{compile_project, parse_project_yaml, CompileProfile, CompiledRegistry};
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use serde_json::{json, Value};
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
    refusals: AtomicUsize,
}

impl RecordingReadService {
    fn take_acting_for(&self) -> Vec<Option<Uuid>> {
        std::mem::take(&mut *self.seen_acting_for.lock().unwrap())
    }
}

impl RecordReadService for RecordingReadService {
    fn get(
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
        _refusal: registry_breg::api::RecordReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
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
                "population": "active eq true",
                "period": {"type": "flow", "field": "event-date", "granularity": "month", "firstPeriod": "2025-01"},
                "dimensions": ["category"],
                "disclosure": {"type": "minimum-count-and-rounding", "minimumCount": 5, "roundingBase": 5}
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
    let parsed = parse_project_yaml(&serde_json::to_vec(&route_coverage_project()).unwrap())
        .expect("project parses");
    let compiled = compile_project(&parsed, &[], CompileProfile::Authoring).expect("compiles");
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
        app: router(Arc::clone(&service)),
        registry,
        service,
        records,
        revisions,
        snapshots,
    }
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
    let refused_routes: Vec<(Method, String, Option<Value>)> = vec![
        (Method::GET, "/openapi.json".to_owned(), None),
        (Method::GET, "/v1/registry".to_owned(), None),
        (Method::GET, "/v1/schemas/facility".to_owned(), None),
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
    ];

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

/// A malformed `Registry-Acting-For` is refused at the shared gate before any
/// route runs, as a malformed bearer is. Three callers send seven malformed
/// values, naming two parties, to nine routes. Every answer has the same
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
    // - mod.rs: 3 discovery (refuse_not_applicable_layer) + 1 acting-for/parties (refuses)
    //   + 9 record operation mounts + 2 action/proposal-start mounts + 11 proposal routes
    //   + 2 operational probes (/health, /ready) + 1 review-completions (refuse_not_applicable_layer) = 29
    // - access_log.rs: 1 (bind_record_acting_for)
    // - attachments.rs: 2 (authorize_target -> acting-for)
    // - external_views.rs: 4 (3 via root_context -> bind_record_acting_for; 1 via refuse_not_applicable_layer)
    // - gis.rs: 6 (all 6 via refuse_not_applicable_layer)
    // - ingestion.rs: 5 (admit_ingestion -> bind_record_acting_for / Import refuses)
    // - record_attachments.rs: 1 (bind_record_acting_for)
    // - statistics.rs: 3 (dispatch refuses Registry-Acting-For on every statistics route)
    let expected: BTreeMap<String, usize> = [
        ("access_log.rs", 1),
        ("attachments.rs", 2),
        ("external_views.rs", 4),
        ("gis.rs", 6),
        ("ingestion.rs", 5),
        ("mod.rs", 31),
        ("record_attachments.rs", 1),
        ("statistics.rs", 3),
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
