// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use postgres_harness::TestDatabase;
use registry_breg::api::{
    authenticated_router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture,
};
use registry_breg::audit::{principal_pseudonym, AUDIT_SCHEMA};
use registry_breg::auth::{AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::cursor::CursorCodec;
use registry_breg::generated_ddl::PolicyRoleKind;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    managed_schema_fingerprint, ExpectedManagedCatalog, PostgresKernelError,
    PostgresRecordMutationService, PostgresRecordReadService, RegistryLockKey,
    RegistryStateTestIdentity,
};
use registry_breg::{compile_project, parse_project_json, CompileProfile, CompiledRegistry};
use registry_platform_audit::{
    derive_acting_for_reference, derive_principal_pseudonym, AuditProfile,
};
use registry_platform_oidc::call_context::{
    ActingForContext, CallContextCall, CallContextPerson, CallContextSigner,
    CallContextSigningInput, CallContextVerifier,
};
use registry_platform_oidc::mandate::MANDATE_CHECK_PATH;
use registry_platform_oidc::{ActorKind, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{
    access_token_test_key, fixtures, jwks_from_private_jwk, oidc_verifier_config,
    sign_ed25519_compact_jwt_with_key,
};
use serde_json::{json, Value};
use tower::ServiceExt as _;
use uuid::Uuid;

const REGISTER: &str = "https://register.example.test";
const ISSUER: &str = "https://issuer.example.test";
const SIGN_IN_ISSUER: &str = "https://identity.example.test";
const CLIENT: &str = "documents-mandate-check";
const SERVICE_SUBJECT: &str = "synthetic-service";
const PROFILE: &str = "document-store-mandates";
const OTHER_CLIENT: &str = "other-service";
const SCOPE: &str = "registry:mandates:check";
const GUARDIAN: &str = "synthetic-guardian";
const START: &str = "2020-01-01T00:00:00Z";
const EXPIRED: &str = "2021-01-01T00:00:00Z";
const END: &str = "2099-04-12T00:00:00Z";

#[tokio::test]
async fn mandate_check_allows_an_active_membership_and_returns_record_revision_and_validity() {
    let fixture = Fixture::start().await;
    let request = fixture.request("person-bearer").await;
    let answer = fixture
        .check(&service_token(CLIENT), request, StatusCode::OK)
        .await;
    assert_eq!(
        answer,
        json!({
            "outcome": "allowed",
            "mandate": {
                "recordId": fixture.membership,
                "revision": 1,
                "source": "guardianship",
                "validUntil": END
            }
        })
    );
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_refuses_alike_for_no_row_inactive_out_of_window_and_unknown_party() {
    let fixture = Fixture::start().await;
    let service = service_token(CLIENT);
    // Each selection is signed for exactly the requested actor and party.
    // The guardianship itself is an existing record of the wrong type.
    let unknown = Uuid::new_v4().to_string();
    for (subject, party) in [
        ("other-guardian", &fixture.party),
        (GUARDIAN, &unknown),
        (GUARDIAN, &fixture.membership),
    ] {
        let request = fixture
            .request_for("person-bearer", subject, party, REGISTER)
            .await;
        fixture.assert_refused(&service, request).await;
    }
    fixture.revoke().await;
    let request = fixture.request("person-bearer").await;
    fixture.assert_refused(&service, request).await;
    fixture.database.cleanup().await;

    for (from, until) in [(START, EXPIRED), ("2098-01-01T00:00:00Z", END)] {
        let fixture = Fixture::start_with_window(guardian_project(), from, Some(until)).await;
        let request = fixture.request("person-bearer").await;
        fixture.assert_refused(&service, request).await;
        fixture.database.cleanup().await;
    }
}

#[tokio::test]
async fn mandate_check_refuses_service_stated_basis_in_0_60() {
    let fixture = Fixture::start().await;
    let service = service_token(CLIENT);
    let mut request = fixture.request("person-bearer").await;
    request["basis"] = json!("service-stated");
    request.as_object_mut().unwrap().remove("context").unwrap();
    fixture.assert_refused(&service, request).await;
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_without_a_context_is_call_context_required() {
    let fixture = Fixture::start().await;
    let mut request = fixture.request("person-bearer").await;
    request.as_object_mut().unwrap().remove("context").unwrap();
    let problem = fixture
        .check(&service_token(CLIENT), request, StatusCode::BAD_REQUEST)
        .await;
    assert_eq!(problem["code"], "call-context.required");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_with_a_context_for_another_actor_party_or_register_is_call_context_invalid()
{
    let fixture = Fixture::start().await;
    let service = service_token(CLIENT);
    let mut issuer = fixture.request("person-bearer").await;
    issuer["actor"]["issuer"] = json!(ISSUER);
    let mut subject = fixture.request("person-bearer").await;
    subject["actor"]["subject"] = json!("other-guardian");
    let mut party = fixture.request("person-bearer").await;
    party["party"] = json!(Uuid::new_v4().to_string());
    let register = fixture
        .request_for(
            "person-bearer",
            GUARDIAN,
            &fixture.party,
            "https://other.example.test",
        )
        .await;
    for (mismatch, request) in [
        ("issuer", issuer),
        ("subject", subject),
        ("party", party),
        ("register", register),
    ] {
        let problem = fixture
            .check(&service, request, StatusCode::BAD_REQUEST)
            .await;
        assert_eq!(problem["code"], "call-context.invalid", "{mismatch}");
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_needs_no_bearer_hash_and_no_person_bearer() {
    let fixture = Fixture::start().await;
    let service = service_token(CLIENT);
    // Session binds each context to a different Document Store bearer. Only the
    // service credential and the signed context reach the register.
    for bearer in ["first-person-bearer", "second-person-bearer"] {
        let request = fixture.request(bearer).await;
        let answer = fixture.check(&service, request, StatusCode::OK).await;
        assert_eq!(answer["outcome"], "allowed");
        assert_eq!(answer["mandate"]["recordId"], fixture.membership);
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_answers_profile_not_authorized_for_an_unmapped_client_or_source() {
    let fixture = Fixture::start().await;
    // Both clients pass issuer admission and carry the same scope.
    for (client, source) in [(OTHER_CLIENT, "guardianship"), (CLIENT, "other-membership")] {
        let mut request = fixture.request("person-bearer").await;
        request["mandateSource"] = json!(source);
        let problem = fixture
            .check(&service_token(client), request, StatusCode::FORBIDDEN)
            .await;
        assert_eq!(problem["code"], "profile.not-authorized");
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_refuses_a_person_token() {
    let fixture = Fixture::start().await;
    let person = token(CLIENT, ActorKind::Human, GUARDIAN, SCOPE);
    let request = fixture.request("person-bearer").await;
    let problem = fixture
        .check(&person, request, StatusCode::UNAUTHORIZED)
        .await;
    assert_eq!(problem["code"], "authentication.refused");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_never_sets_registry_principal_to_the_actor() {
    let fixture = Fixture::start().await;
    let row = fixture.probe(PROFILE, PROFILE).await.unwrap().unwrap();
    assert_eq!(
        row.get::<_, Uuid>("record_id").to_string(),
        fixture.membership
    );
    assert_eq!(row.get::<_, i64>("record_revision"), 1);
    assert_eq!(
        row.get::<_, chrono::DateTime<chrono::Utc>>("valid_until"),
        END.parse::<chrono::DateTime<chrono::Utc>>().unwrap()
    );

    // The registrar can read the row independently but has no mandate grant.
    // Its own policy role may not call the function, and the function answers
    // nothing for it even under the role that may.
    let refused = fixture.probe("registrar", "registrar").await.unwrap_err();
    assert_eq!(
        refused.code(),
        Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
    );
    assert!(fixture.probe(PROFILE, "registrar").await.unwrap().is_none());
    fixture.revoke().await;
    assert!(fixture.probe(PROFILE, PROFILE).await.unwrap().is_none());
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_stops_allowing_once_the_membership_is_revoked() {
    let fixture = Fixture::start().await;
    let service = service_token(CLIENT);
    let request = fixture.request("person-bearer").await;
    let answer = fixture.check(&service, request, StatusCode::OK).await;
    assert_eq!(answer["outcome"], "allowed");
    assert_eq!(answer["mandate"]["recordId"], fixture.membership);

    fixture.revoke().await;
    let request = fixture.request("person-bearer").await;
    fixture.assert_refused(&service, request).await;
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_omits_valid_until_when_the_source_has_no_end() {
    let mut open_source = guardian_project();
    open_source["recordTypes"]["guardianship"]["membership"]["validity"] =
        json!({"from": "valid-from"});
    // An ordinary timestamp outside the membership declaration is not an end.
    // A declared end with no stored value is open-ended too.
    for (project, end) in [(open_source, Some(EXPIRED)), (guardian_project(), None)] {
        let fixture = Fixture::start_with_window(project, START, end).await;
        let request = fixture.request("person-bearer").await;
        let answer = fixture
            .check(&service_token(CLIENT), request, StatusCode::OK)
            .await;
        assert_eq!(
            answer,
            json!({
                "outcome": "allowed",
                "mandate": {
                    "recordId": fixture.membership,
                    "revision": 1,
                    "source": "guardianship"
                }
            })
        );
        fixture.database.cleanup().await;
    }
}

#[tokio::test]
async fn mandate_check_audit_records_basis_outcome_and_membership_only_when_allowed() {
    let fixture = Fixture::start().await;
    let service = service_token(CLIENT);
    let hasher = audit_profile().key_hasher();
    for (basis, operation, subject, outcome) in [
        ("person-context", "read", GUARDIAN, "allowed"),
        ("person-context", "download", "other-guardian", "refused"),
        ("service-stated", "list", GUARDIAN, "refused"),
    ] {
        let (mut request, call_id) = fixture
            .signed_request("person-bearer", subject, &fixture.party, REGISTER)
            .await;
        request["operation"] = json!(operation);
        if basis == "service-stated" {
            request["basis"] = json!(basis);
            request.as_object_mut().unwrap().remove("context").unwrap();
        }
        let (answer, entries) = fixture
            .check_with_audit(&service, &request, StatusCode::OK)
            .await;
        assert!(answer["outcome"] == outcome);
        assert_eq!(entries.len(), 2, "{basis} {operation}");
        assert!(entries[0]["phase"] == "request");
        assert!(entries[1]["phase"] == "response");
        assert!(entries[0]["correlation"] == entries[1]["correlation"]);
        let attempt = &entries[0]["record"];
        let terminal = &entries[1]["record"];
        assert!(attempt["phase"] == "attempt");
        assert!(terminal["phase"] == "terminal");
        assert!(attempt["activationId"] == terminal["activationId"]);
        for record in [attempt, terminal] {
            assert!(record["basis"] == basis);
            assert!(record["recordType"] == "guardianship");
            assert!(record["operation"] == operation);
        }
        assert!(attempt.get("outcome").is_none());
        assert!(attempt.get("memberships").is_none());
        assert!(terminal.get("callContext").is_none());
        if basis == "person-context" {
            let person = derive_principal_pseudonym(&hasher, SIGN_IN_ISSUER, subject).unwrap();
            let party = derive_acting_for_reference(&hasher, REGISTER, &fixture.party).unwrap();
            let context = json!({
                "callerKind": "person",
                "via": "page",
                "callId": call_id,
                "signIn": "citizen",
                "principalPseudonym": person,
                "actingForRegister": REGISTER,
                "actingForReference": party
            });
            assert!(attempt["callContext"] == context);
        } else {
            assert!(attempt.get("callContext").is_none());
        }
        assert!(terminal["outcome"] == outcome);
        if outcome == "allowed" {
            let activation = terminal["activationId"].as_str().unwrap();
            let reference = hasher
                .audit_reference_hash("breg-record-v1", activation, &fixture.membership)
                .unwrap();
            let memberships = json!([{
                "recordType": "guardianship",
                "recordReference": reference,
                "recordRevision": 1
            }]);
            assert!(terminal["memberships"] == memberships);
        } else {
            assert!(terminal.get("memberships").is_none());
        }
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_audits_early_refusals_without_context_or_membership() {
    let fixture = Fixture::start().await;
    let service = service_token(CLIENT);
    let mut ungranted = fixture.request("person-bearer").await;
    ungranted["mandateSource"] = json!("other-membership");
    let mut mismatched = fixture.request("person-bearer").await;
    mismatched["actor"]["subject"] = json!("other-guardian");
    let mut missing = fixture.request("person-bearer").await;
    missing.as_object_mut().unwrap().remove("context").unwrap();
    let mut invalid = fixture.request("person-bearer").await;
    invalid["basis"] = json!("service-stated");
    for (request, status, code) in [
        (ungranted, StatusCode::FORBIDDEN, "profile.not-authorized"),
        (mismatched, StatusCode::BAD_REQUEST, "call-context.invalid"),
        (missing, StatusCode::BAD_REQUEST, "call-context.required"),
        (invalid, StatusCode::BAD_REQUEST, "request.invalid"),
    ] {
        let (problem, entries) = fixture.check_with_audit(&service, &request, status).await;
        assert!(problem["code"] == code);
        assert_eq!(entries.len(), 1, "{code}");
        assert!(entries[0]["phase"] == "response");
        let refusal = &entries[0]["record"];
        assert!(refusal["phase"] == "refusal");
        assert!(refusal.get("callContext").is_none());
        assert!(refusal.get("memberships").is_none());
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_withholds_the_answer_when_the_audit_writer_fails() {
    // A failed writer stays failed, so each phase needs its own service.
    for phase in ["attempt", "terminal", "refusal"] {
        let fixture = Fixture::start().await;
        let mut request = fixture.request("person-bearer").await;
        if phase == "refusal" {
            request.as_object_mut().unwrap().remove("context").unwrap();
        }
        let capture = fixture.database.audit_capture();
        capture.fail_on(AUDIT_SCHEMA, phase);
        let (problem, entries) = fixture
            .check_with_audit(
                &service_token(CLIENT),
                &request,
                StatusCode::SERVICE_UNAVAILABLE,
            )
            .await;
        assert_eq!(capture.matched_refusal_count(), 1, "{phase}");
        assert!(problem["code"] == "service.unavailable");
        assert!(problem.get("outcome").is_none());
        assert!(problem.get("mandate").is_none());
        assert!(!problem.to_string().contains(&fixture.membership));
        if phase == "terminal" {
            assert_eq!(entries.len(), 1);
            assert!(entries[0]["phase"] == "request");
            assert!(entries[0]["record"]["phase"] == "attempt");
            assert!(entries[0]["record"].get("memberships").is_none());
        } else {
            assert!(entries.is_empty());
        }
        fixture.database.cleanup().await;
    }
}

#[tokio::test]
async fn mandate_check_probe_refuses_an_expired_membership() {
    let fixture = Fixture::start_with_end(EXPIRED).await;
    assert!(fixture.probe(PROFILE, PROFILE).await.unwrap().is_none());
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn mandate_check_catalog_refuses_a_non_strict_probe() {
    let fixture = Fixture::start().await;
    let (migration, task) = fixture.database.connect_migration().await;
    migration
        .batch_execute(&format!(
            "ALTER FUNCTION {}(text, uuid) CALLED ON NULL INPUT",
            fixture.probe_id()
        ))
        .await
        .unwrap();
    let result = managed_schema_fingerprint(
        &migration,
        &fixture.database.runtime_role,
        &ExpectedManagedCatalog::compiled(&fixture.registry),
    )
    .await;
    assert!(matches!(
        result,
        Err(PostgresKernelError::CatalogInvariant(
            "managed catalog contains unsupported executable objects"
        ))
    ));
    drop(migration);
    task.abort();
    fixture.database.cleanup().await;
}

struct Fixture {
    database: TestDatabase,
    registry: Arc<CompiledRegistry>,
    app: Router,
    session: CallContextSigner,
    party: String,
    membership: String,
    membership_etag: header::HeaderValue,
}

impl Fixture {
    async fn start() -> Self {
        Self::start_with_end(END).await
    }

    async fn start_with_end(end: &str) -> Self {
        Self::start_with_window(guardian_project(), START, Some(end)).await
    }

    async fn start_with_window(project: Value, from: &str, until: Option<&str>) -> Self {
        let source = parse_project_json(&serde_json::to_vec(&project).unwrap()).unwrap();
        let registry = Arc::new(compile_project(&source, &[], CompileProfile::Production).unwrap());
        let database = TestDatabase::create(4).await;
        let service = postgres_service(&database, registry.clone()).await;
        let session = CallContextSigner::from_private_jwk(
            "https://session.example.test",
            access_token_test_key(jsonwebtoken::Algorithm::ES256),
        )
        .unwrap();
        let keys = serde_json::to_vec(&json!({"keys": [session.public_jwk()]})).unwrap();
        let verifier = CallContextVerifier::from_jwks_bytes(session.trust_domain(), &keys).unwrap();
        let auth = authenticator(&registry).with_call_context_verifier(Some(verifier));
        let app = authenticated_router(Arc::new(service), Arc::new(auth));

        let registrar = registrar_token();
        let (party, _) = create(
            &app,
            &registrar,
            "persons",
            json!({
                "fullName": "Child One", "birthDate": "2018-04-12"
            }),
        )
        .await;
        let mut data = json!({
            "person": party,
            "guardianPrincipal": GUARDIAN,
            "active": true,
            "validFrom": from
        });
        if let Some(until) = until {
            data["validUntil"] = json!(until);
        }
        let (membership, membership_etag) = create(&app, &registrar, "guardianships", data).await;
        Self {
            database,
            registry,
            app,
            session,
            party,
            membership,
            membership_etag,
        }
    }

    fn probe_id(&self) -> &str {
        &self
            .registry
            .ddl()
            .functions
            .iter()
            .find(|function| function.name.starts_with("membership_mandate_"))
            .unwrap()
            .id
    }

    /// The mandate function's answer for `profile`, called as the policy role
    /// of `role_profile`.
    async fn probe(
        &self,
        role_profile: &str,
        profile: &str,
    ) -> Result<Option<tokio_postgres::Row>, tokio_postgres::Error> {
        let pool = self.database.runtime_config.build_pool().unwrap();
        let mut client = pool.get_for_test().await.unwrap();
        let tx = client.transaction().await.unwrap();
        tx.query_one(
            "SELECT set_config('registry.access_profile', $1, true)",
            &[&profile],
        )
        .await
        .unwrap();
        tx.batch_execute(
            &self
                .database
                .set_policy_role(PolicyRoleKind::Record, role_profile),
        )
        .await
        .unwrap();
        let row = tx
            .query_opt(
                &format!("SELECT * FROM {}($1, $2)", self.probe_id()),
                &[&GUARDIAN, &Uuid::parse_str(&self.party).unwrap()],
            )
            .await?;
        // On this fresh connection even setting and clearing the principal
        // would leave an empty string in place of a missing setting.
        let unset: bool = tx
            .query_one(
                "SELECT current_setting('registry.principal', true) IS NULL",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert!(unset);
        tx.commit().await.unwrap();
        Ok(row)
    }

    async fn revoke(&self) {
        let request = Request::patch(format!(
            "/v1/records/guardianships/{}?accessProfile=registrar",
            self.membership
        ))
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", registrar_token()),
        )
        .header(header::CONTENT_TYPE, "application/json-patch+json")
        .header(header::IF_MATCH, &self.membership_etag)
        .header("idempotency-key", "revoke")
        .body(Body::from(
            json!([{"op": "replace", "path": "/data/active", "value": false}]).to_string(),
        ))
        .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    async fn request(&self, person_bearer: &str) -> Value {
        self.request_for(person_bearer, GUARDIAN, &self.party, REGISTER)
            .await
    }

    async fn request_for(
        &self,
        person_bearer: &str,
        subject: &str,
        party: &str,
        register: &str,
    ) -> Value {
        self.signed_request(person_bearer, subject, party, register)
            .await
            .0
    }

    async fn signed_request(
        &self,
        person_bearer: &str,
        subject: &str,
        party: &str,
        register: &str,
    ) -> (Value, String) {
        let input = CallContextSigningInput {
            call_id: Uuid::new_v4().simple().to_string(),
            audience: "https://documents.example.test".to_owned(),
            call: CallContextCall::DirectPageParty {
                person: CallContextPerson {
                    sign_in_issuer: SIGN_IN_ISSUER.to_owned(),
                    subject: subject.to_owned(),
                    sign_in: "citizen".to_owned(),
                },
                acting_for: ActingForContext {
                    register: register.to_owned(),
                    party: party.to_owned(),
                },
            },
        };
        let signed = self.session.sign(&input, person_bearer, 60).await.unwrap();
        let request = json!({
            "basis": "person-context",
            "actor": {"issuer": SIGN_IN_ISSUER, "subject": subject},
            "party": party,
            "mandateSource": "guardianship",
            "operation": "read",
            "context": signed.as_str()
        });
        (request, input.call_id)
    }

    async fn check_with_audit(
        &self,
        service: &str,
        request: &Value,
        status: StatusCode,
    ) -> (Value, Vec<Value>) {
        // Exclude the registrar's setup writes without filtering out stray entries.
        let capture = self.database.audit_capture();
        let before = capture.entries().len();
        let answer = self.check(service, request.clone(), status).await;
        let entries = capture.entries().split_off(before);
        let serialized = serde_json::to_string(&entries).unwrap();
        for raw in [
            service,
            CLIENT,
            SERVICE_SUBJECT,
            ISSUER,
            SIGN_IN_ISSUER,
            GUARDIAN,
            SCOPE,
            request["actor"]["subject"].as_str().unwrap(),
            &self.party,
            &self.membership,
            START,
            END,
        ]
        .into_iter()
        .chain(request["context"].as_str())
        {
            assert!(
                !serialized.contains(raw),
                "raw mandate input or row value in audit"
            );
        }
        let hasher = audit_profile().key_hasher();
        for entry in &entries {
            let record = &entry["record"];
            assert!(entry["schema"] == "breg-audit/v3");
            assert!(
                entry["correlation"].is_string() && entry["correlation"] == record["requestId"]
            );
            assert!(record["operationId"] == "mandate-checks.check");
            assert!(record["method"] == "POST");
            let activation = record["activationId"].as_str().unwrap();
            let client = hasher
                .audit_reference_hash("breg-client-v1", activation, CLIENT)
                .unwrap();
            let principal =
                principal_pseudonym(&hasher, activation, SERVICE_SUBJECT, None).unwrap();
            assert!(record["clientReference"] == client);
            assert!(record["principalReference"] == principal);
        }
        (answer, entries)
    }

    async fn assert_refused(&self, service: &str, request: Value) {
        let answer = self.check(service, request, StatusCode::OK).await;
        assert_eq!(answer, json!({"outcome": "refused"}));
    }

    async fn check(&self, bearer: &str, body: Value, expected: StatusCode) -> Value {
        let request = Request::post(MANDATE_CHECK_PATH)
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected);
        if expected == StatusCode::OK {
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        }
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
}

async fn create(
    app: &Router,
    registrar: &str,
    route: &str,
    data: Value,
) -> (String, header::HeaderValue) {
    let request = Request::post(format!("/v1/records/{route}?accessProfile=registrar"))
        .header(header::AUTHORIZATION, format!("Bearer {registrar}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", route)
        .body(Body::from(json!({"data": data}).to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let etag = response.headers()[header::ETAG].clone();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    (body["data"]["recordId"].as_str().unwrap().to_owned(), etag)
}

fn guardian_project() -> Value {
    let mut project = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/guardian-for-child/registry.yaml"
        ))
        .unwrap()
        .expect("guardian example is nonempty")
        .to_json_value();
    // A real membership source outside this client's permission.
    let records = &mut project["recordTypes"];
    records["other-membership"] = records["guardianship"].clone();
    records["other-membership"]["route"] = json!("other-memberships");
    project["accessProfiles"][PROFILE] = json!({
        "actorKind": "service",
        "principalClaim": "sub",
        "requesterClients": [CLIENT],
        "requiredScopes": [SCOPE],
        "permissions": {"mandateChecks": ["guardianship"]}
    });
    project
}

fn authenticator(registry: &CompiledRegistry) -> RegistryAuthenticator {
    let mut config = oidc_verifier_config(ISSUER.to_owned(), vec![REGISTER.to_owned()]);
    config.allowed_clients = vec![
        "registrar".to_owned(),
        CLIENT.to_owned(),
        OTHER_CLIENT.to_owned(),
    ];
    let (key, _) = fixtures::ed25519_pair();
    let source = JwksFetcher::new_static(
        serde_json::from_value(jwks_from_private_jwk(&key)).unwrap(),
        JwksFetcherConfig::defaults(),
    );
    RegistryAuthenticator::new(
        registry,
        config,
        Arc::new(source),
        AuthorityClaimConfig::new("sub", None),
    )
    .unwrap()
}

fn registrar_token() -> String {
    token(
        "registrar",
        ActorKind::Human,
        "synthetic-registrar",
        "registry:guardianship:register",
    )
}

fn service_token(client: &str) -> String {
    token(client, ActorKind::Service, SERVICE_SUBJECT, SCOPE)
}

fn token(client: &str, kind: ActorKind, subject: &str, scope: &str) -> String {
    let (key, _) = fixtures::ed25519_pair();
    let now = chrono::Utc::now().timestamp();
    sign_ed25519_compact_jwt_with_key(
        &key,
        "JWT",
        key.kid.as_deref().unwrap(),
        json!({
            "iss": ISSUER,
            "aud": REGISTER,
            "sub": subject,
            "azp": client,
            "client_id": client,
            "registry_actor_kind": kind.as_str(),
            "scope": scope,
            "iat": now,
            "exp": now + 300
        }),
    )
}

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn audit_profile() -> AuditProfile {
    AuditProfile::production_from_secret_bytes(vec![0x51; 32].into()).unwrap()
}

async fn postgres_service(database: &TestDatabase, registry: Arc<CompiledRegistry>) -> HttpService {
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .unwrap();
    database.provision_policy_roles(&registry).await;
    let (migration, task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: registry.registry_id(),
            database_id: "mandate-checks",
            label: "mandate-checks-1",
        },
    )
    .await
    .unwrap();
    drop(migration);
    task.abort();

    let pool = database.runtime_config.build_pool().unwrap();
    let lock_key = RegistryLockKey::derive(registry.registry_id()).unwrap();
    let timeout = Duration::from_secs(5);
    let audit = database.audit(audit_profile());
    let cursors =
        Arc::new(CursorCodec::new(vec![0x41; 32].into(), Duration::from_secs(300)).unwrap());
    let reads = PostgresRecordReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        timeout,
        audit.clone(),
        cursors.clone(),
    );
    let mutations = PostgresRecordMutationService::new(
        pool,
        registry.clone(),
        identity.clone(),
        "mandate-checks",
        lock_key,
        timeout,
        audit,
    );
    HttpService::new(
        registry,
        ReadRuntimeIdentity {
            package_revision: identity.activation_id,
            schema_fingerprint: identity.schema_fingerprint,
        },
        Arc::new(reads),
        Arc::new(AlwaysReady),
        cursors,
    )
    .with_postgres_mutations(Arc::new(mutations))
}
