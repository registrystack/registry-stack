// SPDX-License-Identifier: Apache-2.0
//! Runs the token fixture corpus through BReg's real authentication path and
//! asserts each result against the `breg` column of `expected.yaml`.
//!
//! The access-token verifier profile and the authority claim mapping come from
//! a runtime file parsed by `parse_runtime_config`, as at startup. The key set
//! is the signer's static public key set. Each token goes through the
//! authenticated router and the compiled access profile. The response carries
//! the refusal check that the middleware uses for the development detail.

#![cfg(feature = "runtime")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::api::{
    authenticated_router, HeldReadResponse, HttpService, ReadRuntimeIdentity, ReadServiceError,
    ReadinessProbe, RecordReadRequest, RecordReadService, ServiceFuture,
};
use crate::auth::RegistryAuthenticator;
use crate::cursor::CursorCodec;
use crate::runtime_config::{load_runtime_config, parse_runtime_config, RuntimeConfig};
use crate::{compile_project, parse_project_yaml, CompileProfile};
use axum::body::Body;
use axum::http::header::AUTHORIZATION;
use axum::http::{Request, Response, StatusCode};
use registry_platform_authcommon::{FailedCheck, RefusalClass, RefusalNote};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_oidc::{ActorKind, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{
    assert_token_refusal, golden_with_request_trace, Against, Binding, ClaimValue, Configuration,
    FixtureCase, Observation, Outcome, Stage, TokenCorpus, TokenFixture, TokenSigner,
};
use serde_json::{json, Value};
use tower::ServiceExt as _;
use zeroize::Zeroizing;

const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "urn:breg:test";
const RECORD_ID: &str = "00000000-0000-4000-8000-000000000001";
const BREG_GRANT_FIXTURE: &str = "development-breg-task-grant";
const EXCHANGED_HOLDER: &str = "thunderid-1-0-3-exchanged-holder";
const REEXCHANGED_HOLDER: &str = "thunderid-1-0-3-reexchanged-holder";
const PORTAL_EXCHANGE_CLIENT: &str = "portal-exchange";
const PEOPLE_EXCHANGE_CLIENTS: [&str; 2] = [PORTAL_EXCHANGE_CLIENT, "another-exchange"];
/// The client a default configuration lists when the fixture names none, so a
/// token without a client claim meets a list that does not include it.
const LISTED_CLIENT: &str = "journey-app";
/// The scope a profile requires when the fixture carries none, outside a
/// declared-kind row.
const FALLBACK_SCOPE: &str = "records:get";

#[tokio::test]
async fn breg_token_characterisation() {
    let corpus = TokenCorpus::load().expect("the corpus loads");
    let signer = TokenSigner::new();
    let mut reports = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let mut exchange_cases = BTreeMap::new();
        let report = corpus
            .run_product_in_posture("breg", &signer, ISSUER, AUDIENCE, posture, |case| {
                if is_people_exchange_case(&case) {
                    exchange_cases.insert(case.fixture.id.clone(), case.clone());
                }
                observe(case, posture)
            })
            .await
            .expect("the corpus runs");
        assert_exchange_profiles(
            &exchange_cases[EXCHANGED_HOLDER],
            &exchange_cases[REEXCHANGED_HOLDER],
            posture,
        )
        .await;
        report.print_counts(posture);
        reports.push(report);
    }
    let [production, development] = reports.as_slice() else {
        unreachable!("both postures run");
    };
    production.assert_matches();
    development.assert_matches();
    production.assert_same_admissions(development);
}

async fn assert_exchange_profiles(holder: &FixtureCase, other: &FixtureCase, posture: Posture) {
    let shape = Shape::of(holder);
    let mut project = shape.project(holder);
    let mut resident = project.access_profiles.pop().expect("human profile");
    assert_eq!(
        resident.actor_kind,
        Some(crate::contract::ActorKindSource::Human)
    );
    resident.default = false;
    resident.required_scopes.clear();
    resident.id = "resident".to_owned();
    let mut delegate = resident.clone();
    delegate.id = "delegate".to_owned();
    project.access_profiles = vec![resident, delegate];

    let (registry, authenticator, report) = shape.runtime(holder, posture, &project);
    let token = holder.token.expose();
    let other_token = other.token.expose();
    assert!(authenticator.authenticate(other_token).await.is_ok());
    for profile in ["resident", "delegate"] {
        // OneRecord::get checks the selected profile on the actual read.
        let admitted =
            request_record(&registry, &authenticator, token, profile, report.clone()).await;
        assert_eq!(admitted.status(), StatusCode::OK, "{profile}");
        let refused = request_record(
            &registry,
            &authenticator,
            other_token,
            profile,
            report.clone(),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{profile}");
        assert_eq!(
            refused
                .extensions()
                .get::<RefusalNote>()
                .expect("refusal check")
                .check,
            FailedCheck::RequesterClient,
            "{profile}"
        );
    }
}

/// A runtime file on disk that omits `assertionIssuers` refuses a token an
/// exchange issued, and the operator's log line names the setting to add. The
/// same file with the client and authority listed serves the same token.
#[tokio::test]
async fn a_runtime_file_without_assertion_issuers_refuses_an_exchanged_token_and_logs_the_remedy() {
    use tracing::instrument::WithSubscriber as _;

    let corpus = TokenCorpus::load().expect("the corpus loads");
    let signer = TokenSigner::new();
    let fixture = corpus.fixture(EXCHANGED_HOLDER).expect("fixture").clone();
    let token = signer
        .sign(
            &fixture,
            &Binding {
                issuer: ISSUER.to_owned(),
                audience: AUDIENCE.to_owned(),
            },
        )
        .expect("the fixture signs");
    let case = FixtureCase {
        fixture,
        against: Against::HumanOnlyProfile,
        configuration: Configuration::Recipe,
        declared_kind: Some(ActorKind::Human),
        issuer: ISSUER.to_owned(),
        audience: AUDIENCE.to_owned(),
        token,
        jwks: signer.public_key_set(),
    };
    let shape = Shape::of(&case);
    let project = shape.project(&case);
    let listed = shape.runtime_yaml(&case);
    let setting = shape.assertion_issuers_yaml();
    assert!(!setting.is_empty() && listed.contains(&setting));

    for (runtime, admitted) in [
        (listed.replace(&setting, ""), false),
        (listed.clone(), true),
    ] {
        let home = tempfile::tempdir().expect("home directory");
        let root = home.path().canonicalize().expect("physical home directory");
        for directory in ["package", "secrets", "audit"] {
            std::fs::create_dir(root.join(directory)).expect("runtime directory");
        }
        let path = root.join("runtime.yaml");
        let runtime = runtime.replace("/var/lib/breg", root.to_str().expect("UTF-8 path"));
        assert_eq!(runtime.contains("assertionIssuers"), admitted);
        std::fs::write(&path, runtime).expect("write the runtime file");
        let config = load_runtime_config(
            &path,
            DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Flag,
            },
        )
        .expect("the runtime file loads");
        let (registry, authenticator, report) = Shape::serve(&config, &case, &project);

        let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
        let response = request_record(
            &registry,
            &authenticator,
            case.token.expose(),
            "people",
            report,
        )
        .with_subscriber(logs.subscriber())
        .await;
        if admitted {
            assert_eq!(response.status(), StatusCode::OK);
            continue;
        }
        // A number, because `only_the_noting_constructors_build_a_401` scans this
        // file for the named status.
        assert_eq!(response.status().as_u16(), 401);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("problem body");
        let body = std::str::from_utf8(&body).expect("UTF-8 problem");
        assert!(!body.contains("ssertion"), "{body}");
        let written = logs.text();
        let line: Value = written
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("JSON log line"))
            .find(|line| line["fields"]["message"] == "request refused")
            .expect("a refusal line");
        assert_eq!(line["fields"]["failed_check"], "token-assertion-issuer");
        assert!(
            line["fields"]["remedy"]
                .as_str()
                .is_some_and(|remedy| remedy.contains("assertionIssuers")),
            "{line}"
        );
        for value in [
            case.token.expose(),
            "https://identity.example.test",
            PORTAL_EXCHANGE_CLIENT,
        ] {
            assert!(!written.contains(value), "{written}");
        }
    }
}

/// What a configuration changes in the runtime file's `authentication.oidc`
/// block, derived from the fixture the way `expected.yaml` describes.
struct Shape {
    algorithm: &'static str,
    access_token_type: String,
    scope_claim: &'static str,
    /// Empty writes `allowedClients: unrestricted`.
    clients: Vec<String>,
    /// What the compiled access profile writes in `requiredScopes`.
    required_scopes: String,
    /// The kind the operator declares for a `recipe-declared-kind` row,
    /// written per client when the token names one.
    declared: Option<DeclaredKind>,
    people_exchange: bool,
}

/// An actor kind the runtime file declares, and the client it is declared
/// for: `None` declares it for every token of the issuer.
struct DeclaredKind {
    clients: Vec<String>,
    kind: &'static str,
}

fn is_people_exchange_case(case: &FixtureCase) -> bool {
    matches!(
        case.fixture.id.as_str(),
        EXCHANGED_HOLDER | REEXCHANGED_HOLDER
    )
}

impl Shape {
    fn of(case: &FixtureCase) -> Self {
        let fixture = &case.fixture;
        let header = fixture.header.as_ref();
        let algorithm = match header.map(|header| header.alg.as_str()) {
            Some("ES256") => "ES256",
            Some("EdDSA") => "EdDSA",
            _ => "RS256",
        };
        let recipe = case.configuration == Configuration::Recipe;
        let access_token_type = match case.configuration {
            Configuration::Recipe => header
                .and_then(|header| header.typ.clone())
                .unwrap_or_else(|| "at+jwt".to_owned()),
            Configuration::JwtAccepted => "JWT".to_owned(),
            Configuration::Default => "at+jwt".to_owned(),
        };
        let scope_claim = if recipe && fixture.claims.contains_key("scp") {
            "scp"
        } else {
            "scope"
        };
        let client = literal_text(fixture, "client_id").or_else(|| literal_text(fixture, "azp"));
        let people_exchange = is_people_exchange_case(case);
        let clients = if people_exchange {
            PEOPLE_EXCHANGE_CLIENTS
                .iter()
                .map(|id| (*id).to_owned())
                .collect()
        } else {
            match (&client, recipe) {
                (Some(client), _) => vec![client.clone()],
                (None, true) => Vec::new(),
                (None, false) => vec![LISTED_CLIENT.to_owned()],
            }
        };
        // The profile requires the fixture's first scope. A scopeless token
        // meets a scope it lacks, except on a declared-kind row: the recipe
        // that declares a kind serves it on a profile that requires none.
        let required_scopes = match fixture.read_scope(scope_claim) {
            Some(scope) => format!("[{scope}]"),
            None if case.declared_kind.is_some() => "unrestricted".to_owned(),
            None => format!("[{FALLBACK_SCOPE}]"),
        };
        let declared = case.declared_kind.map(|kind| DeclaredKind {
            clients: if people_exchange {
                clients.clone()
            } else {
                client.into_iter().collect()
            },
            kind: match kind {
                ActorKind::Human => "human",
                ActorKind::Agent => "agent",
                ActorKind::Service => "service",
            },
        });
        Self {
            algorithm,
            access_token_type,
            scope_claim,
            clients,
            required_scopes,
            declared,
            people_exchange,
        }
    }

    /// The entry lines that declare the row's kind, if any.
    fn declared_kind_yaml(&self) -> String {
        match &self.declared {
            None => String::new(),
            Some(DeclaredKind { clients, kind }) if clients.is_empty() => {
                format!("        actorKind: {kind}\n")
            }
            Some(DeclaredKind { clients, kind }) => {
                let kinds: BTreeMap<_, _> = clients.iter().map(|client| (client, kind)).collect();
                format!("        clientActorKinds: {}\n", json!(kinds))
            }
        }
    }

    fn assertion_issuers_yaml(&self) -> String {
        if !self.people_exchange {
            return String::new();
        }
        let entries: BTreeMap<_, _> = PEOPLE_EXCHANGE_CLIENTS
            .iter()
            .map(|client| (*client, ["https://identity.example.test"]))
            .collect();
        format!("        assertionIssuers: {}\n", json!(entries))
    }

    fn runtime_yaml(&self, case: &FixtureCase) -> String {
        let clients = if self.clients.is_empty() {
            "unrestricted".to_owned()
        } else {
            json!(self.clients).to_string()
        };
        format!(
            r#"
apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
identity:
  environment: production
  instanceId: registry-primary
  databaseId: registry-db
secretProviders:
  environment: {{}}
  file:
    root: /var/lib/breg/secrets
database:
  runtimeUrlRef: secret:env/BREG_DATABASE_URL
  migrationUrlRef: secret:env/BREG_MIGRATION_DATABASE_URL
  pool:
    maximumConnections: 4
    waitTimeoutMilliseconds: 1000
    createTimeoutMilliseconds: 1000
    recycleTimeoutMilliseconds: 1000
  roles:
    migration: registry_migration
    runtime: registry_runtime
package:
  root: /var/lib/breg/package
authentication:
  oidc:
    issuers:
      primary:
        issuer: {issuer}
        audience: {audience}
        allowedAlgorithm: {algorithm}
        accessTokenType: "{access_token_type}"
        scopeClaim: {scope_claim}
        scopeSeparator: " "
        allowedClients: {clients}
{declared}{assertion_issuers}        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 60000
  authorityClaims:
    principal: sub
{purpose_claim}audit:
  hashKeyRef: secret:file/audit-key
  path: /var/lib/breg/audit/audit.jsonl
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
  maximumAgeSeconds: 300
destinations:
  hooks: {{}}
operationalTimeouts:
  httpRequestMilliseconds: 10000
  shutdownGraceMilliseconds: 30000
  recordLockMilliseconds: 5000
  migrationLockMilliseconds: 30000
  migrationStatementMilliseconds: 60000
"#,
            issuer = case.issuer,
            audience = case.audience,
            algorithm = self.algorithm,
            access_token_type = self.access_token_type,
            scope_claim = self.scope_claim,
            declared = self.declared_kind_yaml(),
            assertion_issuers = self.assertion_issuers_yaml(),
            purpose_claim = if case.fixture.id == BREG_GRANT_FIXTURE {
                "    purpose: registry_purpose\n"
            } else {
                ""
            },
        )
    }

    /// A project with the one access profile the row is read against: a
    /// default profile for any actor, or a profile for people only. Each
    /// requires the scopes [`Shape::of`] chose. The exchange profile admits
    /// only the portal client, even though the issuer admits both clients.
    fn project(&self, case: &FixtureCase) -> crate::RegistryProject {
        let mut profile = match case.against {
            Against::PlainRead => format!(
                "  reader:\n    default: true\n    principalClaim: sub\n    requiredScopes: {}\n",
                self.required_scopes
            ),
            Against::HumanOnlyProfile => format!(
                "  people:\n    default: true\n    principalClaim: sub\n    actorKind: human\n    requiredScopes: {}\n",
                self.required_scopes
            ),
        };
        if case.fixture.id == BREG_GRANT_FIXTURE {
            profile.push_str(concat!(
                "    actorKind: agent\n",
                "    requesterClients: [journey-app]\n",
                "    requiredPurposes: [registry-update]\n",
                "    taskGrant: {sourceIssuer: https://authority.example.test}\n",
            ));
        }
        if is_people_exchange_case(case) {
            profile.push_str(&format!(
                "    requesterClients: [{PORTAL_EXCHANGE_CLIENT}]\n"
            ));
        }
        let yaml = format!(
            r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {{id: token-characterisation, version: 0.1.0, defaultLanguage: en, canonicalBaseIri: https://authoring.example.test}}
recordTypes:
  case:
    primaryDataset: test-dataset
    route: cases
    mutationMode: mutable
    tombstone: false
    classification: public
    fields:
      - {{id: label, type: string, required: true, maximumLength: 100, classification: public}}
datasets:
  test-dataset: {{}}
accessProfiles:
{profile}    permissions:
      records:
        - {{recordType: case, operations: [get], readableFields: [label], rowBoundaries: unrestricted}}
"#
        );
        parse_project_yaml(yaml.as_bytes()).expect("project parses")
    }

    fn runtime(
        &self,
        case: &FixtureCase,
        posture: Posture,
        project: &crate::RegistryProject,
    ) -> (
        Arc<crate::CompiledRegistry>,
        Arc<RegistryAuthenticator>,
        registry_platform_config::PostureReport,
    ) {
        let config = parse_runtime_config(
            &self.runtime_yaml(case),
            DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            },
        )
        .expect("the runtime file for this row parses");
        Self::serve(&config, case, project)
    }

    fn serve(
        config: &RuntimeConfig,
        case: &FixtureCase,
        project: &crate::RegistryProject,
    ) -> (
        Arc<crate::CompiledRegistry>,
        Arc<RegistryAuthenticator>,
        registry_platform_config::PostureReport,
    ) {
        let registry = Arc::new(
            compile_project(project, &[], CompileProfile::Authoring).expect("project compiles"),
        );
        let keys = Arc::new(JwksFetcher::new_static(
            serde_json::from_value(case.jwks.clone()).expect("the key set parses"),
            JwksFetcherConfig::defaults(),
        ));
        let issuers = config
            .authentication()
            .oidc()
            .issuers()
            .map(|entry| entry.authenticator_issuer(Arc::clone(&keys)))
            .collect();
        let authenticator = Arc::new(
            RegistryAuthenticator::with_issuers(
                &registry,
                issuers,
                config.authentication().authority_claim_config(),
            )
            .expect("authentication configuration")
            .with_peer_policy(config.peer_policy()),
        );
        (registry, authenticator, config.posture_report().clone())
    }
}

fn literal_text(fixture: &TokenFixture, claim: &str) -> Option<String> {
    match fixture.claims.get(claim) {
        Some(ClaimValue::Literal(Value::String(text))) => Some(text.clone()),
        _ => None,
    }
}

async fn observe(case: FixtureCase, posture: Posture) -> Observation {
    let shape = Shape::of(&case);
    let (registry, authenticator, report) = shape.runtime(&case, posture, &shape.project(&case));
    let token = case.token.expose();
    let profile = match case.against {
        Against::PlainRead => "reader",
        Against::HumanOnlyProfile => "people",
    };
    let response = request_record(&registry, &authenticator, token, profile, report).await;
    if response.status() == StatusCode::OK {
        let claims = authenticator
            .authenticate(token)
            .await
            .expect("admitted claims");
        return Observation::admitted(
            Some(profile),
            claims.actor_kind().map(ActorKind::as_str),
            true,
        );
    }
    let check = response
        .extensions()
        .get::<RefusalNote>()
        .expect("HTTP refusal names its check")
        .check;
    let authentication: Value =
        serde_json::from_str(include_str!("../tests/golden/authentication_refusals.json"))
            .expect("golden");
    let profiles: Value =
        serde_json::from_str(include_str!("../tests/golden/concealment_refusals.json"))
            .expect("golden");
    let marked =
        posture == Posture::Production && case.fixture.claims.contains_key("registry_posture");
    let expected = if marked {
        assert_eq!(check, FailedCheck::TaskGrantClaims);
        &authentication["development-marked-token"]
    } else if case.fixture.id == "development-task-grant" {
        assert_eq!(check, FailedCheck::TaskGrantScope);
        &profiles["task-grant-bounds-do-not-cover-the-profile"]
    } else if is_people_exchange_case(&case) {
        assert_eq!(check, FailedCheck::RequesterClient);
        assert!(authenticator.authenticate(token).await.is_ok());
        &profiles["requester-client-not-admitted"]
    } else {
        match check.class() {
            RefusalClass::Credential => &authentication["token-not-compact"],
            RefusalClass::Admission => &profiles["actor-kind-mismatch"],
            RefusalClass::Unavailable => &authentication["key-source-unreachable"],
        }
    };
    assert_token_refusal(
        response,
        &golden_with_request_trace(expected),
        posture,
        check.as_str(),
        &case.fixture.id,
    )
    .await;
    Outcome::Refused(match check {
        FailedCheck::CredentialMalformed => Stage::Header,
        FailedCheck::TokenAlgorithm => Stage::Algorithm,
        FailedCheck::TokenType => Stage::TokenType,
        FailedCheck::TokenKey => Stage::Key,
        FailedCheck::TokenSignature => Stage::Signature,
        FailedCheck::TokenIssuer => Stage::Issuer,
        FailedCheck::TokenAudience => Stage::Audience,
        FailedCheck::TokenTime => Stage::Time,
        FailedCheck::TokenClient | FailedCheck::TokenAssertionIssuer => Stage::Client,
        FailedCheck::ActorKind => {
            // The HTTP note names the same check for an issuer refusal and a
            // verified caller whom the selected profile excludes.
            if authenticator.authenticate(token).await.is_ok() {
                Stage::Profile
            } else {
                Stage::ActorKind
            }
        }
        FailedCheck::KeySourceUnavailable => Stage::Unavailable,
        FailedCheck::Delegation
        | FailedCheck::SenderConstraint
        | FailedCheck::TokenClaims
        | FailedCheck::TaskGrantClaims => Stage::Claims,
        FailedCheck::Scope
        | FailedCheck::AccessProfile
        | FailedCheck::TaskGrantScope
        | FailedCheck::RequesterClient => Stage::Profile,
        other => panic!("no corpus stage for {}", other.as_str()),
    })
    .into()
}

async fn request_record(
    registry: &Arc<crate::CompiledRegistry>,
    authenticator: &Arc<RegistryAuthenticator>,
    token: &str,
    profile: &str,
    posture: registry_platform_config::PostureReport,
) -> Response<Body> {
    let service = Arc::new(
        HttpService::new(
            Arc::clone(registry),
            ReadRuntimeIdentity {
                package_revision: "package-token-test".to_owned(),
                schema_fingerprint: "schema-token-test".to_owned(),
            },
            Arc::new(OneRecord {
                expected_profile: profile.to_owned(),
            }),
            Arc::new(Ready),
            Arc::new(
                CursorCodec::new(
                    Zeroizing::new(vec![0x43; 32]),
                    std::time::Duration::from_secs(300),
                )
                .expect("the cursor key is valid"),
            ),
        )
        .with_posture(posture),
    );
    let app = authenticated_router(service, Arc::clone(authenticator));
    let request = Request::builder()
        .uri(format!(
            "/v1/records/cases/{RECORD_ID}?accessProfile={profile}"
        ))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request");
    app.oneshot(request).await.expect("the router responds")
}

struct OneRecord {
    expected_profile: String,
}

impl RecordReadService for OneRecord {
    fn get(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        assert_eq!(request.context.selected_profile(), self.expected_profile);
        let fields: BTreeSet<String> = request.selected_fields;
        Box::pin(async move {
            let data: serde_json::Map<String, Value> = fields
                .into_iter()
                .map(|field| (field, json!("visible")))
                .collect();
            let record = json!({"id": RECORD_ID, "revision": 1, "data": data});
            Ok(Some(
                HeldReadResponse::from_json(&record).expect("the record serializes"),
            ))
        })
    }

    fn list(
        &self,
        _request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
        Box::pin(async {
            Ok(HeldReadResponse::from_json(&json!({"items": []})).expect("the list serializes"))
        })
    }

    fn lookup(
        &self,
        _request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        Box::pin(async { Ok(None) })
    }
}

struct Ready;

impl ReadinessProbe for Ready {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}
