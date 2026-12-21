//! Exercise the maintained examples through the public Evidence request handler.
use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    os::unix::fs::PermissionsExt as _,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use axum_test::{TestResponse, TestServer};
use chrono::Utc;
use registry_adapter_core::AdapterPack;
use registry_evidence_authoring::{compile, project, target};
use registry_platform_config::{sha256_uri, DeclaredPosture, Posture, PostureSource};
use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
use serde_json::{json, Value};
use tempfile::TempDir;
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::{
    authority::{self, AuthorityDocument},
    bundle::{evidence_package_limits, Bundle, DeploymentInputs},
    local_verification::{
        prepare_local_relying_procedure, LocalRelyingProcedureInput, LocalResponseFormat,
        LOCAL_RELYING_PROCEDURE_INPUT_SCHEMA_V1,
    },
    normalized_tests::{
        access_token, authenticator, fresh_nonce, make_read_only, write_secret,
        EVIDENCE_PRIVATE_JWK, EVIDENCE_PUBLIC_JWK,
    },
    runtime::EvidenceRuntime,
    runtime_tests::{local_procedure_policy, make_writable},
    server::build_app,
    verifier::verify_flattened_jws,
};

fn compile_example(root: &Path) -> (project::EvidenceProject, compile::CompiledProject) {
    let project = project::read_project(
        "evidence.yaml",
        &fs::read(root.join("evidence.yaml")).unwrap(),
    )
    .unwrap()
    .value;
    let mut scripts = BTreeMap::new();
    let mut asset = |path: &String| {
        scripts.insert(path.clone(), fs::read_to_string(root.join(path)).unwrap());
    };
    for function in project.functions.values() {
        asset(&function.source);
    }
    let mut routes = Vec::new();
    for source in project.sources.values() {
        if let Some(projection) = &source.projection {
            asset(&projection.source);
            asset(&projection.schema);
        }
        let dir = root.join("adapter-packs").join(source.pack.id.as_str());
        let pack_bytes = fs::read(dir.join("pack.yaml")).unwrap();
        let format = FormatSpec {
            kind: registry_adapter_core::ADAPTER_PACK_KIND,
            envelope: EnvelopeRule::ApiVersionKind {
                api_versions: &[ApiVersion::current(
                    registry_adapter_core::ADAPTER_PACK_API_VERSION,
                )],
                retired_api_versions: &[],
            },
            removed_keys: &[],
        };
        let pack = Reader::new("pack.yaml")
            .decode::<AdapterPack>(&pack_bytes, &Expect::one(&format))
            .unwrap()
            .value;
        let contract = pack
            .source_routes
            .iter()
            .find(|route| route.id == source.route)
            .unwrap()
            .evidence
            .as_ref()
            .unwrap();
        let artifacts = pack
            .pinned_files()
            .into_iter()
            .map(|file| (file.path.clone(), fs::read(dir.join(&file.path)).unwrap()))
            .collect::<BTreeMap<_, _>>();
        routes.push(compile::CheckedPackRoute {
            pack: source.pack.clone(),
            route: source.route.clone(),
            digest: sha256_uri(&pack_bytes),
            inputs_schema: serde_json::from_slice(&artifacts[&contract.inputs_schema.path])
                .unwrap(),
            facts_schema: serde_json::from_slice(&artifacts[&contract.facts_schema.path]).unwrap(),
            acquisition_posture: source.acquisition_posture,
            pack_bytes,
            artifacts,
        });
    }
    let compiled = compile::compile_with_pack_routes(&project, &scripts, &routes).unwrap();
    (project, compiled)
}

#[test]
fn linked_routes_expose_only_members_or_code_to_derivation() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/examples/linked-lookups");
    let (_, compiled) = compile_example(&root);
    for (source, field) in [
        ("household-members", "members"),
        ("person-district", "code"),
    ] {
        let schema = &compiled.source_facts[source];
        assert_eq!(schema["required"], serde_json::json!([field]));
        assert_eq!(schema["properties"].as_object().unwrap().len(), 1);
        assert_eq!(schema["additionalProperties"], false);
    }
}

const AUDIENCE: &str = "urn:example:audience:standalone-app";
const RESIDENCE: &str = "urn:example:requirement:residence-region:v1";
const MEMBERSHIP: &str = "urn:example:requirement:household-membership:v1";

struct Service {
    http: TestServer,
    deployment: DeploymentInputs,
    servers: BTreeMap<String, MockServer>,
    temporary: TempDir,
    reads: Arc<AtomicUsize>,
    corrupt_audit_at: Option<&'static str>,
}

impl Drop for Service {
    fn drop(&mut self) {
        make_writable(&self.temporary.path().join("package"));
    }
}

impl Service {
    async fn start(example: &str) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/examples")
            .join(example);
        let (project, compiled) = compile_example(&root);
        let mut target = target::read_target(
            "local-target.yaml",
            &fs::read(root.join("local-target.yaml")).unwrap(),
        )
        .unwrap()
        .value;
        let temporary = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let package = temporary.path().join("package");
        let secrets = temporary.path().join("secrets");
        let authority = temporary.path().join("authority");
        fs::create_dir(&secrets).unwrap();
        fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700)).unwrap();
        write_secret(&secrets, "signing-key", EVIDENCE_PRIVATE_JWK);
        for name in ["audit-hash-key", "subject-binding-key"] {
            write_secret(&secrets, name, &fresh_nonce());
        }

        // Keep the accepted test issuer and signing fixtures. The examples supply
        // all definition behavior, endpoint policies, bindings and grants.
        let mut bundle = Reader::new("evidence.yaml")
            .read(
                include_bytes!(
                    "../../../products/evidence/fixtures/acceptance/all-definitions/evidence.yaml"
                ),
                &Expect::one(&crate::config::EVIDENCE_BUNDLE_FORMAT),
            )
            .unwrap()
            .to_json_value();
        let fields = bundle.as_object_mut().unwrap();
        fields.remove("publication");
        fields.extend(compiled.model.as_object().unwrap().clone());
        bundle["assuranceProfile"] = json!("local");
        bundle["service"]["providerId"] = json!(target.service.provider_id);
        bundle["service"]["trustDomain"] = json!(target.service.trust_domain);
        bundle["issuer"]["uri"] = json!(target.service.issuer);
        bundle["responseFormats"] = json!(["signed-jws"]);
        bundle["authorityProfiles"] = json!({});
        bundle["sourceConnections"] = json!({});
        let mut connections = json!({});
        let mut servers = BTreeMap::new();
        for (name, connection) in &mut target.connections {
            for (id, endpoint) in &mut connection.endpoints {
                let server = MockServer::start().await;
                endpoint.origin = server.uri().parse().unwrap();
                let secret = if id.as_str() == "register" {
                    "synthetic-source-token".to_string()
                } else {
                    format!("{id}-token")
                };
                write_secret(&secrets, &secret, &format!("synthetic-{id}-credential"));
                servers.insert(id.to_string(), server);
            }
            bundle["sourceConnections"][name.as_str()] = connection.governed_value().unwrap();
            connections[name.as_str()] = connection.runtime_value(name, None).unwrap();
        }
        let mut artifacts = compiled.artifacts;
        artifacts.insert("evidence.yaml".into(), serde_json::to_vec(&bundle).unwrap());
        artifacts.insert(
            bundle["signing"]["activePublicJwkFile"]
                .as_str()
                .unwrap()
                .into(),
            EVIDENCE_PUBLIC_JWK.as_bytes().to_vec(),
        );
        for path in project
            .assertion_definitions
            .values()
            .filter_map(|d| d.fixtures.as_ref())
        {
            artifacts.insert(path.clone(), fs::read(root.join(path)).unwrap());
        }
        for (name, bytes) in artifacts {
            let file = package.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, bytes).unwrap();
        }
        registry_platform_config::write_sum_file(
            &package,
            None,
            &evidence_package_limits(),
            "evidencectl package",
        )
        .unwrap();
        make_read_only(&package);
        let bundle = Bundle::load(&package).unwrap();
        let grants = target::read_authority(
            &target.authority,
            &fs::read(root.join(&target.authority)).unwrap(),
            &project,
        )
        .unwrap()
        .value;
        let document =
            serde_json::to_vec(&target::compile_authority(&grants, &project).unwrap()).unwrap();
        let grants = AuthorityDocument::parse("compiled-authority.yaml", &document).unwrap();
        authority::activate(
            &authority,
            target.id.as_str(),
            &bundle.config,
            bundle.package_digest(),
            &grants,
        )
        .unwrap();
        let runtime = temporary.path().join("runtime.yaml");
        let config = json!({
            "apiVersion":"id.registrystack.org/formats/evidence/runtime/v1",
            "kind":"EvidenceRuntimeConfig",
            "package":{"root":package},
            "listener": {
                "bind":"127.0.0.1:8080", "tlsTermination":"operator-controlled-upstream",
                "trustProxyIdentityHeaders":false, "maximumRequestBytes":4096,
                "maximumConcurrentRequests":64, "requestTimeoutMilliseconds":10000,
                "shutdownGraceMilliseconds":30000
            },
            "secretProviders":{"file":{"root":secrets}},
            "signer":{"type":"local-jwk","privateKeyRef":"secret:file/signing-key"},
            "audit":{"path":temporary.path().join("audit.jsonl"), "rotateBytes":10485760, "retentionDays":90},
            "authority":{"root":authority,"target":target.id},
            "outboundTls":{"systemRoots":true,"trustProfiles":{}},
            "sourceConnections":connections,
        });
        fs::write(&runtime, serde_json::to_vec(&config).unwrap()).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o400)).unwrap();
        let deployment = DeploymentInputs::load(
            &runtime,
            DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            },
        )
        .unwrap();
        let runtime = EvidenceRuntime::initialize_from_with_authenticator(
            deployment.clone(),
            authenticator(),
        )
        .await
        .unwrap();
        Self {
            http: TestServer::new(build_app(Arc::new(runtime))),
            deployment,
            servers,
            temporary,
            reads: Arc::default(),
            corrupt_audit_at: None,
        }
    }

    async fn send(&self, request: &Value) -> TestResponse {
        let token = access_token(Some(
            json!({"evidence_tags":["standalone-service"],"evidence_audience":AUDIENCE}),
        ));
        self.http
            .post("/v1/evidence")
            .add_header("authorization", format!("Bearer {token}"))
            .json(request)
            .await
    }

    async fn verify(&self, request: &Value, expected: Value) -> String {
        let input = LocalRelyingProcedureInput {
            schema: LOCAL_RELYING_PROCEDURE_INPUT_SCHEMA_V1.into(),
            response_format: LocalResponseFormat::SignedJws,
            requirement: request["requirement"].as_str().unwrap().into(),
            purpose: request["purpose"].as_str().unwrap().into(),
            audience: AUDIENCE.into(),
            subjects: serde_json::from_value(request["subjects"].clone()).unwrap(),
        };
        let procedure = prepare_local_relying_procedure(&self.deployment, &input)
            .await
            .unwrap();
        assert_eq!(
            procedure.issued_by,
            "urn:example:issuer:standalone-evidence"
        );
        assert_eq!(
            procedure.provided_by,
            "urn:example:provider:standalone-evidence"
        );
        assert_eq!(procedure.maximum_assertion_lifetime_seconds, 300);
        let nonce = request["requestNonce"].as_str().unwrap();
        let policy = local_procedure_policy(&procedure, nonce, Utc::now());
        let releases = self.audit().matches("disclosure-release").count();
        let response = self.send(request).await;
        assert_eq!(response.status_code(), 200);
        let evidence =
            verify_flattened_jws(response.as_bytes(), &procedure.trusted_jwks, &policy).unwrap();
        let concept = if input.requirement == MEMBERSHIP {
            "urn:example:concept:household-membership:v1"
        } else {
            "urn:example:concept:residence-region:v1"
        };
        assert_eq!(evidence.supported_values.len(), 1);
        assert_eq!(evidence.supported_values[0].provides_value_for, concept);
        assert_eq!(
            serde_json::to_value(&evidence.supported_values[0].value).unwrap(),
            expected
        );
        let audit = self.audit();
        assert_eq!(audit.matches("disclosure-release").count(), releases + 1);
        let payload = serde_json::to_string(&evidence).unwrap();
        for private in [
            "S-41",
            "S-42",
            "M-01",
            "M-02",
            "M-05",
            "M-A0",
            "HH-007",
            "HH-008",
            "adult",
            "D-7",
            "D-3",
            "D-9",
            "N",
            "S",
            "members",
            "1980-01-01",
            "district_id",
            "householdId",
            "synthetic-address-private-canary",
        ] {
            assert!(
                !payload.contains(&format!("\"{private}\""))
                    && !audit.contains(&format!("\"{private}\"")),
                "private value escaped"
            );
        }
        assert!(!audit.contains(nonce));
        procedure.configuration_revision
    }
}

fn membership(reference: &str) -> Value {
    json!({
        "requirement": MEMBERSHIP,
        "purpose": "membership-check",
        "requestNonce": fresh_nonce(),
        "subjects": [
            {"role": "household", "selector": {
                "profile": "household-by-ref", "values": {"household-ref": reference}
            }},
            {"role": "candidate", "selector": {
                "profile": "member-by-id", "values": {"member-id": "M-02"}
            }}
        ]
    })
}

fn residence() -> Value {
    json!({
        "requirement": RESIDENCE,
        "purpose": "residence-check",
        "requestNonce": fresh_nonce(),
        "subjects": [{"role": "subject", "selector": {
            "profile": "record-by-id", "values": {"record-id": "adult"}
        }}]
    })
}

impl Service {
    fn audit(&self) -> String {
        fs::read_to_string(self.temporary.path().join("audit.jsonl")).unwrap()
    }

    async fn expect_read(&self, endpoint: &str, path: &str, body: Option<Value>, response: Value) {
        let server = &self.servers[endpoint];
        server.reset().await;
        let auth = format!("Bearer synthetic-{endpoint}-credential");
        let path = path.to_owned();
        let audit = self.temporary.path().join("audit.jsonl");
        let prior = fs::read_to_string(&audit)
            .unwrap_or_default()
            .matches("access-attempt")
            .count();
        let reads = Arc::clone(&self.reads);
        let corrupt_audit = self.corrupt_audit_at == Some(endpoint);
        let release_log = audit.clone();
        Mock::given(move |request: &wiremock::Request| {
            request.url.path() == path
                && request.url.query().is_none()
                && request.headers.get_all("authorization").iter().count() == 1
                && request
                    .headers
                    .get("authorization")
                    .is_some_and(|header| header == auth.as_str())
                && request.headers.values().all(|v| {
                    v.to_str().is_ok_and(|value| {
                        ["M-02", "S-41", "S-42", "adult"]
                            .iter()
                            .all(|private| !value.contains(private))
                    })
                })
                && match &body {
                    Some(value) => {
                        request.method == "POST"
                            && serde_json::from_slice::<Value>(&request.body).ok().as_ref()
                                == Some(value)
                    }
                    None => request.method == "GET" && request.body.is_empty(),
                }
                && fs::read_to_string(&audit)
                    .unwrap_or_default()
                    .matches("access-attempt")
                    .count()
                    > prior
        })
        .respond_with(move |_: &wiremock::Request| {
            reads.fetch_add(1, Ordering::SeqCst);
            if corrupt_audit {
                fs::OpenOptions::new()
                    .append(true)
                    .open(&release_log)
                    .unwrap()
                    .write_all(b"{}\n")
                    .unwrap();
            }
            ResponseTemplate::new(200).set_body_json(&response)
        })
        .mount(server)
        .await;
    }

    async fn counts(&self, expected: &[&str]) {
        assert_eq!(
            self.reads.swap(0, Ordering::SeqCst),
            expected.len(),
            "all reads must match endpoint, path, body, credentials and prior audit"
        );
        for (endpoint, server) in &self.servers {
            let requests = server.received_requests().await.unwrap();
            assert_eq!(
                requests.len(),
                usize::from(expected.contains(&endpoint.as_str())),
                "{endpoint}"
            );
        }
    }

    async fn refused(&self, request: &Value, status: u16, code: &str) {
        let releases = self.audit().matches("disclosure-release").count();
        let response = self.send(request).await;
        assert_eq!(response.status_code(), status);
        let problem = response.json::<Value>();
        assert_eq!(problem["code"], code);
        assert!(problem.get("signature").is_none());
        assert_eq!(self.audit().matches("disclosure-release").count(), releases);
    }
}

#[tokio::test]
async fn lookup_resolves_each_household_afresh_and_only_a_complete_bound_roster_can_answer() {
    let service = Service::start("linked-lookups").await;
    let mut full = (0..99).map(|n| format!("M-{n:02}")).collect::<Vec<_>>();
    full.push("M-A0".into());
    let mut oversized = full.clone();
    oversized.push("M-A1".into());
    for (reference, id, returned, members, answer) in [
        (
            "S-41",
            "HH-007",
            "HH-007",
            json!(["M-01", "M-02"]),
            Some(true),
        ),
        ("S-42", "HH-008", "HH-008", json!(["M-02"]), Some(true)),
        ("S-42", "HH-008", "HH-007", json!(["M-02"]), None),
        ("S-41", "HH-007", "HH-007", json!(["M-05"]), Some(false)),
        ("S-41", "HH-007", "HH-007", json!([]), Some(false)),
        ("S-41", "HH-007", "HH-007", json!(full), Some(true)),
        ("S-41", "HH-007", "HH-007", json!(oversized), None),
    ] {
        service
            .expect_read(
                "households",
                "/households/search",
                Some(json!({"householdRef":reference})),
                json!({"total":1,"record":{"householdRef":reference,"id":id}}),
            )
            .await;
        service
            .expect_read(
                "rosters",
                &format!("/households/{id}/members"),
                None,
                json!({"householdId":returned,"complete":true,"members":members}),
            )
            .await;
        let request = membership(reference);
        if let Some(value) = answer {
            service.verify(&request, json!(value)).await;
        } else {
            service.refused(&request, 503, "source.unavailable").await;
        }
        service.counts(&["households", "rosters"]).await;
    }
}

#[tokio::test]
async fn residence_keeps_the_standalone_request_and_concept_with_a_new_definition_revision() {
    let original = Service::start("standalone").await;
    let person = json!({"total": 1, "record": {
        "record_id":"adult", "birth_date":"1980-01-01",
        "residence_region":"north", "address_canary":"synthetic-address-private-canary"
    }});
    original
        .expect_read("register", "/people/adult", None, person)
        .await;
    let original_revision = original.verify(&residence(), json!("north")).await;
    original.counts(&["register"]).await;

    let service = Service::start("linked-lookups").await;
    let mut stale = residence();
    stale["expectedConfigurationRevision"] = json!(original_revision);
    service.refused(&stale, 403, "evidence.denied").await;
    service.counts(&[]).await;
    for (district, returned, code, expected) in [
        ("D-7", "D-7", "N", Some("north")),
        ("D-3", "D-3", "S", Some("south")),
        ("D-7", "D-9", "N", None),
        ("D-7", "D-7", "Z", None),
    ] {
        service
            .expect_read(
                "people",
                "/people/adult",
                None,
                json!({"total":1,"record":{"record_id":"adult","district_id":district}}),
            )
            .await;
        service
            .expect_read(
                "districts",
                &format!("/districts/{district}"),
                None,
                json!({"district_id":returned,"code":code}),
            )
            .await;
        if let Some(region) = expected {
            let revision = service.verify(&residence(), json!(region)).await;
            assert_ne!(revision, original_revision);
        } else {
            service
                .refused(&residence(), 503, "source.unavailable")
                .await;
        }
        service.counts(&["people", "districts"]).await;
    }
}

#[tokio::test]
async fn caller_controls_and_name_only_selectors_never_reach_a_provider() {
    let service = Service::start("linked-lookups").await;
    for field in ["route", "sourceUrl", "agreementId"] {
        let mut request = residence();
        request[field] = json!("unreviewed");
        service
            .refused(&request, 400, "evidence.invalid-request")
            .await;
    }
    let mut denied = residence();
    denied["purpose"] = json!("other-purpose");
    service.refused(&denied, 403, "evidence.denied").await;
    // The name could move between the two households above. Reject the
    // selector itself even if both current rosters would answer true.
    let mut by_name = membership("S-41");
    by_name["subjects"][0]["selector"] = json!({
        "profile": "household-by-name", "values": {"name": "Willow"}
    });
    service.refused(&by_name, 403, "evidence.denied").await;
    service
        .refused(&membership("Willow"), 400, "request.selector-invalid")
        .await;
    service.counts(&[]).await;
    for total in [0, 2] {
        service
            .expect_read(
                "households",
                "/households/search",
                Some(json!({"householdRef":"S-41"})),
                json!({"total":total}),
            )
            .await;
        service
            .refused(&membership("S-41"), 422, "evidence.unavailable")
            .await;
        service.counts(&["households"]).await;
    }
}

#[tokio::test]
async fn access_audit_blocks_both_reads_and_failed_release_withholds_the_answer() {
    let service = Service::start("linked-lookups").await;
    fs::write(service.temporary.path().join("audit.jsonl"), b"{}\n").unwrap();
    service
        .refused(&residence(), 503, "service.unavailable")
        .await;
    service.counts(&[]).await;

    let mut service = Service::start("linked-lookups").await;
    service.corrupt_audit_at = Some("districts");
    service
        .expect_read(
            "people",
            "/people/adult",
            None,
            json!({"total":1,"record":{"record_id":"adult","district_id":"D-7"}}),
        )
        .await;
    service
        .expect_read(
            "districts",
            "/districts/D-7",
            None,
            json!({"district_id":"D-7","code":"N"}),
        )
        .await;
    service
        .refused(&residence(), 503, "service.unavailable")
        .await;
    service.counts(&["people", "districts"]).await;
    assert_eq!(service.audit().matches("access-attempt").count(), 1);
}

#[tokio::test]
async fn malformed_candidate_cannot_turn_into_a_signed_nonmember() {
    let service = Service::start("linked-lookups").await;
    for candidate in ["Jane", "M-a0", "M-0!", "M-é"] {
        service
            .expect_read(
                "households",
                "/households/search",
                Some(json!({"householdRef":"S-41"})),
                json!({"total":1,"record":{"householdRef":"S-41","id":"HH-007"}}),
            )
            .await;
        service
            .expect_read(
                "rosters",
                "/households/HH-007/members",
                None,
                json!({"householdId":"HH-007","complete":true,"members":["M-02"]}),
            )
            .await;
        let mut request = membership("S-41");
        request["subjects"][1]["selector"]["values"]["member-id"] = json!(candidate);
        service.refused(&request, 422, "evidence.unavailable").await;
        service.counts(&["households", "rosters"]).await;
    }
}

#[tokio::test]
async fn missing_candidate_or_malformed_household_never_starts_a_search() {
    let service = Service::start("linked-lookups").await;
    let mut missing = membership("S-41");
    missing["subjects"].as_array_mut().unwrap().pop();
    service.refused(&missing, 403, "evidence.denied").await;
    service
        .refused(&membership("Jane"), 400, "request.selector-invalid")
        .await;
    service.counts(&[]).await;
}
