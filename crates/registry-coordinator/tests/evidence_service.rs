// SPDX-License-Identifier: Apache-2.0
//! Real Evidence binary and Coordinator worker. Only the issuer
//! of synthetic access tokens and the private register are HTTP test doubles.
#![cfg(all(unix, feature = "postgres-test"))]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use chrono::Utc;
use registry_coordinator::{
    adapters::HttpAdapters, definition::Definition, runtime::RuntimeConfig, store::Store,
    worker::Worker,
};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write as _,
    net::{TcpListener, TcpStream},
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use uuid::Uuid;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const REQUIREMENT: &str = "urn:example:requirement:legal-parent-relationship:v1";
const AUDIENCE: &str = "urn:example:audience:standalone-app";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the matching evidence and evidencectl binaries and disposable PostgreSQL"]
async fn independent_enrollment_precedes_signed_two_role_acquisition() {
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let root = temp.path();
    private_dir(root);
    let _cleanup = PrivateScratch(root);
    let office = root.join("office");
    private_dir(&office);
    let register = MockServer::start().await;
    let issuer = MockServer::start().await;
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    let origin = format!("http://{addr}/");
    let provider = Provider::package(
        root,
        "evidence/examples/standalone",
        &addr.to_string(),
        &issuer.uri(),
        &register.uri(),
    );
    let known = provider.enroll("parent");
    let absent = provider.enroll("unlisted");
    assert!(register.received_requests().await.unwrap().is_empty());
    assert!(issuer.received_requests().await.unwrap().is_empty());
    assert!(known["expectedSubjects"][0]["role"] == "child");
    assert!(known["expectedSubjects"][1]["role"] == "candidate-parent");
    assert!(known["expectedSubjects"][1]["binding"] != absent["expectedSubjects"][1]["binding"]);

    let (definition, config, target, question) = office_project(root, &origin, &known);
    write(
        &office.join("membership-token"),
        &access_token(&issuer, AUDIENCE).await,
    );
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").expect("disposable database");
    let namespace = format!("coordinator_{}", Uuid::new_v4().simple());
    let store = Arc::new(Store::connect(&url, &namespace).await.unwrap());
    store.migrate().await.unwrap();
    let digest = config.binding_digest_for(&definition.workflow).unwrap();
    drop(reservation);
    let _service = provider.start(addr);
    let mut releases = 0;
    for (case, candidate, expected) in [
        ("positive", "parent", Some("parent")),
        ("negative", "unlisted", Some("nonparent")),
        ("other-same-answer", "second-parent", None),
        ("incomplete", "parent", None),
        ("wrong-private-record", "parent", None),
        ("unbound", "parent", None),
    ] {
        let input = json!({"application":case,"revision":"2"});
        let run = store
            .admit(&definition, input.clone(), "producer", case, &digest)
            .await
            .unwrap();
        let pins = if case == "negative" { &absent } else { &known };
        let record = json!({"runId":run,"step":"check","submission":input,
            "expiresAt":Utc::now()+chrono::Duration::minutes(5),
            "subjects":[{"role":"child","selector":"child","binding":pins["expectedSubjects"][0]["binding"]},
            {"role":"candidate-parent","selector":candidate,"binding":pins["expectedSubjects"][1]["binding"]}]});
        let records = if case == "unbound" {
            json!([])
        } else {
            json!([record])
        };
        write(
            &office.join("confirmed-submissions"),
            &json!({"target":target,"question":question,"records":records}).to_string(),
        );

        let record_id = if case == "wrong-private-record" {
            "another-child"
        } else {
            "child"
        };
        Mock::given(method("GET")).and(path("/parents/child"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"total":1,
                "record":{"record_id":record_id,"complete":case!="incomplete","parents":["parent","second-parent"]}})))
            .mount(&register).await;
        for _ in 0..5 {
            let worker = Worker::new(store.clone(), Arc::new(HttpAdapters::new(&config).unwrap()));
            if !worker.tick().await.unwrap() {
                break;
            }
        }
        let status = store.status(run).await.unwrap();
        let requests = register.received_requests().await.unwrap();
        assert_eq!(requests.len(), usize::from(case != "unbound"), "{case}");
        for request in requests {
            assert_eq!(request.url.path(), "/parents/child");
            assert!(request.url.query().is_none() && request.body.is_empty());
        }
        register.reset().await;
        assert_eq!(status.outcome.as_deref(), expected, "{case}");
        if expected.is_none() {
            assert_eq!(status.state, "attention", "{case}");
        }
        // The other candidate really did receive a signed positive response.
        // Only the independently established candidate pin prevented its use.
        releases += usize::from(expected.is_some() || case == "other-same-answer");
        assert_eq!(
            provider.audit_count("disclosure-release"),
            releases,
            "{case}"
        );
    }
}

fn office_project(
    root: &Path,
    origin: &str,
    pins: &Value,
) -> (Definition, RuntimeConfig, Value, Value) {
    let sample = products().join("coordinator/examples/household-membership");
    let project = root.join("relationship");
    private_dir(&project);
    let office = root.join("office");
    write(
        &office.join("membership-public-keys"),
        &pins["trustedJwks"].to_string(),
    );
    let key = pins["trustedJwks"]["keys"][0]["kid"].as_str().unwrap();
    let household = pins["requirement"] == "urn:example:household-membership:v1";
    let (issuer, authority, audience) = if household {
        (
            "urn:example:household-register",
            "urn:example:household-authority",
            OFFICE,
        )
    } else {
        (
            "urn:example:issuer:standalone-evidence",
            "urn:example:provider:standalone-evidence",
            AUDIENCE,
        )
    };
    let target = json!({"baseUrl":origin,"issuedBy":issuer,
        "providedBy":authority,"audience":audience,
        "trustedKeyId":key,"assuranceProfile":"local"});
    let config_file = root.join("runtime.yaml");
    let config = fs::read_to_string(sample.join("runtime.yaml"))
        .unwrap()
        .replace(
            "/run/registry-coordinator/secrets",
            office.to_str().unwrap(),
        )
        .replace("http://127.0.0.1:9011/", origin)
        .replace(
            "urn:example:household-register",
            target["issuedBy"].as_str().unwrap(),
        )
        .replace(
            "urn:example:household-authority",
            target["providedBy"].as_str().unwrap(),
        )
        .replace("urn:example:membership-office", audience)
        .replace(&"A".repeat(43), key);
    write(&config_file, &config);
    let config = RuntimeConfig::load_with_posture(
        &config_file,
        DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        },
    )
    .unwrap();
    let bytes = fs::read(sample.join("workflow.yaml")).unwrap();
    let mut workflow = registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(&bytes)
        .unwrap()
        .unwrap()
        .to_json_value();
    if household {
        let question = &mut workflow["operations"]["check-membership"]["evidence"];
        question["configurationRevision"] = pins["configurationRevision"].clone();
        let question = question.clone();
        write(
            &project.join("workflow.yaml"),
            &serde_norway::to_string(&workflow).unwrap(),
        );
        fs::copy(
            sample.join("procedure.bpmn"),
            project.join("procedure.bpmn"),
        )
        .unwrap();
        return (
            Definition::load(&project).unwrap(),
            config,
            target,
            question,
        );
    }
    let question = json!({"requirement":REQUIREMENT,"purpose":"relationship-check",
        "evidenceType":"urn:example:evidence-type:legal-parent-relationship:v1",
        "configurationRevision":pins["configurationRevision"],"maximumObservationAgeSeconds":60,
        "concept":"urn:example:concept:legal-parent-relationship:v1",
        "subjects":[{"role":"child","profile":"record-by-id","field":"record-id"},
                    {"role":"candidate-parent","profile":"record-by-id","field":"record-id"}]});
    workflow["operations"]["check-membership"]["evidence"] = question.clone();
    workflow["project"]["label"] = json!("Check legal parent relationship");
    workflow["project"]["id"] = json!("legal-parent");
    let flow = &mut workflow["workflow"];
    flow["bindings"]["member"]["outcome"] = json!("parent");
    flow["bindings"]["nonmember"]["outcome"] = json!("nonparent");
    flow["outcomes"] = json!({"parent":{"type":"null"},"nonparent":{"type":"null"}});
    write(
        &project.join("workflow.yaml"),
        &serde_norway::to_string(&workflow).unwrap(),
    );
    let diagram = fs::read_to_string(sample.join("procedure.bpmn"))
        .unwrap()
        .replace("household membership", "legal parent relationship")
        .replace("Household authority", "Civil registrar")
        .replace("Household and candidate", "Child and candidate parent")
        .replace("household authority", "civil registrar")
        .replace("a member", "a legal parent")
        .replace("name=\"Member\"", "name=\"Legal parent\"");
    write(&project.join("procedure.bpmn"), &diagram);
    (
        Definition::load(&project).unwrap(),
        config,
        target,
        question,
    )
}

async fn access_token(issuer: &MockServer, audience: &str) -> String {
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    Mock::given(method("GET"))
        .and(path("/oauth2/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys":[key.public()]})))
        .mount(issuer)
        .await;
    let now = Utc::now().timestamp();
    let claims = json!({"iss": issuer.uri(),"aud":"urn:example:resource:standalone-evidence",
        "sub":"urn:registrystack:evidence:local:client:example-caller","client_id":"example-caller",
        "scope":"evidence:request","iat":now-1,"exp":now+180,"registry_actor_kind":"service",
        "evidence_tags":["standalone-service"],"evidence_audience":audience});
    let header = json!({"alg":"ES256","kid":key.kid,"typ":"at+jwt"});
    let data = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string())
    );
    format!(
        "{data}.{}",
        B64.encode(sign(data.as_bytes(), &key).unwrap())
    )
}

struct Provider {
    binary: PathBuf,
    runtime: PathBuf,
    generated: PathBuf,
}

impl Provider {
    fn package(root: &Path, source: &str, addr: &str, issuer: &str, register: &str) -> Self {
        let bin = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_owned();
        let binary = bin.join("evidence");
        let ctl = || {
            let mut cmd = Command::new(bin.join("evidencectl"));
            cmd.env("EVIDENCE_BIN", &binary);
            cmd
        };
        let project = root.join("provider");
        copy(&products().join(source), &project);
        let target = project.join("local-target.yaml");
        let settings = fs::read_to_string(&target)
            .unwrap()
            .replace("127.0.0.1:8080", addr)
            .replace("http://127.0.0.1:8081", register)
            .replace("http://127.0.0.1:8082", issuer)
            .replace("- RS256", "- ES256");
        write(&target, &settings);
        let generated = project.join(".generated");
        let secrets = generated.join("secrets");
        checked(
            ctl()
                .args(["keygen", "signing", "--output-dir"])
                .arg(&secrets),
            "signing",
        );
        for (kind, name) in [
            ("secret", "audit-hmac-key"),
            ("secret", "subject-binding-hmac-key"),
            ("token", "synthetic-source-token"),
        ] {
            checked(
                ctl()
                    .args(["keygen", kind, "--output"])
                    .arg(secrets.join(name)),
                "keygen",
            );
        }
        let candidate = root.join("candidate");
        checked(
            ctl()
                .args(["package", "--posture", "development"])
                .arg(&project)
                .arg("--target")
                .arg(&target)
                .arg("--output")
                .arg(&candidate),
            "package",
        );
        copy(&candidate.join("bundle"), &generated.join("package"));
        set_directory_mode(&generated.join("package"), 0o500);
        private_dir(&generated.join("audit"));
        private_dir(&generated.join("authority"));
        let runtime = candidate.join("runtime.yaml");
        checked(
            Command::new(&binary)
                .args([
                    "authority",
                    "activate",
                    "--posture",
                    "development",
                    "--runtime-config",
                ])
                .arg(&runtime)
                .arg("--document")
                .arg(candidate.join("compiled-authority.yaml")),
            "activate",
        );
        Self {
            binary,
            runtime,
            generated,
        }
    }

    // Run by the synthetic provider's enrollment office, offline and before
    // service startup. No provider key or receiver credential goes to the project.
    fn enroll(&self, candidate: &str) -> Value {
        self.offline_pins(json!({"schema":"registry.evidence.local-relying-procedure-input/v1",
            "responseFormat":"signed-jws","requirement":REQUIREMENT,"purpose":"relationship-check",
            "audience":AUDIENCE,"subjects":[
            {"role":"child","selector":{"profile":"record-by-id","values":{"record-id":"child"}}},
            {"role":"candidate-parent","selector":{"profile":"record-by-id","values":{"record-id":candidate}}}]}))
    }
    fn offline_pins(&self, request: Value) -> Value {
        let file = self.generated.join("enroll.json");
        write(&file, &request.to_string());
        let data = checked(
            Command::new(&self.binary)
                .args([
                    "prepare-local-relying-procedure",
                    "--posture",
                    "development",
                    "--runtime-config",
                ])
                .arg(&self.runtime)
                .arg("--input")
                .arg(file),
            "enrollment",
        );
        serde_json::from_slice(&data).unwrap()
    }

    fn start(&self, addr: std::net::SocketAddr) -> Service {
        let mut service = Service(
            Command::new(&self.binary)
                .args(["serve", "--posture", "development", "--runtime-config"])
                .arg(&self.runtime)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let until = Instant::now() + Duration::from_secs(15);
        while TcpStream::connect(addr).is_err() {
            assert!(
                Instant::now() < until && service.0.try_wait().unwrap().is_none(),
                "Evidence startup"
            );
            std::thread::sleep(Duration::from_millis(40));
        }
        service
    }

    fn audit_count(&self, phase: &str) -> usize {
        fs::read_to_string(self.generated.join("audit/evidence.jsonl"))
            .unwrap()
            .lines()
            .filter(|line| serde_json::from_str::<Value>(line).unwrap()["record"]["phase"] == phase)
            .count()
    }
}

struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn checked(command: &mut Command, label: &str) -> Vec<u8> {
    let result = command
        .output()
        .expect("build matching evidence and evidencectl binaries");
    assert!(result.status.success(), "{label} failed");
    result.stdout
}
fn products() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products")
}
// The test owns both copies of the read-only package. Restore owner
// access to temporary directories only, so TempDir can remove them.
struct PrivateScratch<'a>(&'a Path);
impl Drop for PrivateScratch<'_> {
    fn drop(&mut self) {
        set_directory_mode(self.0, 0o700);
    }
}
fn set_directory_mode(root: &Path, mode: u32) {
    fs::set_permissions(root, fs::Permissions::from_mode(mode)).unwrap();
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            set_directory_mode(&entry.path(), mode);
        }
    }
}
fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
fn copy(src: &Path, dest: &Path) {
    private_dir(dest);
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dest.join(entry.file_name());
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &target);
        } else {
            assert!(entry.file_type().unwrap().is_file());
            fs::copy(entry.path(), target).unwrap();
        }
    }
}
fn write(path: &Path, text: &str) {
    fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

const OFFICE: &str = "urn:example:membership-office";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the matching evidence and evidencectl binaries and disposable PostgreSQL"]
async fn two_households_require_the_exact_checked_roster_even_when_both_contain_the_candidate() {
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let root = temp.path();
    private_dir(root);
    let _cleanup = PrivateScratch(root);
    let office = root.join("office");
    private_dir(&office);
    let register = MockServer::start().await;
    let issuer = MockServer::start().await;
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    let provider = Provider::package(
        root,
        "evidence/fixtures/household-membership",
        &addr.to_string(),
        &issuer.uri(),
        &register.uri(),
    );
    let enroll = |selector: &str, candidate: &str| {
        provider.offline_pins(json!({
        "schema":"registry.evidence.local-relying-procedure-input/v1","responseFormat":"signed-jws",
        "requirement":"urn:example:household-membership:v1","purpose":"confirm-membership","audience":OFFICE,
        "subjects":[{"role":"household","selector":{"profile":"scoped-household","values":{"household-id":selector}}},
        {"role":"candidate","selector":{"profile":"scoped-person","values":{"person-id":candidate}}}]}))
    };
    let first = enroll("scope-a", "person-x");
    let second = enroll("scope-b", "person-x");
    let absent = enroll("scope-b", "person-y");
    assert!(first["expectedSubjects"][0]["binding"] != second["expectedSubjects"][0]["binding"]);
    assert!(second["expectedSubjects"][1]["binding"] != absent["expectedSubjects"][1]["binding"]);
    assert!(register.received_requests().await.unwrap().is_empty());
    let (definition, config, target, question) =
        office_project(root, &format!("http://{addr}/"), &second);
    write(
        &office.join("membership-token"),
        &access_token(&issuer, OFFICE).await,
    );
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").unwrap();
    let store = Arc::new(
        Store::connect(&url, &format!("coordinator_{}", Uuid::new_v4().simple()))
            .await
            .unwrap(),
    );
    store.migrate().await.unwrap();
    let digest = config.binding_digest_for(&definition.workflow).unwrap();
    drop(reservation);
    let _service = provider.start(addr);
    let mut accesses = 0;
    let mut releases = 0;
    for (case, expected) in [
        ("first", Some("member")),
        ("second", Some("member")),
        ("absent", Some("nonmember")),
        ("stale-reference", None),
        ("wrong-reply", None),
        ("incomplete", None),
        ("ambiguous", None),
        ("wrong-snapshot", None),
        ("wrong-household-pin", None),
        ("unbound", None),
    ] {
        let (selector, id) = if case == "first" {
            ("scope-a", "HH-007")
        } else {
            ("scope-b", "HH-008")
        };
        let (candidate, pins) = match case {
            "first" | "wrong-household-pin" => ("person-x", &first),
            "absent" => ("person-y", &absent),
            _ => ("person-x", &second),
        };
        let input = json!({"application":case,"revision":"2"});
        let run = store
            .admit(&definition, input.clone(), "producer", case, &digest)
            .await
            .unwrap();
        let record = json!({"runId":run,"step":"check","submission":input,"expiresAt":Utc::now()+chrono::Duration::minutes(5),
            "subjects":[{"role":"household","selector":selector,"binding":pins["expectedSubjects"][0]["binding"]},
                {"role":"candidate","selector":candidate,"binding":pins["expectedSubjects"][1]["binding"]}]});
        let records = if case == "unbound" {
            json!([])
        } else {
            json!([record])
        };
        write(
            &office.join("confirmed-submissions"),
            &json!({"target":target,"question":question,"records":records}).to_string(),
        );
        let resolve = format!("/resolve/{selector}");
        let roster = format!("/roster/{id}");
        let link = if case == "stale-reference" {
            "HH-007"
        } else {
            id
        };
        let total = if case == "ambiguous" { 2 } else { 1 };
        Mock::given(method("GET")).and(path(resolve.as_str()))
            .respond_with(ResponseTemplate::new(200).insert_header("x-private-canary","private")
                .set_body_json(json!({"total":total,"selector":selector,"id":id,"link":link,"snapshot":"v4"}))).mount(&register).await;
        for key in ["HH-007", "HH-008"] {
            let reply = if case == "wrong-reply" { "HH-007" } else { key };
            let snapshot = if case == "wrong-snapshot" { "v3" } else { "v4" };
            Mock::given(method("GET"))
                .and(path(format!("/roster/{key}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"id":reply,"snapshot":snapshot,
                    "complete":case!="incomplete","members":["person-x","private-canary"]})),
                )
                .mount(&register)
                .await;
        }
        for _ in 0..5 {
            let worker = Worker::new(store.clone(), Arc::new(HttpAdapters::new(&config).unwrap()));
            if !worker.tick().await.unwrap() {
                break;
            }
        }
        let requests = register.received_requests().await.unwrap();
        let expected_reads = match case {
            "unbound" => vec![],
            "stale-reference" | "ambiguous" => vec![resolve],
            _ => vec![resolve, roster],
        };
        assert_eq!(requests.len(), expected_reads.len(), "{case}");
        for (request, expected_path) in requests.iter().zip(expected_reads) {
            assert!(request.url.path() == expected_path, "{case}");
            assert!(request.body.is_empty() && request.url.query().is_none());
            assert!(!request.headers.contains_key("x-private-canary"));
        }
        register.reset().await;
        let status = store.status(run).await.unwrap();
        assert_eq!(status.outcome.as_deref(), expected, "{case}");
        if expected.is_none() {
            assert_eq!(status.state, "attention", "{case}");
        }
        accesses += usize::from(case != "unbound");
        releases += usize::from(expected.is_some() || case == "wrong-household-pin");
        assert_eq!(provider.audit_count("access-attempt"), accesses, "{case}");
        assert_eq!(
            provider.audit_count("disclosure-release"),
            releases,
            "{case}"
        );
    }
}
