// SPDX-License-Identifier: Apache-2.0
//! Native machine grants are narrower than discovering a read-only gateway.
#![cfg(feature = "postgres-test")]

#[allow(dead_code)]
#[path = "support/served/mod.rs"]
mod served_harness;

use registry_adapter::engine::effective_contract::WELL_KNOWN_PATH;
use served_harness::{upstream::UpstreamDouble, Served};

const PROFILE: &str = "x-registry-adapter-native-profile";
const PIN: &str = "x-registry-adapter-native-binding";

#[tokio::test]
async fn gateway_discovery_cannot_attest_a_single_send_or_an_ungranted_profile() {
    let source = UpstreamDouble::start();
    let service = Served::start(&source.url("")).await;
    let token = service.token("records.write");
    let (status, headers, _) = service.get(WELL_KNOWN_PATH, Some(&token));
    assert_eq!(status, 200);
    assert!(!headers.to_lowercase().contains(PIN));
    for profile in ["records-writer", "missing"] {
        let (status, headers, _) = service.request(
            "GET",
            WELL_KNOWN_PATH,
            Some(&token),
            &[(PROFILE, profile)],
            &[],
        );
        assert_eq!(
            status, 412,
            "a different grant or redelivery is not a single-send contract"
        );
        assert!(!headers.to_lowercase().contains(PIN));
    }
    assert_eq!(source.request_count(), 0);
}

use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../products/adapter/fixtures/inspection")
}

struct Partner {
    child: Child,
    replies: BufReader<ChildStdout>,
    origin: String,
}

impl Partner {
    fn start() -> Self {
        Self::with_ledger(std::path::Path::new(":memory:"))
    }

    fn with_ledger(path: &std::path::Path) -> Self {
        let mut child = Command::new("python3")
            .arg(fixture().join("partner.py"))
            .env_clear()
            .env("EXPECTED_AUTHORIZATION", served_harness::expected_basic())
            .env("INSPECTION_LEDGER", path)
            .stdout(Stdio::piped())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut replies = BufReader::new(child.stdout.take().unwrap());
        let mut origin = String::new();
        replies.read_line(&mut origin).unwrap();
        assert!(origin.starts_with("http://127.0.0.1:"));
        Self {
            child,
            replies,
            origin: origin.trim().to_owned(),
        }
    }
    fn counts(&mut self) -> Value {
        writeln!(self.child.stdin.as_mut().unwrap(), "counts").unwrap();
        let mut line = String::new();
        self.replies.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
    // A packet from an earlier handoff can already be in flight when
    // custody begins. Exercise the partner's real key ledger independently
    // of the facade's local replay table, without modifying either store.
    fn prior_packet(&self, key: &str, body: &[u8]) -> Vec<u8> {
        let port: u16 = self
            .origin
            .strip_prefix("http://127.0.0.1:")
            .unwrap()
            .parse()
            .unwrap();
        let mut connection =
            std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        connection
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        write!(connection,
            "POST /visits HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {}\r\nIdempotency-Key: {key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            served_harness::expected_basic(),body.len()).unwrap();
        connection.write_all(body).unwrap();
        let mut reply = Vec::new();
        connection.take(8192).read_to_end(&mut reply).unwrap();
        reply
    }

    async fn serve(&self, database: &str) -> Served {
        self.serve_project(database, &fixture()).await
    }

    async fn serve_project(&self, database: &str, project: &std::path::Path) -> Served {
        Served::start_with_pack_endpoint_credential_and_database(
            &self.origin,
            project,
            &fixture().join("pack.yaml"),
            "partner",
            "      type: basic\n      usernameRef: secret:env/TEST_UPSTREAM_USERNAME\n      passwordRef: secret:env/TEST_UPSTREAM_PASSWORD\n",
            database,
        ).await
    }
}
impl Drop for Partner {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v.trim()))
}

const ACCESS: &str = "inspector";
const SCOPE: &str = "inspection.book";
const CREATE: &str = "/v1/inspection/book";

struct Grant {
    token: String,
    digest: String,
    binding: String,
}
impl Grant {
    fn get(service: &Served) -> Self {
        let token = service.token(SCOPE);
        let (status, head, body) = service.request(
            "GET",
            WELL_KNOWN_PATH,
            Some(&token),
            &[(PROFILE, ACCESS)],
            &[],
        );
        assert_eq!(status, 200);
        assert_eq!(
            header(&head, "x-registry-adapter-retention-seconds"),
            Some("86400")
        );
        let digest = body["digest"].as_str().unwrap().to_owned();
        let binding = header(&head, PIN).unwrap().to_owned();
        Self {
            token,
            digest,
            binding,
        }
    }

    fn send(&self, service: &Served, method: &str, key: &str, body: &[u8]) -> (u16, Value) {
        let segment = key.strip_prefix("sha256:").unwrap();
        let path = match method {
            "GET" => format!("{CREATE}/by-request/{segment}"),
            "PUT" => format!("{CREATE}/by-request/{segment}/settle"),
            "POST" => CREATE.to_owned(),
            _ => unreachable!(),
        };
        let mut headers = vec![
            (PROFILE, ACCESS),
            (PIN, self.binding.as_str()),
            ("x-registry-adapter-contract", self.digest.as_str()),
        ];
        if method != "GET" {
            headers.extend([
                ("Idempotency-Key", key),
                ("Content-Type", "application/json"),
            ]);
        }
        let (status, _, reply) = service.request(method, &path, Some(&self.token), &headers, body);
        (status, reply)
    }
}

fn request(key: &str, reference: &str) -> (Vec<u8>, String) {
    let source = json!({"applicationRef":reference,"requestKey":key});
    let digest = sha256_uri(&serde_json::to_vec(&source).unwrap());
    (
        serde_json::to_vec(&json!({"request":{"application_ref":reference}})).unwrap(),
        digest,
    )
}

fn close(digest: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"request":{"request_digest":digest}})).unwrap()
}

#[tokio::test]
async fn by_key_commit_proof_survives_restart_and_settlement_prevents_a_late_create() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("receipts.db");
    let mut partner = Partner::with_ledger(&ledger);
    let database = served_harness::schema_url().await;
    let service = partner.serve(&database).await;
    let grant = Grant::get(&service);
    let key = sha256_uri(b"create");
    let (body, digest) = request(&key, "synthetic-private");
    let (status, receipt) = grant.send(&service, "POST", &key, &body);
    assert_eq!(status, 201);
    assert_eq!(
        receipt,
        json!({"receipt":{"request_key":key,"request_digest":digest,"id":"visit-1","source_status":201}})
    );
    assert_eq!(
        grant.send(&service, "POST", &key, &body),
        (status, receipt.clone())
    );
    let mut changed = body.clone();
    changed.push(b' ');
    assert_eq!(grant.send(&service, "POST", &key, &changed).0, 422);
    assert_eq!(
        grant
            .send(&service, "POST", &key, &request(&key, "different").0)
            .0,
        422
    );
    let journal = serde_json::to_string(&service.audit_entries()).unwrap();
    assert!(
        !journal.contains("synthetic-private")
            && !journal.contains(&grant.token)
            && !journal.contains(&key)
    );
    drop(service);
    let service = partner.serve(&database).await;
    let fresh = Grant::get(&service);
    assert_eq!(fresh.binding, grant.binding);
    assert_eq!(
        fresh.send(&service, "POST", &key, &body),
        (status, receipt.clone())
    );
    let mut observed = receipt;
    observed["receipt"]["source_status"] = json!(200);
    assert_eq!(
        fresh.send(&service, "GET", &key, b""),
        (200, observed.clone())
    );
    assert_eq!(
        fresh.send(&service, "PUT", &key, &close(&digest)),
        (200, observed)
    );
    let late = sha256_uri(b"late");
    let (body, digest) = request(&late, "stopped");
    assert_eq!(
        fresh.send(&service, "GET", &late, b""),
        (200, json!({"receipt":{"source_status":404}}))
    );
    let retired = fresh.send(&service, "PUT", &late, &close(&digest));
    assert_eq!(
        retired,
        (
            200,
            json!({"receipt":{"request_key":late,"request_digest":digest,"code":"key_retired","source_status":410}})
        )
    );
    assert_eq!(fresh.send(&service, "PUT", &late, &close(&digest)), retired);
    // Simulate a delayed packet from before Stop. Only the partner can fence it.
    assert_ne!(fresh.send(&service, "POST", &late, &body).0, 201);
    let counts = partner.counts();
    assert_eq!(
        counts,
        json!({"creates":2,"lookups":2,"settles":2,"bookings":1,"retired":1})
    );
    // Crash the partner too. Redeliver both packets directly to its
    // reopened ledger, independent of any previous facade replay cache.
    drop(service);
    drop(partner);
    let mut restarted = Partner::with_ledger(&ledger);
    for (key, reference, expected) in [
        (&key, "synthetic-private", "HTTP/1.0 409 "),
        (&late, "stopped", "HTTP/1.0 410 "),
    ] {
        let packet =
            serde_json::to_vec(&json!({"applicationRef":reference,"requestKey":key})).unwrap();
        assert!(restarted
            .prior_packet(key, &packet)
            .starts_with(expected.as_bytes()));
    }
    let counts = restarted.counts();
    assert_eq!(counts["bookings"], 1);
    assert_eq!(counts["retired"], 1);
}

#[tokio::test]
async fn grants_and_source_identity_are_checked_before_disclosure() {
    let mut partner = Partner::start();
    let database = served_harness::schema_url().await;
    let service = partner.serve(&database).await;
    let mut grant = Grant::get(&service);
    let key = sha256_uri(b"grant");
    let (body, _) = request(&key, "sensitive");
    grant.token = service.token("unrelated");
    assert_eq!(grant.send(&service, "POST", &key, &body).0, 403);
    assert_eq!(
        service
            .request(
                "GET",
                WELL_KNOWN_PATH,
                Some(&grant.token),
                &[(PROFILE, ACCESS)],
                &[]
            )
            .0,
        412
    );
    grant.token = service.token_for("changed", SCOPE);
    assert_eq!(grant.send(&service, "POST", &key, &body).0, 412);
    grant.token = service.token(SCOPE);
    for headers in [
        vec![(PROFILE, ACCESS), (PROFILE, ACCESS)],
        vec![(PIN, grant.binding.as_str())],
        vec![(PROFILE, ACCESS), ("x-registry-adapter-contract", "wrong")],
    ] {
        let (status, head, _) =
            service.request("GET", WELL_KNOWN_PATH, Some(&grant.token), &headers, &[]);
        assert_eq!(status, 412);
        assert!(header(&head, PIN).is_none());
    }
    for headers in [
        vec![(PROFILE, ACCESS)],
        vec![(PROFILE, ACCESS), (PIN, grant.binding.as_str())],
        vec![
            (PIN, grant.binding.as_str()),
            ("x-registry-adapter-contract", grant.digest.as_str()),
        ],
    ] {
        assert_eq!(
            service
                .request("POST", CREATE, Some(&grant.token), &headers, b"malformed")
                .0,
            412
        );
    }
    let pin = grant.binding.clone();
    grant.binding = sha256_uri(b"wrong");
    assert_eq!(grant.send(&service, "POST", &key, &body).0, 412);
    grant.binding = pin;
    let mut other = Partner::start();
    let changed = other.serve(&database).await;
    grant.token = changed.token(SCOPE);
    assert_eq!(grant.send(&changed, "POST", &key, &body).0, 412);
    assert_eq!(partner.counts()["creates"], 0);
    assert_eq!(other.counts()["creates"], 0);
}

#[tokio::test]
async fn lost_reply_is_locally_replayed_without_resending_and_lookup_recovers_the_receipt() {
    let mut partner = Partner::start();
    let database = served_harness::schema_url().await;
    let service = partner.serve(&database).await;
    let grant = Grant::get(&service);
    let key = sha256_uri(b"unknown");
    let (body, digest) = request(&key, "lost");
    let first = grant.send(&service, "POST", &key, &body);
    assert_eq!(first.0, 502);
    assert!(first.1.get("receipt").is_none());
    drop(service);
    let service = partner.serve(&database).await;
    let fresh = Grant::get(&service);
    assert_eq!(fresh.binding, grant.binding);
    assert_eq!(
        fresh.send(&service, "GET", &key, b""),
        (200, json!({"receipt":{"source_status":404}}))
    );
    let duplicate = fresh.send(&service, "POST", &key, &body);
    assert_eq!(duplicate, first);
    assert!(duplicate.1.get("receipt").is_none());
    assert_eq!(partner.counts()["creates"], 1);
    let receipt = json!({"receipt":{"request_key":key,"request_digest":digest,"id":"visit-1","source_status":200}});
    assert_eq!(
        fresh.send(&service, "GET", &key, b""),
        (200, receipt.clone())
    );
    assert_eq!(
        fresh.send(&service, "PUT", &key, &close(&digest)),
        (200, receipt)
    );
    assert_eq!(
        partner.counts(),
        json!({"creates":1,"lookups":2,"settles":1,"bookings":1,"retired":0})
    );
}

#[tokio::test]
#[ignore = "set ADAPTER_FLOW_TEST_BIN to the separately built registry-flow-host library test binary"]
async fn installed_flow_owner_over_native_adapter() {
    let mut partner = Partner::start();
    let database = served_harness::schema_url().await;
    let saved = tempfile::tempdir().unwrap();
    let mut binding = None;
    for phase in ["send", "recover"] {
        let service = partner.serve(&database).await;
        let grant = Grant::get(&service);
        if let Some(expected) = &binding {
            assert_eq!(expected, &grant.binding);
        }
        binding = Some(grant.binding.clone());
        let status = Command::new(
            std::env::var_os("ADAPTER_FLOW_TEST_BIN").expect("build the Flow host tests first"),
        )
        .args(["--ignored", "--exact", "adapter::tests::live"])
        .current_dir(saved.path())
        .env_clear()
        .env("INSPECTION_PORT", service.port.to_string())
        .env("INSPECTION_TOKEN", grant.token)
        .env("INSPECTION_REVOKED", service.token("unrelated"))
        .env("INSPECTION_PHASE", phase)
        .env("INSPECTION_CONTRACT", grant.digest)
        .env("INSPECTION_PIN", grant.binding)
        .status()
        .unwrap();
        assert!(status.success());
        if phase == "send" {
            assert_eq!(
                partner.counts(),
                json!({"creates":1,"lookups":0,"settles":0,"bookings":1,"retired":0})
            );
        }
    }
    assert_eq!(
        partner.counts(),
        json!({"creates":3,"lookups":3,"settles":2,"bookings":2,"retired":1})
    );
}

#[tokio::test]
async fn missed_lookup_and_real_source_duplicate_recover_only_the_original_proof() {
    let mut partner = Partner::start();
    let database = served_harness::schema_url().await;
    let service = partner.serve(&database).await;
    let grant = Grant::get(&service);
    let key = sha256_uri(b"in-flight");
    let (body, digest) = request(&key, "lost");
    let mut original =
        serde_json::to_vec(&json!({"applicationRef":"lost","requestKey":key})).unwrap();
    assert!(partner.prior_packet(&key, &original).is_empty());
    assert_eq!(
        grant.send(&service, "GET", &key, b""),
        (200, json!({"receipt":{"source_status":404}}))
    );
    let duplicate = grant.send(&service, "POST", &key, &body);
    assert_eq!(
        duplicate,
        (
            201,
            json!({"receipt":{"request_key":key,"request_digest":digest,"code":"duplicate_key","source_status":409}})
        )
    );
    assert_eq!(grant.send(&service, "POST", &key, &body), duplicate);
    original.push(b' ');
    assert!(partner
        .prior_packet(&key, &original)
        .starts_with(b"HTTP/1.0 422 "));
    let receipt = json!({"receipt":{"request_key":key,"request_digest":digest,"id":"visit-1","source_status":200}});
    assert_eq!(
        grant.send(&service, "GET", &key, b""),
        (200, receipt.clone())
    );
    assert_eq!(
        grant.send(&service, "PUT", &key, &close(&digest)),
        (200, receipt)
    );
    assert_eq!(
        partner.counts(),
        json!({"creates":3,"lookups":2,"settles":1,"bookings":1,"retired":0})
    );
}

#[tokio::test]
async fn a_larger_send_budget_or_an_incomplete_grant_never_issues_a_native_pin() {
    let mut partner = Partner::start();
    let project = std::fs::read_to_string(fixture().join("project.yaml")).unwrap();
    for change in [
        project.replacen("maximumUpstreamCalls: 1", "maximumUpstreamCalls: 2", 1),
        project.replace("[inspection, lookup, settle]", "[inspection, lookup]"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("project.yaml"), change).unwrap();
        std::fs::copy(
            fixture().join("profile.yaml"),
            directory.path().join("profile.yaml"),
        )
        .unwrap();
        let database = served_harness::schema_url().await;
        let service = partner.serve_project(&database, directory.path()).await;
        let token = service.token(SCOPE);
        assert_eq!(service.get(WELL_KNOWN_PATH, Some(&token)).0, 200);
        let (status, headers, _) = service.request(
            "GET",
            WELL_KNOWN_PATH,
            Some(&token),
            &[(PROFILE, ACCESS)],
            &[],
        );
        assert_eq!(status, 412);
        assert!(header(&headers, PIN).is_none());
    }
    assert_eq!(
        partner.counts(),
        json!({"creates":0,"lookups":0,"settles":0,"bookings":0,"retired":0})
    );
}
