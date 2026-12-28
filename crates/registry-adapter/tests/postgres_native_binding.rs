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
use std::io::{BufRead, BufReader, Write};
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
        let mut child = Command::new("python3")
            .arg(fixture().join("partner.py"))
            .env("EXPECTED_AUTHORIZATION", served_harness::expected_basic())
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
    async fn serve(&self, database: &str) -> Served {
        Served::start_with_pack_endpoint_credential_and_database(
            &self.origin,&fixture(),&fixture().join("pack.yaml"),"partner",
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
        let path = match method {
            "GET" => format!("{CREATE}/by-request/{key}"),
            "PUT" => format!("{CREATE}/by-request/{key}/settle"),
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
    let mut partner = Partner::start();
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
    assert_eq!(fresh.send(&service, "GET", &late, b"").0, 404);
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
