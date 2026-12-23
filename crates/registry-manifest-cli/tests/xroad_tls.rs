// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)] // Production secret-file checks require Unix ownership and permissions.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::{rustls::ServerConfig, TlsAcceptor};

const CLIENT: &str = "DEV:GOV:123:Registry";
const SERVICE: &str = "DEV:GOV:123:Registry:status";
const DESCRIPTIONS: &str = "/api/v1/clients/DEV:GOV:123:Registry/service-descriptions";
const ENDPOINTS: &str = "/api/v1/services/DEV:GOV:123:Registry:status/endpoints";
const CLIENTS: &str = "/api/v1/services/DEV:GOV:123:Registry:status/service-clients";
const URL: &str = "https://example.org/api";
const KEY: &str = "synthetic-test-api-key";
const PRIVATE: &str = "private-admin-response";

#[tokio::test]
async fn approval_is_required_for_exactly_two_writes_then_the_diff_is_empty() {
    let mut server = Admin::start().await;
    let plan = server.run(None, 0).await;
    assert!(server.requests > 0);
    assert_eq!(plan["changes"].as_array().unwrap().len(), 2);
    assert!(server.writes.is_empty());
    let digest = plan["approvalDigest"].as_str().unwrap();

    let path = server.dir.path().join("openapi.json");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{original}\n")).unwrap();
    server.run(Some(digest), 1).await;
    assert!(server.writes.is_empty());

    fs::write(path, original).unwrap();
    let applied = server.run(Some(digest), 0).await;
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["changesApplied"], 2);
    assert_eq!(server.writes, [DESCRIPTIONS, ENDPOINTS]);
    let done = server.run(None, 0).await;
    assert_eq!(done["changes"], json!([]));
    let no_change = done["approvalDigest"].as_str().unwrap();
    let noop = server.run(Some(no_change), 0).await;
    assert_eq!(noop["applied"], true);
    assert_eq!(noop["changesApplied"], 0);
    server.endpoint_grant = true;
    server.run(None, 1).await;
    server.run(Some(no_change), 1).await;
    assert_eq!(server.writes.len(), 2);
}

#[tokio::test]
async fn partial_failure_requires_review_of_the_remaining_change_and_refuses_grants() {
    let mut server = Admin::start().await;
    let initial = server.run(None, 0).await;
    let digest = initial["approvalDigest"].as_str().unwrap();
    server.reject_endpoint = true;
    server.run(Some(digest), 4).await;
    assert_eq!(server.writes, [DESCRIPTIONS, ENDPOINTS]);

    server.reject_endpoint = false;
    server.run(Some(digest), 1).await;
    let remaining = server.run(None, 0).await;
    assert_eq!(remaining["changes"], json!([initial["changes"][1]]));
    let retry = remaining["approvalDigest"].as_str().unwrap();
    assert_ne!(retry, digest);

    server.grant = true;
    server.run(None, 1).await;
    server.run(Some(retry), 1).await;
    assert_eq!(server.writes.len(), 2);

    server.grant = false;
    server.run(Some(retry), 0).await;
    assert_eq!(server.writes, [DESCRIPTIONS, ENDPOINTS, ENDPOINTS]);
    assert_eq!(server.run(None, 0).await["changes"], json!([]));
}

#[tokio::test]
async fn enabled_description_or_wildcard_grant_stops_apply_after_creation() {
    for enabled in [true, false] {
        let mut server = Admin::start().await;
        let initial = server.run(None, 0).await;
        server.enabled = enabled;
        server.wildcard_grant = !enabled;
        server.run(initial["approvalDigest"].as_str(), 4).await;
        server.run(None, 1).await;
        assert_eq!(server.writes, [DESCRIPTIONS]);
    }
}

#[tokio::test]
async fn lost_post_response_requires_inspection_without_automatic_retry() {
    let mut server = Admin::start().await;
    let initial = server.run(None, 0).await;
    server.lose_response = true;
    server.run(initial["approvalDigest"].as_str(), 4).await;
    assert_eq!(server.writes, [DESCRIPTIONS]);
}

#[tokio::test]
async fn writable_admin_trust_or_exposed_key_stops_before_connecting() {
    let mut server = Admin::start().await;
    let ca = server.dir.path().join("ca.pem");
    fs::set_permissions(&ca, fs::Permissions::from_mode(0o666)).unwrap();
    server.run(None, 1).await;
    fs::set_permissions(&ca, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(
        server.dir.path().join("key"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    server.run(None, 1).await;
    assert_eq!(server.requests, 0);
}

#[tokio::test]
async fn untrusted_tls_sends_no_http_and_redirects_are_never_followed() {
    let mut server = Admin::start().await;
    server.trust_ca = false;
    server.run(None, 1).await;
    assert!(server.tls_rejected);
    assert_eq!(server.requests, 0);

    server.trust_ca = true;
    server.redirect = true;
    server.run(None, 1).await;
    assert_eq!(server.requests, 1);
    assert!(server.writes.is_empty());
}

struct Admin {
    dir: tempfile::TempDir,
    listener: TcpListener,
    tls: TlsAcceptor,
    trust_ca: bool,
    tls_rejected: bool,
    redirect: bool,
    reject_endpoint: bool,
    enabled: bool,
    lose_response: bool,
    wildcard_grant: bool,
    grant: bool,
    endpoint_grant: bool,
    endpoint_created: bool,
    requests: usize,
    writes: Vec<String>,
}

impl Admin {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let catalog = json!({
            "@context":{"dcat":"http://www.w3.org/ns/dcat#","dct":"http://purl.org/dc/terms/"},
            "@id":"https://example.org/catalog","@type":"dcat:Catalog","dct:title":"Registry",
            "dcat:service":[{
                "@id":"https://example.org/service","@type":"dcat:DataService","dct:title":"Status",
                "dcat:endpointURL":{"@id":URL},
                "dcat:endpointDescription":{"@id":"https://example.org/openapi.json"}
            }]
        });
        let api = json!({
            "openapi":"3.0.3","info":{"title":"Status","version":"1.0"},
            "servers":[{"url":URL}],
            "paths":{"/status":{"get":{"operationId":"lookup","responses":{"200":{"description":"OK"}}}}}
        });
        fs::write(dir.path().join("dcat.jsonld"), catalog.to_string()).unwrap();
        fs::write(dir.path().join("openapi.json"), api.to_string()).unwrap();
        let key = dir.path().join("key");
        fs::write(&key, KEY).unwrap();
        fs::set_permissions(key, fs::Permissions::from_mode(0o600)).unwrap();
        let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in STANDARD.encode(identity.cert.der()).as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        fs::write(dir.path().join("ca.pem"), pem).unwrap();
        let config = ServerConfig::builder_with_provider(registry_platform_crypto::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.der().clone()],
                tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
                    identity.signing_key.serialize_der(),
                )
                .into(),
            )
            .unwrap();
        Self {
            dir,
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            tls: TlsAcceptor::from(Arc::new(config)),
            trust_ca: true,
            tls_rejected: false,
            redirect: false,
            reject_endpoint: false,
            enabled: false,
            lose_response: false,
            wildcard_grant: false,
            grant: false,
            endpoint_grant: false,
            endpoint_created: false,
            requests: 0,
            writes: vec![],
        }
    }

    async fn run(&mut self, approval: Option<&str>, exit: i32) -> Value {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_registry-manifest"));
        cmd.current_dir(self.dir.path())
            .env_clear()
            .args([
                "xroad",
                if approval.is_some() { "apply" } else { "diff" },
                "dcat.jsonld",
            ])
            .args(["--document-url", "https://example.org/dcat.jsonld"])
            .args([
                "--openapi",
                "openapi.json",
                "--service-id",
                "https://example.org/service",
            ])
            .args([
                "--subsystem",
                CLIENT,
                "--service-code",
                "status",
                "--operation",
                "lookup",
            ])
            .arg("--admin-url")
            .arg(format!("https://{}", self.listener.local_addr().unwrap()))
            .arg("--api-key-file")
            .arg(self.dir.path().join("key"));
        if let Some(path) = std::env::var_os("DYLD_FALLBACK_LIBRARY_PATH") {
            cmd.env("DYLD_FALLBACK_LIBRARY_PATH", path);
        }
        if self.trust_ca {
            cmd.args(["--ca-file", "ca.pem"]);
        }
        if let Some(digest) = approval {
            cmd.args(["--approve", digest]);
        }
        let mut child = tokio::task::spawn_blocking(move || cmd.output().unwrap());
        let output = loop {
            tokio::select! {
                result = &mut child => break result.unwrap(),
                conn = self.listener.accept() => self.respond(conn.unwrap().0).await,
            }
        };
        for stream in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(stream);
            assert!(!text.contains(KEY) && !text.contains(PRIVATE));
        }
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if exit == 4 {
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains("Inspect the Connector") && error.contains("fresh diff"));
            assert!(output.stdout.is_empty());
        }
        if exit == 0 {
            serde_json::from_slice(&output.stdout).unwrap()
        } else {
            Value::Null
        }
    }

    async fn respond(&mut self, stream: tokio::net::TcpStream) {
        let Ok(tls) = self.tls.accept(stream).await else {
            assert!(!self.trust_ca);
            self.tls_rejected = true;
            return;
        };
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            registry_platform_crypto::tls::PREFERRED_KEY_EXCHANGE_GROUP
        );
        self.requests += 1;
        let mut io = BufReader::new(tls);
        let mut request = String::new();
        io.read_line(&mut request).await.unwrap();
        let mut length = 0;
        let mut authorized = false;
        loop {
            let mut line = String::new();
            io.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            if name.eq_ignore_ascii_case("authorization") {
                authorized = value.trim() == format!("X-Road-ApiKey token={KEY}");
            } else if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
        }
        assert!(authorized);
        let mut bytes = vec![0; length];
        io.read_exact(&mut bytes).await.unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(KEY));
        let mut parts = request.split_whitespace();
        let method = parts.next().unwrap();
        let path = parts.next().unwrap();
        let (status, body) = self.route(method, path, &bytes);
        if method == "POST" && self.lose_response {
            io.shutdown().await.unwrap();
            return;
        }
        let response = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.to_string().len()
        );
        io.write_all(response.as_bytes()).await.unwrap();
        io.shutdown().await.unwrap();
    }

    fn route(&mut self, method: &str, path: &str, bytes: &[u8]) -> (&'static str, Value) {
        if method != "GET" {
            self.writes.push(path.into());
        }
        if self.redirect {
            assert_eq!(path, DESCRIPTIONS);
            return (
                "307 Temporary Redirect\r\nLocation: /unexpected",
                json!({"message":PRIVATE}),
            );
        }
        let custom = json!({"id":"20","client_id":CLIENT,"service_code":"status",
            "method":"GET","path":"/status","generated":false});
        let mut endpoints = vec![json!({"id":"19","client_id":CLIENT,"service_code":"status",
            "method":"*","path":"**","generated":true})];
        if self.endpoint_created {
            endpoints.push(custom.clone());
        }
        let description = json!({
            "id":"71","client_id":CLIENT,"type":"REST","url":URL,
            "disabled":!self.enabled,"disabled_notice":PRIVATE,"refreshed_at":"2026-01-01T00:00:00.000Z",
            "services":[{"id":SERVICE,"client_id":CLIENT,"service_description_id":"71",
                "service_code":"status","full_service_code":"status","url":URL,
                "timeout":60,"ssl_auth":true,"endpoints":endpoints}]
        });
        match (method, path) {
            ("GET", DESCRIPTIONS) if !self.writes.is_empty() => ("200 OK", json!([description])),
            ("GET", CLIENTS) if self.grant => ("200 OK", json!([{"id":PRIVATE}])),
            ("GET", "/api/v1/endpoints/20/service-clients") if self.endpoint_grant => {
                ("200 OK", json!([{"id":PRIVATE}]))
            }
            ("GET", "/api/v1/endpoints/19/service-clients") if self.wildcard_grant => {
                ("200 OK", json!([{"id":PRIVATE}]))
            }
            (
                "GET",
                DESCRIPTIONS
                | CLIENTS
                | "/api/v1/endpoints/19/service-clients"
                | "/api/v1/endpoints/20/service-clients",
            ) => ("200 OK", json!([])),
            ("POST", DESCRIPTIONS) => {
                let input: Value = serde_json::from_slice(bytes).unwrap();
                assert_eq!(
                    input,
                    json!({"url":URL, "rest_service_code":"status", "type":"REST", "ignore_warnings":false})
                );
                ("201 Created", description)
            }
            ("POST", ENDPOINTS) => {
                let input: Value = serde_json::from_slice(bytes).unwrap();
                assert_eq!(
                    input,
                    json!({"service_code":"status", "method":"GET", "path":"/status"})
                );
                if self.reject_endpoint {
                    return ("409 Conflict", json!({"message":PRIVATE}));
                }
                self.endpoint_created = true;
                ("201 Created", custom)
            }
            _ => panic!("unexpected admin request"),
        }
    }
}
