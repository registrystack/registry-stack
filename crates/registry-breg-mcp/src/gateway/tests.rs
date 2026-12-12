// SPDX-License-Identifier: Apache-2.0

use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use base64::Engine as _;
use registry_breg_client::BRegProblemCode;
use registry_mcp_edge::{AuditOptions, GatewayCore, GatewayInfo, ToolAuditLog, VerifiedCaller};
use registry_platform_audit::{
    AuditDestination, AuditKeyHasher, AuditProfile, AuditWriter, FileDestination,
};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_testing::{
    ExchangeProfile, TestActorKind, TestAuthorizationServer, TestClient,
};
use serde_json::json;
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::*;
use crate::{
    config::tests::{outbound_sections, service},
    mock_registry::{
        draft_request, grant_exchange_with_probe, GrantExchangeProbe, MockRegistry, Seen,
    },
    provider::{breg_binding_for_test, BRegProvider, BREG_TOOL_NAMES},
};

const AUDIENCE: &str = "urn:breg:citizen-address-correction";
const RESOURCE: &str = "https://gateway.example.test/mcp";
const GATEWAY: &str = "citizen-gateway";
const ACTOR: &str = "6f1c2d8e-3b4a-4e59-9c7d-2a8b5e0f1d34";
const SCOPE: &str = "address-correction:self";
const CITIZEN_A: &str = "synthetic-citizen-a";
const CITIZEN_B: &str = "synthetic-citizen-b";
const ADDRESS_A: &str = "c7110c06-8938-4294-bd68-7390de8e752e";
const ADDRESS_B: &str = "5b0a3c1e-2d4f-4a6b-8c9d-0e1f2a3b4c5d";
const CANARY: &str = "canary-field-value-7f3a";
const START_ATTEMPT_A: &str = "53e14a1a-6e19-4b2e-af6e-b9c39a9a3250";
const START_ATTEMPT_B: &str = "a6878495-b52f-420f-9dc5-220c944de359";

#[derive(Clone, Default)]
struct AuditBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for AuditBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("audit buffer lock")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct AuditCapture {
    writer: AuditWriter,
    buffer: AuditBuffer,
}

impl AuditCapture {
    fn entries(&self) -> Vec<Value> {
        self.writer.wait_for_detached_entries();
        String::from_utf8(self.buffer.0.lock().expect("audit buffer lock").clone())
            .expect("UTF-8 audit")
            .lines()
            .map(|line| serde_json::from_str(line).expect("audit line"))
            .collect()
    }
}

fn capture_audit() -> (ToolAuditLog, AuditCapture) {
    let buffer = AuditBuffer::default();
    let writer = AuditWriter::from_line_sink(
        Box::new(buffer.clone()),
        registry_platform_config::Posture::Production,
    );
    (
        ToolAuditLog::new(writer.clone()),
        AuditCapture { writer, buffer },
    )
}

struct Fixture {
    server: TestAuthorizationServer,
    registry: MockRegistry,
    gateway: Arc<GatewayCore>,
    provider: Arc<BRegProvider>,
    keys: AuditKeyHasher,
    directory: TempDir,
    exchange_probe: GrantExchangeProbe,
}

impl Fixture {
    async fn start() -> Self {
        Self::start_with_audit(None).await
    }

    async fn start_with_audit(override_audit: Option<ToolAuditLog>) -> Self {
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es384).expect("key");
        let server = TestAuthorizationServer::builder()
            .client(
                TestClient::new(GATEWAY)
                    .with_public_jwk(key.public())
                    .with_resource(AUDIENCE)
                    // The gateway's actor token is requested for its own resource.
                    .with_resource(RESOURCE)
                    .with_actor_kind(TestActorKind::Agent)
                    .with_service_subject(ACTOR),
            )
            .client(TestClient::new("chat-host").with_resource(RESOURCE))
            .exchange_profile(ExchangeProfile::Conformant)
            .start()
            .await;
        let registry = MockRegistry::start().await;
        registry.add_address(CITIZEN_A, ADDRESS_A, "1 Harbour Road");
        registry.add_address(CITIZEN_B, ADDRESS_B, "4 Mill Street");
        let (token_endpoint, exchange_probe) =
            grant_exchange_with_probe(server.token_endpoint(), registry.grant_issuer()).await;
        let (registry_config, mut exchange) =
            outbound_sections(&registry.base_url, &token_endpoint);
        exchange.assertion_audience =
            registry_platform_yaml::ExternalId::new(server.issuer()).unwrap();
        let directory = tempfile::Builder::new()
            .permissions(
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
            )
            .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .expect("temporary directory");
        let profile = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![9; 32]))
            .expect("audit profile");
        let keys = profile.key_hasher();
        let destination = AuditDestination::File(
            FileDestination::new(directory.path().join("audit.jsonl")).expect("audit destination"),
        );
        let audit = match override_audit {
            Some(audit) => audit,
            None => ToolAuditLog::new(
                AuditWriter::open(destination, registry_platform_config::Posture::Production)
                    .await
                    .expect("audit opens"),
            ),
        };
        let (binding, provider) = breg_binding_for_test(
            &registry_config,
            &exchange,
            &service(),
            RESOURCE,
            key,
            keys.clone(),
            BREG_TOOL_NAMES.into_iter().map(str::to_owned),
        )
        .expect("BReg binding");
        let gateway = Arc::new(
            GatewayCore::new(
                [binding],
                audit,
                AuditOptions::new("registry-breg-mcp.tool-call/v1", "breg_mcp.tool_call")
                    .expect("audit options"),
                GatewayInfo::new(
                    "breg-mcp",
                    "Address correction",
                    "Address correction gateway",
                )
                .expect("gateway info"),
            )
            .expect("gateway core"),
        );
        Self {
            server,
            registry,
            gateway,
            provider,
            keys,
            directory,
            exchange_probe,
        }
    }

    fn caller(&self, citizen: &str) -> VerifiedCaller {
        self.caller_and_token(citizen).0
    }

    fn caller_and_token(&self, citizen: &str) -> (VerifiedCaller, String) {
        let expires_at = now() + 300;
        let token =
            self.server
                .issue_access_token("chat-host", citizen, RESOURCE, SCOPE, expires_at);
        let issuer = self.server.issuer();
        let principal_pseudonym = self
            .keys
            .audit_reference_hash(
                "breg-mcp-principal-v1",
                "",
                &json!([issuer, citizen]).to_string(),
            )
            .expect("principal pseudonym");
        let client_pseudonym = self
            .keys
            .audit_reference_hash(
                "breg-mcp-client-v1",
                "",
                &json!([issuer, "chat-host"]).to_string(),
            )
            .expect("client pseudonym");
        (
            VerifiedCaller::for_test(
                &self.server.issuer(),
                citizen,
                "chat-host",
                &token,
                expires_at,
                &principal_pseudonym,
                &client_pseudonym,
            ),
            token,
        )
    }

    async fn call(&self, caller: &VerifiedCaller, tool: &str, arguments: Value) -> Value {
        let arguments = arguments.as_object().cloned();
        let result = self.gateway.call(caller, tool, arguments.as_ref()).await;
        let mut value = result.structured_content.expect("structured result");
        value["isError"] = Value::Bool(result.is_error == Some(true));
        value
    }

    fn writes(&self) -> Vec<Seen> {
        self.registry
            .seen()
            .into_iter()
            .filter(|seen| seen.method != http::Method::GET)
            .collect()
    }

    fn audit_text(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("audit.jsonl")).expect("audit reads")
    }
}

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("time fits")
}

fn error_code(value: &Value) -> &str {
    assert_eq!(value["isError"], Value::Bool(true), "{value}");
    value["error"]["code"].as_str().expect("error code")
}

fn start_arguments() -> Value {
    json!({"startAttemptId":START_ATTEMPT_A,"newAddressLine": "2 Quay",
        "newLocality": "Port Selene", "newPostalCode": "PS-200"})
}

fn claims(authorization: &str) -> Value {
    let token = authorization.strip_prefix("Bearer ").expect("bearer");
    let payload = token.split('.').nth(1).expect("payload");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64"),
    )
    .expect("claims")
}

#[tokio::test]
async fn describe_service_reads_nothing_from_the_registry() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let value = fixture.call(&caller, DESCRIBE_SERVICE, json!({})).await;
    assert_eq!(value["isError"], false);
    assert_eq!(value["service"]["name"], "Address correction");
    assert_eq!(
        value["service"]["disclosure"],
        "The assistant will see your current address."
    );
    assert!(fixture.registry.seen().is_empty());
}

#[tokio::test]
async fn audit_request_refusal_prevents_exchange_and_registry_dispatch() {
    let fixture = Fixture::start_with_audit(Some(ToolAuditLog::refusing_after_for_test(0))).await;
    let dispatch = fixture.provider.pause_dispatch();
    let caller = fixture.caller(CITIZEN_A);
    let value = fixture.call(&caller, GET_MY_DETAILS, json!({})).await;
    assert_eq!(error_code(&value), "service-unavailable");
    assert!(!dispatch.was_entered());
    assert!(fixture.registry.seen().is_empty());
}

#[tokio::test]
async fn audit_response_refusal_withholds_the_tool_result() {
    let fixture = Fixture::start_with_audit(Some(ToolAuditLog::refusing_after_for_test(1))).await;
    let caller = fixture.caller(CITIZEN_A);
    let value = fixture.call(&caller, GET_MY_DETAILS, json!({})).await;
    assert_eq!(error_code(&value), "service-unavailable");
    assert!(value.get("registryData").is_none(), "{value}");
    assert!(!fixture.registry.seen().is_empty());
}

#[tokio::test]
async fn cancelling_an_in_flight_call_writes_same_correlation_unfinished() {
    let (audit, capture): (ToolAuditLog, AuditCapture) = capture_audit();
    let fixture = Fixture::start_with_audit(Some(audit)).await;
    let barrier = fixture.provider.pause_dispatch();
    let caller = fixture.caller(CITIZEN_A);
    let arguments = Map::new();
    {
        let call = fixture
            .gateway
            .call(&caller, GET_MY_DETAILS, Some(&arguments));
        tokio::pin!(call);
        tokio::select! {
            () = barrier.wait_until_entered() => {}
            result = &mut call => panic!("call completed before cancellation: {result:?}"),
        }
    }

    let entries = capture.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    assert_eq!(entries[1]["record"]["outcome"], "unfinished");
    assert_eq!(entries[1]["record"]["tool"], GET_MY_DETAILS);
    assert_eq!(
        entries[1]["record"]["principalPseudonym"],
        caller.context().principal_pseudonym()
    );
    assert_eq!(
        entries[1]["record"]["clientPseudonym"],
        caller.context().client_pseudonym()
    );
    assert!(entries[1]["record"].get("reason").is_none());
    assert!(fixture.registry.seen().is_empty());
}

#[tokio::test]
async fn my_details_are_labelled_registry_data_for_the_caller_only() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let value = fixture.call(&caller, GET_MY_DETAILS, json!({})).await;
    assert_eq!(value["isError"], false, "{value}");
    assert_eq!(value["notice"], REGISTRY_DATA_NOTICE);
    assert_eq!(
        value["registryData"]["fields"],
        json!([
            {"name": "addressLine", "label": "Address line", "value": "1 Harbour Road"},
            {"name": "locality", "label": "Locality", "value": "Port Selene"},
            {"name": "postalCode", "label": "Postal code", "value": "PS-100"},
        ])
    );
    assert!(!value.to_string().contains("4 Mill Street"));
}

#[tokio::test]
async fn gateway_fixture_tolerates_workspace_load() {
    let fixture = Fixture::start().await;
    fixture
        .registry
        .delay_next_response(std::time::Duration::from_secs(6));
    let caller = fixture.caller(CITIZEN_A);

    let value = fixture.call(&caller, GET_MY_DETAILS, json!({})).await;

    assert_eq!(value["isError"], false, "{value}");
}

#[tokio::test]
async fn no_linked_record_or_more_than_one_creates_nothing() {
    let fixture = Fixture::start().await;
    fixture.registry.add_address(
        CITIZEN_B,
        "0f0e0d0c-0b0a-4908-8706-050403020100",
        "9 Second Street",
    );
    for citizen in ["synthetic-citizen-unlinked", CITIZEN_B] {
        let caller = fixture.caller(citizen);
        let details = fixture.call(&caller, GET_MY_DETAILS, json!({})).await;
        assert_eq!(error_code(&details), "record-not-resolved");
        let started = fixture
            .call(&caller, START_APPLICATION, start_arguments())
            .await;
        assert_eq!(error_code(&started), "record-not-resolved");
    }
    assert!(fixture.writes().is_empty());
}

#[tokio::test]
async fn start_uses_the_callers_own_target_and_source_owned_principal() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let value = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert_eq!(value["isError"], false, "{value}");
    assert_eq!(value["application"]["status"], "draft");
    assert_eq!(value["application"]["revision"], "1");
    let writes = fixture.writes();
    assert_eq!(writes.len(), 1);
    let body = writes[0].body.as_ref().expect("create body");
    assert_eq!(body["input"]["address"], ADDRESS_A);
    assert!(body["input"].get("owner").is_none());
    assert!(body["input"].get("startAttemptId").is_none());
    assert_eq!(
        fixture
            .registry
            .applications()
            .values()
            .next()
            .unwrap()
            .owner,
        CITIZEN_A
    );
    assert!(writes[0]
        .idempotency_key
        .as_deref()
        .is_some_and(|key| key.len() <= 256));
    assert!(!value.to_string().contains(ADDRESS_A));
}

#[tokio::test]
async fn a_smuggled_target_argument_never_reaches_the_registry() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_B);
    let mut arguments = start_arguments();
    arguments["address"] = json!(ADDRESS_A);
    let value = fixture.call(&caller, START_APPLICATION, arguments).await;
    assert_eq!(error_code(&value), "invalid-arguments");
    let mut arguments = start_arguments();
    arguments["owner"] = json!(CITIZEN_A);
    let value = fixture.call(&caller, START_APPLICATION, arguments).await;
    assert_eq!(error_code(&value), "invalid-arguments");
    assert!(fixture.registry.seen().is_empty());
    assert!(fixture.registry.applications().is_empty());
}

#[tokio::test]
async fn a_patch_path_aimed_at_the_target_never_reaches_the_registry() {
    let fixture = Fixture::start().await;
    let application = fixture.registry.add_application(
        json!({"address": ADDRESS_B, "owner": CITIZEN_B, "newAddressLine": "5 Quay", "newLocality": "Port Selene", "newPostalCode": "PS-500"}),
        draft_request(),
    );
    let caller = fixture.caller(CITIZEN_B);
    for path in ["/address", "/data/address", "/owner"] {
        let value = fixture
            .call(
                &caller,
                UPDATE_APPLICATION,
                json!({"applicationId": application.to_string(), "expectedRevision": "1",
                    "patch": [{"op": "replace", "path": path, "value": ADDRESS_A}]}),
            )
            .await;
        assert_eq!(error_code(&value), "invalid-arguments", "{path}");
    }
    assert!(fixture.registry.seen().is_empty());
    assert_eq!(
        fixture.registry.applications()[&application].data["address"],
        ADDRESS_B
    );
}

#[tokio::test]
async fn a_draft_naming_another_target_is_neither_changed_nor_shown() {
    let fixture = Fixture::start().await;
    // A draft that names citizen A's address, visible to citizen B.
    let application = fixture.registry.add_application(
        json!({"address": ADDRESS_A, "owner": CITIZEN_B, "newAddressLine": "5 Quay", "newLocality": "Port Selene", "newPostalCode": "PS-500"}),
        draft_request(),
    );
    let caller = fixture.caller(CITIZEN_B);
    let update = fixture
        .call(
            &caller,
            UPDATE_APPLICATION,
            json!({"applicationId": application.to_string(), "expectedRevision": "1",
                "patch": [{"op": "replace", "path": "/newLocality", "value": "Old Town"}]}),
        )
        .await;
    assert_eq!(error_code(&update), "not-found");
    for tool in [GET_APPLICATION_STATUS, PREPARE_REVIEW] {
        let value = fixture
            .call(
                &caller,
                tool,
                json!({"applicationId": application.to_string()}),
            )
            .await;
        assert_eq!(error_code(&value), "not-found", "{tool}");
        assert!(!value.to_string().contains("5 Quay"));
    }
    assert!(fixture.writes().is_empty());
    assert_eq!(
        fixture.registry.applications()[&application].data["newLocality"],
        "Port Selene"
    );
}

#[tokio::test]
async fn an_unreadable_proposal_target_refuses_the_contract_before_start() {
    let fixture = Fixture::start().await;
    let mut metadata: Value = serde_json::from_slice(crate::mock_registry::METADATA).unwrap();
    let grant = &mut metadata["proposals"]["actions"][0];
    grant["operations"] = json!(["get"]);
    grant["readableInputs"] = json!(["new-locality"]);
    fixture.registry.publish_metadata(metadata);
    let caller = fixture.caller(CITIZEN_A);
    let result = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert!(fixture.writes().is_empty(), "an unusable draft was started");
    assert_eq!(error_code(&result), "service-unavailable");
}

#[tokio::test]
async fn a_retained_application_is_not_interpreted_under_a_changed_action_revision() {
    let fixture = Fixture::start().await;
    let application = fixture.registry.add_application(
        json!({"address": ADDRESS_A, "newAddressLine": CANARY, "newLocality": "Port Selene", "newPostalCode": "PS-500"}),
        draft_request(),
    );
    let mut metadata: Value = serde_json::from_slice(crate::mock_registry::METADATA).unwrap();
    metadata["actions"][0]["revision"] = json!(format!("sha256:{}", "b".repeat(64)));
    metadata["actions"][0]["inputs"][1]["label"] = json!("Changed input label");
    fixture.registry.publish_metadata(metadata);
    let caller = fixture.caller(CITIZEN_A);

    for tool in [GET_APPLICATION_STATUS, PREPARE_REVIEW, UPDATE_APPLICATION] {
        let arguments = if tool == UPDATE_APPLICATION {
            json!({"applicationId": application.to_string(), "expectedRevision": "1",
                "patch": [{"op": "replace", "path": "/newLocality", "value": "Old Town"}]})
        } else {
            json!({"applicationId": application.to_string()})
        };
        let value = fixture.call(&caller, tool, arguments).await;
        assert_eq!(error_code(&value), "stale-application", "{tool}: {value}");
        assert!(!value.to_string().contains(CANARY), "{tool}: {value}");
        assert!(
            !value.to_string().contains("Changed input label"),
            "{tool}: {value}"
        );
        assert!(value.get("reviewUrl").is_none(), "{tool}: {value}");
    }
    assert!(fixture.writes().is_empty());
    assert_eq!(fixture.registry.applications()[&application].revision, 1);
    assert_eq!(
        fixture.registry.applications()[&application].data["newLocality"],
        "Port Selene"
    );
}

#[tokio::test]
async fn an_unchanged_action_remains_usable_after_other_registry_metadata_changes() {
    let fixture = Fixture::start().await;
    let application = fixture.registry.add_application(
        json!({"address": ADDRESS_A, "newAddressLine": CANARY, "newLocality": "Port Selene", "newPostalCode": "PS-500"}),
        draft_request(),
    );
    let mut metadata: Value = serde_json::from_slice(crate::mock_registry::METADATA).unwrap();
    metadata["revision"] = json!(format!("sha256:{}", "b".repeat(64)));
    fixture.registry.publish_metadata(metadata);
    let caller = fixture.caller(CITIZEN_A);

    for tool in [GET_APPLICATION_STATUS, PREPARE_REVIEW] {
        let value = fixture
            .call(
                &caller,
                tool,
                json!({"applicationId": application.to_string()}),
            )
            .await;
        assert_eq!(value["isError"], false, "{tool}: {value}");
        if tool == GET_APPLICATION_STATUS {
            assert!(value.to_string().contains(CANARY));
        }
    }
    let edited = fixture
        .call(
            &caller,
            UPDATE_APPLICATION,
            json!({"applicationId": application.to_string(), "expectedRevision": "1",
            "patch": [{"op": "replace", "path": "/newLocality", "value": "Old Town"}]}),
        )
        .await;
    assert_eq!(edited["isError"], false, "{edited}");
    assert_eq!(fixture.registry.applications()[&application].revision, 2);
}

#[tokio::test]
async fn an_update_pins_the_target_before_its_edits() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let started = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    let started_id = started["application"]["applicationId"].clone();
    let value = fixture
        .call(
            &caller,
            UPDATE_APPLICATION,
            json!({"applicationId": started_id, "expectedRevision": "1",
                "patch": [{"op": "replace", "path": "/newLocality", "value": "Old Town"}]}),
        )
        .await;
    assert_eq!(value["isError"], false, "{value}");
    assert_eq!(value["application"]["revision"], "2");
    let writes = fixture.writes();
    let patch = writes.last().expect("patch sent");
    assert_eq!(patch.method, http::Method::POST);
    let input = &patch.body.as_ref().unwrap()["input"];
    assert_eq!(input["address"], ADDRESS_A);
    assert!(input.get("owner").is_none());
    assert_eq!(input["newLocality"], "Old Town");
    assert_eq!(
        patch.path,
        format!("/v1/proposals/{}/edit", started_id.as_str().unwrap())
    );
    assert_eq!(
        patch.if_match.as_deref(),
        Some(crate::mock_registry::etag(1).as_str())
    );
}

#[tokio::test]
async fn a_stale_revision_or_a_closed_application_is_not_written() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let draft = fixture.registry.add_application(
        json!({"address": ADDRESS_A, "owner": CITIZEN_A, "newAddressLine": "5 Quay", "newLocality": "Port Selene", "newPostalCode": "PS-500"}),
        draft_request(),
    );
    let stale = fixture
        .call(
            &caller,
            UPDATE_APPLICATION,
            json!({"applicationId": draft.to_string(), "expectedRevision": "7",
                "patch": [{"op": "replace", "path": "/newLocality", "value": "Old Town"}]}),
        )
        .await;
    assert_eq!(error_code(&stale), "stale-application");
    let submitted = fixture.registry.add_application(
        json!({"address": ADDRESS_A, "owner": CITIZEN_A, "newAddressLine": "5 Quay", "newLocality": "Port Selene", "newPostalCode": "PS-500"}),
        json!({"state": "submitted", "editable": false, "submissionVersion": 1,
            "effectDigest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}),
    );
    let closed = fixture
        .call(
            &caller,
            UPDATE_APPLICATION,
            json!({"applicationId": submitted.to_string(), "expectedRevision": "1",
                "patch": [{"op": "replace", "path": "/newLocality", "value": "Old Town"}]}),
        )
        .await;
    assert_eq!(error_code(&closed), "application-not-editable");
    assert!(fixture.writes().is_empty());
}

#[tokio::test]
async fn registry_problems_map_to_stable_codes_with_a_trace() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let draft = fixture.registry.add_application(
        json!({"address": ADDRESS_A, "owner": CITIZEN_A, "newAddressLine": "5 Quay", "newLocality": "Port Selene", "newPostalCode": "PS-500"}),
        draft_request(),
    );
    let update = || {
        fixture.call(
            &caller,
            UPDATE_APPLICATION,
            json!({"applicationId": draft.to_string(), "expectedRevision": "1",
                "patch": [{"op": "replace", "path": "/newLocality", "value": "Old Town"}]}),
        )
    };
    fixture
        .registry
        .fail_next(http::Method::POST, BRegProblemCode::IdempotencyConflict);
    let conflict = update().await;
    assert_eq!(error_code(&conflict), "idempotency-conflict");
    assert!(conflict["error"]["traceId"].is_string());
    fixture
        .registry
        .fail_next(http::Method::POST, BRegProblemCode::PreconditionFailed);
    let refused = update().await;
    assert_eq!(error_code(&refused), "change-refused");
}

#[tokio::test]
async fn a_retried_start_reuses_its_idempotency_key() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    let other = fixture.caller(CITIZEN_B);
    fixture
        .call(&other, START_APPLICATION, start_arguments())
        .await;
    let keys: Vec<String> = fixture
        .writes()
        .into_iter()
        .map(|seen| seen.idempotency_key.expect("key"))
        .collect();
    assert_eq!(keys.len(), 3);
    assert_eq!(keys[0], keys[1]);
    assert_ne!(keys[0], keys[2]);
}

fn started_identifier(value: &Value) -> Uuid {
    assert_eq!(value["isError"], false, "{value}");
    Uuid::parse_str(
        value["application"]["applicationId"]
            .as_str()
            .expect("identifier"),
    )
    .expect("identifier is a UUID")
}

#[tokio::test]
async fn a_retried_start_answers_with_the_drafts_current_state() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let first = started_identifier(
        &fixture
            .call(&caller, START_APPLICATION, start_arguments())
            .await,
    );
    fixture.registry.set_request(
        first,
        json!({"state": "submitted", "editable": false, "submissionVersion": 1,
            "effectDigest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}),
    );
    let retried = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert_eq!(started_identifier(&retried), first);
    assert_eq!(retried["application"]["status"], "submitted");
    assert_eq!(fixture.registry.applications().len(), 1);
}

#[tokio::test]
async fn terminal_retries_keep_the_attempt_and_a_fresh_attempt_opens_an_identical_draft() {
    for state in ["applied", "cancelled", "rejected"] {
        let fixture = Fixture::start().await;
        let caller = fixture.caller(CITIZEN_A);
        let first = started_identifier(
            &fixture
                .call(&caller, START_APPLICATION, start_arguments())
                .await,
        );
        let mut closed = json!({"state":state});
        if state == "applied" {
            closed["effectDigest"] = json!(format!("sha256:{}", "a".repeat(64)));
        }
        fixture.registry.set_request(first, closed);
        let retry = fixture
            .call(&caller, START_APPLICATION, start_arguments())
            .await;
        assert_eq!(started_identifier(&retry), first, "{state}");
        assert_eq!(retry["application"]["status"], state);
        assert_eq!(fixture.registry.applications().len(), 1);

        let mut fresh = start_arguments();
        fresh["startAttemptId"] = json!(START_ATTEMPT_B);
        let second = fixture
            .call(&caller, START_APPLICATION, fresh.clone())
            .await;
        let second_id = started_identifier(&second);
        assert_ne!(second_id, first, "{state}");
        assert_eq!(second["application"]["status"], "draft");
        assert_eq!(
            started_identifier(&fixture.call(&caller, START_APPLICATION, fresh).await),
            second_id
        );
        assert_eq!(fixture.registry.applications().len(), 2);
    }
}

#[tokio::test]
async fn a_changed_request_cannot_reuse_a_start_attempt() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let first = started_identifier(
        &fixture
            .call(&caller, START_APPLICATION, start_arguments())
            .await,
    );
    let mut changed = start_arguments();
    changed["newLocality"] = json!("Old Town");
    let refused = fixture.call(&caller, START_APPLICATION, changed).await;
    assert_eq!(error_code(&refused), "idempotency-conflict");
    assert_eq!(fixture.registry.applications().len(), 1);
    assert!(fixture.registry.applications().contains_key(&first));
    let keys: Vec<_> = fixture
        .writes()
        .into_iter()
        .map(|seen| seen.idempotency_key)
        .collect();
    assert_eq!(keys[0], keys[1]);
}

#[tokio::test]
async fn concurrent_retries_of_one_start_attempt_create_one_proposal() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let (first, retry) = tokio::join!(
        async {
            let started = std::time::Instant::now();
            (
                fixture
                    .call(&caller, START_APPLICATION, start_arguments())
                    .await,
                started.elapsed(),
            )
        },
        async {
            let started = std::time::Instant::now();
            (
                fixture
                    .call(&caller, START_APPLICATION, start_arguments())
                    .await,
                started.elapsed(),
            )
        },
    );
    let (first, first_elapsed) = first;
    let (retry, retry_elapsed) = retry;
    let request_sequence = || {
        fixture
            .registry
            .seen()
            .into_iter()
            .map(|seen| format!("{} {}", seen.method, seen.path))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        first["isError"],
        false,
        "first closed error code {:?}; elapsed {:?}; token exchanges {:?}; request sequence {:?}",
        first.pointer("/error/code").and_then(Value::as_str),
        first_elapsed,
        fixture.exchange_probe.observations(),
        request_sequence()
    );
    assert_eq!(
        retry["isError"],
        false,
        "retry closed error code {:?}; elapsed {:?}; token exchanges {:?}; request sequence {:?}",
        retry.pointer("/error/code").and_then(Value::as_str),
        retry_elapsed,
        fixture.exchange_probe.observations(),
        request_sequence()
    );
    assert_eq!(started_identifier(&first), started_identifier(&retry));
    assert_eq!(fixture.registry.applications().len(), 1);
}

#[tokio::test]
async fn prepare_review_links_the_citizens_own_application() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let started = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    let application = started["application"]["applicationId"]
        .as_str()
        .expect("identifier")
        .to_owned();
    let value = fixture
        .call(
            &caller,
            PREPARE_REVIEW,
            json!({"applicationId": application.to_string()}),
        )
        .await;
    assert_eq!(value["isError"], false, "{value}");
    assert_eq!(
        value["reviewUrl"],
        format!("https://review.example.test/proposals/{application}")
    );
    let status = fixture
        .call(
            &caller,
            GET_APPLICATION_STATUS,
            json!({"applicationId": application.to_string()}),
        )
        .await;
    assert_eq!(status["application"]["status"], "draft", "{status}");
    assert_eq!(status["notice"], REGISTRY_DATA_NOTICE);
}

#[tokio::test]
async fn the_registry_sees_the_delegated_token_never_the_chat_hosts() {
    let fixture = Fixture::start().await;
    let (caller, inbound_token) = fixture.caller_and_token(CITIZEN_A);
    let value = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert!(!value.to_string().contains(&inbound_token));
    let seen = fixture.registry.seen();
    assert!(!seen.is_empty());
    for request in seen {
        let authorization = request.authorization.expect("authorization sent");
        assert!(!authorization.contains(&inbound_token));
        let claims = claims(&authorization);
        assert_eq!(claims["sub"], CITIZEN_A);
        assert_eq!(claims["aud"], AUDIENCE);
        assert_eq!(claims["act"]["sub"], ACTOR);
    }
}

#[tokio::test]
async fn every_call_is_audited_without_values_or_credentials() {
    let fixture = Fixture::start().await;
    let (caller, inbound_token) = fixture.caller_and_token(CITIZEN_A);
    let mut arguments = start_arguments();
    arguments["newAddressLine"] = json!(CANARY);
    fixture.call(&caller, START_APPLICATION, arguments).await;
    let mut smuggled = start_arguments();
    smuggled["address"] = json!(ADDRESS_B);
    fixture.call(&caller, START_APPLICATION, smuggled).await;
    let text = fixture.audit_text();
    let entries: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("audit line"))
        .collect();
    let summary: Vec<(&str, &str, Option<&str>)> = entries
        .iter()
        .map(|entry| {
            (
                entry["record"]["tool"].as_str().expect("tool"),
                entry["phase"].as_str().expect("phase"),
                entry["record"]["outcome"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (START_APPLICATION, "request", None),
            (START_APPLICATION, "response", Some("ok")),
            (START_APPLICATION, "request", None),
            (START_APPLICATION, "response", Some("refused")),
        ]
    );
    assert!(entries[1]["record"].get("reason").is_none());
    assert_eq!(entries[3]["record"]["reason"], "invalid-arguments");
    assert_eq!(
        entries[0]["record"]["principalPseudonym"],
        caller.context().principal_pseudonym()
    );
    assert_eq!(
        entries[0]["record"]["clientPseudonym"],
        caller.context().client_pseudonym()
    );
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    assert_eq!(entries[2]["correlation"], entries[3]["correlation"]);
    assert_ne!(entries[0]["correlation"], entries[2]["correlation"]);
    for forbidden in [CANARY, CITIZEN_A, ADDRESS_A, ADDRESS_B, &inbound_token] {
        assert!(!text.contains(forbidden), "audit carries a forbidden value");
    }
}

#[tokio::test]
async fn concurrent_calls_keep_distinct_request_response_correlations() {
    let fixture = Fixture::start().await;
    let caller_a = fixture.caller(CITIZEN_A);
    let caller_b = fixture.caller(CITIZEN_B);
    let (first, second) = tokio::join!(
        fixture.call(&caller_a, DESCRIBE_SERVICE, json!({})),
        fixture.call(&caller_b, DESCRIBE_SERVICE, json!({}))
    );
    assert_eq!(first["isError"], false, "{first}");
    assert_eq!(second["isError"], false, "{second}");

    let text = fixture.audit_text();
    let entries: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("audit line"))
        .collect();
    assert_eq!(entries.len(), 4);
    let mut by_correlation = std::collections::BTreeMap::<String, Vec<&str>>::new();
    for entry in &entries {
        by_correlation
            .entry(
                entry["correlation"]
                    .as_str()
                    .expect("correlation")
                    .to_owned(),
            )
            .or_default()
            .push(entry["phase"].as_str().expect("phase"));
    }
    assert_eq!(by_correlation.len(), 2);
    for phases in by_correlation.values() {
        assert_eq!(phases, &["request", "response"]);
    }
}

fn response_record(capture: &AuditCapture) -> Value {
    let entries = capture.entries();
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert_eq!(entries[1]["phase"], "response");
    entries[1]["record"].clone()
}

#[tokio::test]
async fn a_failed_readback_after_a_committed_start_is_unfinished() {
    for code in [
        BRegProblemCode::AuthenticationRefused,
        BRegProblemCode::ServiceUnavailable,
    ] {
        let (audit, capture) = capture_audit();
        let fixture = Fixture::start_with_audit(Some(audit)).await;
        let caller = fixture.caller(CITIZEN_A);
        let first = fixture
            .call(&caller, START_APPLICATION, start_arguments())
            .await;
        assert_eq!(first["isError"], false, "{first}");
        fixture
            .registry
            .fail_next_at(http::Method::GET, "/v1/proposals/", code);
        let value = fixture
            .call(&caller, START_APPLICATION, start_arguments())
            .await;
        assert_eq!(error_code(&value), "registry-unavailable", "{code:?}");
        let entries = capture.entries();
        let record = &entries.last().unwrap()["record"];
        assert_eq!(record["outcome"], "unfinished", "{code:?}");
        assert_eq!(record["reason"], "registry-unavailable", "{code:?}");
        assert_eq!(fixture.registry.applications().len(), 1, "{code:?}");

        // A retry replays the same key and lands on the same draft.
        let retried = fixture
            .call(&caller, START_APPLICATION, start_arguments())
            .await;
        assert_eq!(retried["isError"], false, "{retried}");
        assert_eq!(fixture.registry.applications().len(), 1, "{code:?}");
    }
}

#[tokio::test]
async fn an_unlinked_start_receipt_survives_concealed_get_for_a_new_instance() {
    let fixture = Fixture::start().await;
    fixture.registry.add_application(
        json!({"address":ADDRESS_A,"owner":CITIZEN_A,
            "newAddressLine":"Old address","newLocality":"Town","newPostalCode":"PS-100"}),
        draft_request(),
    );
    let caller = fixture.caller(CITIZEN_A);
    let result = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["application"]["status"], "draft");
    let id = started_identifier(&result);
    assert!(fixture.registry.seen().iter().any(|seen| {
        seen.method == http::Method::GET && seen.path == format!("/v1/proposals/{id}")
    }));
    assert_eq!(fixture.registry.applications().len(), 2);
}

#[tokio::test]
async fn a_linked_start_receipt_does_not_hide_a_failed_get() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let first = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert_eq!(first["isError"], false, "{first}");
    fixture.registry.promote_created_self_link();
    fixture.registry.fail_next_at(
        http::Method::GET,
        "/v1/proposals/",
        BRegProblemCode::ResourceNotFound,
    );
    let retry = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert_eq!(error_code(&retry), "registry-unavailable");
    assert_eq!(fixture.registry.applications().len(), 1);
}

#[tokio::test]
async fn a_token_exchange_failure_on_a_read_tool_is_refused() {
    let (audit, capture) = capture_audit();
    let fixture = Fixture::start_with_audit(Some(audit)).await;
    let caller = fixture.caller(CITIZEN_A);
    fixture.server.stop().await;
    let arguments = Map::new();
    let result = fixture
        .gateway
        .call(&caller, GET_MY_DETAILS, Some(&arguments))
        .await;
    assert_eq!(result.is_error, Some(true));
    let record = response_record(&capture);
    assert_eq!(record["outcome"], "refused");
    assert_eq!(record["reason"], "registry-unavailable");
    assert!(fixture.registry.seen().is_empty());
}

#[tokio::test]
async fn a_registry_failure_on_a_read_tool_is_refused() {
    let (audit, capture) = capture_audit();
    let fixture = Fixture::start_with_audit(Some(audit)).await;
    let caller = fixture.caller(CITIZEN_A);
    fixture.registry.fail_next_at(
        http::Method::GET,
        "/v1/records/",
        BRegProblemCode::ServiceUnavailable,
    );
    let value = fixture.call(&caller, GET_MY_DETAILS, json!({})).await;
    assert_eq!(error_code(&value), "registry-unavailable");
    let record = response_record(&capture);
    assert_eq!(record["outcome"], "refused");
    assert_eq!(record["reason"], "registry-unavailable");
}

#[tokio::test]
async fn a_registry_failure_on_the_update_patch_is_unfinished() {
    let (audit, capture) = capture_audit();
    let fixture = Fixture::start_with_audit(Some(audit)).await;
    let caller = fixture.caller(CITIZEN_A);
    let draft = fixture.registry.add_application(
        json!({"address": ADDRESS_A, "owner": CITIZEN_A, "newAddressLine": "5 Quay", "newLocality": "Port Selene", "newPostalCode": "PS-500"}),
        draft_request(),
    );
    fixture
        .registry
        .fail_next(http::Method::POST, BRegProblemCode::ServiceUnavailable);
    let value = fixture
        .call(
            &caller,
            UPDATE_APPLICATION,
            json!({"applicationId": draft.to_string(), "expectedRevision": "1",
                "patch": [{"op": "replace", "path": "/newLocality", "value": "Old Town"}]}),
        )
        .await;
    assert_eq!(error_code(&value), "registry-unavailable");
    let record = response_record(&capture);
    assert_eq!(record["outcome"], "unfinished");
    assert_eq!(record["reason"], "registry-unavailable");
}

#[tokio::test]
async fn a_definite_refusal_of_the_update_patch_is_refused() {
    let (audit, capture) = capture_audit();
    let fixture = Fixture::start_with_audit(Some(audit)).await;
    let caller = fixture.caller(CITIZEN_A);
    let draft = fixture.registry.add_application(
        json!({"address": ADDRESS_A, "owner": CITIZEN_A, "newAddressLine": "5 Quay", "newLocality": "Port Selene", "newPostalCode": "PS-500"}),
        draft_request(),
    );
    fixture
        .registry
        .fail_next(http::Method::POST, BRegProblemCode::PreconditionFailed);
    let value = fixture
        .call(
            &caller,
            UPDATE_APPLICATION,
            json!({"applicationId": draft.to_string(), "expectedRevision": "1",
                "patch": [{"op": "replace", "path": "/newLocality", "value": "Old Town"}]}),
        )
        .await;
    assert_eq!(error_code(&value), "change-refused");
    let record = response_record(&capture);
    assert_eq!(record["outcome"], "refused");
    assert_eq!(record["reason"], "change-refused");
}

#[tokio::test]
async fn listing_resumes_only_the_callers_own_target_and_refuses_arbitrary_filters() {
    let fixture = Fixture::start().await;
    for (owner, target) in [
        (CITIZEN_A, ADDRESS_A),
        (CITIZEN_B, ADDRESS_B),
        (CITIZEN_A, ADDRESS_B),
    ] {
        fixture.registry.add_application(
            json!({"address":target,"owner":owner,"newLocality":"Port Selene"}),
            draft_request(),
        );
    }
    let caller = fixture.caller(CITIZEN_A);
    let listed = fixture.call(&caller, LIST_APPLICATIONS, json!({})).await;
    assert_eq!(listed["isError"], false, "{listed}");
    assert_eq!(listed["applications"].as_array().unwrap().len(), 1);
    let seen = fixture.registry.seen();
    let request = seen
        .iter()
        .find(|seen| seen.path == "/v1/proposals")
        .unwrap();
    let query = request.query.as_deref().unwrap();
    assert!(
        query.contains("owner=caller") && query.contains("target=") && query.contains("limit=20")
    );
    let refused = fixture
        .call(&caller, LIST_APPLICATIONS, json!({"owner":CITIZEN_B}))
        .await;
    assert_eq!(error_code(&refused), "invalid-arguments");
    assert_eq!(fixture.registry.seen().len(), seen.len());
}
#[tokio::test]
async fn expired_start_receipts_refuse_without_creating_another_proposal() {
    let fixture = Fixture::start().await;
    let caller = fixture.caller(CITIZEN_A);
    let first = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert_eq!(first["isError"], false, "{first}");
    fixture.registry.expire_receipts();
    let retry = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert!(retry["isError"] == true);
    assert_eq!(fixture.registry.applications().len(), 1);
    let keys: Vec<_> = fixture
        .writes()
        .into_iter()
        .map(|seen| seen.idempotency_key)
        .collect();
    assert_eq!(keys[0], keys[1]);

    let mut fresh = start_arguments();
    fresh["startAttemptId"] = json!(START_ATTEMPT_B);
    let next = fixture.call(&caller, START_APPLICATION, fresh).await;
    assert_ne!(started_identifier(&next), started_identifier(&first));
    assert_eq!(fixture.registry.applications().len(), 2);
}

#[tokio::test]
async fn an_edit_only_task_grant_does_not_need_action_start_authority() {
    let fixture = Fixture::start().await;
    let id = fixture.registry.add_application(
        json!({"address":ADDRESS_A,"owner":CITIZEN_A,
        "newAddressLine":"Old address","newLocality":"Town","newPostalCode":"PS-100"}),
        draft_request(),
    );
    fixture.registry.restrict_operations(&["get", "edit"]);
    let caller = fixture.caller(CITIZEN_A);
    let edited = fixture
        .call(
            &caller,
            UPDATE_APPLICATION,
            json!({"applicationId":id.to_string(),"expectedRevision":"1",
        "patch":[{"op":"replace","path":"/newLocality","value":"Port Selene"}]}),
        )
        .await;
    assert_eq!(edited["isError"], false, "{edited}");
    assert_eq!(
        fixture.registry.applications()[&id].data["newLocality"],
        "Port Selene"
    );
    let listed = fixture.call(&caller, LIST_APPLICATIONS, json!({})).await;
    assert_eq!(error_code(&listed), "not-permitted");
    assert!(fixture
        .registry
        .seen()
        .iter()
        .all(|seen| !seen.path.ends_with("/proposals") || seen.method != http::Method::POST));
}
#[tokio::test]
async fn a_start_only_grant_returns_the_initial_proposal_and_cannot_get_or_list_it() {
    let fixture = Fixture::start().await;
    fixture.registry.restrict_operations(&["start"]);
    let caller = fixture.caller(CITIZEN_A);
    let started = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert_eq!(started["isError"], false, "{started}");
    assert_eq!(started["application"]["status"], "draft");
    assert!(started.get("registryData").is_none());
    let retry = fixture
        .call(&caller, START_APPLICATION, start_arguments())
        .await;
    assert_eq!(
        retry["application"]["applicationId"],
        started["application"]["applicationId"]
    );
    let mut fresh = start_arguments();
    fresh["startAttemptId"] = json!(START_ATTEMPT_B);
    let next = fixture.call(&caller, START_APPLICATION, fresh).await;
    assert_ne!(
        next["application"]["applicationId"],
        started["application"]["applicationId"]
    );
    assert_eq!(fixture.registry.applications().len(), 2);
    let id = started["application"]["applicationId"].clone();
    for tool in [GET_APPLICATION_STATUS, PREPARE_REVIEW] {
        let refused = fixture
            .call(&caller, tool, json!({"applicationId":id}))
            .await;
        assert_eq!(error_code(&refused), "not-permitted");
    }
    let refused = fixture.call(&caller, LIST_APPLICATIONS, json!({})).await;
    assert_eq!(error_code(&refused), "not-permitted");
    assert!(fixture
        .registry
        .seen()
        .iter()
        .all(|seen| !seen.path.starts_with("/v1/proposals")));
}
