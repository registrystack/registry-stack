// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use registry_breg_client::{
    BRegActionInvocationRequest, BRegActionTargetConditionsRequest, BRegActorStatement,
    BRegAsOfListRequest, BRegIdempotencyKey, BRegLookupRequest, BRegMetadata, BRegProposal,
    BRegRecordOptions, BaseRegistryClient, BaseRegistryClientConfig, BaseRegistryClientError,
    BearerToken, TokenError, TokenProvider, Uuid,
};
use serde_json::{json, Map, Value};
use tokio::net::TcpListener;

const ID: &str = "00000000-0000-4000-8000-000000000001";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PARTY: &str = "feabcdef-1234-4567-89ab-cdef1234abcd";
const ACTOR: &str = "!actor@example.test~";
const RUN: &str = "Run_82-a";
const STEP: &str = "Step_71-b";
const ATTEMPT: u32 = 234_567_891;
const STATEMENT: [&str; 5] = [PARTY, ACTOR, RUN, STEP, "234567891"];
const SERVICE: &str = "Bearer fixture-service";
const HEADERS: [&str; 5] = [
    "registry-acting-for",
    "registry-acting-for-actor",
    "registry-run-id",
    "registry-run-step",
    "registry-run-attempt",
];

fn party() -> Uuid {
    Uuid::parse_str(&PARTY.to_ascii_uppercase()).unwrap()
}

fn statement() -> BRegActorStatement {
    BRegActorStatement::new(party(), ACTOR).unwrap()
}

fn with_run() -> BRegActorStatement {
    statement().with_run(RUN, STEP, ATTEMPT).unwrap()
}

fn invalid<T>(result: Result<T, BaseRegistryClientError>, expected: &str) {
    let Err(BaseRegistryClientError::InvalidRequest { reason }) = result else {
        panic!("expected an invalid request");
    };
    assert!(reason == expected, "unexpected validation reason");
}

#[test]
fn actor_statement_refuses_a_nil_party_and_an_actor_outside_visible_ascii_or_512_bytes() {
    assert_eq!(BRegActorStatement::MAX_ACTOR_BYTES, 512_usize);
    invalid(
        BRegActorStatement::new(Uuid::nil(), ACTOR),
        "the stated party must be a non-nil UUID",
    );
    for actor in [
        "",
        " actor",
        "a b",
        "a\tb",
        "a\r\nb",
        "a\x7f",
        "é",
        &"x".repeat(513),
    ] {
        invalid(
            BRegActorStatement::new(party(), actor),
            "the stated actor requires 1 to 512 visible ASCII bytes",
        );
    }
    let visible: String = ('!'..='~').collect();
    for actor in ["!", "~", &visible, &"x".repeat(512)] {
        BRegActorStatement::new(party(), actor).unwrap();
    }
}

#[test]
fn run_headers_refuse_an_empty_or_long_id_or_step_and_a_zero_attempt() {
    const REASON: &str = "run headers require an id and a step of 1 to 128 letters, digits, hyphens or underscores, and an attempt of at least 1";
    for part in ["", "a.b", "a/b", "a b", "é", "a\n", &"x".repeat(129)] {
        invalid(statement().with_run(part, STEP, 1), REASON);
        invalid(statement().with_run(RUN, part, 1), REASON);
    }
    invalid(statement().with_run(RUN, STEP, 0), REASON);
    statement().with_run("a", "1", 1).unwrap();
    let limit = "Z9_-".repeat(32);
    statement().with_run(&limit, &limit, u32::MAX).unwrap();
}

#[derive(Debug, Default)]
struct CountingToken(AtomicUsize);

#[async_trait]
impl TokenProvider for CountingToken {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        BearerToken::new("fixture-service")
    }
}

struct Script {
    replies: VecDeque<Response>,
    requests: Vec<HeaderMap>,
}

struct Fixture {
    client: BaseRegistryClient,
    config: BaseRegistryClientConfig,
    token: Arc<CountingToken>,
    script: Arc<Mutex<Script>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Fixture {
    async fn start(replies: Vec<Response>) -> Self {
        let script = Arc::new(Mutex::new(Script {
            replies: replies.into(),
            requests: Vec::new(),
        }));
        let router = Router::new()
            .fallback(
                |State(script): State<Arc<Mutex<Script>>>, headers: HeaderMap| async move {
                    let mut script = script.lock().unwrap();
                    script.requests.push(headers);
                    script.replies.pop_front().expect("unexpected exchange")
                },
            )
            .with_state(script.clone());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let token = Arc::new(CountingToken::default());
        let config = BaseRegistryClientConfig::new_without_peer_policy(
            format!("http://{address}/").parse().unwrap(),
        );
        let client =
            BaseRegistryClient::new(config.clone().with_token_provider(token.clone())).unwrap();
        Self {
            client,
            config,
            token,
            script,
            server,
        }
    }

    fn stated(&self) -> BaseRegistryClient {
        self.client.with_actor_statement(with_run()).unwrap()
    }

    async fn contract(&self, client: &BaseRegistryClient) -> BRegMetadata {
        let contract = client
            .registry_contract(Some("writer"))
            .await
            .unwrap()
            .value;
        self.check(1, Some(SERVICE), &[]);
        contract
    }

    fn check(&self, count: usize, bearer: Option<&str>, statement: &[&str]) {
        let mut script = self.script.lock().unwrap();
        assert_eq!(script.requests.len(), count);
        for headers in script.requests.drain(..) {
            check_header(&headers, "authorization", bearer);
            check_header(&headers, "txn-token", None);
            for (index, name) in HEADERS.iter().enumerate() {
                check_header(&headers, name, statement.get(index).copied());
            }
        }
    }
}

// Compare every occurrence without printing the values on a mismatch.
fn check_header(headers: &HeaderMap, name: &str, expected: Option<&str>) {
    assert!(
        headers
            .get_all(name)
            .iter()
            .map(|value| value.as_bytes())
            .eq(expected.map(str::as_bytes)),
        "unexpected {name} header"
    );
}

fn reply(body: Value) -> Response {
    (
        [
            (
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            ),
            ("cache-control", "no-store"),
            ("vary", "authorization, accept"),
        ],
        Json(body),
    )
        .into_response()
}

fn metadata() -> Response {
    let bounds = json!({"maximumTargets":4,"maximumFieldMutations":8,"maximumSnapshotBytes":1024});
    reply(json!({
        "metadataVersion":"2","id":"directory","version":"1","revision":DIGEST,
        "recordTypes":[],"operations":[],
        "actions":[{
            "id":"update","apiName":"update","revision":DIGEST,"display":{},
            "execution":{"mode":"immediate"},"inputMode":"fixed","access":{"selectedProfile":"writer"},
            "route":"/v1/actions/update","conditionRoute":"/v1/actions/update/target-conditions",
            "inputs":[{"id":"target","apiName":"target","required":true,"nullable":false,
                "classification":"internal","schema":{"type":"string","format":"uuid"},
                "fieldType":{"type":"reference","target":"item","onDelete":"restrict"}}],
            "referenceInputs":[{"input":"target","apiName":"target","targetRecordType":"item"}],
            "requiredConditionKeys":["target"],"resultEffects":[],"bounds":bounds,
            "routes":{
                "invoke":{"method":"POST","path":"/v1/actions/update",
                    "operationId":"actions.update.invoke","requiresIdempotencyKey":true,
                    "inputSchema":"action-update-invoke-input","responseSchema":"action-update-invoke-response"},
                "targetConditions":{"method":"POST","path":"/v1/actions/update/target-conditions",
                    "operationId":"actions.update.target-conditions","requiresIdempotencyKey":false,
                    "inputSchema":"action-update-target-conditions-input","responseSchema":"action-update-target-conditions-response"}
            }
        },{
            "id":"correct","apiName":"correct","revision":DIGEST,"display":{},
            "execution":{"mode":"proposal"},"inputMode":"fixed","access":{"selectedProfile":"writer"},
            "route":"/v1/actions/correct/proposals","inputs":[],"referenceInputs":[],
            "requiredConditionKeys":[],"resultEffects":[],"bounds":bounds,
            "routes":{"start":{"method":"POST","path":"/v1/actions/correct/proposals",
                "operationId":"actions.correct.start","requiresIdempotencyKey":true,
                "inputSchema":"action-correct-invoke-input","responseSchema":"action-correct-invoke-response"}}
        }],
        "proposals":{"method":"GET","path":"/v1/proposals","accessProfiles":["writer"],
            "get":{"method":"GET","path":"/v1/proposals/{proposal_id}","accessProfiles":["writer"]},
            "actions":[{"actionId":"correct","accessProfile":"writer","readableInputs":[],
                "operations":["get","submit","cancel"]}]}
    }))
}

fn proposal(state: &str) -> Response {
    let (revision, turn, next) = match state {
        "draft" => (1, "party", Some("submit")),
        "submitted" => (2, "official", Some("cancel")),
        "cancelled" => (3, "nobody", None),
        _ => panic!("unscripted proposal state"),
    };
    let mut body = json!({
        "id":ID,"actionId":"correct","actionRevision":DIGEST,"submissionVersion":1,
        "revision":revision,"state":state,"turn":turn,"links":{}
    });
    if state != "draft" {
        body["effectDigest"] = json!(DIGEST);
    }
    if let Some(operation) = next {
        body["links"][operation] = json!({"method":"POST","path":format!("/v1/proposals/{ID}/{operation}"),
            "accessProfile":"writer","operation":operation,"ifMatch":"\"condition\""});
    }
    let mut response = reply(body);
    if state == "draft" {
        *response.status_mut() = StatusCode::CREATED;
    }
    response
}

fn records(route: &str) -> Response {
    let meta = json!({"registryId":"directory","datasetId":"items","recordTypeId":"item"});
    let item = json!({"recordId":ID,"revisionId":"1","domainData":{}});
    let mut response = match route {
        "as-of" => reply(json!({"meta":meta,"items":[item],"pageInfo":{"nextCursor":null}})),
        "lookup" | "get" => reply(json!({"meta":meta,"data":item})),
        _ => panic!("unscripted record route"),
    };
    if route == "get" {
        response
            .headers_mut()
            .insert("etag", "\"breg-record\"".parse().unwrap());
    }
    const LINK: &str = "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/item>; rel=\"describedby\"";
    response.headers_mut().insert("link", LINK.parse().unwrap());
    response
}

async fn get(client: &BaseRegistryClient) {
    client
        .get_record("items", ID, &BRegRecordOptions::default())
        .await
        .unwrap();
}

async fn start(client: &BaseRegistryClient, metadata: &BRegMetadata) -> BRegProposal {
    let action = metadata.select_action("correct", "writer").unwrap();
    let request = BRegActionInvocationRequest::new(&action, Map::new(), None).unwrap();
    let key = BRegIdempotencyKey::parse("start-1").unwrap();
    client
        .start_proposal(&action, &request, &key)
        .await
        .unwrap()
        .value
}

async fn transition(client: &BaseRegistryClient, proposal: &BRegProposal, operation: &str) {
    let key = BRegIdempotencyKey::parse(operation).unwrap();
    let prepared = client
        .prepare_proposal(proposal, operation, json!({}), &key)
        .unwrap();
    client.execute_proposal(&prepared).await.unwrap();
}

#[tokio::test]
async fn a_stated_client_sends_all_five_headers_on_every_party_data_request() {
    let fixture = Fixture::start(vec![
        metadata(),
        records("get"),
        records("lookup"),
        records("as-of"),
        reply(json!({"items": [], "pageInfo": {"hasNextPage": false}})),
        reply(json!({"preconditions":{"target":{"ifMatch":"\"r1\""}}})),
        reply(json!({"action":"update","applicationId":ID,"results":{}})),
        proposal("draft"),
        proposal("submitted"),
        proposal("submitted"),
        proposal("cancelled"),
    ])
    .await;
    let client = fixture.stated();
    let contract = fixture.contract(&client).await;

    get(&client).await;
    let lookup = BRegLookupRequest::new("by-number")
        .unwrap()
        .value("number", json!(42))
        .unwrap();
    client.lookup_record("items", &lookup).await.unwrap();
    let as_of = BRegAsOfListRequest::new("2026-09-10").unwrap();
    client.list_records_as_of("items", &as_of).await.unwrap();
    client
        .record_revisions("items", ID, Some("writer"))
        .await
        .unwrap();

    let action = contract.select_action("update", "writer").unwrap();
    let inputs = Map::from_iter([("target".to_owned(), json!(ID))]);
    let request = BRegActionTargetConditionsRequest::new(&action, inputs.clone()).unwrap();
    let conditions = client
        .action_target_conditions(&action, &request)
        .await
        .unwrap()
        .value;
    let invoke = BRegActionInvocationRequest::new(&action, inputs, Some(&conditions)).unwrap();
    let key = BRegIdempotencyKey::parse("invoke-1").unwrap();
    client.invoke_action(&action, &invoke, &key).await.unwrap();

    let draft = start(&client, &contract).await;
    transition(&client, &draft, "submit").await;
    let binding = contract.select_proposal_get("writer").unwrap();
    let submitted = client.get_proposal(&binding, ID).await.unwrap().value;
    transition(&client, &submitted, "cancel").await;
    fixture.check(10, Some(SERVICE), &STATEMENT);
}

#[tokio::test]
async fn a_statement_without_run_sends_party_and_actor_only() {
    let fixture = Fixture::start(vec![records("get"), records("get"), records("get")]).await;
    let plain = fixture.client.with_actor_statement(statement()).unwrap();
    get(&plain).await;
    fixture.check(1, Some(SERVICE), &STATEMENT[..2]);

    let original = fixture.stated();
    let replacement = BRegActorStatement::new(Uuid::parse_str(ID).unwrap(), "replacement").unwrap();
    let replaced = original.with_actor_statement(replacement).unwrap();
    get(&replaced).await;
    fixture.check(1, Some(SERVICE), &[ID, "replacement"]);
    get(&original).await;
    fixture.check(1, Some(SERVICE), &STATEMENT);
}

#[tokio::test]
async fn metadata_reads_of_a_stated_client_carry_no_statement_and_no_run_header() {
    for bearer in [Some(SERVICE), None] {
        let replies = (0..2)
            .flat_map(|_| {
                [
                    reply(json!({"openapi":"3.1.0"})),
                    metadata(),
                    metadata(),
                    reply(json!({})),
                    records("get"),
                ]
            })
            .collect();
        let fixture = Fixture::start(replies).await;
        let stated = if bearer.is_some() {
            fixture.stated()
        } else {
            BaseRegistryClient::new(fixture.config.clone())
                .unwrap()
                .with_actor_statement(with_run())
                .unwrap()
        };
        let limited = stated.with_maximum_response_bytes(64 * 1024).unwrap();
        for client in [&stated, &limited] {
            client.openapi(Some("writer")).await.unwrap();
            client.registry_metadata(Some("writer")).await.unwrap();
            client.registry_contract(Some("writer")).await.unwrap();
            client.record_schema("item", Some("writer")).await.unwrap();
            fixture.check(4, bearer, &[]);
            get(client).await;
            fixture.check(1, bearer, if bearer.is_some() { &STATEMENT } else { &[] });
        }
    }
}

#[tokio::test]
async fn health_and_ready_of_a_stated_client_send_neither_bearer_nor_statement() {
    let fixture = Fixture::start(vec![
        reply(json!({"status":"alive"})),
        reply(json!({"status":"ready"})),
    ])
    .await;
    let client = fixture.stated();
    client.health().await.unwrap();
    client.ready().await.unwrap();
    fixture.check(2, None, &[]);
    assert_eq!(fixture.token.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_keyed_retry_of_a_stated_client_resends_the_same_five_headers() {
    let mut unavailable = reply(json!({
        "type":"https://id.registrystack.org/problems/registry-breg/service/unavailable",
        "title":"Service Unavailable","status":503,"code":"service.unavailable",
        "detail":registry_breg_client::BRegProblemCode::ServiceUnavailable.detail(),
        "traceId":"4bf92f3577b34da6a3ce929d0e0e4736"
    }));
    *unavailable.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    unavailable
        .headers_mut()
        .insert("content-type", "application/problem+json".parse().unwrap());
    let fixture = Fixture::start(vec![metadata(), unavailable, proposal("draft")]).await;
    let client = fixture.stated();
    let contract = fixture.contract(&client).await;
    start(&client, &contract).await;
    for headers in &fixture.script.lock().unwrap().requests {
        check_header(headers, "idempotency-key", Some("start-1"));
    }
    fixture.check(2, Some(SERVICE), &STATEMENT);
    assert_eq!(fixture.token.0.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn with_bearer_token_on_a_stated_client_drops_the_statement() {
    let fixture = Fixture::start(vec![records("get"), records("get")]).await;
    let stated = fixture.stated();
    let forwarded = stated.with_bearer_token(BearerToken::new("fixture-person").unwrap());
    get(&forwarded).await;
    fixture.check(1, Some("Bearer fixture-person"), &[]);
    assert_eq!(fixture.token.0.load(Ordering::SeqCst), 0);
    get(&stated).await;
    fixture.check(1, Some(SERVICE), &STATEMENT);
}

#[tokio::test]
async fn with_actor_statement_on_a_forwarded_token_client_is_refused() {
    let fixture = Fixture::start(vec![]).await;
    let forwarded = fixture
        .client
        .with_bearer_token(BearerToken::new("fixture-person").unwrap());
    let limited = forwarded.with_maximum_response_bytes(1024).unwrap();
    let traced = forwarded.with_trace_context(None);
    for client in [&forwarded, &limited, &traced] {
        for value in [statement(), with_run()] {
            invalid(
                client.with_actor_statement(value),
                "a stated actor is sent with the service's own credential. Derive it from the service client, not from a client made with with_bearer_token",
            );
        }
    }
    fixture.check(0, None, &[]);
    assert_eq!(fixture.token.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_trace_scoped_stated_client_keeps_its_statement() {
    let fixture = Fixture::start(vec![records("get")]).await;
    let traced = fixture.stated().with_trace_context(None);
    get(&traced).await;
    fixture.check(1, Some(SERVICE), &STATEMENT);
}

#[tokio::test]
async fn the_base_client_sends_no_statement_after_a_stated_client_is_derived() {
    let fixture = Fixture::start(vec![records("get"), records("get")]).await;
    let stated = fixture.stated();
    get(&stated).await;
    fixture.check(1, Some(SERVICE), &STATEMENT);
    get(&fixture.client).await;
    fixture.check(1, Some(SERVICE), &[]);
}

#[tokio::test]
async fn debug_of_a_stated_client_shows_no_party_actor_or_run() {
    let fixture = Fixture::start(vec![]).await;
    let plain = statement();
    let full = with_run();
    let plain_debug = format!("{plain:?}");
    let full_debug = format!("{full:?}");
    let base = &fixture.client;
    let plain_client = base.with_actor_statement(plain).unwrap();
    let full_client = base.with_actor_statement(full).unwrap();
    let plain_client_debug = format!("{plain_client:?}");
    let full_client_debug = format!("{full_client:?}");
    assert!(plain_debug != full_debug);
    assert!(format!("{base:?}") != plain_client_debug);
    assert!(plain_client_debug != full_client_debug);
    let other = BRegActorStatement::new(Uuid::parse_str(ID).unwrap(), "another")
        .unwrap()
        .with_run("r", "s", 1)
        .unwrap();
    assert!(full_debug == format!("{other:?}"));
    let other_client = base.with_actor_statement(other).unwrap();
    assert!(full_client_debug == format!("{other_client:?}"));
    for debug in [
        plain_debug,
        full_debug,
        plain_client_debug,
        full_client_debug,
    ] {
        for value in STATEMENT {
            assert!(!debug.contains(value), "Debug disclosed a statement value");
        }
        assert!(!debug.contains("fixture-service"));
    }
    assert_eq!(fixture.token.0.load(Ordering::SeqCst), 0);
}
