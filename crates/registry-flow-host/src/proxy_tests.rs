// SPDX-License-Identifier: Apache-2.0
//! A proxy in front of an owner answers with a page of its own, for example
//! while the owner restarts. Such a page does not carry the mark of the owner,
//! a problem with a code that its client knows. Whatever the status and the
//! headers of the page say, it is no word of the owner.
use crate::{adapter, delivery, evidence, external, function, human, register};
use chrono::{TimeDelta, Utc};
use registry_breg_client::{BaseRegistryClient, BaseRegistryClientConfig};
use registry_casework_client::{
    CaseworkAuth, CaseworkClient, CaseworkClientConfig, ReviewResultFile,
};
use registry_document_generation_client::{
    DocumentGenerationClient, DocumentGenerationClientConfig,
};
use registry_documents_client::{Digest, DocumentsClient, DocumentsClientConfig};
use registry_evidence_client::{operations, EvidenceClient, EvidenceClientConfig};
use registry_flow::{Error, Mode, Observation};
use registry_flow_delivery::{
    delivery::ResultKind,
    documents::{ContentRef, DocumentTemplate, RecoveryWindow, Store},
    notices::{Evidence, Sender, Template, Transport},
    Effect, Failure, Mode as Exchange,
};
use registry_notifications_client::{NotificationsClientConfig, Recipient};
use registry_platform_httputil::{
    client::{build_client, BearerToken, OutboundOptions, StaticToken},
    PeerPolicy,
};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use url::Url;
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct Page {
    media: &'static str,
    body: String,
    /// More header lines, each with its end.
    headers: &'static str,
}

impl Page {
    pub(crate) fn json(body: &serde_json::Value) -> Self {
        Self {
            media: "application/json",
            body: body.to_string(),
            headers: "",
        }
    }
}

/// A gateway often adds a trace, or sends the trace of the request back.
const TRACE: &str = "traceparent: 00-11111111111111111111111111111111-2222222222222222-01\r\n";

/// Every page with every status, and a name for the message of a test.
pub(crate) fn pages() -> Vec<(String, u16, Page)> {
    let html = "<html><body>The proxy speaks for itself.</body></html>";
    let json = r#"{"message":"no Route matched with those values"}"#;
    let large = json!({"message":"x".repeat(20 * 1024)}).to_string();
    let page = |media, body: &str, headers| Page {
        media,
        body: body.to_owned(),
        headers,
    };
    let kinds = [
        ("HTML", page("text/html", html, "")),
        ("JSON", page("application/json", json, "")),
        ("HTML with a trace", page("text/html", html, TRACE)),
        ("JSON with a trace", page("application/json", json, TRACE)),
        (
            "gzip",
            page("application/json", json, "Content-Encoding: gzip\r\n"),
        ),
        ("too large", page("application/json", &large, "")),
    ];
    let mut pages = Vec::new();
    for status in [
        200, 302, 400, 401, 403, 404, 405, 409, 410, 429, 502, 503, 504,
    ] {
        for (name, page) in &kinds {
            pages.push((format!("{status} {name}"), status, page.clone()));
        }
    }
    pages
}

/// Receive a page as the host receives it.
pub(crate) async fn received(status: u16, page: Page) -> reqwest::Response {
    let wait = Duration::from_secs(4);
    build_client(OutboundOptions {
        request_timeout: wait,
        connect_timeout: wait,
        user_agent: None,
        trusted_root_certificates: None,
    })
    .unwrap()
    .get(proxy(status, page).await)
    .send()
    .await
    .unwrap()
}

/// What the worker makes of an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Nothing is decided. A read or a PDF simply goes again. After a write the
    /// worker first asks the owner by its key, because it may have arrived.
    Open,
    /// The run took the page for the word of the owner.
    Decided,
    /// The owner refuses the sign-in of Flow. Nothing is decided, and the
    /// answer that the worker gets depends on the kind of the call.
    SignIn,
}
use Answer::{Decided, Open, SignIn};

#[tokio::test]
async fn a_page_of_a_proxy_is_never_taken_for_the_word_of_an_owner() {
    for (name, status, page) in pages() {
        for (owner, answer) in answers(&proxy(status, page).await).await {
            assert_eq!(answer, Open, "{owner}: {name}");
        }
    }
}

pub(crate) fn unknown_problem() -> Page {
    Page {
        media: "application/problem+json",
        body: r#"{"type":"https://id.registrystack.org/problems/registry-breg/gateway/refused","title":"Forbidden","status":403,"detail":"The gateway refused the request.","code":"gateway.refused","traceId":"11111111111111111111111111111111"}"#.to_owned(),
        headers: TRACE,
    }
}

/// A refusal in the own words of an owner, with its status and its code.
pub(crate) fn refusal(owner: &str, status: u16) -> Page {
    let code = match (owner, status) {
        ("Evidence", 401) => "auth.invalid-credential",
        ("Evidence", _) => "evidence.denied",
        ("PDF", 401) => "document-generation.unauthorized",
        ("PDF", _) => "document-generation.forbidden",
        ("Function", 401) => "session.expired",
        ("Function", _) => "session.denied",
        (_, 401) => "authentication.refused",
        _ => "profile.not-authorized",
    };
    let product = match owner {
        "Document Store" => "registry-documents".to_owned(),
        "Register" => "registry-breg".to_owned(),
        "Function" => "registry-platform".to_owned(),
        other => format!("registry-{}", other.to_lowercase()),
    };
    let kind = match owner {
        "PDF" => "https://render.registrystack.org/problems".to_owned(),
        _ => format!("https://id.registrystack.org/problems/{product}"),
    };
    // Document Generation names itself in the code alone.
    let name = code
        .strip_prefix("document-generation.")
        .unwrap_or(code)
        .replace('.', "/");
    let title = if owner == "PDF" { &name } else { "Refused" };
    let register = match status {
        401 => registry_breg_client::BRegProblemCode::AuthenticationRefused,
        _ => registry_breg_client::BRegProblemCode::ProfileNotAuthorized,
    };
    Page {
        media: "application/problem+json",
        body: json!({"type":format!("{kind}/{name}"),"title":title,"status":status,
            "detail":register.detail(),"code":code,
            "traceId":"11111111111111111111111111111111"})
        .to_string(),
        headers: match owner {
            "Booking" => "x-registry-request-id: request-1\r\n",
            "Function" => "registry-session-answer: 1\r\n",
            _ => TRACE,
        },
    }
}

/// Only a 401 is about the sign-in. Every owner keeps the two apart up to the
/// one place that decides what the run does.
#[tokio::test]
async fn every_owner_tells_a_refused_sign_in_from_a_missing_permission() {
    for (status, expected) in [(401, SignIn), (403, Decided)] {
        let mut asked = 0;
        for owner in [
            "PDF",
            "Document Store",
            "Notifications",
            "Casework",
            "Register",
            "Evidence",
            "Booking",
            "Function",
        ] {
            let origin = proxy(status, refusal(owner, status)).await;
            for (call, answer) in answers(&origin).await {
                if call.starts_with(owner) && call != "Evidence: private operation" {
                    assert_eq!(answer, expected, "{call}: {status}");
                    asked += 1;
                }
            }
        }
        // The private operation has the refusal of OAuth instead.
        let page = Page {
            headers: TRACE,
            ..Page::json(&json!({"error":"access_denied","error_description":"No."}))
        };
        let private = registers(&proxy(status, page).await).await[2];
        assert_eq!(private, ("Evidence: private operation", expected));
        let every = answers(&proxy(status, unknown_problem()).await).await.len();
        assert_eq!(asked + 1, every, "an owner is missing here");
    }
}

/// The form of a problem is not enough either, only a code that is known.
#[tokio::test]
async fn a_problem_with_a_code_that_the_register_does_not_have_decides_nothing() {
    let page = unknown_problem();
    let client = register_client(&proxy(403, page).await);
    let error = || async { refused(client.registry_contract(Some("worker")).await) };
    assert_eq!(error().await.kind(), "problem");
    assert_eq!(asked(register::breg_error(error().await)), Open);
}

/// Session gives each call of a function a number. A function that is gone gets
/// no call, so its refusal has the marker of Session instead.
#[tokio::test]
async fn session_refuses_a_function_only_with_a_mark_of_its_own() {
    for (status, code, headers) in [
        (
            403,
            "session.denied",
            "registry-call-id: 0123456789abcdef0123456789abcdef\r\n",
        ),
        (404, "session.not-found", "registry-session-answer: 1\r\n"),
    ] {
        let page = Page {
            media: "application/problem+json",
            body: json!({"code":code}).to_string(),
            headers,
        };
        let origin = proxy(status, page).await;
        let seen = function::call(origin.port().unwrap(), None).await;
        assert!(matches!(seen, Observation::Denied), "{code}");
    }
}

fn register_client(origin: &Url) -> BaseRegistryClient {
    BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(
        origin.clone(),
    ))
    .unwrap()
}

/// Ask each owner through its real client and the mapping that Flow uses for it.
async fn answers(origin: &Url) -> Vec<(&'static str, Answer)> {
    let token = BearerToken::new("synthetic").unwrap();
    let mut seen = Vec::new();
    seen.extend(generation(origin, &token).await);
    seen.extend(store(origin, &token).await);
    seen.extend(notifications(origin, &token).await);
    seen.extend(casework(origin, &token).await);
    seen.extend(registers(origin).await);
    seen.extend(booking(origin).await);
    let calculation = function::call(origin.port().unwrap(), None);
    seen.push(("Function", judged(calculation).await));
    seen
}

fn generator(origin: &Url) -> (DocumentGenerationClient, DocumentTemplate) {
    let client = DocumentGenerationClient::new(
        DocumentGenerationClientConfig::new(origin.as_str()),
        PeerPolicy::RefuseDevelopmentPeer,
    );
    let template = DocumentTemplate::new("certificate", 2, &digest('a'), "en", ["name"]);
    (client.unwrap(), template.unwrap())
}

pub(crate) async fn rendering(origin: &Url, token: &BearerToken) -> Failure {
    let (client, template) = generator(origin);
    let render = template
        .project(
            effect("generation.office"),
            &digest('b'),
            Utc::now(),
            &json!({"name":"Ada Example"}),
        )
        .unwrap();
    refused(render.render(&client, token).await)
}

async fn generation(origin: &Url, token: &BearerToken) -> [(&'static str, Answer); 2] {
    let (client, template) = generator(origin);
    let start = template.preflight(&client, token).await;
    [
        ("PDF: start", sent(refused(start))),
        ("PDF: render", sent(rendering(origin, token).await)),
    ]
}

async fn store(origin: &Url, token: &BearerToken) -> [(&'static str, Answer); 3] {
    let client = || {
        DocumentsClient::new(DocumentsClientConfig::new(
            origin.clone(),
            PeerPolicy::RefuseDevelopmentPeer,
        ))
        .unwrap()
    };
    let policy = serde_json::from_value(json!({"id":"letters","version":"1","digest":digest('a')}));
    let store =
        Store::independent(client(), "documents.office", "flow", policy.unwrap(), None).unwrap();
    let content = ContentRef::file(
        &digest('a'),
        &digest('b'),
        &digest('c'),
        4,
        "application/pdf",
    );
    let request = store
        .prepare_document(effect("documents.office"), &content.unwrap(), None)
        .unwrap();
    let hour = TimeDelta::hours(1);
    let window = RecoveryWindow::new(Utc::now() - TimeDelta::minutes(1), hour, hour).unwrap();
    let file = client()
        .download_content(
            token,
            &Uuid::from_u128(1).to_string(),
            &Uuid::from_u128(2).to_string(),
            &Digest::new(digest('c')).unwrap(),
        )
        .await;
    [
        (
            "Document Store: read",
            sent(refused(store.check_policy(token).await)),
        ),
        (
            "Document Store: write",
            sent(refused(store.reserve(&request, token, window).await)),
        ),
        (
            "Document Store: file for a call",
            asked(external::direct::unreadable(refused(file))),
        ),
    ]
}

pub(crate) async fn sending(origin: &Url, token: &BearerToken, mode: Exchange) -> Failure {
    let sender = Sender::new(
        "notifications.office",
        NotificationsClientConfig::new(origin.clone(), PeerPolicy::RefuseDevelopmentPeer),
    )
    .unwrap();
    let template = Template::new(
        "office",
        "ready",
        "1",
        "en",
        ResultKind::Independent,
        Transport::Email,
        Evidence::Accepted,
    )
    .unwrap();
    let notice = template
        .message(
            effect("notifications.office"),
            &digest('a'),
            &Recipient::Email("ada@example.test".into()),
            json!({"title":"Atlas"}),
            None,
        )
        .unwrap();
    refused(sender.exchange(&notice, token, mode, None).await)
}

async fn notifications(origin: &Url, token: &BearerToken) -> [(&'static str, Answer); 2] {
    let ask = async |mode| sent(sending(origin, token, mode).await);
    [
        ("Notifications: send", ask(Exchange::First).await),
        ("Notifications: look up", ask(Exchange::Lookup).await),
    ]
}

/// A task is created and read through the same mapping of the client's error.
async fn casework(origin: &Url, token: &BearerToken) -> [(&'static str, Answer); 2] {
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        origin.clone(),
    ))
    .unwrap();
    let auth = || CaseworkAuth::new(token, "worker");
    let policy = || async { refused(client.review_policy(auth(), "approve").await) };
    let file: ReviewResultFile = serde_json::from_value(json!({
        "documentId":Uuid::from_u128(1),"versionId":Uuid::from_u128(2),
        "digest":digest('c'),"mediaType":"application/pdf","byteSize":4
    }))
    .unwrap();
    let file = client
        .open_review_result_file(auth(), Uuid::from_u128(3), &file)
        .await;
    [
        ("Casework: task", asked(human::owner_error(policy().await))),
        (
            "Casework: file of a result",
            asked(delivery::unreadable(refused(file))),
        ),
    ]
}

async fn registers(origin: &Url) -> [(&'static str, Answer); 3] {
    let client = register_client(origin);
    let operation = serde_json::from_str(include_str!(
        "../../../products/evidence/fixtures/private-operations/presentation.json"
    ))
    .unwrap();
    let metadata = || async { refused(client.registry_contract(Some("worker")).await) };
    let keys = serde_json::from_str(include_str!(
        "../../../products/evidence/fixtures/conformance/consumer-verification/jwks.json"
    ))
    .unwrap();
    let evidence = EvidenceClient::new(EvidenceClientConfig::new_without_peer_policy(
        origin.clone(),
        Arc::new(StaticToken::new("synthetic").unwrap()),
        keys,
        Vec::new(),
    ))
    .unwrap();
    [
        ("Register", asked(register::breg_error(metadata().await))),
        (
            "Evidence",
            asked(evidence::failure(refused(evidence.discover().await))),
        ),
        (
            "Evidence: private operation",
            asked(evidence::operation_failure(
                "verifier.check",
                refused(
                    evidence
                        .operation(operations::Mode::Observe, &operation, &digest('d'))
                        .await,
                ),
            )),
        ),
    ]
}

/// A booking goes through an adapter of the installation.
async fn booking(origin: &Url) -> [(&'static str, Answer); 4] {
    use adapter::tests::{binding, config, invocation, owner};
    let owner = owner(&config(), &binding(), origin.port().unwrap(), "synthetic").unwrap();
    let mut request = invocation(1, "licence-1");
    request.protected["prepared"] = owner.prepare(&request).await.unwrap().unwrap();
    [
        ("Booking: start", asked(refused(owner.preflight().await))),
        (
            "Booking: order",
            judged(owner.observe(&request, Mode::Dispatch, None)).await,
        ),
        (
            "Booking: look up",
            judged(owner.observe(&request, Mode::Lookup, None)).await,
        ),
        (
            "Booking: close",
            judged(owner.observe(&request, Mode::Close, None)).await,
        ),
    ]
}

/// One page for every request, whatever it asks.
pub(crate) async fn proxy(status: u16, page: Page) -> Url {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (peer, _) = listener.accept().await.unwrap();
            answer(peer, status, &page).await;
        }
    });
    origin.parse().unwrap()
}

async fn answer(mut peer: TcpStream, status: u16, page: &Page) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(peer.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .map_or(0, |length| length.trim().parse().unwrap());
    peer.read_exact(&mut vec![0; length]).await.unwrap();
    send_page(peer, status, page).await;
}

pub(crate) async fn send_page(mut peer: TcpStream, status: u16, page: &Page) {
    let Page {
        media,
        body,
        headers,
    } = page;
    let length = body.len();
    let reply = format!(
        "HTTP/1.1 {status} Page\r\nContent-Type: {media}\r\nContent-Length: {length}\r\n\
         {headers}Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}"
    );
    // A reader may hang up on a page that is too large.
    let _hung_up = peer.write_all(reply.as_bytes()).await;
    let _hung_up = peer.shutdown().await;
}

#[track_caller]
fn refused<T, E>(answer: Result<T, E>) -> E {
    answer.err().expect("the page of a proxy is no success")
}

fn sent(failure: Failure) -> Answer {
    match failure {
        Failure::Busy(..) | Failure::NoReceipt | Failure::Refused | Failure::NotSent => Decided,
        failure => asked(delivery::failure(failure)),
    }
}

fn asked(error: Error) -> Answer {
    match error {
        Error::Unauthenticated => SignIn,
        error => observed(crate::failed_attempt(error)),
    }
}

async fn judged(exchange: impl std::future::Future<Output = Observation>) -> Answer {
    match crate::judged(exchange).await {
        (_, true) => SignIn,
        (answer, false) => observed(answer),
    }
}

pub(crate) fn observed(observation: Observation) -> Answer {
    match observation {
        Observation::Unknown | Observation::Pending => Open,
        _ => Decided,
    }
}

fn digest(digit: char) -> String {
    format!("sha256:{}", digit.to_string().repeat(64))
}

fn effect(destination: &str) -> Effect<'_> {
    Effect {
        institution: "city",
        run: "run-1",
        element: "step",
        operation: "send",
        destination,
    }
}
