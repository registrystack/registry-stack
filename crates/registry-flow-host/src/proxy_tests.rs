// SPDX-License-Identifier: Apache-2.0
//! A proxy in front of an owner answers with a page of its own, for example
//! while the owner restarts. Such a page does not carry the mark of the owner,
//! a problem with a code that its client knows. Whatever the status and the
//! headers of the page say, it is no word of the owner.
use crate::{adapter, delivery, documents, evidence, external, human, permit, register};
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
    client::{BearerToken, StaticToken},
    PeerPolicy,
};
use serde_json::json;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use url::Url;
use uuid::Uuid;

struct Page {
    media: &'static str,
    body: &'static str,
    /// A gateway often adds a trace, or sends the trace of the request back.
    traced: bool,
}

/// What the worker makes of an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// Nothing is decided. A read or a PDF simply goes again. After a write the
    /// worker first asks the owner by its key, because it may have arrived.
    Open,
    /// The run took the page for the word of the owner.
    Decided,
}
use Answer::{Decided, Open};

const HTML: (&str, &str) = (
    "text/html",
    "<html><body>The proxy speaks for itself.</body></html>",
);
const JSON: (&str, &str) = (
    "application/json",
    r#"{"message":"no Route matched with those values"}"#,
);

#[tokio::test]
async fn a_page_of_a_proxy_is_never_taken_for_the_word_of_an_owner() {
    for status in [200, 401, 403, 404, 409, 410, 429, 502, 503, 504] {
        for (media, body) in [HTML, JSON] {
            for traced in [false, true] {
                let page = Page {
                    media,
                    body,
                    traced,
                };
                for (owner, answer) in answers(&proxy(status, page).await).await {
                    assert_eq!(answer, Open, "{owner}: {status} {media} traced {traced}");
                }
            }
        }
    }
}

/// The form of a problem is not enough either, only a code that is known.
#[tokio::test]
async fn a_problem_with_a_code_that_the_register_does_not_have_decides_nothing() {
    let page = Page {
        media: "application/problem+json",
        body: r#"{"type":"https://id.registrystack.org/problems/registry-breg/gateway/refused","title":"Forbidden","status":403,"detail":"The gateway refused the request.","code":"gateway.refused","traceId":"11111111111111111111111111111111"}"#,
        traced: true,
    };
    let client = register_client(&proxy(403, page).await);
    let error = || async { refused(client.registry_metadata(Some("worker")).await) };
    assert_eq!(error().await.kind(), "problem");
    assert_eq!(asked(register::breg_error(error().await)), Open);
    assert_eq!(asked(permit::breg_error(error().await)), Open);
    for mode in [Mode::Dispatch, Mode::Lookup] {
        assert_eq!(observed(permit::failure(&error().await, mode)), Open);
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
    seen
}

async fn generation(origin: &Url, token: &BearerToken) -> [(&'static str, Answer); 2] {
    let client = DocumentGenerationClient::new(
        DocumentGenerationClientConfig::new(origin.as_str()),
        PeerPolicy::RefuseDevelopmentPeer,
    )
    .unwrap();
    let template = DocumentTemplate::new("certificate", 2, &digest('a'), "en", ["name"]).unwrap();
    let render = template
        .project(
            effect("generation.office"),
            &digest('b'),
            Utc::now(),
            &json!({"name":"Ada Example"}),
        )
        .unwrap();
    [
        ("PDF: start", sent(template.preflight(&client, token).await)),
        ("PDF: render", sent(render.render(&client, token).await)),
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
            sent(store.check_policy(token).await),
        ),
        (
            "Document Store: write",
            sent(store.reserve(&request, token, window).await),
        ),
        (
            "Document Store: file for a call",
            asked(external::direct::unreadable(refused(file))),
        ),
    ]
}

async fn notifications(origin: &Url, token: &BearerToken) -> [(&'static str, Answer); 2] {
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
    [
        (
            "Notifications: send",
            sent(sender.exchange(&notice, token, Exchange::First, None).await),
        ),
        (
            "Notifications: look up",
            sent(
                sender
                    .exchange(&notice, token, Exchange::Lookup, None)
                    .await,
            ),
        ),
    ]
}

/// A task is created and read through the same mapping of the client's error.
async fn casework(origin: &Url, token: &BearerToken) -> [(&'static str, Answer); 4] {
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
            "Casework: permit",
            asked(permit::office_error(policy().await)),
        ),
        (
            "Casework: certificate",
            asked(documents::office_error(policy().await)),
        ),
        (
            "Casework: file of a result",
            asked(delivery::unreadable(refused(file))),
        ),
    ]
}

async fn registers(origin: &Url) -> [(&'static str, Answer); 6] {
    let client = register_client(origin);
    let operation = serde_json::from_str(include_str!(
        "../../../products/evidence/fixtures/private-operations/presentation.json"
    ))
    .unwrap();
    let metadata = || async { refused(client.registry_metadata(Some("worker")).await) };
    let evidence = EvidenceClient::new(
        EvidenceClientConfig::without_verification_without_peer_policy(
            origin.clone(),
            Arc::new(StaticToken::new("synthetic").unwrap()),
        ),
    )
    .unwrap();
    [
        ("Register", asked(register::breg_error(metadata().await))),
        (
            "Register: permit",
            asked(permit::breg_error(metadata().await)),
        ),
        (
            "Register: issue a permit",
            observed(permit::failure(&metadata().await, Mode::Dispatch)),
        ),
        (
            "Register: look up a permit",
            observed(permit::failure(&metadata().await, Mode::Lookup)),
        ),
        (
            "Evidence",
            asked(evidence::failure(refused(evidence.discover().await))),
        ),
        (
            "Evidence: private operation",
            asked(evidence::operation_failure(refused(
                evidence
                    .operation(operations::Mode::Observe, &operation, &digest('d'))
                    .await,
            ))),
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
            observed(owner.observe(&request, Mode::Dispatch, None).await),
        ),
        (
            "Booking: look up",
            observed(owner.observe(&request, Mode::Lookup, None).await),
        ),
        (
            "Booking: close",
            observed(owner.observe(&request, Mode::Close, None).await),
        ),
    ]
}

/// One page for every request, whatever it asks.
async fn proxy(status: u16, page: Page) -> Url {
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
    let trace = if page.traced {
        "traceparent: 00-11111111111111111111111111111111-2222222222222222-01\r\n"
    } else {
        ""
    };
    let Page { media, body, .. } = page;
    let length = body.len();
    let reply = format!(
        "HTTP/1.1 {status} Page\r\nContent-Type: {media}\r\nContent-Length: {length}\r\n\
         {trace}Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}"
    );
    peer.write_all(reply.as_bytes()).await.unwrap();
    peer.shutdown().await.unwrap();
}

fn refused<T, E>(answer: Result<T, E>) -> E {
    answer.err().expect("the page of a proxy is no success")
}

fn sent<T>(answer: Result<T, Failure>) -> Answer {
    match refused(answer) {
        Failure::Busy(_) | Failure::NoReceipt | Failure::Refused | Failure::NotSent => Decided,
        failure => asked(delivery::failure(failure)),
    }
}

fn asked(error: Error) -> Answer {
    observed(crate::failed_attempt(error))
}

fn observed(observation: Observation) -> Answer {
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
