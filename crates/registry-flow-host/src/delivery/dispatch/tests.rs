// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::caller::tokens::{Account, FLOW, OTHER, RENEWED};
use registry_documents_client::ActorKind;
use registry_notifications_client::Recipient;
use registry_platform_httputil::{client::StaticToken, PeerPolicy};
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn the_status_can_name_every_limit_of_notifications() {
    let names: Vec<_> = ProblemCode::ALL
        .iter()
        .filter(|code| code.http_status() == 429)
        .map(|code| (code.code(), json!(limit(*code))))
        .collect();
    assert_eq!(
        names,
        [
            ("quota.exceeded", json!("daily-limit")),
            ("rate-limit.exceeded", json!("rate-limit")),
            ("recipient-quota.exceeded", json!("recipient-limit")),
        ]
    );
    assert_eq!(limit(ProblemCode::ServiceUnavailable), None);
}

#[test]
fn a_notice_waits_until_its_own_list_says_where_the_person_signs_in() {
    let own = "https://issuer.example.test";
    let provider = "https://provider.example.test";
    let person = |subject: &str, issuer: Option<&str>| GranteeRef {
        issuer: None,
        sign_in_issuer: issuer.map(|issuer| ExternalId::new(issuer).unwrap()),
        subject: ExternalId::new(subject).unwrap(),
        kind: ActorKind::Human,
    };
    // The claims are {"iss":"https://issuer.example.test"}. Nothing here verifies them.
    let token =
        BearerToken::new("e30.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QifQ.c2ln").unwrap();
    let check = |grant: (&str, Option<&str>), listed: (&str, Option<&str>)| {
        same_reader(
            &person(grant.0, grant.1),
            &person(listed.0, listed.1),
            &token,
        )
        .ok()
    };
    // Both name the same person. The store leaves out the token's own issuer.
    for (grant, listed) in [
        (Some(provider), Some(provider)),
        (None, Some(own)),
        (None, None),
    ] {
        assert_eq!(check(("mara", grant), ("mara", listed)), Some(true));
    }
    // Only the list of the notice lacks the issuer. An operator can add it.
    assert_eq!(check(("mara", Some(provider)), ("mara", None)), Some(false));
    // The list names somebody else. No setting that is missing explains that.
    for (grant, listed) in [
        (("mara", Some(provider)), ("mara", Some(own))),
        (("mara", None), ("mara", Some(provider))),
        (("mara", Some(provider)), ("ada", None)),
        (("mara", None), ("ada", None)),
    ] {
        assert_eq!(check(grant, listed), None, "{grant:?} {listed:?}");
    }
}

#[test]
fn prevention_binds_the_original_keys_and_cannot_replace_either_acceptance() {
    let trace = Trace {
        step: "send".into(),
        operation: "mail.send".into(),
        key: digest(&"original").unwrap(),
        scope: digest(&"run").unwrap(),
        request: digest(&"prepared").unwrap(),
        caller: None,
    };
    let template = Template::new(
        "desk",
        "return",
        "1",
        "en",
        ResultKind::Independent,
        Transport::SmsReports,
        Evidence::Delivered,
    )
    .unwrap();
    let effect = Effect {
        institution: "service",
        run: "filing",
        element: &trace.key,
        operation: &trace.operation,
        destination: "messages",
    };
    let notice = template
        .message(
            effect,
            &trace.request,
            &Recipient::Phone("+12025550129".into()),
            json!({"instructions":"Private synthetic notice."}),
            None,
        )
        .unwrap();
    let Observation::Closed { evidence } = trace.prevented(&notice, None, None).unwrap() else {
        panic!("prevention must close")
    };
    assert_eq!(
        evidence,
        json!({"prevented":true,"key":trace.key,"messageKey":notice.key(),"requestDigest":notice.digest()})
    );
    let receipt = json!({"receipt":"prior"});
    let saved = Acceptance {
        binding: receipt.clone(),
        created_at: "2026-03-15T10:00:00Z".parse().unwrap(),
        available_until: "2026-03-15T12:00:00Z".parse().unwrap(),
        due_at: None,
    };
    assert!(trace.prevented(&notice, Some(&saved), None).is_err());
    assert!(trace.prevented(&notice, None, Some(&receipt)).is_err());
}

/// A document service that offers `letter` version 1 in English.
async fn document_service(package: &str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    let body = json!({
        "documentTypes":[{"id":"letter","version":1,"labels":["en"]}],"bundleHash":package
    })
    .to_string();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            assert!(head.starts_with(b"GET /v1/document-types "));
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    origin
}

fn letter(origin: &str, locale: &str, pinned: &str) -> Delivery {
    Delivery {
        process: "permit".into(),
        step: "make".into(),
        operation: "letters.render".into(),
        settings: [
            ("documentType", "letter"),
            ("template", "letter"),
            ("version", "1"),
            ("locale", locale),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .into(),
        fields: Default::default(),
        binding: Binding {
            destination: "letters".into(),
            audience: "document-generation".into(),
            role: "writer".into(),
            kind: registry_flow::Kind::Other,
            owner_expiry: false,
            maximum_attempts: 1,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 5000,
            recovery_seconds: 60,
            receipt_seconds: 600,
            business_uniqueness: false,
        },
        pin: String::new(),
        token: Arc::new(StaticToken::new("disposable").unwrap()),
        resolver: Arc::new(SecretResolver::disabled()),
        database: None,
        task: Task::Render {
            client: DocumentGenerationClient::new(
                DocumentGenerationClientConfig::new(origin),
                PeerPolicy::AcceptDevelopmentPeer,
            )
            .unwrap(),
            template: DocumentTemplate::new("letter", 1, pinned, locale, ["name"]).unwrap(),
            data: Projection::new(),
            consumed: false,
        },
    }
}

#[tokio::test]
async fn a_refused_template_names_the_package_or_the_document() {
    let served = "a".repeat(64);
    let origin = document_service(&served).await;
    let served = format!("sha256:{served}");
    let pinned = format!("sha256:{}", "b".repeat(64));

    let fitting = letter(&origin, "en", &served);
    fitting.preflight().await.unwrap();
    assert!(fitting.preflight_finding().await.is_none());

    let other = letter(&origin, "en", &pinned);
    assert!(matches!(other.preflight().await, Err(Error::Invalid)));
    let finding = other.preflight_finding().await.unwrap();
    assert_eq!(finding.code, "flow.document.other-package");
    assert_eq!(finding.path, "/providers/letters/operations/render");
    for digest in [&served, &pinned] {
        assert!(finding.message.contains(digest), "{}", finding.message);
        assert!(finding.suggested_action.contains(digest));
    }

    let missing = letter(&origin, "fr", &served);
    assert!(matches!(missing.preflight().await, Err(Error::Invalid)));
    let finding = missing.preflight_finding().await.unwrap();
    assert_eq!(finding.code, "flow.document.not-offered");
    assert!(finding.message.contains("letter version 1 with locale fr"));
}

/// Both owners took nothing. The way that a step draws for a refused request is
/// for a request that the owner refused, and not for a token.
#[tokio::test]
async fn a_refused_sign_in_is_no_refusal_of_a_message_or_a_document() {
    use crate::proxy_tests::{proxy, refusal, rendering, sending};
    let token = BearerToken::new("synthetic").unwrap();
    for (status, sign_in) in [(401, true), (403, false)] {
        let press = proxy(status, refusal("PDF", status)).await;
        let desk = proxy(status, refusal("Notifications", status)).await;
        for failure in [
            rendering(&press, &token).await,
            sending(&desk, &token, Exchange::First).await,
        ] {
            let named = format!("{status}: {failure:?}");
            let answer = async { Delivery::unsent(failure).unwrap_or_else(crate::failed_attempt) };
            let (answer, refused) = crate::judged(answer).await;
            assert!(matches!(answer, Observation::Refused), "{named}");
            assert_eq!(refused, sign_in, "{named}");
        }
    }
}

/// An installed step without a database. An attempt that gets as far as the
/// journal of its keys has no answer.
fn installed(
    task: Task,
    settings: Value,
    fields: Value,
    account: Arc<Account>,
    root: &std::path::Path,
) -> Delivery {
    Delivery {
        process: "filing".into(),
        step: "send".into(),
        operation: "desk.send".into(),
        settings: serde_json::from_value(settings).unwrap(),
        fields: serde_json::from_value(fields).unwrap(),
        binding: Binding {
            destination: "desk".into(),
            audience: "desk".into(),
            role: "worker".into(),
            kind: registry_flow::Kind::Notification,
            owner_expiry: false,
            maximum_attempts: 3,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 1000,
            recovery_seconds: 60,
            receipt_seconds: 300,
            business_uniqueness: true,
        },
        pin: digest(&"installed").unwrap(),
        token: account,
        resolver: Arc::new(
            SecretResolver::new([registry_platform_config::SecretProvider::File], root).unwrap(),
        ),
        database: None,
        task,
    }
}

fn directory(root: &std::path::Path) -> Directory {
    let entries = json!([{"process":"filing","issuer":"https://people.test","subject":"clerk",
        "application":"case-1","selector":"applicant","recipient":"reader",
        "address":{"phone":"+12025550129"},
        "document":uuid::Uuid::from_u128(1),"version":uuid::Uuid::from_u128(2)}])
    .to_string();
    let path = root.join("entries");
    std::fs::write(&path, &entries).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    serde_json::from_value(json!({"entriesRef":"secret:file/entries",
        "entriesDigest":registry_platform_config::sha256_uri(entries.as_bytes())}))
    .unwrap()
}

fn message(account: Arc<Account>, root: &std::path::Path) -> (Delivery, Value) {
    let task = Task::Message {
        sender: Sender::new(
            "desk",
            NotificationsClientConfig::new(
                "http://127.0.0.1:9".parse().unwrap(),
                PeerPolicy::AcceptDevelopmentPeer,
            ),
        )
        .unwrap(),
        template: Template::new(
            "desk",
            "return",
            "1",
            "en",
            ResultKind::Independent,
            Transport::SmsReports,
            Evidence::Accepted,
        )
        .unwrap(),
        to: To::Entry(directory(root)),
        data: serde_json::from_value(json!({"instructions":"text"})).unwrap(),
        access: None,
        notice: None,
        settles: true,
        evidence: Evidence::Accepted,
    };
    let fields = json!({"application":{"type":"reference"},"text":{"type":"reference"}});
    let values = json!({"application":"case-1","text":"Come to the desk."});
    let settings = json!({"selector":"applicant"});
    (installed(task, settings, fields, account, root), values)
}

fn store(expiry: Option<u32>) -> Store {
    let client = registry_documents_client::DocumentsClient::new(DocumentsClientConfig::new(
        "http://127.0.0.1:9".parse().unwrap(),
        PeerPolicy::AcceptDevelopmentPeer,
    ))
    .unwrap();
    let policy = serde_json::from_value(json!({"id":"reading","version":"1",
        "digest":digest(&"policy").unwrap()}))
    .unwrap();
    Store::independent(client, "desk", "office", policy, expiry).unwrap()
}

fn access(account: Arc<Account>, root: &std::path::Path) -> (Delivery, Value) {
    let task = Task::Grant {
        store: store(Some(1)),
        directory: Some(directory(root)),
        source: None,
        check_grant_terms: false,
    };
    let fields = json!({"application":{"type":"reference"},"document":{"type":"reference"},
        "version":{"type":"reference"}});
    let values = json!({"application":"case-1","document":uuid::Uuid::from_u128(1),
        "version":uuid::Uuid::from_u128(2)});
    let settings = json!({"selector":"applicant"});
    (installed(task, settings, fields, account, root), values)
}

fn rendered(account: Arc<Account>, root: &std::path::Path) -> (Delivery, Value) {
    let task = Task::Render {
        client: DocumentGenerationClient::new(
            DocumentGenerationClientConfig::new("http://127.0.0.1:9"),
            PeerPolicy::AcceptDevelopmentPeer,
        )
        .unwrap(),
        template: DocumentTemplate::new("letter", 1, &digest(&"package").unwrap(), "en", ["text"])
            .unwrap(),
        data: serde_json::from_value(json!({"text":"text"})).unwrap(),
        consumed: true,
    };
    let fields = json!({"issuedAt":{"type":"instant"},"text":{"type":"reference"}});
    let values = json!({"issuedAt":"2027-01-03T08:00:00Z","text":"Dear reader"});
    (installed(task, json!({}), fields, account, root), values)
}

fn invocation(owner: &Delivery, values: Value) -> Invocation {
    let mut call = json!(owner.settings);
    call["step"] = json!(owner.step);
    call["operation"] = json!(owner.operation);
    call["values"] = values;
    Invocation {
        run: uuid::Uuid::from_u128(1),
        step: owner.step.clone(),
        operation: owner.operation.clone(),
        operation_key: digest(&"key").unwrap(),
        destination: "desk".into(),
        audience: "desk".into(),
        service_role: "worker".into(),
        binding_revision: "1".into(),
        call,
        protected: json!({"process":"filing","steps":{},"roles":{}}),
        deadline_seconds: None,
    }
}

async fn prepared(owner: &Delivery, values: Value) -> Invocation {
    let mut request = invocation(owner, values);
    request.protected["caller"] = json!({"issuer":"https://people.test","subject":"clerk"});
    request.protected["prepared"] = owner.prepare(&request).await.unwrap().unwrap();
    request
}

#[tokio::test]
async fn a_scheduled_letter_keeps_its_scope_in_institutional_custody() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let account = Account::new(FLOW);
    let (mut letter, values) = rendered(account.clone(), &root);
    letter.step = "letter".into();
    letter.operation = "letters.render".into();
    let render = letter
        .prepare(&invocation(&letter, values))
        .await
        .unwrap()
        .unwrap();
    let task = Task::Store {
        store: store(None),
        source: Source {
            role: "paper".into(),
            step: letter.step,
            operation: letter.operation,
            fields: BTreeMap::from([("content".into(), "content".into())]),
            required_fields: BTreeSet::new(),
        },
        file: None,
        reuse_after_ready: false,
        reuse_after_rejection: false,
    };
    let archive = installed(
        task,
        json!({"policy":"reading","custodian":"office"}),
        json!({"application":{"type":"reference"},"content":{"type":"reference"}}),
        account.clone(),
        &root,
    );
    let mut request = invocation(
        &archive,
        json!({"application":"case-1","content":"letter-1"}),
    );
    request.operation_key = digest(&"store").unwrap();
    request.protected["prepared"] = archive.prepare(&request).await.unwrap().unwrap();
    let trace = &request.protected["prepared"];
    assert_eq!(trace["scope"], render["scope"]);
    assert!(trace.get("caller").is_some());
    archive.access(&request).await.unwrap();
    for task in [access, message] {
        let (owner, values) = task(account.clone(), &root);
        assert!(matches!(
            owner.prepare(&invocation(&owner, values)).await,
            Err(Error::Denied)
        ));
    }
    account.replace(OTHER);
    assert!(matches!(
        archive.observe(&request, Mode::Lookup, None).await,
        Observation::OtherAccount
    ));
}

#[tokio::test]
async fn a_message_and_an_access_count_only_the_answers_of_their_account() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    for task in [message, access] {
        let account = Account::new(FLOW);
        let (owner, values) = task(account.clone(), &root);
        let request = prepared(&owner, values).await;
        for (token, other) in [(OTHER, true), (RENEWED, false), ("opaque", true)] {
            account.replace(token);
            // The attempt gives the reason, so the check before it does not refuse.
            owner.access(&request).await.unwrap();
            for mode in [Mode::Dispatch, Mode::Lookup, Mode::Close] {
                let answer = owner.observe(&request, mode, None).await;
                assert_eq!(matches!(answer, Observation::OtherAccount), other);
            }
        }
        // Nobody can prepare with a token that names no account.
        let mut unprepared = request.clone();
        let protected = unprepared.protected.as_object_mut().unwrap();
        protected.remove("prepared");
        assert!(matches!(
            owner.prepare(&unprepared).await,
            Err(Error::Denied)
        ));
        // Any other difference is no change of the account.
        account.replace(OTHER);
        let mut changed = request.clone();
        changed.call["values"]["application"] = json!("case-2");
        assert!(owner.access(&changed).await.is_err());
    }
}

#[tokio::test]
async fn a_message_prepared_without_a_named_account_keeps_its_own_comparison() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let account = Account::new(FLOW);
    let (owner, values) = message(account.clone(), &root);
    let mut request = prepared(&owner, values).await;
    let scope = request.protected["prepared"]["scope"].clone();
    let caller = Caller::current(&owner.token).await.unwrap();
    let counted = digest(&(
        &owner.pin,
        &scope,
        &request.operation_key,
        &request.call,
        &request.protected["roles"],
        &request.protected["steps"],
        caller.token.caller_digest(),
    ))
    .unwrap();
    let kept = request.protected["prepared"].as_object_mut().unwrap();
    kept.remove("caller");
    kept.insert("request".into(), json!(counted));
    owner.access(&request).await.unwrap();
    account.replace(OTHER);
    assert!(matches!(owner.access(&request).await, Err(Error::Invalid)));
}

#[tokio::test]
async fn a_letter_goes_on_with_any_account() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let account = Account::new(FLOW);
    let (owner, values) = rendered(account.clone(), &root);
    let request = prepared(&owner, values).await;
    assert!(request.protected["prepared"].get("caller").is_none());
    for token in [OTHER, "opaque"] {
        account.replace(token);
        owner.access(&request).await.unwrap();
        let answer = owner.observe(&request, Mode::Lookup, None).await;
        assert!(!matches!(answer, Observation::OtherAccount));
    }
}
