// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::caller::tokens::{Account, FLOW, OTHER, RENEWED};
use registry_notifications_client::Recipient;
use std::os::unix::fs::PermissionsExt;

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
        v2: true,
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
                registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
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
        directory: directory(root),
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

fn access(account: Arc<Account>, root: &std::path::Path) -> (Delivery, Value) {
    let client = registry_documents_client::DocumentsClient::new(DocumentsClientConfig::new(
        "http://127.0.0.1:9".parse().unwrap(),
        registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
    ))
    .unwrap();
    let policy = serde_json::from_value(json!({"id":"reading","version":"1",
        "digest":digest(&"policy").unwrap()}))
    .unwrap();
    let task = Task::Grant {
        store: Store::independent(client, "desk", "office", policy, Some(1)).unwrap(),
        directory: directory(root),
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

fn letter(account: Arc<Account>, root: &std::path::Path) -> (Delivery, Value) {
    let task = Task::Render {
        client: DocumentGenerationClient::new(
            DocumentGenerationClientConfig::new("http://127.0.0.1:9"),
            registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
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

async fn prepared(owner: &Delivery, values: Value) -> Invocation {
    let mut call = json!(owner.settings);
    call["step"] = json!(owner.step);
    call["operation"] = json!(owner.operation);
    call["values"] = values;
    let mut request = Invocation {
        run: uuid::Uuid::from_u128(1),
        step: owner.step.clone(),
        operation: owner.operation.clone(),
        operation_key: digest(&"key").unwrap(),
        destination: "desk".into(),
        audience: "desk".into(),
        service_role: "worker".into(),
        binding_revision: "1".into(),
        call,
        protected: json!({"process":"filing","steps":{},"roles":{},
            "caller":{"issuer":"https://people.test","subject":"clerk"}}),
        deadline_seconds: None,
    };
    request.protected["prepared"] = owner.prepare(&request).await.unwrap().unwrap();
    request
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
    let (owner, values) = letter(account.clone(), &root);
    let request = prepared(&owner, values).await;
    assert!(request.protected["prepared"].get("caller").is_none());
    for token in [OTHER, "opaque"] {
        account.replace(token);
        owner.access(&request).await.unwrap();
        let answer = owner.observe(&request, Mode::Lookup, None).await;
        assert!(!matches!(answer, Observation::OtherAccount));
    }
}
