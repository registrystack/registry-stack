// SPDX-License-Identifier: Apache-2.0

//! Database-backed tests of the sign-in provider in document grants, custody
//! and reservations. A person is known by the issuer and subject of their
//! token and by the issuer that the call context of a test Session names.

mod support;

use axum::body::Body;
use axum::http::{Method, Request};
use registry_documents::runtime::{prepare_with_verifier, Prepared};
use registry_documents_core::ProblemCode;
use registry_platform_oidc::call_context::{
    CallContextCall, CallContextFunction, CallContextPerson, CallContextSigner,
    CallContextSigningInput, TXN_TOKEN_HEADER,
};
use serde_json::{json, Value};
use support::{
    access_project, pdf, reservation, reservation_body, sha256, Answer, Api, Deployment,
    FakeVerifier, Principal, APP, APPROVE, CITIZEN, DATABASE_STORAGE, DISABLED_VERIFIER,
    PARTNER_SERVICE, READER, STAFF, TEST_AUDIENCE, TEST_ISSUER,
};
use uuid::Uuid;

const POLICY: &str = "institutional-custody";
const PDF: &str = "application/pdf";
/// Two identity providers whose people reach one product issuer.
const PROVIDER: &str = "https://provider.example.test";
const OTHER_PROVIDER: &str = "https://other-provider.example.test";
const GRANTS: &str = "/v1/document-grants";

/// A served store, its test Session, and the calls a page makes through it.
struct Store {
    deployment: Deployment,
    prepared: Prepared,
    api: Api,
    signer: CallContextSigner,
}

impl Store {
    async fn new() -> Self {
        Self::of(&access_project()).await
    }

    /// Serve `project` with the key of a test Session.
    async fn of(project: &str) -> Self {
        let mut deployment =
            Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, project).await;
        deployment.admit_package_clients();
        let signer = deployment.configure_call_context();
        deployment.migrate().await;
        let (prepared, api) = start(&deployment).await;
        Self {
            deployment,
            prepared,
            api,
            signer,
        }
    }

    /// Call `path` as `reader`, with a context for `call` when one is given.
    async fn call(
        &self,
        method: Method,
        path: &str,
        reader: Principal,
        call: Option<CallContextCall>,
    ) -> Answer {
        let request = Request::builder().method(method).uri(path);
        self.send(request, Body::empty(), reader, call).await
    }

    /// Send `body` under the idempotency key `key`, as [`Self::call`] does.
    async fn post(
        &self,
        path: &str,
        key: &str,
        body: &Value,
        reader: Principal,
        call: CallContextCall,
    ) -> Answer {
        let request = Request::post(path)
            .header("content-type", "application/json")
            .header("idempotency-key", key);
        self.send(request, Body::from(body.to_string()), reader, Some(call))
            .await
    }

    /// Upload `content` to the path of a reservation.
    async fn put(
        &self,
        path: &str,
        content: Vec<u8>,
        reader: Principal,
        call: CallContextCall,
    ) -> Answer {
        let request = Request::put(path).header("content-type", PDF);
        self.send(request, Body::from(content), reader, Some(call))
            .await
    }

    async fn send(
        &self,
        request: axum::http::request::Builder,
        body: Body,
        reader: Principal,
        call: Option<CallContextCall>,
    ) -> Answer {
        let bearer = support::token(reader);
        let mut request = request.header("authorization", format!("Bearer {bearer}"));
        if let Some(call) = call {
            let input = CallContextSigningInput {
                call_id: Uuid::new_v4().simple().to_string(),
                audience: TEST_AUDIENCE.to_owned(),
                call,
            };
            let signed = self.signer.sign(&input, &bearer, 60).await.unwrap();
            request = request.header(TXN_TOKEN_HEADER, signed.as_str());
        }
        self.api.call(request.body(body).unwrap()).await
    }

    /// Open `letter` on a page as `reader`, signed in at `issuer`.
    async fn open(&self, reader: Principal, issuer: &str, letter: &Letter) -> Answer {
        let call = Some(direct(reader.subject, issuer));
        self.call(Method::GET, &letter.content(), reader, call)
            .await
    }

    async fn own_grants(&self, reader: Principal, issuer: &str, query: &str) -> Value {
        let call = Some(direct(reader.subject, issuer));
        let answer = self
            .call(Method::GET, &format!("{GRANTS}{query}"), reader, call)
            .await;
        assert_eq!(answer.status, 200, "{}", text(&answer));
        answer.json()
    }

    async fn letter(&self, seed: u8) -> Letter {
        letter(&self.prepared, &self.api, seed).await
    }
}

/// One letter of the institution, ready to be opened.
struct Letter {
    document: String,
    version: String,
}

impl Letter {
    fn content(&self) -> String {
        format!(
            "/v1/documents/{}/versions/{}/content",
            self.document, self.version
        )
    }
}

async fn start(deployment: &Deployment) -> (Prepared, Api) {
    let prepared = prepare_with_verifier(
        &deployment.runtime,
        FakeVerifier::new("binding-a", APPROVE),
        support::TEST_POSTURE,
    )
    .await
    .expect("the runtime prepares");
    let api = Api::new(&prepared);
    (prepared, api)
}

async fn letter(prepared: &Prepared, api: &Api, seed: u8) -> Letter {
    letter_of(prepared, api, APP, POLICY, "resident-1", seed).await
}

/// A letter that `keeper` stores under `policy` for `subject`.
async fn letter_of(
    prepared: &Prepared,
    api: &Api,
    keeper: Principal,
    policy: &str,
    subject: &str,
    seed: u8,
) -> Letter {
    let content = pdf(500, seed);
    let mut body = reservation_body(policy, subject, &sha256(&content), 500, PDF);
    if policy == "citizen-delivery" {
        body = support::signed_in_here(body);
    }
    let key = Uuid::new_v4().to_string();
    let reserved = api.reserve_body(keeper, &key, &body).await;
    let (document, version, path) = reservation(&reserved);
    let put = api.put(keeper, &path, PDF, Body::from(content)).await;
    assert_eq!(put.status, 200, "{}", text(&put));
    assert_eq!(prepared.verify_due().await, 1);
    Letter { document, version }
}

/// Give `grantee` access to `letter`, as the institution's own system.
async fn give(api: &Api, letter: &Letter, grantee: Value) -> Answer {
    give_as(APP, api, letter, grantee).await
}

async fn give_as(keeper: Principal, api: &Api, letter: &Letter, grantee: Value) -> Answer {
    api.send_json(
        keeper,
        Method::POST,
        &format!("/v1/documents/{}/grants", letter.document),
        Some(&Uuid::new_v4().to_string()),
        &json!({"versionId": letter.version, "grantee": grantee}),
    )
    .await
}

/// Give the person `subject` access and return the grant's id. `issuer` is
/// the one the person signs in with, when the request names it.
async fn give_person(api: &Api, letter: &Letter, subject: &str, issuer: Option<&str>) -> String {
    let mut grantee = json!({"subject": subject, "kind": "human"});
    if let Some(issuer) = issuer {
        grantee["signInIssuer"] = json!(issuer);
    }
    let answer = give(api, letter, grantee).await;
    assert_eq!(answer.status, 201, "{}", text(&answer));
    let view = answer.json();
    let recorded = issuer.filter(|issuer| *issuer != TEST_ISSUER);
    assert_eq!(view["grantee"]["signInIssuer"].as_str(), recorded);
    assert_eq!(
        view["grantee"].get("signInIssuer").is_some(),
        recorded.is_some(),
        "an answer names a sign-in issuer only when it is another one than the token's"
    );
    view["id"].as_str().unwrap().to_owned()
}

fn person(subject: &str, issuer: &str) -> CallContextPerson {
    CallContextPerson {
        sign_in_issuer: issuer.to_owned(),
        subject: subject.to_owned(),
        sign_in: "outside".to_owned(),
    }
}

/// A page's own call, for a person who acts for nobody else.
fn direct(subject: &str, issuer: &str) -> CallContextCall {
    CallContextCall::DirectPage {
        person: person(subject, issuer),
    }
}

/// A call a function makes for a person, as that person or as a service.
fn through_function(subject: &str, issuer: &str, service_role: Option<&str>) -> CallContextCall {
    CallContextCall::PersonFunction {
        person: person(subject, issuer),
        function: CallContextFunction {
            function: "open-letter".to_owned(),
            service: "portal".to_owned(),
            declaration_digest: format!("sha256:{}", "a".repeat(64)),
        },
        service_role: service_role.map(str::to_owned),
        acting_for: None,
    }
}

fn text(answer: &Answer) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(&answer.body)
}

/// Everything a caller can see of a refusal, except the trace of the request
/// and the check that the development posture of this suite adds.
fn seen(answer: &Answer) -> (u16, Vec<(String, String)>, Value) {
    let headers = answer
        .headers
        .iter()
        .filter(|(name, _)| *name != "traceparent" && *name != "content-length")
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    let mut body = answer.json();
    let members = body.as_object_mut().unwrap();
    assert!(members.remove("traceId").is_some());
    members.remove("failedCheck");
    (answer.status, headers, body)
}

/// Assert `answer` is what a letter that does not exist answers to `reader`.
async fn assert_like_missing(store: &Store, answer: &Answer, reader: Principal, issuer: &str) {
    answer.assert_problem(ProblemCode::ResourceNotFound);
    let missing = Letter {
        document: Uuid::new_v4().to_string(),
        version: Uuid::new_v4().to_string(),
    };
    let missing = store.open(reader, issuer, &missing).await;
    assert_eq!(seen(answer), seen(&missing));
}

/// A grant that names a sign-in issuer opens on a page and through a function
/// that acts as the person, and is in that person's own list.
#[tokio::test]
async fn a_grant_with_an_issuer_opens_for_the_person_of_that_issuer() {
    let store = Store::new().await;
    let letter = store.letter(1).await;
    let grant = give_person(&store.api, &letter, STAFF.subject, Some(PROVIDER)).await;
    for call in [
        direct(STAFF.subject, PROVIDER),
        through_function(STAFF.subject, PROVIDER, None),
    ] {
        let opened = store
            .call(Method::GET, &letter.content(), STAFF, Some(call))
            .await;
        assert_eq!(opened.status, 200, "{}", text(&opened));
        assert_eq!(opened.body, pdf(500, 1));
    }
    let own = store.own_grants(STAFF, PROVIDER, "").await;
    assert_eq!(own["items"].as_array().unwrap().len(), 1, "{own}");
    assert_eq!(own["items"][0]["id"], grant.as_str());
    for issuer in [OTHER_PROVIDER, TEST_ISSUER] {
        let refused = store.open(STAFF, issuer, &letter).await;
        assert_like_missing(&store, &refused, STAFF, issuer).await;
        assert_eq!(
            store.own_grants(STAFF, issuer, "").await["items"],
            json!([])
        );
    }
}

/// A document records the sign-in issuer of its custodian and of the person
/// who reserved it, and every route compares both.
#[tokio::test]
async fn the_documents_a_person_holds_open_for_that_person_alone() {
    let store = Store::new().await;
    let subject = CITIZEN.subject;
    let mut held = Vec::new();
    for (seed, keeper, policy) in [(31, APP, "citizen-delivery"), (32, CITIZEN, "named-share")] {
        held.push(letter_of(&store.prepared, &store.api, keeper, policy, subject, seed).await);
    }
    let content = pdf(500, 33);
    let reserved = store
        .api
        .reserve(CITIZEN, "named-share", subject, &content, PDF)
        .await;
    let (_, _, upload) = reservation(&reserved);
    let call = async |method: Method, path: &str, issuer: &str| {
        let call = Some(direct(subject, issuer));
        store.call(method, path, CITIZEN, call).await
    };

    for letter in &held {
        let document = format!("/v1/documents/{}", letter.document);
        let grants = format!("{document}/grants");
        let refused = store.open(CITIZEN, PROVIDER, letter).await;
        assert_like_missing(&store, &refused, CITIZEN, PROVIDER).await;
        for path in [&document, &grants] {
            call(Method::GET, path, PROVIDER)
                .await
                .assert_problem(ProblemCode::ResourceNotFound);
            let own = call(Method::GET, path, TEST_ISSUER).await;
            assert_eq!(own.status, 200, "{}", text(&own));
        }
        let own = store.open(CITIZEN, TEST_ISSUER, letter).await;
        assert_eq!(own.status, 200, "{}", text(&own));
    }
    call(Method::PUT, &upload, PROVIDER)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    let list = "/v1/documents?limit=1";
    let refused = call(Method::GET, list, PROVIDER).await;
    assert_eq!(refused.status, 200, "{}", text(&refused));
    assert_eq!(refused.json(), json!({"items": []}));
    let own = call(Method::GET, list, TEST_ISSUER).await.json();
    assert_eq!(own["items"][0]["id"], held[0].document.as_str());
    assert!(own["nextCursor"].is_string(), "{own}");
}

/// Three people hand in a file under the same key and policy, each through
/// another sign-in issuer. Each reaches their own file and has their own quota.
#[tokio::test]
async fn people_of_three_issuers_hold_their_own_documents_keys_and_quota() {
    let (before, after) = access_project()
        .split_once("  named-share:\n")
        .map(|(before, after)| (before.to_owned(), after.to_owned()))
        .unwrap();
    // One policy with room for one file of a person, and not for two.
    let after = after
        .replacen(
            "maximumDocumentBytes: 10485760",
            "maximumDocumentBytes: 600",
            1,
        )
        .replacen(
            "maximumCustodianBytes: 268435456",
            "maximumCustodianBytes: 900",
            1,
        );
    let project = format!("{before}  named-share:\n{after}");
    assert!(project.contains("maximumDocumentBytes: 600"));
    assert!(project.contains("maximumCustodianBytes: 900"));
    let store = Store::of(&project).await;
    let subject = CITIZEN.subject;
    let people = [TEST_ISSUER, PROVIDER, OTHER_PROVIDER];
    let mut placed = Vec::new();
    for (issuer, seed) in people.into_iter().zip(41..) {
        let content = pdf(500, seed);
        let body = reservation_body("named-share", subject, &sha256(&content), 500, PDF);
        let place = async |key: &str| {
            let call = direct(subject, issuer);
            store.post("/v1/documents", key, &body, CITIZEN, call).await
        };
        let made = place("one-key").await;
        let (document, version, upload) = reservation(&made);
        assert_eq!(place("one-key").await.json(), made.json());
        for other in people.into_iter().filter(|other| *other != issuer) {
            store
                .put(&upload, content.clone(), CITIZEN, direct(subject, other))
                .await
                .assert_problem(ProblemCode::ResourceNotFound);
        }
        let put = store
            .put(&upload, content, CITIZEN, direct(subject, issuer))
            .await;
        assert_eq!(put.status, 200, "{}", text(&put));
        assert_eq!(store.prepared.verify_due().await, 1);
        place("another-key")
            .await
            .assert_problem(ProblemCode::CustodyQuotaExceeded);
        placed.push((issuer, Letter { document, version }));
    }
    for (issuer, letter) in &placed {
        for reader in people {
            let opened = store.open(CITIZEN, reader, letter).await;
            if reader == *issuer {
                assert_eq!(opened.status, 200, "{}", text(&opened));
            } else {
                assert_like_missing(&store, &opened, CITIZEN, reader).await;
            }
        }
        let call = Some(direct(subject, issuer));
        let list = store
            .call(Method::GET, "/v1/documents?limit=1", CITIZEN, call)
            .await
            .json();
        assert_eq!(list["items"][0]["id"], letter.document.as_str());
        assert!(list["nextCursor"].is_null(), "{list}");
    }
}

/// A grant recorded without a sign-in issuer is for people of the product's own
/// issuer. A context that names another one shows the reader is not.
#[tokio::test]
async fn a_grant_without_an_issuer_stays_closed_when_the_context_names_another_issuer() {
    let store = Store::new().await;
    let letter = store.letter(6).await;
    give_person(&store.api, &letter, STAFF.subject, Some(TEST_ISSUER)).await;
    let refused = store.open(STAFF, PROVIDER, &letter).await;
    assert_like_missing(&store, &refused, STAFF, PROVIDER).await;
    assert_eq!(
        store.own_grants(STAFF, PROVIDER, "").await["items"],
        json!([])
    );

    assert_eq!(store.open(STAFF, TEST_ISSUER, &letter).await.status, 200);
    let plain = store
        .call(Method::GET, &letter.content(), STAFF, None)
        .await;
    assert_eq!(plain.status, 200, "{}", text(&plain));
}

/// Where the store verifies call contexts, a grant to a person says where that
/// person signs in. A grant to a service does not.
#[tokio::test]
async fn a_grant_to_a_person_that_names_no_issuer_is_refused_and_not_recorded() {
    let store = Store::new().await;
    let letter = store.letter(20).await;
    let recorded = async || -> i64 {
        store
            .deployment
            .scalar(
                "SELECT (SELECT count(*) FROM documents_grants)
                      + (SELECT count(*) FROM documents_idempotency)",
            )
            .await
    };
    let before = recorded().await;
    let person = json!({"subject": STAFF.subject, "kind": "human"});
    give(&store.api, &letter, person)
        .await
        .assert_problem(ProblemCode::RequestUnprocessable);
    assert_eq!(recorded().await, before);
    let service = json!({"subject": PARTNER_SERVICE.subject, "kind": "service"});
    let given = give(&store.api, &letter, service).await;
    assert_eq!(given.status, 201, "{}", text(&given));
}

/// A person of the token's own issuer needs no context to open a grant that
/// names this issuer, because the grant is recorded without one.
#[tokio::test]
async fn a_grant_that_names_the_token_s_issuer_opens_for_its_person() {
    let store = Store::new().await;
    let letter = store.letter(21).await;
    let grant = give_person(&store.api, &letter, STAFF.subject, Some(TEST_ISSUER)).await;
    assert!(
        store
            .deployment
            .scalar::<bool>("SELECT grantee_sign_in_issuer IS NULL FROM documents_grants")
            .await
    );
    for call in [
        None,
        Some(direct(STAFF.subject, TEST_ISSUER)),
        Some(through_function(STAFF.subject, TEST_ISSUER, None)),
    ] {
        let opened = store
            .call(Method::GET, &letter.content(), STAFF, call.clone())
            .await;
        assert_eq!(opened.status, 200, "{}", text(&opened));
        let own = store.call(Method::GET, GRANTS, STAFF, call).await.json();
        assert_eq!(own["items"][0]["id"], grant.as_str());
    }
}

/// The same request under its first key answers the grant it made, also when
/// that was before the store verified call contexts.
#[tokio::test]
async fn an_earlier_grant_is_answered_again_under_its_key() {
    let mut deployment =
        Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, &access_project()).await;
    deployment.migrate().await;
    let (prepared, api) = start(&deployment).await;
    let letter = letter(&prepared, &api, 22).await;
    let ask = async |api: &Api, key: &str| {
        let body = json!({
            "versionId": letter.version,
            "grantee": {"subject": STAFF.subject, "kind": "human"},
        });
        let path = format!("/v1/documents/{}/grants", letter.document);
        api.send_json(APP, Method::POST, &path, Some(key), &body)
            .await
    };
    let first = ask(&api, "first").await;
    assert_eq!(first.status, 201, "{}", text(&first));
    drop((prepared, api));

    let _signer = deployment.configure_call_context();
    let (_prepared, api) = start(&deployment).await;
    let again = ask(&api, "first").await;
    assert_eq!(again.status, 201, "{}", text(&again));
    assert_eq!(again.json(), first.json());
    ask(&api, "second")
        .await
        .assert_problem(ProblemCode::RequestUnprocessable);
}

#[tokio::test]
async fn a_grant_with_an_issuer_stays_closed_without_a_context() {
    let store = Store::new().await;
    let letter = store.letter(7).await;
    give_person(&store.api, &letter, STAFF.subject, Some(PROVIDER)).await;
    let refused = store
        .call(Method::GET, &letter.content(), STAFF, None)
        .await;
    assert_like_missing(&store, &refused, STAFF, TEST_ISSUER).await;
    let own = store.call(Method::GET, GRANTS, STAFF, None).await;
    assert_eq!(own.json()["items"], json!([]));
}

#[tokio::test]
async fn a_service_context_or_a_context_of_another_subject_supplies_no_issuer() {
    let store = Store::new().await;
    let letter = store.letter(9).await;
    give_person(&store.api, &letter, STAFF.subject, Some(PROVIDER)).await;
    for call in [
        through_function(STAFF.subject, PROVIDER, Some("issuer")),
        direct("another-person", PROVIDER),
    ] {
        store
            .call(Method::GET, &letter.content(), STAFF, Some(call.clone()))
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        let own = store.call(Method::GET, GRANTS, STAFF, Some(call)).await;
        assert_eq!(own.json()["items"], json!([]));
    }
}

/// The pages count only the grants of the person who asks.
#[tokio::test]
async fn the_list_of_own_grants_holds_only_grants_of_that_issuer_and_subject() {
    let store = Store::new().await;
    let letter = store.letter(14).await;
    for issuer in [OTHER_PROVIDER, OTHER_PROVIDER, TEST_ISSUER] {
        give_person(&store.api, &letter, READER.subject, Some(issuer)).await;
    }
    give_person(&store.api, &letter, "another-person", Some(PROVIDER)).await;
    let own = store.own_grants(READER, PROVIDER, "?limit=1").await;
    assert_eq!(own["items"], json!([]));
    assert!(own["nextCursor"].is_null(), "{own}");

    let first = give_person(&store.api, &letter, READER.subject, Some(PROVIDER)).await;
    give_person(&store.api, &letter, READER.subject, Some(OTHER_PROVIDER)).await;
    let second = give_person(&store.api, &letter, READER.subject, Some(PROVIDER)).await;
    let page = store.own_grants(READER, PROVIDER, "?limit=1").await;
    assert_eq!(page["items"][0]["id"], first.as_str());
    let cursor = page["nextCursor"].as_str().expect("one more grant");
    let page = store
        .own_grants(READER, PROVIDER, &format!("?limit=1&cursor={cursor}"))
        .await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1, "{page}");
    assert_eq!(page["items"][0]["id"], second.as_str());
    assert!(page["nextCursor"].is_null(), "{page}");
}

/// A deployment without a Session key ignores the header. Custody and a grant
/// without a sign-in issuer go by the token, and a grant that names one opens
/// for nobody.
#[tokio::test]
async fn without_a_verification_key_the_token_alone_says_who_the_person_is() {
    let mut deployment =
        Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, &access_project()).await;
    let keyed = std::fs::read_to_string(&deployment.runtime).unwrap();
    let signer = deployment.configure_call_context();
    std::fs::write(&deployment.runtime, keyed).unwrap();
    deployment.migrate().await;
    let (prepared, api) = start(&deployment).await;
    let store = Store {
        deployment,
        prepared,
        api,
        signer,
    };
    let letter = store.letter(16).await;
    give_person(&store.api, &letter, STAFF.subject, Some(PROVIDER)).await;
    store
        .open(STAFF, PROVIDER, &letter)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    assert_eq!(
        store.own_grants(STAFF, PROVIDER, "").await["items"],
        json!([])
    );
    give_person(&store.api, &letter, STAFF.subject, None).await;
    assert_eq!(store.open(STAFF, PROVIDER, &letter).await.status, 200);
    let held = letter_of(
        &store.prepared,
        &store.api,
        CITIZEN,
        "named-share",
        CITIZEN.subject,
        19,
    )
    .await;
    assert_eq!(store.open(CITIZEN, PROVIDER, &held).await.status, 200);
}

/// A service does not sign in, so a grant to one names no sign-in issuer.
#[tokio::test]
async fn a_grant_to_a_service_names_no_sign_in_issuer() {
    let store = Store::new().await;
    let letter = store.letter(17).await;
    let grantee = json!({
        "subject": PARTNER_SERVICE.subject,
        "kind": "service",
        "signInIssuer": PROVIDER,
    });
    give(&store.api, &letter, grantee)
        .await
        .assert_problem(ProblemCode::RequestUnprocessable);
    let recorded: i64 = store
        .deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(recorded, 0);
}

#[tokio::test]
async fn the_sign_in_issuer_migration_leaves_an_existing_grant_without_one() {
    let store = Store::new().await;
    let letter = store.letter(18).await;
    give_person(&store.api, &letter, STAFF.subject, Some(TEST_ISSUER)).await;
    store
        .deployment
        .execute("ALTER TABLE documents_grants DROP COLUMN grantee_sign_in_issuer")
        .await;
    store
        .deployment
        .execute(include_str!("../migrations/0105_grant_sign_in_issuer.sql"))
        .await;
    assert!(
        store
            .deployment
            .scalar::<bool>("SELECT grantee_sign_in_issuer IS NULL FROM documents_grants")
            .await
    );
}

/// Giving and ending access and removing a document are the holder's alone.
#[tokio::test]
async fn only_the_person_who_holds_a_document_gives_access_and_removes_it() {
    let store = Store::new().await;
    let subject = CITIZEN.subject;
    let content = pdf(500, 46);
    let body = reservation_body("named-share", subject, &sha256(&content), 500, PDF);
    let own = || direct(subject, PROVIDER);
    let made = store
        .post("/v1/documents", "place", &body, CITIZEN, own())
        .await;
    let (document, version, upload) = reservation(&made);
    assert_eq!(
        made.json()["document"]["custodian"],
        json!({"signInIssuer": PROVIDER, "subject": subject})
    );
    let put = store.put(&upload, content, CITIZEN, own()).await;
    assert_eq!(put.status, 200, "{}", text(&put));
    assert_eq!(store.prepared.verify_due().await, 1);

    let grants = format!("/v1/documents/{document}/grants");
    let erase = format!("/v1/documents/{document}/erasure");
    let access = json!({
        "versionId": version,
        "grantee": {"signInIssuer": PROVIDER, "subject": READER.subject, "kind": "human"},
    });
    let given = store.post(&grants, "give", &access, CITIZEN, own()).await;
    assert_eq!(given.status, 201, "{}", text(&given));
    let grant = format!(
        "/v1/document-grants/{}",
        given.json()["id"].as_str().unwrap()
    );
    for other in [TEST_ISSUER, OTHER_PROVIDER] {
        let another = || direct(subject, other);
        store
            .post(&grants, "give", &access, CITIZEN, another())
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        for (method, path) in [(Method::DELETE, &grant), (Method::POST, &erase)] {
            store
                .call(method, path, CITIZEN, Some(another()))
                .await
                .assert_problem(ProblemCode::ResourceNotFound);
        }
    }
    for (method, path) in [(Method::DELETE, &grant), (Method::POST, &erase)] {
        let done = store.call(method, path, CITIZEN, Some(own())).await;
        assert_eq!(done.status, 200, "{}", text(&done));
    }
}

/// A service that places a document in a person's custody names the issuer that
/// person signs in with.
#[tokio::test]
async fn a_service_places_a_document_for_the_one_person_it_names() {
    let store = Store::new().await;
    let subject = CITIZEN.subject;
    let content = pdf(500, 47);
    let mut body = reservation_body("citizen-delivery", subject, &sha256(&content), 500, PDF);
    store
        .api
        .reserve_body(APP, "unnamed", &body)
        .await
        .assert_problem(ProblemCode::RequestUnprocessable);
    let recorded: i64 = store
        .deployment
        .scalar("SELECT count(*) FROM documents_documents")
        .await;
    assert_eq!(recorded, 0);

    body["custodian"]["signInIssuer"] = json!(PROVIDER);
    let made = store.api.reserve_body(APP, "named", &body).await;
    let (document, version, upload) = reservation(&made);
    let put = store.api.put(APP, &upload, PDF, Body::from(content)).await;
    assert_eq!(put.status, 200, "{}", text(&put));
    assert_eq!(store.prepared.verify_due().await, 1);
    let letter = Letter { document, version };
    let opened = store.open(CITIZEN, PROVIDER, &letter).await;
    assert_eq!(opened.status, 200, "{}", text(&opened));
    for other in [TEST_ISSUER, OTHER_PROVIDER] {
        let refused = store.open(CITIZEN, other, &letter).await;
        assert_like_missing(&store, &refused, CITIZEN, other).await;
    }
}

/// A document recorded without a sign-in issuer is held by a person of the
/// token's issuer, with and without a call context.
#[tokio::test]
async fn the_custody_migration_leaves_an_existing_document_with_a_person_of_the_token_s_issuer() {
    let store = Store::new().await;
    let subject = CITIZEN.subject;
    let letter = letter_of(
        &store.prepared,
        &store.api,
        CITIZEN,
        "named-share",
        subject,
        45,
    )
    .await;
    store
        .deployment
        .execute(
            "ALTER TABLE documents_documents DROP COLUMN custodian_sign_in_issuer;
             ALTER TABLE documents_versions DROP COLUMN actor_sign_in_issuer",
        )
        .await;
    store
        .deployment
        .execute(include_str!(
            "../migrations/0106_custody_sign_in_issuer.sql"
        ))
        .await;
    let own = store.open(CITIZEN, TEST_ISSUER, &letter).await;
    assert_eq!(own.status, 200, "{}", text(&own));
    let without_context = store
        .call(Method::GET, &letter.content(), CITIZEN, None)
        .await;
    assert_eq!(without_context.status, 200, "{}", text(&without_context));
    let refused = store.open(CITIZEN, PROVIDER, &letter).await;
    assert_like_missing(&store, &refused, CITIZEN, PROVIDER).await;
}
