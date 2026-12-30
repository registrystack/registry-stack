// SPDX-License-Identifier: Apache-2.0

//! Database-backed tests of who may open a document whose grant names the
//! issuer its recipient signs in with. Two people of two identity providers
//! can have one subject, and the token each presents here names the same
//! issuer, so only the call context a test Session signs tells them apart.

mod support;

use axum::body::Body;
use axum::http::{Method, Request};
use registry_documents::runtime::{prepare_with_verifier, Prepared};
use registry_documents_core::ProblemCode;
use registry_platform_authcommon::FailedCheck;
use registry_platform_oidc::call_context::{
    CallContextCall, CallContextFunction, CallContextPerson, CallContextSigner,
    CallContextSigningInput, TXN_TOKEN_HEADER,
};
use serde_json::{json, Value};
use support::{
    access_project, pdf, reservation, Answer, Api, Deployment, FakeVerifier, Principal, APP,
    APPROVE, DATABASE_STORAGE, DISABLED_VERIFIER, PARTNER_SERVICE, READER, STAFF, TEST_AUDIENCE,
    TEST_ISSUER,
};
use uuid::Uuid;

const POLICY: &str = "institutional-custody";
const PDF: &str = "application/pdf";
/// Two identity providers whose people reach one product issuer.
const PROVIDER: &str = "https://provider.example.test";
const OTHER_PROVIDER: &str = "https://other-provider.example.test";
const GRANTS: &str = "/v1/document-grants";

/// A person whose profile requires no scope, so the token carries none.
const OUTSIDER: Principal = Principal {
    scope: "openid",
    ..READER
};

/// The published example for a letter to a resident, and those it names.
const RESIDENT_LETTER: &str =
    include_str!("../../../products/documents/examples/resident-letter/documents.yaml");
const LETTER_KEEPER: Principal = Principal {
    subject: "permit-letters",
    client: "permit-letters",
    scope: "documents:custody",
    kind: "service",
};
const RESIDENT: Principal = Principal {
    subject: "resident-1",
    client: "resident-portal",
    scope: "documents:letters",
    kind: "human",
};
/// Another person than [`RESIDENT`], whom an outside provider gave the same
/// subject.
const OUTSIDE_RESIDENT: Principal = Principal {
    client: "resident-product-exchange",
    scope: "openid",
    ..RESIDENT
};

/// The access project with the `reader` profile requiring no scope.
fn unrestricted_project() -> String {
    let project = access_project().replacen(
        "requiredScopes: [documents:read]",
        "requiredScopes: unrestricted",
        1,
    );
    assert!(project.contains("requiredScopes: unrestricted"));
    project
}

/// A served store, its test Session, and the calls a page makes through it.
struct Store {
    deployment: Deployment,
    prepared: Prepared,
    api: Api,
    signer: CallContextSigner,
}

impl Store {
    async fn new() -> Self {
        Self::of(&unrestricted_project(), OUTSIDER.client).await
    }

    /// Serve `project`, whose client `outside` presents tokens without a scope.
    async fn of(project: &str, outside: &str) -> Self {
        let mut deployment =
            Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, project).await;
        deployment.admit_package_clients();
        let signer = deployment.configure_call_context();
        // A token without a scope is admitted only from a client whose kind
        // the operator declared.
        let runtime = std::fs::read_to_string(&deployment.runtime).unwrap();
        let declared = runtime.replacen(
            "        allowedClients:",
            &format!(
                "        clientActorKinds:\n          {outside}: human\n        allowedClients:"
            ),
            1,
        );
        assert_ne!(declared, runtime);
        std::fs::write(&deployment.runtime, declared).unwrap();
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
        let bearer = support::token(reader);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {bearer}"));
        if let Some(call) = call {
            let input = CallContextSigningInput {
                call_id: Uuid::new_v4().simple().to_string(),
                audience: TEST_AUDIENCE.to_owned(),
                call,
            };
            let signed = self.signer.sign(&input, &bearer, 60).await.unwrap();
            request = request.header(TXN_TOKEN_HEADER, signed.as_str());
        }
        self.api.call(request.body(Body::empty()).unwrap()).await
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
    let reserved = api.reserve(keeper, policy, subject, &content, PDF).await;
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
/// the one the person signs in with, when the grant names it.
async fn give_person(api: &Api, letter: &Letter, subject: &str, issuer: Option<&str>) -> String {
    let mut grantee = json!({"subject": subject, "kind": "human"});
    if let Some(issuer) = issuer {
        grantee["signInIssuer"] = json!(issuer);
    }
    let answer = give(api, letter, grantee).await;
    assert_eq!(answer.status, 201, "{}", text(&answer));
    let view = answer.json();
    assert_eq!(view["grantee"]["issuer"], TEST_ISSUER);
    assert_eq!(view["grantee"]["signInIssuer"].as_str(), issuer);
    assert_eq!(
        view["grantee"].get("signInIssuer").is_some(),
        issuer.is_some(),
        "an answer names a sign-in issuer only when the grant does"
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

/// The subject is the same, and so is the issuer of both tokens. Only the
/// sign-in issuer differs, with a scope and without one.
#[tokio::test]
async fn the_same_subject_from_another_issuer_gets_the_answer_for_a_missing_document() {
    let store = Store::new().await;
    for (seed, reader) in [(1, STAFF), (2, OUTSIDER)] {
        let letter = store.letter(seed).await;
        give_person(&store.api, &letter, reader.subject, Some(PROVIDER)).await;
        let refused = store.open(reader, OTHER_PROVIDER, &letter).await;
        assert_like_missing(&store, &refused, reader, OTHER_PROVIDER).await;
        assert_eq!(
            store.own_grants(reader, OTHER_PROVIDER, "").await["items"],
            json!([])
        );
        let opened = store.open(reader, PROVIDER, &letter).await;
        assert_eq!(opened.status, 200, "{}", text(&opened));
    }
}

#[tokio::test]
async fn the_named_person_opens_the_letter() {
    let store = Store::new().await;
    let letter = store.letter(3).await;
    let grant = give_person(&store.api, &letter, OUTSIDER.subject, Some(PROVIDER)).await;
    for call in [
        direct(OUTSIDER.subject, PROVIDER),
        through_function(OUTSIDER.subject, PROVIDER, None),
    ] {
        let opened = store
            .call(Method::GET, &letter.content(), OUTSIDER, Some(call))
            .await;
        assert_eq!(opened.status, 200, "{}", text(&opened));
        assert_eq!(opened.body, pdf(500, 3));
    }
    let own = store.own_grants(OUTSIDER, PROVIDER, "").await;
    assert_eq!(own["items"].as_array().unwrap().len(), 1, "{own}");
    assert_eq!(own["items"][0]["id"], grant.as_str());
}

/// The published example, as a service would copy it: a letter for a person
/// of the office's own issuer, and one for a person of an outside provider who
/// has the same subject. Each opens their own and nobody else's.
#[tokio::test]
async fn the_example_for_a_letter_to_a_resident_serves_both_ways_to_sign_in() {
    let store = Store::of(RESIDENT_LETTER, OUTSIDE_RESIDENT.client).await;
    for (seed, reader, issuer, named) in [
        (21, RESIDENT, TEST_ISSUER, None),
        (22, OUTSIDE_RESIDENT, PROVIDER, Some(PROVIDER)),
    ] {
        let letter = letter_of(
            &store.prepared,
            &store.api,
            LETTER_KEEPER,
            "resident_letters",
            LETTER_KEEPER.subject,
            seed,
        )
        .await;
        let refused = store.open(reader, issuer, &letter).await;
        assert_like_missing(&store, &refused, reader, issuer).await;
        let mut grantee = json!({"subject": reader.subject, "kind": "human"});
        if let Some(named) = named {
            grantee["signInIssuer"] = json!(named);
        }
        let given = give_as(LETTER_KEEPER, &store.api, &letter, grantee).await;
        assert_eq!(given.status, 201, "{}", text(&given));
        let opened = store.open(reader, issuer, &letter).await;
        assert_eq!(opened.status, 200, "{}", text(&opened));
        assert_eq!(opened.body, pdf(500, seed));
        let (other, elsewhere) = if named.is_some() {
            (RESIDENT, TEST_ISSUER)
        } else {
            (OUTSIDE_RESIDENT, PROVIDER)
        };
        let refused = store.open(other, elsewhere, &letter).await;
        assert_like_missing(&store, &refused, other, elsewhere).await;
    }
}

/// Without a scope and without a context the token proves nothing here.
#[tokio::test]
async fn a_reader_without_a_scope_and_without_a_context_gets_no_list_and_no_letter() {
    let store = Store::new().await;
    let letter = store.letter(4).await;
    give_person(&store.api, &letter, OUTSIDER.subject, Some(PROVIDER)).await;
    for path in [letter.content(), GRANTS.to_owned()] {
        let refused = store.call(Method::GET, &path, OUTSIDER, None).await;
        refused.assert_problem(ProblemCode::ProfileNotAuthorized);
        assert_eq!(
            refused.refusal.map(|note| note.check),
            Some(FailedCheck::CredentialMissing)
        );
    }
}

#[tokio::test]
async fn a_grant_without_an_issuer_never_opens_for_a_reader_without_a_scope() {
    let store = Store::new().await;
    let letter = store.letter(5).await;
    give_person(&store.api, &letter, OUTSIDER.subject, None).await;
    for issuer in [PROVIDER, TEST_ISSUER] {
        let refused = store.open(OUTSIDER, issuer, &letter).await;
        assert_like_missing(&store, &refused, OUTSIDER, issuer).await;
        assert_eq!(
            store.own_grants(OUTSIDER, issuer, "").await["items"],
            json!([])
        );
    }
}

/// A grant that names no sign-in issuer is for people of the product's own
/// issuer. A context that names another one shows the reader is not.
#[tokio::test]
async fn a_grant_without_an_issuer_stays_closed_when_the_context_names_another_issuer() {
    let store = Store::new().await;
    let letter = store.letter(6).await;
    give_person(&store.api, &letter, STAFF.subject, None).await;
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

#[tokio::test]
async fn a_grant_with_an_issuer_never_opens_for_a_scoped_reader_without_a_context() {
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
async fn a_grant_with_an_issuer_never_opens_for_a_scoped_reader_from_another_issuer() {
    let store = Store::new().await;
    let letter = store.letter(8).await;
    give_person(&store.api, &letter, STAFF.subject, Some(PROVIDER)).await;
    for issuer in [OTHER_PROVIDER, TEST_ISSUER] {
        let refused = store.open(STAFF, issuer, &letter).await;
        assert_like_missing(&store, &refused, STAFF, issuer).await;
    }
}

#[tokio::test]
async fn a_service_context_or_a_context_of_another_subject_supplies_no_issuer() {
    let store = Store::new().await;
    let letter = store.letter(9).await;
    for reader in [OUTSIDER, STAFF] {
        give_person(&store.api, &letter, reader.subject, Some(PROVIDER)).await;
    }
    for reader in [OUTSIDER, STAFF] {
        for call in [
            through_function(reader.subject, PROVIDER, Some("issuer")),
            direct("another-person", PROVIDER),
        ] {
            let refused = store
                .call(Method::GET, &letter.content(), reader, Some(call.clone()))
                .await;
            let own = store.call(Method::GET, GRANTS, reader, Some(call)).await;
            if reader.client == OUTSIDER.client {
                refused.assert_problem(ProblemCode::ProfileNotAuthorized);
                own.assert_problem(ProblemCode::ProfileNotAuthorized);
            } else {
                refused.assert_problem(ProblemCode::ResourceNotFound);
                assert_eq!(own.json()["items"], json!([]));
            }
        }
    }
}

#[tokio::test]
async fn an_ended_withdrawn_or_removed_letter_answers_like_a_missing_one() {
    let store = Store::new().await;
    let ended = store.letter(10).await;
    let grant = give_person(&store.api, &ended, OUTSIDER.subject, Some(PROVIDER)).await;
    end(&store, &grant).await;

    let withdrawn = store.letter(11).await;
    let grant = give_person(&store.api, &withdrawn, OUTSIDER.subject, Some(PROVIDER)).await;
    assert_eq!(store.api.revoke(APP, &grant).await.status, 200);

    let removed = store.letter(12).await;
    give_person(&store.api, &removed, OUTSIDER.subject, Some(PROVIDER)).await;
    assert_eq!(store.api.erase(APP, &removed.document).await.status, 200);

    let open = store.letter(13).await;
    give_person(&store.api, &open, OUTSIDER.subject, Some(PROVIDER)).await;
    let other_version = Letter {
        document: open.document.clone(),
        version: Uuid::new_v4().to_string(),
    };
    let malformed_version = Letter {
        document: open.document.clone(),
        version: "not-an-id".to_owned(),
    };
    for letter in [ended, withdrawn, removed, other_version, malformed_version] {
        let refused = store.open(OUTSIDER, PROVIDER, &letter).await;
        assert_like_missing(&store, &refused, OUTSIDER, PROVIDER).await;
    }
}

/// End `grant` as time does.
async fn end(store: &Store, grant: &str) {
    store
        .deployment
        .execute(&format!(
            "UPDATE documents_grants
                SET issued_at = now() - interval '2 hours', expires_at = now() - interval '1 hour'
              WHERE grant_id = '{grant}'"
        ))
        .await;
}

/// The other person has more grants than one page holds, so a page that
/// counted them would show that more exists.
#[tokio::test]
async fn the_list_of_own_grants_holds_only_grants_of_that_issuer_and_subject() {
    let store = Store::new().await;
    let letter = store.letter(14).await;
    for issuer in [Some(OTHER_PROVIDER), Some(OTHER_PROVIDER), None] {
        give_person(&store.api, &letter, OUTSIDER.subject, issuer).await;
    }
    give_person(&store.api, &letter, "another-person", Some(PROVIDER)).await;
    let own = store.own_grants(OUTSIDER, PROVIDER, "?limit=1").await;
    assert_eq!(own["items"], json!([]));
    assert!(own["nextCursor"].is_null(), "{own}");

    let first = give_person(&store.api, &letter, OUTSIDER.subject, Some(PROVIDER)).await;
    give_person(&store.api, &letter, OUTSIDER.subject, Some(OTHER_PROVIDER)).await;
    let second = give_person(&store.api, &letter, OUTSIDER.subject, Some(PROVIDER)).await;
    let page = store.own_grants(OUTSIDER, PROVIDER, "?limit=1").await;
    assert_eq!(page["items"][0]["id"], first.as_str());
    let cursor = page["nextCursor"].as_str().expect("one more grant");
    let page = store
        .own_grants(OUTSIDER, PROVIDER, &format!("?limit=1&cursor={cursor}"))
        .await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1, "{page}");
    assert_eq!(page["items"][0]["id"], second.as_str());
    assert!(page["nextCursor"].is_null(), "{page}");
}

#[tokio::test]
async fn a_grant_that_ends_while_the_page_is_open_does_not_open_again() {
    let store = Store::new().await;
    let letter = store.letter(15).await;
    let grant = give_person(&store.api, &letter, OUTSIDER.subject, Some(PROVIDER)).await;
    assert_eq!(store.open(OUTSIDER, PROVIDER, &letter).await.status, 200);
    end(&store, &grant).await;
    let refused = store.open(OUTSIDER, PROVIDER, &letter).await;
    assert_like_missing(&store, &refused, OUTSIDER, PROVIDER).await;
    assert_eq!(
        store.own_grants(OUTSIDER, PROVIDER, "").await["items"],
        json!([])
    );
}

/// A deployment that trusts no Session ignores the header, and a grant that
/// names a sign-in issuer then opens for nobody.
#[tokio::test]
async fn without_a_verification_key_no_grant_with_an_issuer_opens() {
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
}

/// The paths come from the published description, so a route added later is
/// tried here before anybody decides that such a reader may use it.
#[tokio::test]
async fn a_reader_without_a_scope_reaches_two_routes_only() {
    let store = Store::new().await;
    let operations = protected_operations();
    assert!(operations.len() > 20, "{}", operations.len());
    let mut open = Vec::new();
    for (method, path) in &operations {
        let call = Some(direct(OUTSIDER.subject, PROVIDER));
        let answer = store.call(method.clone(), path, OUTSIDER, call).await;
        if answer.status == 403 {
            answer.assert_problem(ProblemCode::ProfileNotAuthorized);
            assert_eq!(
                answer.refusal.map(|note| note.check),
                Some(FailedCheck::Operation),
                "{method} {path}"
            );
        } else {
            open.push((method.as_str(), path.as_str(), answer.status));
        }
    }
    let nil = Uuid::nil();
    let download = format!("/v1/documents/{nil}/versions/{nil}/content");
    open.sort_unstable();
    assert_eq!(
        open,
        [("GET", GRANTS, 200), ("GET", download.as_str(), 404),]
    );
}

/// Without its activation ledger the service admits nobody. A closed route
/// refuses such a reader all the same, so it asked the service nothing.
#[tokio::test]
async fn a_refused_route_answers_before_the_service_is_asked() {
    let store = Store::new().await;
    store
        .deployment
        .execute("ALTER TABLE documents_activations RENAME TO documents_activations_gone")
        .await;
    for (method, path) in protected_operations() {
        let call = Some(direct(OUTSIDER.subject, PROVIDER));
        let answer = store.call(method.clone(), &path, OUTSIDER, call).await;
        let open = method == Method::GET && (path == GRANTS || path.ends_with("/content"));
        assert_eq!(
            answer.status,
            if open { 503 } else { 403 },
            "{method} {path}: {}",
            text(&answer)
        );
    }
}

/// Every operation of the published description that needs a caller, with a
/// nil id for each parameter of its path.
fn protected_operations() -> Vec<(Method, String)> {
    let documents = registry_documents::schema::openapi_documents().unwrap();
    let openapi: Value =
        serde_json::from_str(&documents[registry_documents::schema::OPENAPI_FILE]).unwrap();
    let mut operations = Vec::new();
    for (path, methods) in openapi["paths"].as_object().unwrap() {
        let path = path
            .split('/')
            .map(|part| {
                if part.starts_with('{') {
                    Uuid::nil().to_string()
                } else {
                    part.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        for (method, operation) in methods.as_object().unwrap() {
            let protected = operation["security"]
                .as_array()
                .is_some_and(|schemes| !schemes.is_empty());
            if protected {
                let method = method.to_uppercase().parse().unwrap();
                operations.push((method, path.clone()));
            }
        }
    }
    operations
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
    give_person(&store.api, &letter, STAFF.subject, None).await;
    store
        .deployment
        .execute("ALTER TABLE documents_grants DROP COLUMN grantee_sign_in_issuer")
        .await;
    store
        .deployment
        .execute(include_str!("../migrations/0106_grant_sign_in_issuer.sql"))
        .await;
    assert!(
        store
            .deployment
            .scalar::<bool>("SELECT grantee_sign_in_issuer IS NULL FROM documents_grants")
            .await
    );
}
