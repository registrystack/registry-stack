// SPDX-License-Identifier: Apache-2.0

//! The served `records-get` slice, end to end: the built `adapter` binary
//! starts on the dhis2-tracker example with a runtime config, a loopback
//! upstream replays the committed captures, and a facade call comes back
//! shaped, as the not-found problem, or refused before any upstream
//! call. Needs `ADAPTER_TEST_DATABASE_URL` (the example project serves a
//! write, so it keeps custody in PostgreSQL); without it every test fails
//! on the spot.
#![cfg(feature = "postgres-test")]

#[allow(dead_code)]
#[path = "support/served/mod.rs"]
mod served_harness;

use registry_adapter::engine::effective_contract::WELL_KNOWN_PATH;
use registry_platform_oidc::call_context::{
    access_token_hash, ActingForContext, CallContextCall, CallContextFunction, CallContextPerson,
    CallContextSigner, CallContextSigningInput, ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER,
    TXN_TOKEN_HEADER,
};
use serde_json::json;
use served_harness::upstream::{Response, UpstreamDouble};
use served_harness::{
    capture, copy_example_project, digest_of, expected_basic, replace_pack_text,
    replace_profile_text, Served,
};

#[tokio::test]
async fn a_found_record_comes_back_shaped_through_the_served_binary() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let served = Served::start(&upstream.url("")).await;

    let token = served.token("records.read");
    let (status, _, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&token));

    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        json!({
            "data": {
                "recordId": "EeBJ3Sn9uLg",
                "domainData": {
                    "tracked_entity_type": "cQWYtUfH6Vx",
                    "org_unit": "slSrf7H9lMf",
                    "created_at": "2017-01-20T10:44:02.770",
                    "updated_at": "2017-05-26T11:46:22.372"
                }
            },
            "meta": {
                "registryId": "dhis2-tracker-registry",
                "datasetId": "persons",
                "recordTypeId": "person"
            }
        })
    );
    let requests = upstream.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "GET");
    assert_eq!(
        requests[0].target,
        "/api/tracker/trackedEntities/EeBJ3Sn9uLg"
    );
    assert_eq!(
        requests[0].header("authorization"),
        Some(expected_basic().as_str())
    );
    let kinds = served.journal_kinds().await;
    assert!(
        kinds.iter().any(|kind| kind == "exchangeCompleted"),
        "{kinds:?}"
    );
}

const LOOKUP_PATH: &str = "/v1/records/person/EeBJ3Sn9uLg";
const PAGE_SUBJECT: &str = "synthetic-page-user";
const SIGN_IN_ISSUER: &str = "https://signin.example.test";
const LOOKUP_DECLARATION: &[u8] = b"synthetic lookup declaration";
const PARTY: &str = "00000000-0000-4000-8000-000000000001";
const PARTY_HEADERS: [(&str, &str); 2] = [
    (ACTING_FOR_HEADER, PARTY),
    (ACTING_FOR_ACTOR_HEADER, "synthetic-actor"),
];
const INVALID_CONTEXT: (&str, &str) = (TXN_TOKEN_HEADER, "invalid-context");

async fn start_lookup(
    upstream: &UpstreamDouble,
) -> (Served, CallContextSigner, CallContextSigningInput) {
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body); 2]);
    let (served, signer) = Served::start_with_call_context(&upstream.url(""), None).await;
    (served, signer, lookup_input(None))
}

fn lookup_input(acting_for: Option<ActingForContext>) -> CallContextSigningInput {
    CallContextSigningInput {
        call_id: uuid::Uuid::new_v4().simple().to_string(),
        audience: served_harness::AUDIENCE.to_owned(),
        call: CallContextCall::PersonFunction {
            person: CallContextPerson {
                sign_in_issuer: SIGN_IN_ISSUER.to_owned(),
                subject: PAGE_SUBJECT.to_owned(),
                sign_in: "staff".to_owned(),
            },
            function: CallContextFunction {
                service: "portal".to_owned(),
                function: "lookup".to_owned(),
                declaration_digest: digest_of(LOOKUP_DECLARATION),
            },
            service_role: Some("reader".to_owned()),
            acting_for,
        },
    }
}

fn assert_lookup_refusal(
    served: &Served,
    bearer: &str,
    headers: &[(&str, &str)],
    expected_status: u16,
    failed_check: Option<&str>,
) {
    let (status, head, body) = served.request("GET", LOOKUP_PATH, Some(bearer), headers, b"");
    assert_eq!(status, expected_status);
    assert!(!head.to_ascii_lowercase().contains("\nwww-authenticate:"));
    let mut expected = json!({
        "code": "source.facade",
        "status": expected_status,
        "title": "the facade request was not valid"
    });
    if let Some(check) = failed_check {
        expected["failedCheck"] = json!(check);
    }
    assert!(
        body == expected,
        "unexpected profile problem or refusal detail"
    );
}

#[tokio::test]
async fn adapter_bearer_refusal_precedes_context_and_party_checks() {
    let upstream = UpstreamDouble::start();
    let (served, _) = Served::start_with_call_context(&upstream.url(""), None).await;
    let forged = Served::forged_token();
    for header in PARTY_HEADERS {
        let (status, head, _) = served.request(
            "GET",
            LOOKUP_PATH,
            Some(&forged),
            &[INVALID_CONTEXT, header],
            b"",
        );
        assert_eq!(status, 401);
        assert!(head
            .to_ascii_lowercase()
            .contains("\nwww-authenticate: bearer"));
    }
    assert_eq!(upstream.request_count(), 0);
    assert!(served.journal_kinds().await.is_empty());
}

#[tokio::test]
async fn adapter_invalid_context_precedes_party_refusal() {
    let upstream = UpstreamDouble::start();
    for posture in [None, Some("development")] {
        let (served, _) = Served::start_with_call_context(&upstream.url(""), posture).await;
        let bearer = served.token("records.read");
        for header in PARTY_HEADERS {
            assert_lookup_refusal(&served, &bearer, &[INVALID_CONTEXT, header], 400, None);
        }
        assert_eq!(upstream.request_count(), 0);
        assert!(served.journal_kinds().await.is_empty());
    }
}

#[tokio::test]
async fn adapter_signed_party_without_header_is_invalid() {
    let upstream = UpstreamDouble::start();
    let input = lookup_input(Some(ActingForContext {
        register: "synthetic-register".to_owned(),
        party: PARTY.to_owned(),
    }));
    for (posture, check) in [(None, None), (Some("development"), Some("operation"))] {
        let (served, signer) = Served::start_with_call_context(&upstream.url(""), posture).await;
        let bearer = served.token("records.read");
        let signed = signer
            .sign(&input, &bearer, 60)
            .await
            .expect("sign context");
        let context = (TXN_TOKEN_HEADER, signed.as_str());
        assert_lookup_refusal(&served, &bearer, &[context], 400, None);

        // The same signature must verify before either header can trigger the 403.
        for header in PARTY_HEADERS {
            assert_lookup_refusal(&served, &bearer, &[context, header], 403, check);
        }
        assert_eq!(upstream.request_count(), 0);
        assert!(served.journal_kinds().await.is_empty());
    }
}

#[tokio::test]
async fn unsupported_product_refuses_party_header_with_and_without_context_key() {
    let upstream = UpstreamDouble::start();
    let (with_key, _) = Served::start_with_call_context(&upstream.url(""), None).await;
    let without_key = Served::start(&upstream.url("")).await;
    for served in [&with_key, &without_key] {
        let bearer = served.token("records.read");
        for header in PARTY_HEADERS {
            assert_lookup_refusal(served, &bearer, &[header], 403, None);
        }
        assert!(served.journal_kinds().await.is_empty());
    }
    let bearer = without_key.token("records.read");
    for header in PARTY_HEADERS {
        assert_lookup_refusal(&without_key, &bearer, &[INVALID_CONTEXT, header], 403, None);
    }
    assert_eq!(upstream.request_count(), 0);
    assert!(without_key.journal_kinds().await.is_empty());

    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let (status, _, _) =
        without_key.request("GET", LOOKUP_PATH, Some(&bearer), &[INVALID_CONTEXT], b"");
    assert_eq!(status, 200);
    assert_eq!(upstream.request_count(), 1);
    let created = without_key.journal_details("exchangeCreated").await;
    assert_eq!(created.len(), 1);
    assert!(created[0].get("callContext").is_none());
}

#[tokio::test]
async fn a_call_context_bound_to_another_valid_bearer_is_refused_before_exchange_creation() {
    let upstream = UpstreamDouble::start();
    let (served, signer, input) = start_lookup(&upstream).await;
    // Same subject, client, audience and scope, with a distinct token ID on each bearer.
    let bound = served.token("records.read");
    let presented = served.token("records.read");
    assert!(bound != presented, "the fixture needs distinct bearers");
    let signed = signer.sign(&input, &bound, 60).await.expect("sign context");
    let (status, head, body) = served.request(
        "GET",
        LOOKUP_PATH,
        Some(&presented),
        &[(TXN_TOKEN_HEADER, signed.as_str())],
        b"",
    );
    assert_eq!(status, 400);
    assert_eq!(upstream.request_count(), 0);
    assert!(served.journal_details("exchangeCreated").await.is_empty());

    let details = served.journal_text().await;
    assert!(!details.contains("\"callContext\""));
    let body = body.to_string();
    for fact in [
        input.call_id.as_str(),
        signer.trust_domain(),
        served_harness::AUDIENCE,
        PAGE_SUBJECT,
        SIGN_IN_ISSUER,
        &digest_of(PAGE_SUBJECT.as_bytes()),
        &digest_of(LOOKUP_DECLARATION),
        "\"person\"",
        "\"page\"",
        "staff",
        "portal",
        "lookup",
        "reader",
        &access_token_hash(&bound),
        &bound,
        &presented,
        signed.as_str(),
    ] {
        assert!(
            !head.contains(fact) && !body.contains(fact),
            "context in refusal response"
        );
        assert!(!details.contains(fact), "context in refusal journal");
    }

    // Both bearers independently authorize the same GET without a context.
    for bearer in [&bound, &presented] {
        assert_eq!(served.get(LOOKUP_PATH, Some(bearer)).0, 200);
    }
}

#[tokio::test]
async fn adapter_journal_records_call_context_with_the_keyed_person_reference() {
    let upstream = UpstreamDouble::start();
    let (served, signer, input) = start_lookup(&upstream).await;
    let bearer = served.token("records.read");
    let signed = signer
        .sign(&input, &bearer, 60)
        .await
        .expect("sign context");
    let (status, head, body) = served.request(
        "GET",
        LOOKUP_PATH,
        Some(&bearer),
        &[(TXN_TOKEN_HEADER, signed.as_str())],
        b"",
    );
    assert_eq!(status, 200);
    assert!(!head.contains(&input.call_id));
    let (status, _, without_context) = served.get(LOOKUP_PATH, Some(&bearer));
    assert_eq!(status, 200);
    assert!(body == without_context);

    // The person is a keyed pseudonym under the deployment's audit key,
    // derived as every product on the shared writer derives it.
    let hasher = registry_platform_audit::AuditProfile::production_from_secret_bytes(
        zeroize::Zeroizing::new(served_harness::AUDIT_KEY.as_bytes().to_vec()),
    )
    .expect("the test audit key is long enough")
    .key_hasher();
    let pseudonym =
        registry_platform_audit::derive_principal_pseudonym(&hasher, SIGN_IN_ISSUER, PAGE_SUBJECT)
            .expect("pseudonym");
    let expected = json!({
        "callId": input.call_id,
        "callerKind": "person",
        "via": "page",
        "principalPseudonym": pseudonym,
        "signIn": "staff",
        "function": "lookup",
        "declarationDigest": digest_of(LOOKUP_DECLARATION),
        "serviceRole": "reader"
    });
    let created = served.journal_details("exchangeCreated").await;
    assert_eq!(created.len(), 2);
    assert!(
        created[0].get("callContext") == Some(&expected),
        "the signed request must record the function facts and the keyed person"
    );
    // The same call without a context is a plain service call: no reference.
    assert!(created[1].get("callContext").is_none());

    // Scan every event's detail, separately from the bearer's single-issuer caller_ref.
    let details = served.journal_text().await;
    assert_eq!(details.matches("\"callContext\"").count(), 1);
    assert_eq!(details.matches(input.call_id.as_str()).count(), 1);
    for private in [
        PAGE_SUBJECT,
        SIGN_IN_ISSUER,
        &digest_of(PAGE_SUBJECT.as_bytes()),
        served_harness::SUBJECT,
        "synthetic-client",
        &bearer,
        signed.as_str(),
    ] {
        assert!(!details.contains(private), "private data in journal detail");
    }
}

#[tokio::test]
async fn invalid_request_records_call_context_only_on_exchange_created() {
    let upstream = UpstreamDouble::start();
    let (served, signer, input) = start_lookup(&upstream).await;
    let bearer = served.token("records.read");
    let signed = signer
        .sign(&input, &bearer, 60)
        .await
        .expect("sign context");
    let (status, head, body) = served.request(
        "GET",
        &format!("{LOOKUP_PATH}?undeclared=value"),
        Some(&bearer),
        &[(TXN_TOKEN_HEADER, signed.as_str())],
        b"",
    );
    assert_eq!(status, 400);
    assert!(!head.contains(&input.call_id) && !body.to_string().contains(&input.call_id));
    assert_eq!(upstream.request_count(), 0);
    assert_eq!(
        served.journal_kinds().await,
        ["exchangeCreated", "exchangeFailed"]
    );
    let created = served.journal_details("exchangeCreated").await;
    assert!(created[0]["callContext"]["callId"] == input.call_id);
    assert_eq!(
        served.journal_text().await.matches(&input.call_id).count(),
        1
    );
}

#[tokio::test]
async fn call_refused_rows_never_carry_call_context() {
    let upstream = UpstreamDouble::start();
    let (served, signer, input) = start_lookup(&upstream).await;
    // The signed reader role cannot grant the bearer a missing read scope.
    let bearer = served.token("records.write");
    let signed = signer
        .sign(&input, &bearer, 60)
        .await
        .expect("sign context");
    assert_lookup_refusal(
        &served,
        &bearer,
        &[(TXN_TOKEN_HEADER, signed.as_str())],
        403,
        None,
    );
    assert_eq!(upstream.request_count(), 0);
    assert_eq!(served.journal_kinds().await, ["callRefused"]);
    assert!(
        served.journal_details("callRefused").await
            == [json!({"class": "facade.forbidden", "status": 403})]
    );
}

#[tokio::test]
async fn effective_contract_route_writes_no_row_with_or_without_context() {
    let upstream = UpstreamDouble::start();
    let (served, signer, input) = start_lookup(&upstream).await;
    let bearer = served.token("records.read");
    let signed = signer
        .sign(&input, &bearer, 60)
        .await
        .expect("sign context");
    let (status, head, body) = served.request(
        "GET",
        WELL_KNOWN_PATH,
        Some(&bearer),
        &[(TXN_TOKEN_HEADER, signed.as_str())],
        b"",
    );
    assert_eq!(status, 200);
    assert!(!head.contains(&input.call_id));
    let (status, _, without_context) = served.get(WELL_KNOWN_PATH, Some(&bearer));
    assert_eq!(status, 200);
    assert!(body == without_context);
    assert_eq!(upstream.request_count(), 0);
    assert!(served.journal_kinds().await.is_empty());
}

#[tokio::test]
async fn a_missing_record_is_the_not_found_problem() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-missing");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let served = Served::start(&upstream.url("")).await;

    let token = served.token("records.read");
    let (status, _, body) = served.get("/v1/records/person/TV7SRzsjKQi", Some(&token));

    assert_eq!(status, 404, "{body}");
    assert_eq!(body["code"], "source.not-found");
    assert_eq!(body["status"], 404);
    assert_eq!(
        body["detail"],
        "No tracked entity with that identifier exists at the source."
    );
    assert_eq!(upstream.request_count(), 1);
}

#[tokio::test]
async fn a_request_without_a_valid_token_is_refused_before_any_upstream_call() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let served = Served::start(&upstream.url("")).await;

    let (status, head, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", None);
    assert_eq!(status, 401, "{body}");
    assert!(head
        .to_ascii_lowercase()
        .contains("www-authenticate: bearer"));

    let (status, _, _) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some("not.a.token"));
    assert_eq!(status, 401);

    let forged = Served::forged_token();
    let (status, _, _) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&forged));
    assert_eq!(status, 401);

    let unscoped = served.token("records.write");
    let (status, _, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&unscoped));
    assert_eq!(status, 403, "{body}");

    assert_eq!(
        upstream.request_count(),
        0,
        "no refused call reached the upstream"
    );
}

#[tokio::test]
async fn a_record_identifier_that_cannot_be_one_path_segment_is_not_found_before_any_upstream_call()
{
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let served = Served::start(&upstream.url("")).await;
    let token = served.token("records.read");

    // The spellings are as a caller writes them; the router decodes each
    // once, so `a%252Fb` reaches the facade as `a%2Fb`.
    for spelling in [
        "..",
        "%2E%2E",
        "%2e%2e",
        ".",
        "%2E",
        ".%2e",
        "a%2Fb",
        "a%2fb",
        "a%252Fb",
        "a%5Cb",
        "a%3Fb",
        "a%3Bb",
        "a%3Ab",
        "a%01b",
        "a%7Fb",
        "a%25b",
        "a%E2%80%8Bb",
    ] {
        let (status, _, body) = served.get(&format!("/v1/records/person/{spelling}"), Some(&token));
        assert_eq!(status, 404, "{spelling}: {body}");
        assert_eq!(body["status"], 404, "{spelling}");
    }
    assert_eq!(
        upstream.request_count(),
        0,
        "no hostile identifier was sent upstream"
    );
    let kinds = served.journal_kinds().await;
    assert!(
        kinds.iter().all(|kind| kind != "exchangeSending"),
        "no route ran: {kinds:?}"
    );
}

#[tokio::test]
async fn an_identifier_with_a_space_or_a_non_ascii_character_is_sent_as_one_encoded_segment() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body); 2]);
    let served = Served::start(&upstream.url("")).await;
    let token = served.token("records.read");

    for spelling in ["a%20b", "caf%C3%A9"] {
        let (status, _, body) = served.get(&format!("/v1/records/person/{spelling}"), Some(&token));
        assert_eq!(status, 200, "{spelling}: {body}");
    }
    let targets: Vec<String> = upstream.requests().into_iter().map(|r| r.target).collect();
    assert_eq!(
        targets,
        [
            "/api/tracker/trackedEntities/a%20b",
            "/api/tracker/trackedEntities/caf%C3%A9"
        ]
    );
}

#[tokio::test]
async fn a_source_refusal_of_an_encoded_identifier_is_the_not_found_problem() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-malformed");
    upstream.respond_with(vec![Response::json(status, &body); 2]);
    let served = Served::start(&upstream.url("")).await;
    let token = served.token("records.read");

    for spelling in ["a%20b", "caf%C3%A9"] {
        let (status, _, body) = served.get(&format!("/v1/records/person/{spelling}"), Some(&token));
        assert_eq!(status, 404, "{spelling}: {body}");
        assert_eq!(body["code"], "source.not-found", "{spelling}");
    }
    assert_eq!(upstream.request_count(), 2);
}

#[tokio::test]
async fn a_token_from_an_unlisted_client_is_refused_before_any_upstream_call() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let served = Served::start(&upstream.url("")).await;

    let stranger = served.token_with("subject", "records.read", json!({"client_id": "stranger"}));
    let (status, head, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&stranger));
    assert_eq!(status, 403, "{body}");
    assert_eq!(
        body,
        json!({"code": "source.facade", "status": 403, "title": "the facade request was not valid"})
    );
    assert!(!head.to_ascii_lowercase().contains("\nwww-authenticate:"));
    assert_eq!(upstream.request_count(), 0);
    let kinds = served.journal_kinds().await;
    assert!(kinds.is_empty(), "no caller was admitted: {kinds:?}");
}

#[tokio::test]
async fn an_exchanged_token_is_refused_because_no_assertion_authority_is_declared() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let served = Served::start(&upstream.url("")).await;

    let exchanged = served.token_with(
        "subject",
        "records.read",
        json!({registry_platform_oidc::ASSERTION_ISSUER_CLAIM: "https://other.example.invalid"}),
    );
    let (status, _, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&exchanged));
    assert_eq!(status, 401, "{body}");
    assert_eq!(upstream.request_count(), 0);
}

#[tokio::test]
async fn a_subject_the_journal_cannot_hold_is_refused_at_authentication() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let served = Served::start(&upstream.url("")).await;

    for subject in ["s".repeat(257), "nul\u{0}subject".to_owned()] {
        let token = served.token_for(&subject, "records.read");
        let (status, _, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&token));
        assert_eq!(status, 401, "{body}");
    }
    let ok = served.token_for(&"s".repeat(256), "records.read");
    let (status, _, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&ok));
    assert_eq!(status, 200, "{body}");
}

/// The served example folder holds no pack, profile or scripts, so every
/// test that starts over it proves the serve flags resolve the maintained
/// artifacts rather than files beside the project.
#[tokio::test]
async fn the_example_folder_is_served_with_its_pack_and_profile_by_flag() {
    let folder = Served::example_project();
    for beside in ["pack.yaml", "profile.yaml", "scripts"] {
        assert!(
            !folder.join(beside).exists(),
            "{beside} sits beside the project"
        );
    }
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let served = Served::start(&upstream.url("")).await;
    let token = served.token("records.read");
    let (status, _, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&token));
    assert_eq!(status, 200, "{body}");
}

/// A copy of the example project whose fetch route has no shaping step, so
/// the route ends with the source's own body; the pack digest pin in the
/// copied project is re-pinned to the edited bytes.
fn project_without_the_shaping_step(directory: &std::path::Path) {
    copy_example_project(directory);
    let pack_path = directory.join("pack.yaml");
    let pack = std::fs::read_to_string(&pack_path).expect("the pack is readable");
    let step = "      - setBody:\n          rhai:\n            file: scripts/to-record.rhai\n            entrypoint: to_record\n  - id: import-tracked-entity";
    assert!(
        pack.contains(step),
        "the shaping step is where the test expects it"
    );
    let edited = pack.replacen(step, "  - id: import-tracked-entity", 1);
    let project_path = directory.join("project.yaml");
    let project = std::fs::read_to_string(&project_path).expect("the project is readable");
    let pinned = digest_of(pack.as_bytes());
    assert!(
        project.contains(&pinned),
        "the project pins the committed pack"
    );
    let repinned = digest_of(edited.as_bytes());
    std::fs::write(&pack_path, edited).expect("write the edited pack");
    std::fs::write(&project_path, project.replace(&pinned, &repinned))
        .expect("write the re-pinned project");
}

#[tokio::test]
async fn a_source_body_with_undeclared_fields_is_never_disclosed() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let directory = tempfile::tempdir().expect("a scratch directory");
    project_without_the_shaping_step(directory.path());
    let served = Served::start_with_project(&upstream.url(""), directory.path()).await;

    let token = served.token("records.read");
    let (status, _, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&token));

    assert_eq!(status, 500, "{body}");
    assert_eq!(body["code"], "source.disclosure", "{body}");
    let text = body.to_string();
    assert!(
        !text.contains("slSrf7H9lMf") && !text.contains("cQWYtUfH6Vx"),
        "no source value reaches the caller: {text}"
    );
    let kinds = served.journal_kinds().await;
    assert!(
        kinds.contains(&"exchangeFailed".to_owned())
            && !kinds.contains(&"exchangeCompleted".to_owned()),
        "{kinds:?}"
    );
}

#[tokio::test]
async fn a_verified_caller_refused_by_scope_or_record_type_is_journaled_without_values() {
    let upstream = UpstreamDouble::start();
    let served = Served::start(&upstream.url("")).await;

    let unscoped = served.token("records.write");
    let (status, _, _) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&unscoped));
    assert_eq!(status, 403);
    let token = served.token("records.read");
    let (status, _, _) = served.get("/v1/records/canary-type/EeBJ3Sn9uLg", Some(&token));
    assert_eq!(status, 404);

    let details = served.journal_details("callRefused").await;
    assert_eq!(
        details,
        vec![
            json!({ "class": "facade.forbidden", "status": 403 }),
            json!({ "class": "facade.not-found", "status": 404 }),
        ]
    );
    assert_eq!(upstream.request_count(), 0);
}

#[tokio::test]
async fn an_exchange_finishes_and_journals_when_the_caller_disconnects() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let held = upstream.hold_answers();
    let served = Served::start(&upstream.url("")).await;

    let token = served.token("records.read");
    let caller = served.get_without_reading("/v1/records/person/EeBJ3Sn9uLg", &token);
    upstream.wait_for_requests(1);
    drop(caller);
    // Give the adapter time to notice the closed connection before the source
    // answers. Too short a pause makes the test prove less, never fail.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    held.release();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let kinds = served.journal_kinds().await;
        if kinds.contains(&"exchangeCompleted".to_owned()) {
            assert!(kinds.contains(&"exchangeCreated".to_owned()), "{kinds:?}");
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the exchange never completed: {kinds:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn a_script_that_fails_its_pinned_digest_refuses_startup() {
    let upstream = UpstreamDouble::start();
    let directory = tempfile::tempdir().expect("a scratch directory");
    copy_example_project(directory.path());
    let script = directory.path().join("scripts/to-record.rhai");
    let mut text = std::fs::read_to_string(&script).expect("the script is readable");
    text.push_str("\n// changed after the pack pinned it\n");
    std::fs::write(&script, text).expect("write the changed script");

    let stderr = Served::refusal_with_project(&upstream.url(""), directory.path()).await;

    assert!(
        stderr.contains("does not match its pinned digest"),
        "the refusal names its cause: {stderr}"
    );
}

#[tokio::test]
async fn an_unusable_cursor_key_refuses_startup_before_the_listener_opens() {
    let upstream = UpstreamDouble::start();

    let stderr =
        Served::refusal_with_cursor_key(&upstream.url(""), &Served::example_project(), "too-short")
            .await;

    assert!(stderr.contains("cursor key"), "{stderr}");
}

#[tokio::test]
async fn every_401_path_leaves_a_value_free_log_line() {
    let upstream = UpstreamDouble::start();
    let served = Served::start(&upstream.url("")).await;

    let (status, _, _) = served.get("/v1/records/person/EeBJ3Sn9uLg", None);
    assert_eq!(status, 401);
    let exchanged = served.token_with(
        "subject",
        "records.read",
        json!({registry_platform_oidc::ASSERTION_ISSUER_CLAIM: "https://other.example.invalid"}),
    );
    let (status, _, _) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&exchanged));
    assert_eq!(status, 401);
    let unusable_subject = served.token_for(&"s".repeat(257), "records.read");
    let (status, _, _) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&unusable_subject));
    assert_eq!(status, 401);

    let stderr = served.stop_and_read_stderr();
    for check in [
        "credential-missing",
        "token-assertion-issuer",
        "token-claims",
    ] {
        assert!(
            stderr.contains(&format!("\"failed_check\":\"{check}\"")),
            "no {check} refusal was logged: {stderr}"
        );
    }
    assert!(
        !stderr.contains(&"s".repeat(257)),
        "no caller value reaches the log"
    );
}

#[tokio::test]
async fn an_unresolvable_endpoint_credential_refuses_startup() {
    let upstream = UpstreamDouble::start();

    let stderr =
        Served::refusal_without_upstream_username(&upstream.url(""), &Served::example_project())
            .await;

    assert!(
        stderr.contains("credential reference") && stderr.contains("did not resolve"),
        "the refusal names its cause: {stderr}"
    );
    assert!(
        !stderr.contains(served_harness::PASSWORD),
        "no secret reaches the refusal: {stderr}"
    );
}

#[tokio::test]
async fn a_post_write_binding_is_served_with_its_configured_success_status() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("import-accepted");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let served = Served::start(&upstream.url("")).await;

    let token = served.token("records.write");
    let request = json!({
        "data": {
            "recordId": "wk4JlTuVO9o",
            "domainData": {
                "tracked_entity_type": "cQWYtUfH6Vx",
                "org_unit": "qfg4XUDJtgS",
                "created_at": "2026-03-01T12:00:00.000",
                "updated_at": "2026-03-01T12:00:00.000"
            }
        }
    });
    let (status, _, body) = served.request(
        "POST",
        "/v1/records/person",
        Some(&token),
        &[
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "records-get-served-create-1"),
        ],
        request.to_string().as_bytes(),
    );

    assert_eq!(status, 201, "{body}");
    assert_eq!(body["data"]["org_unit"], "qfg4XUDJtgS");
    assert_eq!(body["meta"]["recordTypeId"], "person");
    let requests = upstream.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].target, "/api/tracker?async=false");
}

#[tokio::test]
async fn a_patch_write_binding_is_left_unserved_with_a_named_reason() {
    let upstream = UpstreamDouble::start();
    let directory = tempfile::tempdir().expect("a scratch directory");
    copy_example_project(directory.path());
    replace_profile_text(
        directory.path(),
        "  - id: records-create\n    method: POST\n",
        "  - id: records-create\n    method: PATCH\n",
    );
    let served = Served::start_with_project(&upstream.url(""), directory.path()).await;

    let token = served.token("records.write");
    let (status, _, _) = served.request(
        "PATCH",
        "/v1/records/person",
        Some(&token),
        &[
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "unsupported-patch-create"),
        ],
        br#"{"data":{}}"#,
    );
    let stderr = served.stop_and_read_stderr();

    assert_eq!(status, 405);
    assert!(
        stderr.contains("binding not served")
            && stderr.contains("adapter.operation.method-unsupported")
            && stderr.contains("write facade operation is served only as POST or PUT"),
        "the unserved PATCH binding is named: {stderr}"
    );
    assert_eq!(upstream.request_count(), 0);
}

#[tokio::test]
async fn a_previous_cursor_key_without_a_current_key_refuses_startup() {
    let upstream = UpstreamDouble::start();

    let stderr = Served::refusal_with_cursor_config(
        &upstream.url(""),
        &Served::example_project(),
        "previousCursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
    )
    .await;

    assert!(
        stderr.contains("previousCursorKeyRef"),
        "the refusal names the member: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_journal_that_fails_mid_exchange_answers_500_and_discloses_nothing() {
    let upstream = std::sync::Arc::new(UpstreamDouble::start());
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let held = upstream.hold_answers();
    let served = std::sync::Arc::new(Served::start(&upstream.url("")).await);
    let token = served.token("records.read");

    // `exchangeCreated` lands before the source is called; the journal then
    // becomes unwritable while the source is still answering.
    let breaker = {
        let served = std::sync::Arc::clone(&served);
        let upstream = std::sync::Arc::clone(&upstream);
        tokio::task::spawn_blocking(move || {
            upstream.wait_for_requests(1);
            served.break_audit();
            held.release();
        })
    };
    let (status, _, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&token));
    breaker.await.expect("the breaker finishes");

    assert_eq!(status, 500, "{body}");
    assert!(
        body.get("data").is_none(),
        "no record is disclosed without its journal entry: {body}"
    );
    let recorded = std::fs::read_to_string(served.audit_path.with_extension("jsonl.moved"))
        .expect("read the moved audit file");
    assert!(
        recorded.contains("exchangeCreated") && !recorded.contains("exchangeCompleted"),
        "{recorded}"
    );
}

#[tokio::test]
async fn an_item_envelope_carries_the_record_identifier_beside_the_record() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let directory = tempfile::tempdir().expect("a scratch directory");
    copy_example_project(directory.path());
    replace_profile_text(
        directory.path(),
        "    itemEnvelope: '{\"recordId\": \"{{recordId}}\", \"domainData\": {{record}}}'\n    responseEnvelope: '{\"data\": {{record}}, \"meta\"",
        "    itemEnvelope: '{\"recordId\": \"{{recordId}}\", \"data\": {{record}}}'\n    responseEnvelope: '{\"data\": {{record}}, \"meta\"",
    );
    let served = Served::start_with_project(&upstream.url(""), directory.path()).await;

    let token = served.token("records.read");
    let (status, _, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&token));

    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["recordId"], "EeBJ3Sn9uLg");
    assert_eq!(body["data"]["data"]["org_unit"], "slSrf7H9lMf");
    assert_eq!(body["meta"]["recordTypeId"], "person");
}

#[tokio::test]
async fn a_static_authorization_endpoint_sends_its_declared_scheme_and_token() {
    let upstream = UpstreamDouble::start();
    let (status, body) = capture("get-found");
    upstream.respond_with(vec![Response::json(status, &body)]);
    let directory = tempfile::tempdir().expect("a scratch directory");
    copy_example_project(directory.path());
    replace_pack_text(
        directory.path(),
        "    authentication:\n      type: basic\n",
        "    authentication:\n      type: static-authorization\n      scheme: ApiToken\n",
    );
    let served = Served::start_with_credential(
        &upstream.url(""),
        directory.path(),
        "      type: static-authorization\n      tokenRef: secret:env/TEST_UPSTREAM_PASSWORD\n",
    )
    .await;

    let token = served.token("records.read");
    let (status, _, body) = served.get("/v1/records/person/EeBJ3Sn9uLg", Some(&token));

    assert_eq!(status, 200, "{body}");
    let requests = upstream.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].header("authorization"),
        Some("ApiToken synthetic-password")
    );
}

#[tokio::test]
async fn a_plain_http_origin_beyond_loopback_refuses_startup() {
    // 10.0.0.7 is plain HTTP beyond loopback, and Adapter sources are https
    // or loopback only, so startup refuses the deployment before any socket
    // opens, whatever range the harness allows.
    let stderr =
        Served::refusal_with_project("http://10.0.0.7:9", &Served::example_project()).await;

    assert!(
        stderr.contains("adapter.runtime.insecure-origin"),
        "the refusal names the insecure origin: {stderr}"
    );
}
