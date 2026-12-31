// SPDX-License-Identifier: Apache-2.0
//! A person starts a flow from a page and reads their own cases. Session calls
//! Flow with its own service token and signs who the person is and which roles
//! they hold. Each test owns a disposable loopback ledger.
use super::person::{self, Portal, AUDIENCE, PEOPLE, SESSION};
use axum::http::{Method, StatusCode};
use chrono::Utc;
use registry_platform_oidc::call_context::{access_token_hash, TXN_TOKEN_HEADER};
use serde_json::{json, Value};
use uuid::Uuid;

/// The client of Session. It has pageCalls and may start, read-own and
/// read-result. The client "portal" of the same fixture has no pageCalls.
const PAGE: &str = "session";
const OFFICERS: &str = "{page: {roles: [officer]}}";
const EVERYBODY: &str = "{page: {}}";
const SYSTEMS: &str = "{machine: {roles: [intake]}}";
const BOTH: &str = "{page: {roles: [officer]}, machine: {roles: [intake]}}";

/// What Session signs for a direct call of a page. No function is involved, so
/// the claims of a function are absent.
fn claims(person: &str, roles: &[&str], bearer: &str) -> Value {
    let now = Utc::now().timestamp();
    json!({
        "txn":Uuid::new_v4(),"jti":Uuid::new_v4(),"sub":person,"aud":SESSION,
        "iat":now,"exp":now+60,"ath":access_token_hash(bearer),
        "tctx":{"audience":AUDIENCE},
        "rctx":{"callerKind":"person","via":"page","signIn":"staff","signInIssuer":PEOPLE,
            "signInExternal":false,"productIssuer":PEOPLE,"personRoles":roles}
    })
}

struct Answer {
    status: StatusCode,
    body: Value,
}

impl Answer {
    fn started(self) -> Uuid {
        assert_eq!(self.status, StatusCode::ACCEPTED, "{}", self.body);
        serde_json::from_value(self.body["run"].clone()).unwrap()
    }
    fn refused(&self, status: u16, code: &str) {
        assert_eq!(self.status.as_u16(), status, "{}", self.body);
        assert_eq!(self.body["code"], code);
    }
}

async fn send(
    portal: &Portal,
    method: Method,
    path: &str,
    bearer: &str,
    context: Option<&Value>,
    start: Option<(&str, Value)>,
) -> Answer {
    let mut request = portal
        .http
        .request(method, format!("{}{path}", portal.root))
        .bearer_auth(bearer);
    if let Some(context) = context {
        request = request.header(TXN_TOKEN_HEADER, portal.sign(context));
    }
    if let Some((key, input)) = start {
        request = request.header("Idempotency-Key", key).json(&input);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let body = response.json().await.unwrap();
    Answer { status, body }
}

async fn start_with(portal: &Portal, key: &str, bearer: &str, context: Option<&Value>) -> Answer {
    let input = json!({"finding":"clear"});
    let path = "/v1/flows/accept/runs";
    send(
        portal,
        Method::POST,
        path,
        bearer,
        context,
        Some((key, input)),
    )
    .await
}

/// One click of a person: a fresh service token and a fresh proof.
async fn start(portal: &Portal, key: &str, person: &str, roles: &[&str]) -> Answer {
    let bearer = portal.bearer(PAGE);
    start_with(portal, key, &bearer, Some(&claims(person, roles, &bearer))).await
}

async fn read(portal: &Portal, path: &str, person: &str) -> Answer {
    let bearer = portal.bearer(PAGE);
    let context = claims(person, &[], &bearer);
    send(portal, Method::GET, path, &bearer, Some(&context), None).await
}

fn listed(answer: &Answer) -> Vec<Uuid> {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let items = answer.body["items"].as_array().unwrap();
    items
        .iter()
        .map(|item| {
            assert!(item.get("output").is_none(), "{item}");
            serde_json::from_value(item["run"].clone()).unwrap()
        })
        .collect()
}

#[tokio::test]
async fn a_resident_cannot_start_a_flow_for_officers() {
    let portal = Portal::page(OFFICERS).await;
    for roles in [&[][..], &["clerk"], &["Officer"], &["officers"]] {
        let answer = start(&portal, "one", "person-1", roles).await;
        answer.refused(403, "flow.start.role-required");
        assert!(!answer.body.to_string().contains("person-1"));
    }
    assert_eq!(portal.runs().await, 0);
    start(&portal, "one", "person-1", &["clerk", "officer"])
        .await
        .started();
}

#[tokio::test]
async fn everybody_who_signs_in_starts_an_open_flow() {
    let portal = Portal::page(EVERYBODY).await;
    start(&portal, "one", "person-1", &[]).await.started();
    // A sign-in at another provider holds no roles and needs none here.
    let bearer = portal.bearer(PAGE);
    let mut external = claims("person-2", &[], &bearer);
    external["rctx"]["signInExternal"] = json!(true);
    external["rctx"]["signInIssuer"] = json!("https://outside.example");
    start_with(&portal, "two", &bearer, Some(&external))
        .await
        .started();
}

#[tokio::test]
async fn two_people_with_one_key_get_two_cases() {
    let portal = Portal::page(EVERYBODY).await;
    let first = start(&portal, "form-1", "person-1", &[]).await.started();
    let second = start(&portal, "form-1", "person-2", &[]).await.started();
    assert_ne!(first, second);
    // Each repeat finds the case of its own person.
    let again = start(&portal, "form-1", "person-1", &[]).await.started();
    assert_eq!(again, first);
    let again = start(&portal, "form-1", "person-2", &[]).await.started();
    assert_eq!(again, second);
    assert_eq!(portal.runs().await, 2);

    // The same subject at another issuer is another person.
    let bearer = portal.bearer(PAGE);
    let mut elsewhere = claims("person-1", &[], &bearer);
    elsewhere["rctx"]["signInIssuer"] = json!("https://other.example/people");
    elsewhere["rctx"]["signInExternal"] = json!(true);
    let third = start_with(&portal, "form-1", &bearer, Some(&elsewhere))
        .await
        .started();
    assert!(third != first && third != second);

    let bearer = portal.bearer(PAGE);
    let context = claims("person-1", &[], &bearer);
    let changed = Some(("form-1", json!({"finding":"blocked"})));
    let path = "/v1/flows/accept/runs";
    send(
        &portal,
        Method::POST,
        path,
        &bearer,
        Some(&context),
        changed,
    )
    .await
    .refused(409, "flow.request.conflict");
}

#[tokio::test]
async fn a_person_reads_only_their_own_cases() {
    let portal = Portal::page(OFFICERS).await;
    let mine = start(&portal, "a", "person-1", &["officer"])
        .await
        .started();
    let newer = start(&portal, "b", "person-1", &["officer"])
        .await
        .started();
    let other = start(&portal, "a", "person-2", &["officer"])
        .await
        .started();
    // Reading an own case needs no role, so a former officer still sees it.
    let answer = read(&portal, &format!("/v1/runs/{mine}"), "person-1").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["run"], json!(mine));
    assert_eq!(answer.body["flow"], "accept");
    // A case of somebody else and a case that never existed look the same.
    for hidden in [other, Uuid::new_v4()] {
        read(&portal, &format!("/v1/runs/{hidden}"), "person-1")
            .await
            .refused(404, "flow.run.not-visible");
    }
    let list = |person| read(&portal, "/v1/runs", person);
    assert_eq!(list("person-1").await.body["items"][0]["flow"], "accept");
    assert_eq!(listed(&list("person-1").await), [newer, mine]);
    assert_eq!(listed(&list("person-2").await), [other]);
    assert!(listed(&list("person-3").await).is_empty());
}

#[tokio::test]
async fn a_long_list_continues_without_a_gap_and_only_for_its_person() {
    let portal = Portal::page(EVERYBODY).await;
    let mut started = Vec::new();
    for n in 0..65 {
        let key = format!("case-{n}");
        started.push(start(&portal, &key, "person-1", &[]).await.started());
    }
    started.reverse();
    let first = read(&portal, "/v1/runs", "person-1").await;
    let cursor = first.body["nextCursor"].as_str().unwrap().to_owned();
    let mut seen = listed(&first);
    assert_eq!(seen.len(), 64);
    let next = format!("/v1/runs?cursor={cursor}");
    let last = read(&portal, &next, "person-1").await;
    assert!(last.body.get("nextCursor").is_none());
    seen.extend(listed(&last));
    assert_eq!(seen, started);
    // A cursor grants nothing to somebody else.
    let other = read(&portal, &next, "person-2").await;
    assert!(other.status.is_client_error() || listed(&other).is_empty());
}

#[tokio::test]
async fn an_own_case_stays_listed_after_its_content_is_erased() {
    let portal = Portal::page(EVERYBODY).await;
    let run = start(&portal, "one", "person-1", &[]).await.started();
    let db = portal.flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_runs SET admitted_at=clock_timestamp()-interval '3 hours',state='completed',
         terminal_receipt=gen_random_uuid(),ended_at=clock_timestamp()-interval '2 hours'",
        &[],
    )
    .await
    .unwrap();
    portal.flow.db.expire_payloads().await.unwrap();
    let row: String = db
        .query_one("SELECT row_to_json(r)::text FROM flow_runs r", &[])
        .await
        .unwrap()
        .get(0);
    assert!(!row.contains("person-1") && !row.contains(PEOPLE), "{row}");
    assert_eq!(listed(&read(&portal, "/v1/runs", "person-1").await), [run]);
    assert!(listed(&read(&portal, "/v1/runs", "person-2").await).is_empty());
}

#[tokio::test]
async fn the_page_client_brings_a_proof_on_every_call() {
    let portal = Portal::page(EVERYBODY).await;
    let run = start(&portal, "one", "person-1", &[]).await.started();
    let bearer = portal.bearer(PAGE);
    start_with(&portal, "two", &bearer, None)
        .await
        .refused(400, "call-context.invalid");
    // Flow sees one caller for everybody, so a read without a proof would
    // show the cases of all people.
    for path in ["/v1/runs".to_owned(), format!("/v1/runs/{run}")] {
        send(&portal, Method::GET, &path, &bearer, None, None)
            .await
            .refused(400, "call-context.invalid");
    }
    let good = claims("person-1", &[], &bearer);
    let without = |pointer: &str, key: &str| {
        let mut claims = good.clone();
        let object = claims.pointer_mut(pointer).unwrap();
        object.as_object_mut().unwrap().remove(key).unwrap();
        claims
    };
    let mut machine = good.clone();
    machine["rctx"] = json!({"callerKind":"service","via":"machine"});
    for (case, context) in [
        ("no-jti", without("", "jti")),
        ("no-roles", without("/rctx", "personRoles")),
        ("machine", machine),
        // Session signs this for a function. It says nothing about roles.
        ("function", person::claims("person-1", &bearer)),
    ] {
        start_with(&portal, case, &bearer, Some(&context))
            .await
            .refused(400, "call-context.invalid");
    }
    assert_eq!(portal.runs().await, 1);
}

#[tokio::test]
async fn a_page_proof_from_another_client_is_refused() {
    let portal = Portal::page(BOTH).await;
    let bearer = portal.bearer("portal");
    let context = claims("person-1", &["officer"], &bearer);
    start_with(&portal, "one", &bearer, Some(&context))
        .await
        .refused(403, "flow.start.person-not-allowed");
    // The same client still starts the flow as a system.
    start_with(&portal, "one", &bearer, None).await.started();
}

#[tokio::test]
async fn a_flow_for_systems_looks_absent_to_a_page() {
    let portal = Portal::page(SYSTEMS).await;
    let bearer = portal.bearer(PAGE);
    let context = claims("person-1", &["intake"], &bearer);
    let mut answers = Vec::new();
    for flow in ["accept", "absent"] {
        let start = Some(("one", json!({"finding":"clear"})));
        let path = format!("/v1/flows/{flow}/runs");
        let answer = send(&portal, Method::POST, &path, &bearer, Some(&context), start).await;
        answer.refused(403, "flow.access.denied");
        answers.push(answer.body);
    }
    assert_eq!(answers[0]["detail"], answers[1]["detail"]);
}

#[tokio::test]
async fn a_person_acting_for_a_party_cannot_start_from_a_page() {
    let portal = Portal::page(EVERYBODY).await;
    let bearer = portal.bearer(PAGE);
    let mut acting = claims("person-1", &[], &bearer);
    acting["tctx"]["actingFor"] = json!({"register":"urn:example:register",
        "party":"00000000-0000-4000-8000-000000000001"});
    start_with(&portal, "one", &bearer, Some(&acting))
        .await
        .refused(403, "flow.start.person-acting-for");
    assert_eq!(portal.runs().await, 0);
}

#[tokio::test]
async fn one_proof_starts_one_case_and_a_repeat_finds_it() {
    let portal = Portal::page(EVERYBODY).await;
    let bearer = portal.bearer(PAGE);
    let context = claims("person-1", &[], &bearer);
    let run = start_with(&portal, "one", &bearer, Some(&context))
        .await
        .started();
    let again = start_with(&portal, "one", &bearer, Some(&context)).await;
    assert_eq!(again.started(), run);
    start_with(&portal, "two", &bearer, Some(&context))
        .await
        .refused(409, "flow.start.context-used");
}

#[tokio::test]
async fn a_proof_of_another_call_names_nobody_on_any_route() {
    let portal = Portal::page(EVERYBODY).await;
    let run = start(&portal, "one", "person-1", &[]).await.started();
    let bearer = portal.bearer(PAGE);
    let good = claims("person-1", &[], &bearer);
    let changed = |pointer: &str, value: Value| {
        let mut claims = good.clone();
        *claims.pointer_mut(pointer).unwrap() = value;
        claims
    };
    let now = Utc::now().timestamp();
    let mut expired = changed("/exp", json!(now - 140));
    expired["iat"] = json!(now - 200);
    for (case, context) in [
        (
            "bearer",
            changed("/ath", json!(access_token_hash(&portal.bearer(PAGE)))),
        ),
        (
            "product",
            changed("/tctx/audience", json!("urn:example:documents")),
        ),
        ("portal", changed("/aud", json!("https://other.example"))),
        ("expired", expired),
    ] {
        start_with(&portal, case, &bearer, Some(&context))
            .await
            .refused(400, "call-context.invalid");
        for path in ["/v1/runs".to_owned(), format!("/v1/runs/{run}")] {
            send(&portal, Method::GET, &path, &bearer, Some(&context), None)
                .await
                .refused(400, "call-context.invalid");
        }
    }
    assert_eq!(portal.runs().await, 1);
}

#[tokio::test]
async fn every_other_route_refuses_a_page() {
    let portal = Portal::page(EVERYBODY).await;
    let run = start(&portal, "one", "person-1", &[]).await.started();
    let command = json!({"commandId":Uuid::new_v4(),"action":"withdraw","expectedRevision":1,
        "reasonCode":"changed-mind"});
    let reference = json!({"source":"desk","objectType":"service","reference":"request-7"});
    for (method, path, body) in [
        (Method::POST, format!("/v1/runs/{run}/commands"), command),
        (
            Method::POST,
            format!("/v1/runs/{run}/wake"),
            json!({"eventId":Uuid::new_v4()}),
        ),
        (Method::POST, "/v1/runs/lookup".into(), reference),
        (
            Method::POST,
            "/v1/schedules/history".into(),
            json!({"scheduleId":"weekly"}),
        ),
        (Method::GET, "/v1/capabilities".into(), Value::Null),
        (Method::GET, "/metrics".into(), Value::Null),
    ] {
        let bearer = portal.bearer(PAGE);
        let context = claims("person-1", &[], &bearer);
        let body = Some(("other", body)).filter(|_| method == Method::POST);
        send(&portal, method, &path, &bearer, Some(&context), body)
            .await
            .refused(403, "flow.access.denied");
    }
    // A program has no list of its own. It finds its cases by reference.
    let bearer = portal.bearer("portal");
    send(&portal, Method::GET, "/v1/runs", &bearer, None, None)
        .await
        .refused(403, "flow.access.denied");
}

#[tokio::test]
async fn a_flow_that_gives_something_keeps_the_person_of_the_page() {
    let portal = Portal::page_for(OFFICERS, true).await;
    let answer = start(&portal, "one", "person-1", &["officer"]).await;
    let admission = answer.body.clone();
    answer.started();
    assert_eq!(
        portal.producer(&admission).await["person"],
        json!({"issuer":PEOPLE,"signInIssuer":PEOPLE,"subject":"person-1"})
    );
    let audit = portal.admitted(&admission).await;
    assert!(audit["person"].is_string());
    // The trail holds neither the person nor the roles that they hold.
    let text = audit.to_string();
    assert!(
        !text.contains("person-1") && !text.contains("officer"),
        "{text}"
    );
}

#[tokio::test]
async fn a_flow_that_gives_something_keeps_both_issuers_of_an_outside_sign_in() {
    let portal = Portal::page_for(EVERYBODY, true).await;
    let bearer = portal.bearer(PAGE);
    let mut external = claims("person-1", &[], &bearer);
    let outside = "https://outside.example";
    external["rctx"]["signInExternal"] = json!(true);
    external["rctx"]["signInIssuer"] = json!(outside);
    let answer = start_with(&portal, "one", &bearer, Some(&external)).await;
    let admission = answer.body.clone();
    answer.started();
    assert_eq!(
        portal.producer(&admission).await["person"],
        json!({"issuer":PEOPLE, "signInIssuer":outside, "subject":"person-1"})
    );
    let audit = portal.admitted(&admission).await.to_string();
    for value in [outside, PEOPLE, "person-1"] {
        assert!(!audit.contains(value));
    }
}

#[tokio::test]
async fn a_flow_that_gives_something_refuses_inconsistent_issuer_claims() {
    let portal = Portal::page_for(EVERYBODY, true).await;
    let bearer = portal.bearer(PAGE);
    let mut external = claims("person-1", &[], &bearer);
    external["rctx"]["signInExternal"] = json!(true);
    start_with(&portal, "one", &bearer, Some(&external))
        .await
        .refused(403, "flow.start.person-external");
}

#[tokio::test]
async fn an_input_field_is_named_only_to_a_person_who_may_start() {
    let portal = Portal::page(OFFICERS).await;
    for (roles, status, code) in [
        (&["officer"][..], 422, "flow.request.invalid"),
        (&[], 403, "flow.start.role-required"),
    ] {
        let bearer = portal.bearer(PAGE);
        let context = claims("person-1", roles, &bearer);
        let wrong = Some(("one", json!({"finding":"unheard-of"})));
        let path = "/v1/flows/accept/runs";
        let answer = send(&portal, Method::POST, path, &bearer, Some(&context), wrong).await;
        answer.refused(status, code);
        let named = (status == 422).then(|| json!("/finding"));
        assert_eq!(answer.body.get("fieldPath"), named.as_ref());
    }
}
