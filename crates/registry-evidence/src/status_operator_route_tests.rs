//! The credential status operator routes over a real ledger.
//!
//! Each test starts the source-change deployment of the parent module,
//! issues credentials over HTTP, and drives the operator routes over the
//! same router with a bearer of the admitted operator client. A route's
//! change is compared with the change the `evidence credential-status`
//! subcommand makes (the same operator layer under a stated operator
//! reference) and, where a hook can make the transition, with a signed hook.

use super::*;

use registry_platform_audit::operator_reason::OperatorReference;

use crate::status::{
    CaseReference, OperatorAction, OperatorActor, OperatorChange, ReasonCategory, StatusEntry,
    StatusTarget,
};
use crate::status_operator_routes::{
    PENDING_ROUTE, REINSTATEMENTS_ROUTE, REVOCATIONS_ROUTE, SUSPENSIONS_ROUTE,
};

const OPERATOR_SUBJECT: &str = "operator-subject-canary-3317";
const OPERATOR_REFERENCE: &str = "OPS-1042";
const CASE: &str = "CASE-ROUTE-2291";
/// The hook path's reason category, used by every path so the rows compare.
const REASON: &str = "source-change";

/// A bearer for `subject` through `client`, of the settled `kind`.
fn operator_token(subject: &str, client: &str, kind: &str) -> String {
    access_token_for(
        subject,
        Some(json!({"client_id": client, "registry_actor_kind": kind})),
    )
}

/// The router of `runtime` with every request carrying a bearer of
/// [`OPERATOR_SUBJECT`] through the admitted operator client.
fn operator_server(runtime: &Arc<EvidenceRuntime>) -> TestServer {
    let mut server = TestServer::new(build_app(Arc::clone(runtime)));
    server.add_header(
        "authorization",
        format!(
            "Bearer {}",
            operator_token(OPERATOR_SUBJECT, OPERATOR_CLIENT, "human")
        ),
    );
    server
}

/// The authorization refusal records of the journal at `path`.
fn refusal_audit_records(path: &std::path::Path) -> Vec<Value> {
    fs::read_to_string(path)
        .expect("the audit journal reads")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("an audit entry"))
        .filter(|entry| entry["schema"] == crate::audit::AUTHORIZATION_REFUSAL_AUDIT_SCHEMA)
        .map(|entry| entry["record"].clone())
        .collect()
}

fn named(entry: &StatusEntry) -> String {
    format!("{}/{}", entry.list_id(), entry.idx())
}

fn change_body(entry: &str, reason: &str) -> Value {
    json!({"entry": entry, "caseReference": CASE, "reason": reason})
}

async fn post_change(
    operator: &TestServer,
    route: &str,
    key: &str,
    body: &Value,
) -> axum_test::TestResponse {
    operator
        .post(route)
        .add_header("idempotency-key", key.to_owned())
        .json(body)
        .await
}

fn route_of(to: EntryStatus) -> &'static str {
    match to {
        EntryStatus::Suspended => SUSPENSIONS_ROUTE,
        EntryStatus::Invalid => REVOCATIONS_ROUTE,
        EntryStatus::Valid => REINSTATEMENTS_ROUTE,
    }
}

fn action_of(to: EntryStatus) -> OperatorAction {
    match to {
        EntryStatus::Suspended => OperatorAction::Suspend,
        EntryStatus::Invalid => OperatorAction::Revoke,
        EntryStatus::Valid => OperatorAction::Reinstate,
    }
}

fn problem_code(response: &axum_test::TestResponse) -> String {
    assert_eq!(response.header("content-type"), "application/problem+json");
    let problem: Value = serde_json::from_str(&response.text()).expect("a problem body");
    problem["code"].as_str().expect("a problem code").to_owned()
}

/// What the `evidence credential-status` subcommand runs: the operator
/// layer under a stated operator reference.
async fn by_subcommand(runtime: &EvidenceRuntime, entry: &StatusEntry, to: EntryStatus) {
    let status = runtime.credential_status().expect("the ledger is open");
    let report = status
        .apply_operator_change(
            runtime.audit(),
            runtime.bundle().config.assurance_profile,
            &OperatorChange {
                action: action_of(to),
                target: StatusTarget::Entry(entry.clone()),
                actor: OperatorActor::Stated {
                    operator_reference: OperatorReference::parse(OPERATOR_REFERENCE).unwrap(),
                },
                case_reference: CaseReference::new(CASE).unwrap(),
                reason: ReasonCategory::new(REASON).unwrap(),
            },
        )
        .await
        .expect("the subcommand's change runs");
    assert_eq!(report.changed, 1, "{report:?}");
}

#[derive(Clone, Copy, Debug)]
enum Path {
    Route,
    Subcommand,
    Hook,
}

/// The transitions rows one path writes for `moves` on a fresh deployment.
fn rows_by(path: Path, moves: &'static [EntryStatus]) -> Vec<Value> {
    let database_url = status_database_url();
    with_deployment(&database_url, move |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let (entry, _) = entry_of(&status);
        let operator = operator_server(&runtime);
        for (step, to) in moves.iter().enumerate() {
            match path {
                Path::Route => {
                    let response = post_change(
                        &operator,
                        route_of(*to),
                        &format!("key-{step}"),
                        &change_body(&named(&entry), REASON),
                    )
                    .await;
                    assert_eq!(response.status_code(), 200, "{}", response.text());
                    let report: Value = serde_json::from_str(&response.text()).unwrap();
                    assert_eq!(report["changed"], 1, "{report}");
                }
                Path::Subcommand => by_subcommand(&runtime, &entry, *to).await,
                Path::Hook => {
                    let value = match to {
                        EntryStatus::Suspended => "paused",
                        EntryStatus::Invalid => "withdrawn",
                        EntryStatus::Valid => unreachable!("no hook reinstates"),
                    };
                    let revision = i64::try_from(step).unwrap() + 2;
                    let hook = Hook::record(revision, "patched", canary_values(json!(value)));
                    assert_no_content(&deliver(&http, &hook).await);
                }
            }
            assert_eq!(entry_status(&runtime, &status).await, *to, "{path:?}");
        }
    });
    transition_rows_blocking(&database_url)
}

/// `rows` without the named columns.
fn without(rows: &[Value], columns: &[&str]) -> Vec<Value> {
    rows.iter()
        .map(|row| {
            let mut row = row.clone();
            for column in columns {
                row.as_object_mut().unwrap().remove(*column);
            }
            row
        })
        .collect()
}

/// Columns that differ between any two deployments.
const PLACE_COLUMNS: [&str; 4] = ["transition_id", "list_id", "idx", "occurred_at"];
/// Columns that name what caused a change.
const CAUSE_COLUMNS: [&str; 10] = [
    "cause",
    "mapping_version",
    "event_id",
    "source_revision",
    "package_revision",
    "event_source",
    "operator_principals",
    "case_reference",
    "run_id",
    "extract_digest",
];

/// The route writes the rows the subcommand writes apart from the actor,
/// and, where the hook can make the moves, the rows the hook writes apart
/// from the cause.
fn assert_route_writes_the_rows_of(moves: &'static [EntryStatus], hook_can: bool) {
    let route = rows_by(Path::Route, moves);
    let subcommand = rows_by(Path::Subcommand, moves);
    assert_eq!(route.len(), moves.len(), "{route:?}");
    let mut place_and_actor = PLACE_COLUMNS.to_vec();
    place_and_actor.push("operator_principals");
    assert_eq!(
        without(&route, &place_and_actor),
        without(&subcommand, &place_and_actor)
    );
    for (route, subcommand) in route.iter().zip(&subcommand) {
        assert_eq!(route["cause"], "operator");
        assert_ne!(
            route["operator_principals"], subcommand["operator_principals"],
            "the actor differs"
        );
        let principals = route["operator_principals"].to_string();
        assert!(!principals.contains(OPERATOR_SUBJECT), "{principals}");
        assert!(principals.contains("hmac-sha256:v"), "{principals}");
    }
    if hook_can {
        let hook = rows_by(Path::Hook, moves);
        let mut place_and_cause = PLACE_COLUMNS.to_vec();
        place_and_cause.extend(CAUSE_COLUMNS);
        assert_eq!(
            without(&route, &place_and_cause),
            without(&hook, &place_and_cause)
        );
    }
}

#[test]
fn a_suspension_by_route_writes_the_rows_of_its_subcommand_and_a_hook() {
    assert_route_writes_the_rows_of(&[EntryStatus::Suspended], true);
}

#[test]
fn a_revocation_by_route_writes_the_rows_of_its_subcommand_and_a_hook() {
    assert_route_writes_the_rows_of(&[EntryStatus::Invalid], true);
}

#[test]
fn a_revocation_of_a_suspension_by_route_writes_the_rows_of_its_subcommand_and_a_hook() {
    assert_route_writes_the_rows_of(&[EntryStatus::Suspended, EntryStatus::Invalid], true);
}

#[test]
fn a_reinstatement_by_route_writes_the_rows_of_its_subcommand() {
    assert_route_writes_the_rows_of(&[EntryStatus::Suspended, EntryStatus::Valid], false);
}

/// A repeat under the same key and body answers the first report byte for
/// byte and changes nothing; another body under the key is refused and
/// changes nothing; the key is stored only as a keyed reference.
#[test]
fn a_replay_answers_the_first_report_and_a_conflicting_replay_is_refused() {
    let database_url = status_database_url();
    let audit_slot = Arc::new(Mutex::new(Vec::new()));
    let slot = Arc::clone(&audit_slot);
    with_deployment(&database_url, move |prepared, runtime, http| async move {
        let status = issue_one(&http).await;
        let entry = named(&entry_of(&status).0);
        let operator = operator_server(&runtime);
        let body = change_body(&entry, "lost-device");

        let first = post_change(&operator, SUSPENSIONS_ROUTE, "key-canary-1", &body).await;
        assert_eq!(first.status_code(), 200, "{}", first.text());
        assert_eq!(first.header("content-type"), "application/json");
        let report: Value = serde_json::from_str(&first.text()).unwrap();
        assert_eq!(
            report,
            json!({"action": "suspend", "matched": 1, "changed": 1, "unchanged": 0, "refused": {}})
        );
        let repeat = post_change(&operator, SUSPENSIONS_ROUTE, "key-canary-1", &body).await;
        assert_eq!(repeat.status_code(), 200);
        assert_eq!(repeat.as_bytes(), first.as_bytes());

        // A fresh key runs the change again: the entry is already suspended.
        let fresh = post_change(&operator, SUSPENSIONS_ROUTE, "key-canary-2", &body).await;
        assert_eq!(fresh.status_code(), 200);
        let fresh: Value = serde_json::from_str(&fresh.text()).unwrap();
        assert_eq!(fresh["unchanged"], 1);

        for conflicting in [
            change_body(&entry, "other-reason"),
            json!({"entry": entry, "caseReference": "CASE-OTHER", "reason": "lost-device"}),
        ] {
            let response =
                post_change(&operator, SUSPENSIONS_ROUTE, "key-canary-1", &conflicting).await;
            assert_eq!(response.status_code(), 409);
            assert_eq!(problem_code(&response), "idempotency.key-reused");
        }
        // The same key on another action names another request, so it is
        // that action's own key.
        let reinstated = post_change(&operator, REINSTATEMENTS_ROUTE, "key-canary-1", &body).await;
        assert_eq!(reinstated.status_code(), 200, "{}", reinstated.text());
        assert_eq!(entry_status(&runtime, &status).await, EntryStatus::Valid);
        let replayed = post_change(&operator, SUSPENSIONS_ROUTE, "key-canary-1", &body).await;
        assert_eq!(replayed.as_bytes(), first.as_bytes());
        assert_eq!(
            entry_status(&runtime, &status).await,
            EntryStatus::Valid,
            "a replay changes nothing"
        );
        *slot.lock().unwrap() = status_audit_records(&prepared.audit_path);
    });
    let rows = transition_rows_blocking(&database_url);
    assert_eq!(
        rows.len(),
        2,
        "one suspension and one reinstatement: {rows:?}"
    );
    let records = audit_slot.lock().unwrap().clone();
    let applied = records
        .iter()
        .filter(|record| record["outcome"] == "applied")
        .count();
    assert_eq!(applied, 2, "{records:?}");
    let ledger = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(ledger_text(&database_url));
    for canary in ["key-canary-1", OPERATOR_SUBJECT, CASE, "CASE-OTHER"] {
        assert!(!ledger.contains(canary), "the ledger holds {canary}");
    }
    assert_eq!(
        ledger.matches("\"key_reference\":\"hmac-sha256:v").count(),
        3,
        "three keys on two actions: {ledger}"
    );
}

/// A claim answers a repeat for 24 hours. A purge then deletes it, and the
/// same key and request run as a new request with a report of their own.
#[test]
fn a_purged_claim_no_longer_answers_its_request() {
    let database_url = status_database_url();
    let url = database_url.clone();
    with_deployment(&database_url, move |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let operator = operator_server(&runtime);
        let body = change_body(&named(&entry_of(&status).0), "lost-device");
        let post = async |key: &str| {
            let response = post_change(&operator, SUSPENSIONS_ROUTE, key, &body).await;
            assert_eq!(response.status_code(), 200, "{}", response.text());
            response.json::<Value>()
        };
        let client = administrator(&url).await;
        assert_eq!(post("key-old-1").await["changed"], 1);
        post("key-old-2").await;
        post("key-old-3").await;
        client
            .batch_execute(
                "UPDATE evidence_status.operator_requests \
                 SET created_at = created_at - interval '24 hours 1 second'",
            )
            .await
            .expect("the claims age");
        post("key-young").await;
        client
            .batch_execute(
                "UPDATE evidence_status.operator_requests \
                 SET created_at = created_at - interval '23 hours' \
                 WHERE created_at > statement_timestamp() - interval '1 hour'",
            )
            .await
            .expect("the last claim ages");
        assert_eq!(
            post("key-old-1").await["changed"],
            1,
            "a claim answers until it is purged"
        );

        let ledger = runtime.credential_status().expect("the ledger is open");
        let purged = ledger
            .ledger()
            .purge_operator_requests(ledger.reserved(), 2)
            .await
            .expect("the claims purge");
        assert_eq!(purged, 3);
        let held: i64 = client
            .query_one(
                "SELECT count(*) FROM evidence_status.operator_requests",
                &[],
            )
            .await
            .expect("the claims count")
            .get(0);
        assert_eq!(held, 1, "the young claim stays");

        let fresh = post("key-old-1").await;
        assert_eq!(
            (&fresh["changed"], &fresh["unchanged"]),
            (&json!(0), &json!(1))
        );
    });
}

/// Revocation is final: a later suspension or reinstatement is refused with
/// a stable code and changes nothing.
#[test]
fn revocation_by_route_is_terminal() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let entry = named(&entry_of(&status).0);
        let operator = operator_server(&runtime);
        let revoked = post_change(
            &operator,
            REVOCATIONS_ROUTE,
            "revoke-1",
            &change_body(&entry, "fraud"),
        )
        .await;
        assert_eq!(revoked.status_code(), 200, "{}", revoked.text());
        for (route, key) in [
            (REINSTATEMENTS_ROUTE, "after-1"),
            (SUSPENSIONS_ROUTE, "after-2"),
        ] {
            let refused = post_change(&operator, route, key, &change_body(&entry, "fraud")).await;
            assert_eq!(refused.status_code(), 409, "{}", refused.text());
            assert_eq!(
                problem_code(&refused),
                "credential-status.transition-refused"
            );
            // The refusal is the recorded answer of its key.
            let again = post_change(&operator, route, key, &change_body(&entry, "fraud")).await;
            assert_eq!(problem_code(&again), "credential-status.transition-refused");
        }
        let again = post_change(
            &operator,
            REVOCATIONS_ROUTE,
            "revoke-2",
            &change_body(&entry, "fraud"),
        )
        .await;
        assert_eq!(again.status_code(), 200);
        let again: Value = serde_json::from_str(&again.text()).unwrap();
        assert_eq!(again["unchanged"], 1);
        assert_eq!(entry_status(&runtime, &status).await, EntryStatus::Invalid);
    });
    let rows = transition_rows_blocking(&database_url);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["to_status"], 1);
}

/// Every refused request changes nothing and claims no key.
#[test]
fn refused_requests_change_nothing() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let entry = named(&entry_of(&status).0);
        let operator = operator_server(&runtime);
        let body = change_body(&entry, "lost-device");

        let no_key = operator.post(SUSPENSIONS_ROUTE).json(&body).await;
        assert_eq!(no_key.status_code(), 400);
        assert_eq!(problem_code(&no_key), "evidence.invalid-request");
        let not_json = operator
            .post(SUSPENSIONS_ROUTE)
            .add_header("idempotency-key", "k-2")
            .add_header("content-type", "text/plain")
            .text(body.to_string())
            .await;
        assert_eq!(not_json.status_code(), 400);
        for refused in [
            json!({"entry": entry, "caseReference": CASE}),
            json!({"entry": entry, "caseReference": CASE, "reason": "lost-device", "selector": {"givenName": GIVEN_NAME}}),
            json!({"requirement": "adult-status", "selector": [format!("givenName={GIVEN_NAME}")], "caseReference": CASE, "reason": "lost-device"}),
            json!({"entry": "not-an-entry", "caseReference": CASE, "reason": "lost-device"}),
            json!({"entry": entry, "caseReference": "", "reason": "lost-device"}),
            json!({"entry": entry, "caseReference": CASE, "reason": "Not A Category"}),
        ] {
            let response = post_change(&operator, SUSPENSIONS_ROUTE, "k-3", &refused).await;
            assert_eq!(response.status_code(), 400, "{refused}");
            assert_eq!(problem_code(&response), "evidence.invalid-request");
            assert!(!response.text().contains(GIVEN_NAME));
        }
        // A well-formed entry the ledger never allocated.
        let unknown = format!("{}/{}", entry_of(&status).0.list_id(), u32::MAX >> 1);
        let response = post_change(
            &operator,
            SUSPENSIONS_ROUTE,
            "k-4",
            &change_body(&unknown, "lost-device"),
        )
        .await;
        assert_eq!(response.status_code(), 404, "{}", response.text());
        assert_eq!(problem_code(&response), "resource.not-found");
        assert_eq!(entry_status(&runtime, &status).await, EntryStatus::Valid);

        // A refused request never claimed its key.
        let response = post_change(&operator, SUSPENSIONS_ROUTE, "k-3", &body).await;
        assert_eq!(response.status_code(), 200, "{}", response.text());
    });
    let rows = transition_rows_blocking(&database_url);
    assert_eq!(rows.len(), 1, "only the last suspension: {rows:?}");
    let claimed = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            administrator(&database_url)
                .await
                .query_one(
                    "SELECT count(*) FROM evidence_status.operator_requests",
                    &[],
                )
                .await
                .expect("the claims count")
                .get::<_, i64>(0)
        });
    assert_eq!(
        claimed, 1,
        "only the last suspension: a refusal claims no key"
    );
}

/// The pending list pages in list and index order under a cursor, and an
/// entry a route reinstates leaves it.
#[test]
fn the_pending_list_pages() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let mut entries = Vec::new();
        for _ in 0..3 {
            entries.push(named(&entry_of(&issue_one(&http).await).0));
        }
        let operator = operator_server(&runtime);
        let empty = operator.get(PENDING_ROUTE).await;
        assert_eq!(empty.status_code(), 200);
        assert_eq!(empty.json::<Value>(), json!({"items": []}));

        let paused = Hook::record(2, "patched", canary_values(json!("paused")));
        assert_no_content(&deliver(&http, &paused).await);
        let active = Hook::record(3, "patched", canary_values(json!("active")));
        assert_no_content(&deliver(&http, &active).await);

        let first = operator
            .get(PENDING_ROUTE)
            .add_query_param("limit", "2")
            .await;
        assert_eq!(first.status_code(), 200, "{}", first.text());
        let first = first.json::<Value>();
        let cursor = first["nextCursor"]
            .as_str()
            .expect("a next page")
            .to_owned();
        let second = operator
            .get(PENDING_ROUTE)
            .add_query_param("limit", "2")
            .add_query_param("cursor", &cursor)
            .await
            .json::<Value>();
        assert!(second.get("nextCursor").is_none(), "{second}");
        let mut listed = first["items"]
            .as_array()
            .unwrap()
            .iter()
            .chain(second["items"].as_array().unwrap())
            .map(|item| {
                assert_eq!(item["requirement"], REQUIREMENT);
                assert_eq!(item["sourceRevision"], 3);
                assert!(!item.to_string().contains(GIVEN_NAME));
                item["entry"].as_str().unwrap().to_owned()
            })
            .collect::<Vec<_>>();
        let in_order = listed.clone();
        let order = |entry: &String| {
            let (list_id, idx) = entry.split_once('/').unwrap();
            (list_id.to_owned(), idx.parse::<u32>().unwrap())
        };
        listed.sort_by_key(order);
        assert_eq!(in_order, listed, "pages follow list and index order");
        let mut expected = entries.clone();
        expected.sort_by_key(order);
        assert_eq!(listed, expected);
        assert_eq!(first["items"].as_array().unwrap().len(), 2);

        let reinstated = post_change(
            &operator,
            REINSTATEMENTS_ROUTE,
            "approve-1",
            &change_body(&in_order[0], "source-reinstated"),
        )
        .await;
        assert_eq!(reinstated.status_code(), 200, "{}", reinstated.text());
        let remaining = operator.get(PENDING_ROUTE).await.json::<Value>();
        let remaining = remaining["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["entry"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(remaining, in_order[1..]);

        for query in [
            ("limit", "0"),
            ("limit", "101"),
            ("cursor", "zz"),
            ("state", "x"),
        ] {
            let refused = operator
                .get(PENDING_ROUTE)
                .add_query_param(query.0, query.1)
                .await;
            assert_eq!(refused.status_code(), 400, "{query:?}");
            assert_eq!(problem_code(&refused), "evidence.invalid-request");
        }
    });
}

/// A request whose answer cannot be written after its change was decided,
/// as when the process stops between the change and the record, commits
/// nothing: the same key then writes the change cleanly, and a repeat
/// answers that first answer.
#[test]
fn a_change_interrupted_before_its_answer_leaves_the_key_free() {
    let database_url = status_database_url();
    let url = database_url.clone();
    with_deployment(&database_url, move |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let entry = named(&entry_of(&status).0);
        let operator = operator_server(&runtime);
        let body = change_body(&entry, "lost-device");
        let administrator = administrator(&url).await;
        administrator
            .batch_execute(
                "CREATE FUNCTION evidence_status.interrupt_answer() RETURNS trigger \
                 LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'interrupted'; END $$; \
                 CREATE TRIGGER interrupt_answer BEFORE UPDATE ON evidence_status.operator_requests \
                 FOR EACH ROW EXECUTE FUNCTION evidence_status.interrupt_answer();",
            )
            .await
            .expect("the interruption is installed");
        let interrupted = post_change(&operator, SUSPENSIONS_ROUTE, "stopped-1", &body).await;
        assert_eq!(interrupted.status_code(), 503, "{}", interrupted.text());
        assert_eq!(entry_status(&runtime, &status).await, EntryStatus::Valid);
        let claims: i64 = administrator
            .query_one(
                "SELECT count(*) FROM evidence_status.operator_requests",
                &[],
            )
            .await
            .expect("the claims count")
            .get(0);
        assert_eq!(
            claims, 0,
            "the interrupted claim rolled back with the change"
        );
        administrator
            .batch_execute(
                "DROP TRIGGER interrupt_answer ON evidence_status.operator_requests; \
                 DROP FUNCTION evidence_status.interrupt_answer();",
            )
            .await
            .expect("the interruption is removed");

        let first = post_change(&operator, SUSPENSIONS_ROUTE, "stopped-1", &body).await;
        assert_eq!(first.status_code(), 200, "{}", first.text());
        assert_eq!(first.json::<Value>()["changed"], 1);
        assert_eq!(
            entry_status(&runtime, &status).await,
            EntryStatus::Suspended
        );
        let repeat = post_change(&operator, SUSPENSIONS_ROUTE, "stopped-1", &body).await;
        assert_eq!(repeat.status_code(), 200);
        assert_eq!(repeat.as_bytes(), first.as_bytes());
        let other = post_change(
            &operator,
            SUSPENSIONS_ROUTE,
            "stopped-1",
            &change_body(&entry, "other-reason"),
        )
        .await;
        assert_eq!(problem_code(&other), "idempotency.key-reused");
    });
    assert_eq!(transition_rows_blocking(&database_url).len(), 1);
}

/// Only a person through a listed operator client reaches a route. No
/// bearer is an authentication failure. A service caller, a listed client
/// whose settled kind is not human, and a person through a client the
/// runtime file does not list are each refused with `evidence.denied` and
/// one authorization refusal record, and none reads or changes the ledger.
#[test]
fn only_a_person_through_a_listed_operator_client_is_admitted() {
    let database_url = status_database_url();
    let refusals = Arc::new(Mutex::new(Vec::new()));
    let slot = Arc::clone(&refusals);
    with_deployment(&database_url, move |prepared, runtime, http| async move {
        let status = issue_one(&http).await;
        let entry = named(&entry_of(&status).0);
        let body = change_body(&entry, "lost-device");

        let anonymous = TestServer::new(build_app(Arc::clone(&runtime)));
        for response in [
            post_change(&anonymous, SUSPENSIONS_ROUTE, "k-1", &body).await,
            anonymous.get(PENDING_ROUTE).await,
        ] {
            assert_eq!(response.status_code(), 401, "{}", response.text());
            assert_eq!(problem_code(&response), "auth.invalid-credential");
        }

        for (client, kind) in [
            ("evidence-task-agent", "service"),
            (OPERATOR_CLIENT, "service"),
            (OPERATOR_CLIENT, "agent"),
            ("evidence-task-agent", "human"),
        ] {
            let mut caller = TestServer::new(build_app(Arc::clone(&runtime)));
            caller.add_header(
                "authorization",
                format!(
                    "Bearer {}",
                    operator_token("refused-canary-5521", client, kind)
                ),
            );
            for response in [
                post_change(&caller, SUSPENSIONS_ROUTE, "k-2", &body).await,
                caller.get(PENDING_ROUTE).await,
            ] {
                assert_eq!(response.status_code(), 403, "{client} {kind}");
                assert_eq!(problem_code(&response), "evidence.denied");
            }
        }
        assert_eq!(entry_status(&runtime, &status).await, EntryStatus::Valid);
        *slot.lock().unwrap() = refusal_audit_records(&prepared.audit_path);
    });
    let records = refusals.lock().unwrap().clone();
    assert_eq!(
        records.len(),
        8,
        "one record per refused request: {records:?}"
    );
    let journal = serde_json::to_string(&records).unwrap();
    assert!(!journal.contains("refused-canary-5521"), "{journal}");
    assert!(transition_rows_blocking(&database_url).is_empty());
}

/// A deployment whose runtime file lists no operator client mounts no
/// operator route: each path is an unknown route, even with a bearer.
#[test]
fn without_operator_clients_the_routes_are_unknown() {
    let database_url = status_database_url();
    capture_evidence_logs(move || async move {
        let prepared = status_acceptance(&database_url).await;
        mount_canary_source(&prepared.server).await;
        let runtime = runtime_for(&prepared).await;
        let http = TestServer::new(build_app(Arc::clone(&runtime)));
        for route in [
            PENDING_ROUTE,
            SUSPENSIONS_ROUTE,
            REVOCATIONS_ROUTE,
            REINSTATEMENTS_ROUTE,
        ] {
            let response = http
                .get(route)
                .add_header("authorization", format!("Bearer {}", access_token(None)))
                .await;
            assert_eq!(response.status_code(), 404, "{route}");
            assert_eq!(problem_code(&response), "resource.not-found");
        }
    });
}
