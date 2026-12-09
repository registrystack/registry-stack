// SPDX-License-Identifier: Apache-2.0

//! Database-backed operator read tests: the served routes that list and
//! read content verification jobs, erasure jobs, and hook deliveries.
//!
//! A caller sees the work of exactly the document policies whose
//! `operatorProfiles` list its access profile, filtered in SQL before the
//! page is cut. A caller that operates no policy, an operator of another
//! policy, an unknown item, and a malformed id all answer the same
//! `resource.not-found`. Every view is closed: identifiers, states, counts,
//! and times, never content or anything about the person a document
//! concerns.
//!
//! Every test runs in its own schema inside the database named by
//! `DOCUMENTS_TEST_DATABASE_URL`; without it every test fails on the spot.

mod support;

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::Body;
use registry_documents::config::RuntimeConfig;
use registry_documents::runtime::{prepare_with_verifier, replay_verification, Prepared};
use registry_documents_core::ProblemCode;
use serde_json::{json, Value};
use support::{
    pdf, reservation, sha256, Answer, Api, Deployment, FakeVerifier, Principal, APP, APPROVE,
    CITIZEN, DATABASE_STORAGE, DISABLED_VERIFIER, READER, STAFF, STARTER_PROJECT, UNAVAILABLE,
};
use uuid::Uuid;

/// Policy A: the policy the delivery operator operates.
const POLICY_A: &str = "citizen-delivery";
/// Policy B: a policy only the starter's `operations` profile operates.
const POLICY_B: &str = "institutional-custody";

/// The starter's operator, listed in every policy's `operatorProfiles`.
const OPERATOR: Principal = Principal {
    subject: "operator-1",
    client: "operations-console",
    scope: "documents:operate",
    kind: "human",
};
/// An operator of policy A alone.
const DELIVERY_OPERATOR: Principal = Principal {
    subject: "operator-2",
    client: "delivery-console",
    scope: "documents:operate-delivery",
    kind: "human",
};
/// An operator profile no policy lists.
const IDLE_OPERATOR: Principal = Principal {
    subject: "operator-3",
    client: "idle-console",
    scope: "documents:operate-idle",
    kind: "human",
};

/// A label no operator view may ever carry.
const LABEL_CANARY: &str = "canary-label-of-a-person-9f2c";

const VERIFICATION_JOBS: &str = "/v1/operator/verification-jobs";
const ERASURE_JOBS: &str = "/v1/operator/erasure-jobs";
const HOOK_DELIVERIES: &str = "/v1/operator/hook-deliveries";

/// The starter with two more operator profiles: `delivery-operations`,
/// listed by policy A alone, and `idle-operations`, listed by no policy.
fn operator_project() -> String {
    let profiles = "  delivery-operations:\n    principalClaim: sub\n    requiredScopes: [documents:operate-delivery]\n    requesterClients: [delivery-console]\n    actorKind: human\n    actsAs: operator\n  idle-operations:\n    principalClaim: sub\n    requiredScopes: [documents:operate-idle]\n    requesterClients: [idle-console]\n    actorKind: human\n    actsAs: operator\n\ndocumentPolicies:\n";
    let project = STARTER_PROJECT
        .replacen("\ndocumentPolicies:\n", &format!("\n{profiles}"), 1)
        .replacen(
            "    operatorProfiles: [operations]\n    recoveryProfiles: [operations]\n",
            "    operatorProfiles: [operations, delivery-operations]\n    recoveryProfiles: [operations]\n",
            1,
        );
    assert!(
        project.contains("operatorProfiles: [operations, delivery-operations]"),
        "the starter project changed shape"
    );
    assert_eq!(project.matches("delivery-operations").count(), 2);
    project
}

async fn deployment() -> Deployment {
    let mut deployment =
        Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, &operator_project()).await;
    deployment.admit_clients(
        "[civil-registry-app, citizen-portal, case-portal, partner-portal, operations-console, delivery-console, idle-console]",
    );
    deployment.migrate().await;
    deployment
}

async fn start(deployment: &Deployment, verifier: &Arc<FakeVerifier>) -> (Prepared, Api) {
    let prepared =
        prepare_with_verifier(&deployment.runtime, verifier.clone(), support::TEST_POSTURE)
            .await
            .expect("the runtime prepares");
    let api = Api::new(&prepared);
    (prepared, api)
}

fn config(deployment: &Deployment) -> RuntimeConfig {
    RuntimeConfig::load_with_posture(&deployment.runtime, support::TEST_POSTURE)
        .expect("the test runtime document loads")
}

/// Reserve and upload one labelled document under `policy` as the owning
/// system, and return its document and version ids.
async fn uploaded(api: &Api, policy: &str, seed: u8) -> (String, String) {
    let content = pdf(300, seed);
    let body = json!({
        "policyId": policy,
        "custodian": {"subject": CITIZEN.subject},
        "expectedDigest": sha256(&content),
        "length": content.len(),
        "mediaType": "application/pdf",
        "label": LABEL_CANARY,
    });
    let (document, version, path) = reservation(
        &api.reserve_body(APP, &Uuid::new_v4().to_string(), &body)
            .await,
    );
    let put = api
        .put(APP, &path, "application/pdf", Body::from(content))
        .await;
    assert_eq!(put.status, 200, "{}", String::from_utf8_lossy(&put.body));
    (document, version)
}

/// Dead-letter the verification job of every listed version on its next
/// attempt, and run that attempt.
async fn dead_letter_verifications(
    deployment: &Deployment,
    prepared: &Prepared,
    versions: &[&str],
) {
    let listed = versions
        .iter()
        .map(|version| format!("'{version}'"))
        .collect::<Vec<_>>()
        .join(", ");
    deployment
        .execute(&format!(
            "UPDATE documents_verification_jobs
                SET attempt = {}, next_attempt_at = now()
              WHERE version_id IN ({listed}) AND state = 'pending'",
            registry_documents::verification::MAXIMUM_ATTEMPTS - 1
        ))
        .await;
    prepared.verify_due().await;
    let dead: i64 = deployment
        .scalar(&format!(
            "SELECT count(*) FROM documents_verification_jobs
              WHERE version_id IN ({listed}) AND state = 'dead-lettered'"
        ))
        .await;
    assert_eq!(dead, versions.len() as i64);
}

/// Ask for the erasure of `document` as its custodian and arm its erasure
/// job, dead-lettered at `generation` after every attempt.
async fn dead_lettered_erasure(
    deployment: &Deployment,
    api: &Api,
    custodian: Principal,
    document: &str,
    generation: i64,
) {
    let erased = api.erase(custodian, document).await;
    assert_eq!(
        erased.status,
        200,
        "{}",
        String::from_utf8_lossy(&erased.body)
    );
    deployment
        .execute(&format!(
            "INSERT INTO documents_erasure_jobs
                 (version_id, part, generation, state, attempt, dead_lettered_at)
             SELECT version_id, '{part}', {generation}, 'dead-lettered', {attempts}, now()
               FROM documents_versions WHERE document_id = '{document}'",
            part = registry_documents::erasure::JOB_PART,
            attempts = registry_documents::erasure::MAXIMUM_ATTEMPTS,
        ))
        .await;
}

/// Run hook deliveries until none is due, then make every pending one due
/// again, `rounds` times: with the test destination's two attempts and a
/// receiver nothing listens on, two rounds dead-letter every delivery.
async fn fail_hook_deliveries(deployment: &Deployment, prepared: &Prepared, rounds: usize) {
    for _ in 0..rounds {
        while prepared
            .deliver_hooks_once()
            .await
            .expect("a delivery pass")
            != registry_platform_hooks::delivery::DeliveryOutcome::Idle
        {}
        deployment
            .execute(
                "UPDATE registry_webhook_delivery_state SET next_attempt_at = now()
                  WHERE state = 'pending'",
            )
            .await;
    }
}

/// Every item of a paged operator list `caller` reads at `path` with
/// `limit`, following each `nextCursor`, and the number of pages.
async fn every_page(api: &Api, caller: Principal, path: &str, limit: u32) -> (Vec<Value>, usize) {
    let separator = if path.contains('?') { '&' } else { '?' };
    let mut items = Vec::new();
    let mut pages = 0;
    let mut cursor: Option<String> = None;
    loop {
        let url = match &cursor {
            None => format!("{path}{separator}limit={limit}"),
            Some(cursor) => format!("{path}{separator}limit={limit}&cursor={cursor}"),
        };
        let answer = api.get(caller, &url).await;
        assert_eq!(
            answer.status,
            200,
            "{url}: {}",
            String::from_utf8_lossy(&answer.body)
        );
        assert_no_canary(&answer);
        let page = answer.json();
        let listed = page["items"].as_array().unwrap();
        assert!(listed.len() <= limit as usize);
        items.extend(listed.iter().cloned());
        pages += 1;
        match page.get("nextCursor") {
            Some(next) => cursor = Some(next.as_str().unwrap().to_owned()),
            None => break,
        }
    }
    (items, pages)
}

fn assert_no_canary(answer: &Answer) {
    let body = String::from_utf8_lossy(&answer.body);
    for canary in [
        LABEL_CANARY,
        CITIZEN.subject,
        APP.subject,
        "application/pdf",
        "sha256:",
    ] {
        assert!(
            !body.contains(canary),
            "an operator answer carries {canary}: {body}"
        );
    }
}

/// The members a view always carries, and the ones it may carry.
fn view_members(family: &str) -> (BTreeSet<&'static str>, BTreeSet<&'static str>) {
    let (required, optional): (&[&str], &[&str]) = match family {
        "verification" => (
            &[
                "versionId",
                "documentId",
                "policyId",
                "state",
                "generation",
                "attempt",
                "updatedAt",
            ],
            &["failureClass", "nextAttemptAt", "deadLetteredAt"],
        ),
        "erasure" => (
            &[
                "versionId",
                "documentId",
                "policyId",
                "state",
                "generation",
                "attempt",
                "updatedAt",
            ],
            &["failureClass", "nextAttemptAt", "deadLetteredAt", "dueAt"],
        ),
        "hook" => (
            &[
                "eventId",
                "deliveryId",
                "hookId",
                "trigger",
                "destinationId",
                "policyId",
                "state",
                "generation",
                "attempt",
                "createdAt",
                "updatedAt",
            ],
            &["failureClass", "nextAttemptAt", "deadLetteredAt"],
        ),
        other => panic!("no family {other}"),
    };
    (
        required.iter().copied().collect(),
        optional.iter().copied().collect(),
    )
}

/// Assert `view` carries every member its family always carries and none
/// its family does not name.
fn assert_closed_view(family: &str, view: &Value) {
    let (required, optional) = view_members(family);
    let members: BTreeSet<&str> = view
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let unexpected: Vec<&&str> = members
        .iter()
        .filter(|member| !required.contains(**member) && !optional.contains(**member))
        .collect();
    assert!(
        unexpected.is_empty(),
        "{family} view carries {unexpected:?}: {view}"
    );
    assert!(
        required.is_subset(&members),
        "{family} view lacks a member: {view}"
    );
}

fn ids(items: &[Value], member: &str) -> Vec<String> {
    items
        .iter()
        .map(|item| item[member].as_str().unwrap().to_owned())
        .collect()
}

fn without_trace(answer: &Answer) -> Value {
    let mut problem = answer.json();
    problem.as_object_mut().unwrap().remove("traceId");
    problem
}

/// The key of the one hook delivery of `trigger` about `document`, read
/// from the database.
async fn hook_delivery(deployment: &Deployment, trigger: &str, document: &str) -> (Uuid, String) {
    let row = deployment
        .admin
        .query_one(
            &format!(
                "SELECT state.event_id, state.compiled_delivery_id
                   FROM {schema}.registry_webhook_delivery_state AS state
                   JOIN {schema}.registry_outbox AS outbox ON outbox.event_id = state.event_id
                  WHERE outbox.trigger = $1 AND convert_from(outbox.payload, 'UTF8') LIKE $2",
                schema = deployment.schema
            ),
            &[&trigger, &format!("%\"documentId\":\"{document}\"%")],
        )
        .await
        .expect("one delivery of the trigger about the document");
    (row.get(0), row.get(1))
}

#[tokio::test]
async fn a_caller_that_operates_no_policy_is_answered_as_a_missing_resource() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = uploaded(&api, POLICY_A, 1).await;
    assert_eq!(prepared.verify_due().await, 1);
    dead_lettered_erasure(&deployment, &api, CITIZEN, &document, 1).await;
    let (event, delivery) = hook_delivery(&deployment, "document-version.ready", &document).await;

    let items = [
        format!("{VERIFICATION_JOBS}/{version}"),
        format!("{ERASURE_JOBS}/{version}"),
        format!("{HOOK_DELIVERIES}/{event}/{delivery}"),
    ];
    // The operator sees each of them.
    for item in &items {
        let seen = api.get(OPERATOR, item).await;
        assert_eq!(
            seen.status,
            200,
            "{item}: {}",
            String::from_utf8_lossy(&seen.body)
        );
    }

    let missing = api
        .get(OPERATOR, &format!("{VERIFICATION_JOBS}/{}", Uuid::new_v4()))
        .await;
    missing.assert_problem(ProblemCode::ResourceNotFound);
    let reference = without_trace(&missing);

    for caller in [APP, CITIZEN, READER, STAFF, IDLE_OPERATOR] {
        for path in [VERIFICATION_JOBS, ERASURE_JOBS, HOOK_DELIVERIES]
            .into_iter()
            .map(str::to_owned)
            .chain(items.iter().cloned())
            .chain([format!("{VERIFICATION_JOBS}?limit=0")])
        {
            let answer = api.get(caller, &path).await;
            answer.assert_problem(ProblemCode::ResourceNotFound);
            assert_eq!(without_trace(&answer), reference, "{caller:?} {path}");
        }
    }

    // An unknown or malformed id answers the operator exactly the same.
    for path in [
        format!("{VERIFICATION_JOBS}/not-a-uuid"),
        format!("{ERASURE_JOBS}/{}", Uuid::new_v4()),
        format!("{ERASURE_JOBS}/not-a-uuid"),
        format!("{HOOK_DELIVERIES}/{}/{delivery}", Uuid::new_v4()),
        format!("{HOOK_DELIVERIES}/{event}/another-hook"),
        format!("{HOOK_DELIVERIES}/{event}/Not%20A%20Hook"),
        format!("{HOOK_DELIVERIES}/not-a-uuid/{delivery}"),
    ] {
        let answer = api.get(OPERATOR, &path).await;
        answer.assert_problem(ProblemCode::ResourceNotFound);
        assert_eq!(without_trace(&answer), reference, "{path}");
    }
}

#[tokio::test]
async fn an_operator_of_one_policy_never_sees_another_policy_s_jobs_on_any_page() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let mut documents = Vec::new();
    for (index, policy) in [POLICY_A, POLICY_B, POLICY_A, POLICY_B, POLICY_A, POLICY_B]
        .into_iter()
        .enumerate()
    {
        let (document, version) = uploaded(&api, policy, 10 + index as u8).await;
        documents.push((policy, document, version));
    }
    let versions: Vec<&str> = documents
        .iter()
        .map(|(_, _, version)| version.as_str())
        .collect();
    dead_letter_verifications(&deployment, &prepared, &versions).await;
    let in_a: Vec<String> = documents
        .iter()
        .filter(|(policy, _, _)| *policy == POLICY_A)
        .map(|(_, _, version)| version.clone())
        .collect();
    let in_b: Vec<String> = documents
        .iter()
        .filter(|(policy, _, _)| *policy == POLICY_B)
        .map(|(_, _, version)| version.clone())
        .collect();

    // Filtered before the page is cut: two full pages of A's work would
    // otherwise come back short or carry B's.
    let (items, pages) = every_page(&api, DELIVERY_OPERATOR, VERIFICATION_JOBS, 2).await;
    assert_eq!(pages, 2);
    assert_eq!(
        ids(&items, "versionId"),
        in_a,
        "policy A's jobs, in reservation order"
    );
    for item in &items {
        assert_eq!(item["policyId"], POLICY_A);
        assert_closed_view("verification", item);
    }
    let (all, _) = every_page(&api, OPERATOR, VERIFICATION_JOBS, 4).await;
    assert_eq!(ids(&all, "versionId"), versions);

    for version in &in_b {
        api.get(DELIVERY_OPERATOR, &format!("{VERIFICATION_JOBS}/{version}"))
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        let seen = api
            .get(OPERATOR, &format!("{VERIFICATION_JOBS}/{version}"))
            .await;
        assert_eq!(seen.status, 200);
        assert_eq!(seen.json()["policyId"], POLICY_B);
    }
    let seen = api
        .get(
            DELIVERY_OPERATOR,
            &format!("{VERIFICATION_JOBS}/{}", in_a[0]),
        )
        .await;
    assert_eq!(seen.status, 200);
    assert_eq!(seen.json(), items[0]);

    // The same scoping holds for erasure jobs.
    for (policy, document, _) in &documents {
        let custodian = if *policy == POLICY_A { CITIZEN } else { APP };
        dead_lettered_erasure(&deployment, &api, custodian, document, 1).await;
    }
    let (items, pages) = every_page(&api, DELIVERY_OPERATOR, ERASURE_JOBS, 2).await;
    assert_eq!(pages, 2);
    assert_eq!(ids(&items, "versionId"), in_a);
    for item in &items {
        assert_eq!(item["policyId"], POLICY_A);
        assert_closed_view("erasure", item);
    }
    let (all, _) = every_page(&api, OPERATOR, ERASURE_JOBS, 4).await;
    assert_eq!(ids(&all, "versionId"), versions);
    for version in &in_b {
        api.get(DELIVERY_OPERATOR, &format!("{ERASURE_JOBS}/{version}"))
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
    }
}

#[tokio::test]
async fn hook_deliveries_follow_the_policy_of_their_document_or_grant() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document_a, version_a) = uploaded(&api, POLICY_A, 30).await;
    let (document_b, version_b) = uploaded(&api, POLICY_B, 31).await;
    assert_eq!(prepared.verify_due().await, 2);
    let shared = api
        .grant(CITIZEN, &document_a, &version_a, READER.subject, None)
        .await;
    assert_eq!(
        shared.status,
        201,
        "{}",
        String::from_utf8_lossy(&shared.body)
    );
    let shared = api
        .grant(APP, &document_b, &version_b, STAFF.subject, None)
        .await;
    assert_eq!(
        shared.status,
        201,
        "{}",
        String::from_utf8_lossy(&shared.body)
    );
    let captured: i64 = deployment
        .scalar("SELECT count(*) FROM registry_webhook_delivery_state")
        .await;
    assert_eq!(captured, 4);

    let (items, pages) = every_page(&api, DELIVERY_OPERATOR, HOOK_DELIVERIES, 1).await;
    assert_eq!(pages, 2);
    let triggers: BTreeSet<&str> = items
        .iter()
        .map(|item| item["trigger"].as_str().unwrap())
        .collect();
    assert_eq!(
        triggers,
        BTreeSet::from(["document-version.ready", "document-grant.changed"])
    );
    for item in &items {
        assert_eq!(item["policyId"], POLICY_A);
        assert_eq!(item["state"], "pending");
        assert_closed_view("hook", item);
    }
    let (all, _) = every_page(&api, OPERATOR, HOOK_DELIVERIES, 3).await;
    assert_eq!(all.len(), 4);
    let mut by_policy: Vec<&str> = all
        .iter()
        .map(|item| item["policyId"].as_str().unwrap())
        .collect();
    by_policy.sort_unstable();
    assert_eq!(by_policy, [POLICY_A, POLICY_A, POLICY_B, POLICY_B]);

    for trigger in ["document-version.ready", "document-grant.changed"] {
        let (event, delivery) = hook_delivery(&deployment, trigger, &document_b).await;
        let path = format!("{HOOK_DELIVERIES}/{event}/{delivery}");
        api.get(DELIVERY_OPERATOR, &path)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        let seen = api.get(OPERATOR, &path).await;
        assert_eq!(seen.status, 200);
        assert_eq!(seen.json()["policyId"], POLICY_B);
        assert_eq!(seen.json()["trigger"], trigger);
        let (event, delivery) = hook_delivery(&deployment, trigger, &document_a).await;
        let seen = api
            .get(
                DELIVERY_OPERATOR,
                &format!("{HOOK_DELIVERIES}/{event}/{delivery}"),
            )
            .await;
        assert_eq!(seen.status, 200);
        assert_eq!(seen.json()["eventId"], event.to_string());
    }
}

#[tokio::test]
async fn each_family_lists_dead_lettered_work_with_its_generation_and_failure_class() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;

    // Verification: dead-lettered, replayed, and dead-lettered again.
    let (_, exhausted) = uploaded(&api, POLICY_A, 40).await;
    dead_letter_verifications(&deployment, &prepared, &[&exhausted]).await;
    replay_verification(
        &deployment.runtime,
        &config(&deployment),
        exhausted.parse().unwrap(),
        1,
    )
    .await
    .expect("the dead letter replays");
    dead_letter_verifications(&deployment, &prepared, &[&exhausted]).await;
    // A job a permanent failure ended uses fewer than every attempt.
    let (_, permanent) = uploaded(&api, POLICY_A, 41).await;
    deployment
        .execute(&format!(
            "UPDATE documents_verification_jobs
                SET state = 'dead-lettered', attempt = 1, next_attempt_at = NULL,
                    dead_lettered_at = now()
              WHERE version_id = '{permanent}'"
        ))
        .await;
    let (_, pending) = uploaded(&api, POLICY_A, 42).await;

    let listed = api
        .get(
            OPERATOR,
            &format!("{VERIFICATION_JOBS}?state=dead-lettered"),
        )
        .await;
    assert_eq!(listed.status, 200);
    let items = listed.json()["items"].as_array().unwrap().clone();
    assert_eq!(
        ids(&items, "versionId"),
        [exhausted.clone(), permanent.clone()]
    );
    assert_eq!(items[0]["generation"], 2);
    assert_eq!(
        items[0]["attempt"],
        registry_documents::verification::MAXIMUM_ATTEMPTS
    );
    assert_eq!(items[0]["failureClass"], "attempts-exhausted");
    assert_eq!(items[0]["state"], "dead-lettered");
    assert!(items[0].get("deadLetteredAt").is_some());
    assert!(items[0].get("nextAttemptAt").is_none());
    assert_eq!(items[1]["generation"], 1);
    assert_eq!(items[1]["failureClass"], "failed-permanently");
    let pending_view = api
        .get(OPERATOR, &format!("{VERIFICATION_JOBS}/{pending}"))
        .await
        .json();
    assert_eq!(pending_view["state"], "pending");
    assert!(pending_view.get("failureClass").is_none());
    assert!(pending_view.get("nextAttemptAt").is_some());

    // Erasure: dead-lettered at generation three after every attempt.
    let (document, version) = uploaded(&api, POLICY_B, 43).await;
    dead_lettered_erasure(&deployment, &api, APP, &document, 3).await;
    let view = api
        .get(OPERATOR, &format!("{ERASURE_JOBS}/{version}"))
        .await;
    assert_eq!(view.status, 200, "{}", String::from_utf8_lossy(&view.body));
    let view = view.json();
    assert_eq!(view["generation"], 3);
    assert_eq!(view["failureClass"], "attempts-exhausted");
    assert_eq!(view["policyId"], POLICY_B);
    assert_eq!(view["documentId"], document);
    let due: String = deployment
        .scalar(&format!(
            "SELECT to_char(erasure_due_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')
               FROM documents_versions WHERE version_id = '{version}'"
        ))
        .await;
    assert_eq!(view["dueAt"], due);

    // Hook deliveries: approved versions emit, a destination that never
    // answers dead-letters them, and a replay starts the next generation.
    verifier.answer(APPROVE);
    deployment
        .execute(&format!(
            "UPDATE documents_verification_jobs SET next_attempt_at = now()
              WHERE version_id = '{pending}'"
        ))
        .await;
    prepared.verify_due().await;
    let captured: i64 = deployment
        .scalar("SELECT count(*) FROM registry_webhook_delivery_state")
        .await;
    assert_eq!(captured, 1, "the one approved version emitted");
    fail_hook_deliveries(&deployment, &prepared, 2).await;
    let reason: String = deployment
        .scalar("SELECT dead_letter_reason FROM registry_webhook_delivery_state")
        .await;
    let listed = api
        .get(OPERATOR, &format!("{HOOK_DELIVERIES}?state=dead-lettered"))
        .await
        .json();
    let items = listed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let delivery = &items[0];
    assert_eq!(delivery["generation"], 1);
    assert_eq!(delivery["attempt"], 2);
    assert_eq!(delivery["failureClass"], reason.as_str());
    assert_eq!(delivery["hookId"], "document-version-ready");
    assert_eq!(delivery["deliveryId"], "document-version-ready");
    assert_eq!(delivery["trigger"], "document-version.ready");
    assert_eq!(delivery["destinationId"], "owning-system-events");
    assert_eq!(delivery["policyId"], POLICY_A);

    deployment
        .execute("UPDATE registry_webhook_deliveries SET operator_replay = true")
        .await;
    let event: Uuid = delivery["eventId"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        prepared
            .replay_hook_for_test(event, "document-version-ready", 1)
            .await
            .expect("the shared replay reopens the dead letter"),
        2
    );
    let reopened = api
        .get(
            OPERATOR,
            &format!("{HOOK_DELIVERIES}/{event}/document-version-ready"),
        )
        .await
        .json();
    assert_eq!(reopened["generation"], 2);
    assert_eq!(reopened["attempt"], 0);
    assert_eq!(reopened["state"], "pending");
    assert!(reopened.get("failureClass").is_none());
    fail_hook_deliveries(&deployment, &prepared, 2).await;
    let again = api
        .get(
            OPERATOR,
            &format!("{HOOK_DELIVERIES}/{event}/document-version-ready"),
        )
        .await
        .json();
    assert_eq!(again["generation"], 2);
    assert_eq!(again["state"], "dead-lettered");
    assert_eq!(again["failureClass"], reason.as_str());
}

#[tokio::test]
async fn the_state_filter_and_the_page_bounds_are_checked_and_paging_is_stable() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let mut versions = Vec::new();
    for seed in 50..55 {
        versions.push(uploaded(&api, POLICY_A, seed).await.1);
    }
    dead_letter_verifications(&deployment, &prepared, &[&versions[1], &versions[3]]).await;

    let filtered = |state: &str| format!("{VERIFICATION_JOBS}?state={state}");
    let (dead, _) = every_page(&api, OPERATOR, &filtered("dead-lettered"), 1).await;
    assert_eq!(
        ids(&dead, "versionId"),
        [versions[1].clone(), versions[3].clone()]
    );
    let (pending, _) = every_page(&api, OPERATOR, &filtered("pending"), 2).await;
    assert_eq!(
        ids(&pending, "versionId"),
        [
            versions[0].clone(),
            versions[2].clone(),
            versions[4].clone()
        ]
    );
    for state in ["leased", "delivered", "expired", "unknown", "cancelled"] {
        let (none, pages) = every_page(&api, OPERATOR, &filtered(state), 5).await;
        assert!(none.is_empty(), "{state}");
        assert_eq!(pages, 1);
    }

    // Paging is stable: every item once, in reservation order, whatever the
    // page size.
    for limit in [1, 2, 3, 100] {
        let (items, pages) = every_page(&api, OPERATOR, VERIFICATION_JOBS, limit).await;
        assert_eq!(ids(&items, "versionId"), versions, "limit {limit}");
        assert_eq!(
            pages,
            versions.len().div_ceil(limit as usize).max(1),
            "limit {limit}"
        );
    }
    let (empty, pages) = every_page(&api, OPERATOR, ERASURE_JOBS, 10).await;
    assert!(empty.is_empty());
    assert_eq!(pages, 1);

    for path in [VERIFICATION_JOBS, ERASURE_JOBS, HOOK_DELIVERIES] {
        for query in [
            "state=dead_lettered",
            "state=Pending",
            "state=",
            "limit=0",
            "limit=101",
            "limit=ten",
            "cursor=not-a-cursor",
            "status=pending",
        ] {
            api.get(OPERATOR, &format!("{path}?{query}"))
                .await
                .assert_problem(ProblemCode::RequestInvalid);
        }
    }
}

#[tokio::test]
async fn every_operator_view_carries_exactly_its_closed_field_set() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = uploaded(&api, POLICY_A, 60).await;
    assert_eq!(prepared.verify_due().await, 1);
    fail_hook_deliveries(&deployment, &prepared, 2).await;
    deployment
        .execute(&format!(
            "UPDATE documents_verification_jobs
                SET state = 'dead-lettered', attempt = {}, delivered_at = NULL,
                    dead_lettered_at = now()
              WHERE version_id = '{version}'",
            registry_documents::verification::MAXIMUM_ATTEMPTS
        ))
        .await;
    dead_lettered_erasure(&deployment, &api, CITIZEN, &document, 1).await;
    let (event, delivery) = hook_delivery(&deployment, "document-version.ready", &document).await;
    let journal = deployment.audit_entries().len();

    for (family, list, item) in [
        (
            "verification",
            VERIFICATION_JOBS,
            format!("{VERIFICATION_JOBS}/{version}"),
        ),
        ("erasure", ERASURE_JOBS, format!("{ERASURE_JOBS}/{version}")),
        (
            "hook",
            HOOK_DELIVERIES,
            format!("{HOOK_DELIVERIES}/{event}/{delivery}"),
        ),
    ] {
        let (required, optional) = view_members(family);
        let mut expected: BTreeSet<&str> = required.union(&optional).copied().collect();
        // A dead-lettered item is due no attempt.
        expected.remove("nextAttemptAt");
        let listed = api.get(OPERATOR, list).await;
        assert_no_canary(&listed);
        let page = listed.json();
        let page_members: BTreeSet<&str> = page
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(page_members, BTreeSet::from(["items"]), "{family} page");
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{family}");
        let read = api.get(OPERATOR, &item).await;
        assert_eq!(read.status, 200, "{item}");
        assert_no_canary(&read);
        for view in [&items[0], &read.json()] {
            let members: BTreeSet<&str> = view
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(members, expected, "{family}: {view}");
            assert_eq!(view["state"], "dead-lettered");
        }
        assert_eq!(items[0], read.json());
    }
    // A read changes nothing and, like every metadata read, writes no audit
    // entry.
    assert_eq!(deployment.audit_entries().len(), journal);
}
