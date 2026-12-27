// SPDX-License-Identifier: Apache-2.0

//! Shared setup for the operator suites: the starter with an operator of
//! one policy and an operator of none, labelled uploads, and the steps that
//! dead-letter each family of work.

use std::sync::Arc;

use axum::body::Body;
use registry_documents::config::RuntimeConfig;
use registry_documents::runtime::{prepare_with_verifier, Prepared};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{
    pdf, reservation, sha256, Answer, Api, Deployment, FakeVerifier, Principal, APP, CITIZEN,
    DATABASE_STORAGE, DISABLED_VERIFIER, STARTER_PROJECT,
};

/// Policy A: the policy the delivery operator operates.
pub const POLICY_A: &str = "citizen-delivery";
/// Policy B: a policy only the starter's `operations` profile operates.
pub const POLICY_B: &str = "institutional-custody";

/// The starter's operator, listed in every policy's `operatorProfiles`.
pub const OPERATOR: Principal = Principal {
    subject: "operator-1",
    client: "operations-console",
    scope: "documents:operate",
    kind: "human",
};
/// An operator of policy A alone.
pub const DELIVERY_OPERATOR: Principal = Principal {
    subject: "operator-2",
    client: "delivery-console",
    scope: "documents:operate-delivery",
    kind: "human",
};
/// An operator profile no policy lists.
pub const IDLE_OPERATOR: Principal = Principal {
    subject: "operator-3",
    client: "idle-console",
    scope: "documents:operate-idle",
    kind: "human",
};

/// A label no operator view may ever carry.
pub const LABEL_CANARY: &str = "canary-label-of-a-person-9f2c";

pub const VERIFICATION_JOBS: &str = "/v1/operator/verification-jobs";
pub const ERASURE_JOBS: &str = "/v1/operator/erasure-jobs";
pub const HOOK_DELIVERIES: &str = "/v1/operator/hook-deliveries";

/// The starter with two more operator profiles: `delivery-operations`,
/// listed by policy A alone, and `idle-operations`, listed by no policy.
pub fn operator_project() -> String {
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

/// The policy no profile operates in [`project_with_an_unoperated_policy`].
pub const UNOPERATED_POLICY: &str = "named-share";

/// [`operator_project`] with one policy that lists no operator, so that no
/// profile operates every policy.
pub fn project_with_an_unoperated_policy() -> String {
    let project = operator_project();
    let (listed, last) = project
        .rsplit_once("    operatorProfiles: [operations]\n    recoveryProfiles: [operations]\n")
        .expect("the last policy lists its operator");
    let declared = format!("\n  {UNOPERATED_POLICY}:\n");
    assert!(
        listed.rfind(&declared) > listed.rfind(&format!("\n  {POLICY_B}:\n")),
        "the starter project changed shape"
    );
    format!("{listed}    operatorProfiles: []\n    recoveryProfiles: []\n{last}")
}

/// [`operator_project`] with policy A operated and recovered by
/// `delivery-operations` alone, and every other policy by `operations`.
pub fn project_with_divided_operators() -> String {
    let both = "    operatorProfiles: [operations, delivery-operations]\n    recoveryProfiles: [operations]\n";
    let project = operator_project();
    assert_eq!(
        project.matches(both).count(),
        1,
        "the starter project changed shape"
    );
    project.replace(
        both,
        "    operatorProfiles: [delivery-operations]\n    recoveryProfiles: [delivery-operations]\n",
    )
}

/// `project` with the policy `id` taken out, and out of every hook that
/// names it, as an operator who drops a policy leaves it.
pub fn without_policy(project: &str, id: &str) -> String {
    let start = project
        .find(&format!("\n  {id}:\n"))
        .expect("the project declares the policy")
        + 1;
    let body = start + format!("  {id}:\n").len();
    let length = project[body..]
        .split_inclusive('\n')
        .take_while(|line| line.starts_with("    "))
        .map(str::len)
        .sum::<usize>();
    let dropped = format!("{}{}", &project[..start], &project[body + length..])
        .replace(&format!(", {id}]"), "]")
        .replace(&format!(", {id},"), ",")
        .replace(&format!("[{id}, "), "[");
    assert!(!dropped.contains(id), "{dropped}");
    dropped
}

/// Let the erasure every removed document still owes come due, and run it.
pub async fn erase_removed(deployment: &Deployment, prepared: &Prepared) {
    deployment
        .execute(
            "UPDATE documents_versions
                SET erasure_requested_at = erasure_requested_at - interval '2 days',
                    erasure_due_at = now() - interval '1 second'
              WHERE erasure_state = 'pending'",
        )
        .await;
    prepared.sweep_due().await;
    let owed: i64 = deployment
        .scalar("SELECT count(*) FROM documents_versions WHERE erasure_state = 'pending'")
        .await;
    assert_eq!(owed, 0);
}

/// A policy id no test project declares.
pub const RETIRED_POLICY: &str = "retired-policy";

/// Hold `documents` under [`RETIRED_POLICY`], as a deployment has them whose
/// package lost their policy under a release that did not check.
pub async fn retire_policy_of(deployment: &Deployment, documents: &[&str]) {
    for document in documents {
        deployment
            .execute(&format!(
                "UPDATE documents_documents SET policy_id = '{RETIRED_POLICY}'
                  WHERE document_id = '{document}'"
            ))
            .await;
    }
}

pub async fn operator_deployment() -> Deployment {
    operator_deployment_of(&operator_project()).await
}

/// As [`operator_deployment`], with `project`, a variation of
/// [`operator_project`], as the packaged project.
pub async fn operator_deployment_of(project: &str) -> Deployment {
    let mut deployment =
        Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, project).await;
    deployment.admit_clients(
        "[civil-registry-app, citizen-portal, case-portal, partner-portal, operations-console, delivery-console, idle-console]",
    );
    deployment.migrate().await;
    deployment
}

pub async fn start(deployment: &Deployment, verifier: &Arc<FakeVerifier>) -> (Prepared, Api) {
    let prepared =
        prepare_with_verifier(&deployment.runtime, verifier.clone(), super::TEST_POSTURE)
            .await
            .expect("the runtime prepares");
    let api = Api::new(&prepared);
    (prepared, api)
}

/// As [`start`], with a metrics listener on a loopback port of its own.
pub async fn start_serving_metrics(
    deployment: &mut Deployment,
    verifier: &Arc<FakeVerifier>,
) -> (Prepared, Api) {
    let (prepared, _) = deployment.prepare_serving_metrics(verifier.clone()).await;
    let api = Api::new(&prepared);
    (prepared, api)
}

pub fn config(deployment: &Deployment) -> RuntimeConfig {
    RuntimeConfig::load_with_posture(&deployment.runtime, super::TEST_POSTURE)
        .expect("the test runtime document loads")
}

/// Reserve and upload one labelled document under `policy` as the owning
/// system, and return its document and version ids.
pub async fn uploaded(api: &Api, policy: &str, seed: u8) -> (String, String) {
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
pub async fn dead_letter_verifications(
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
pub async fn dead_lettered_erasure(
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
pub async fn fail_hook_deliveries(deployment: &Deployment, prepared: &Prepared, rounds: usize) {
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

pub fn without_trace(answer: &Answer) -> Value {
    let mut problem = answer.json();
    problem.as_object_mut().unwrap().remove("traceId");
    problem
}

/// The key of the one hook delivery of `trigger` about `document`, read
/// from the database.
pub async fn hook_delivery(
    deployment: &Deployment,
    trigger: &str,
    document: &str,
) -> (Uuid, String) {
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
