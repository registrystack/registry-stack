// SPDX-License-Identifier: Apache-2.0
//! Generated business identifiers in durable Proposal submissions.
#![cfg(feature = "postgres-test")]

#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use registry_breg::api::{VerifiedClaimValue, VerifiedRequestClaims};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg_client::{
    BRegActionInvocationRequest, BRegIdempotencyKey, BRegProposal, BRegProposalState,
    BRegRecordOptions,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

fn claims() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "proposal-author",
        BTreeSet::from(["proposal:manage".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap()
}

fn key(value: &str) -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(value).unwrap()
}

fn map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn registry() -> registry_breg::CompiledRegistry {
    registry_with_timing(false)
}
fn registry_with_timing(deferred: bool) -> registry_breg::CompiledRegistry {
    let mut source = json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{
            "id":"proposal-generated-identifiers",
            "version":"1",
            "defaultLanguage":"en",
            "canonicalBaseIri":"https://proposal-generated.example.test"
        },
        "package":{"sourceRevision":"proposal-generated-identifiers-test"},
        "datasets":{"directory": {}},
        "recordTypes":{"target": {
            "primaryDataset":"directory",
            "route":"targets",
            "mutationMode":"mutable",
            "mutationPolicy":{"create":"proposal-required"},
            "fields":[
                {"id":"code","type":"string","required":true,"maximumLength":32,
                    "classification":"internal","generate":{"type":"sequence","prefix":"SEQ-",
                    "minimumDigits":4,"scope":["jurisdiction"]}},
                {"id":"token","type":"string","required":true,"maximumLength":32,
                    "classification":"internal","generate":{"type":"random","prefix":"R-",
                    "length":8}},
                {"id":"name","type":"string","required":true,"maximumLength":64,
                    "classification":"internal"},
                {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,
                    "classification":"internal"}
            ]
        }},
        "actions":{
            "register-target": {
                "execution":{"mode":"proposal","proposal":{
                    "review":{"type":"none"},
                    "application":{"mode":"automatic","maximumAttempts":3},
                    "retention":{"mode":"retain"}
                }},
                "inputs":[
                    {"id":"name","type":"string","required":true,"maximumLength":64,
                        "classification":"internal"},
                    {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,
                        "classification":"internal"}
                ],
                "plan":{"type":"fixed","effects":[{
                    "id":"create-target","target":{"recordType":"target"},"operation":"create",
                    "set":{"name":{"fromInput":"name"},
                        "jurisdiction":{"fromInput":"jurisdiction"}}
                }]}
            },
            "register-target-with-document": {
                "execution":{"mode":"proposal","proposal":{
                    "review":{"type":"none"},
                    "application":{"mode":"manual"},
                    "retention":{"mode":"retain"},
                    "attachments":[{"id":"support","required":true,"maximumBytes":4096,
                        "contentTypes":["text/plain"],"classification":"restricted"}]
                }},
                "inputs":[
                    {"id":"name","type":"string","required":true,"maximumLength":64,
                        "classification":"internal"},
                    {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,
                        "classification":"internal"}
                ],
                "plan":{"type":"fixed","effects":[{
                    "id":"create-target","target":{"recordType":"target"},"operation":"create",
                    "set":{"name":{"fromInput":"name"},
                        "jurisdiction":{"fromInput":"jurisdiction"}}
                }]}
            }
        },
        "accessProfiles":{"clerk": {"default":true,"principalClaim":"sub",
            "requiredScopes":["proposal:manage"],
            "requiredPurposes":["registry-administration"],
            "permissions":{
                "records":[{"recordType":"target","operations":["get"],
                    "readableFields":["code","token","name","jurisdiction"],
                    "writableFields":["name","jurisdiction"],
                    "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction",
                        "operator":"equals"}]}],
                "actions":[
                    {"action":"register-target","operations":["start"],
                        "targets":[{"recordType":"target","rowBoundaries":[{
                            "field":"jurisdiction","claim":"jurisdiction","operator":"equals"
                        }]}]},
                    {"action":"register-target-with-document","operations":["start"],
                        "targets":[{"recordType":"target","rowBoundaries":[{
                            "field":"jurisdiction","claim":"jurisdiction","operator":"equals"
                        }]}]}
                ],
                "proposals":[
                    {"action":"register-target",
                        "operations":["get","submit","revise","retry","apply"],"party":"owner",
                        "readableInputs":["name","jurisdiction"],
                        "targets":[{"recordType":"target","rowBoundaries":[{
                            "field":"jurisdiction","claim":"jurisdiction","operator":"equals"
                        }]}]},
                    {"action":"register-target-with-document",
                        "operations":["get","edit","submit"],"party":"owner",
                        "readableInputs":["name","jurisdiction"],
                        "readableAttachments":["support"],"writableAttachments":["support"],
                        "targets":[{"recordType":"target","rowBoundaries":[{
                            "field":"jurisdiction","claim":"jurisdiction","operator":"equals"
                        }]}]}
                ]
            }
        }}
    });
    let mut assets = Vec::new();
    if deferred {
        // Exercise scripted planning with the system grant. The manual
        // acceptance project covers the fixed Plan path.
        source["actions"]["register-target"]["execution"]["proposal"]["allocateIdentifiers"] =
            json!("apply");
        source["actionPlans"] = json!({"registration": {
            "runtime":"rhai","source":"plans/registration.rhai","entrypoint":"plan",
            "abi":"registry.action-plan/v1"
        }});
        source["actions"]["register-target"]["plan"] = json!({
            "type":"scripted","actionPlan":"registration","inputs":["name","jurisdiction"],
            "writes":[{"id":"create-target","target":{"recordType":"target"},
                       "operation":"create","fields":["name","jurisdiction"]}]
        });
        assets.push(registry_breg::contract::ModuleAssetSource {
            module: None,
            path: "plans/registration.rhai".into(),
            bytes: br#"fn plan(ctx) {
                #{effects:[#{id:"create-target",
                    set:#{name:ctx.inputs.name,jurisdiction:ctx.inputs.jurisdiction}}]}
            }"#
            .to_vec(),
        });
    }
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    registry_breg::compiler::compile_project_with_assets(
        &project,
        &[],
        &assets,
        CompileProfile::Authoring,
    )
    .expect("generated identifier Proposal project compiles")
}

async fn frozen_target(
    fixture: &client_http::ClientFixture,
    proposal_id: &str,
    submission_version: u32,
) -> (uuid::Uuid, Map<String, Value>) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT target_record_id, after_snapshot
             FROM registry_internal.registry_proposal_targets
             WHERE action_id='register-target' AND proposal_id=$1 AND submission_version=$2",
            &[
                &uuid::Uuid::parse_str(proposal_id).unwrap(),
                &i64::from(submission_version),
            ],
        )
        .await
        .unwrap();
    let Value::Object(after) = row.get::<_, Value>(1) else {
        panic!("Proposal target retains an object snapshot")
    };
    (row.get(0), after)
}

async fn allocation_state(fixture: &client_http::ClientFixture) -> (i64, i64, i64) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT
                (SELECT count(*)::bigint
                 FROM registry_internal.registry_generated_identifier_reservations),
                (SELECT count(*)::bigint
                 FROM registry_internal.registry_generated_identifier_counters),
                (SELECT COALESCE(max(next_value), 0)::bigint
                 FROM registry_internal.registry_generated_identifier_counters)",
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1), row.get(2))
}

async fn frozen_effect_fields(
    fixture: &client_http::ClientFixture,
    proposal_id: &str,
    submission_version: u32,
) -> BTreeMap<String, Value> {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT snapshot
             FROM registry_internal.registry_proposal_submissions
             WHERE action_id='register-target' AND proposal_id=$1 AND submission_version=$2",
            &[
                &uuid::Uuid::parse_str(proposal_id).unwrap(),
                &i64::from(submission_version),
            ],
        )
        .await
        .unwrap();
    let snapshot = row.get::<_, Value>(0);
    snapshot["effects"][0]["fieldChanges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|change| {
            (
                change["field"].as_str().unwrap().to_owned(),
                change["after"]["value"].clone(),
            )
        })
        .collect()
}

async fn send_submit(
    fixture: &client_http::ClientFixture,
    draft: &BRegProposal,
    key: &str,
) -> (reqwest::StatusCode, Value) {
    let document = serde_json::to_value(draft).unwrap();
    let response = registry_platform_httputil::reqwest_client()
        .post(format!(
            "{}/v1/proposals/{}/submit?accessProfile=clerk",
            fixture.http.base_url,
            draft.id()
        ))
        .header(
            "if-match",
            document["links"]["submit"]["ifMatch"].as_str().unwrap(),
        )
        .header("idempotency-key", key)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    (response.status(), response.json().await.unwrap())
}

#[test]
fn generated_identifier_proposal_fixture_compiles() {
    let registry = registry();
    let entity = &registry.entities()["target"];
    assert!(entity.fields["code"].generate.is_some());
    assert!(entity.fields["token"].generate.is_some());
    assert!(registry
        .actions()
        .actions
        .iter()
        .any(|action| { action.id == "register-target" && action.execution.is_proposal() }));
    assert!(registry.actions().actions.iter().any(|action| {
        action.id == "register-target-with-document" && action.execution.is_proposal()
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_submit_freezes_generated_identifiers_and_recovery_never_allocates_again() {
    let fixture = client_http::ClientFixture::start(registry(), claims()).await;
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("clerk")).await.unwrap();
    let action = metadata
        .value
        .select_action("register-target", "clerk")
        .unwrap();
    let document_action = metadata
        .value
        .select_action("register-target-with-document", "clerk")
        .unwrap();
    // Sequence increments survive rollback, so the probe can distinguish a
    // refusal before allocation from a failure that rolls back allocations.
    fixture
        .database
        .admin
        .batch_execute(
            "CREATE SEQUENCE registry_internal.generated_identifier_submit_probe;
             CREATE FUNCTION registry_internal.observe_generated_identifier_reservation()
             RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
             SET search_path=pg_catalog AS $body$
             BEGIN
               PERFORM nextval('registry_internal.generated_identifier_submit_probe');
               RETURN NEW;
             END $body$;
             REVOKE ALL ON FUNCTION registry_internal.observe_generated_identifier_reservation()
               FROM PUBLIC;
             CREATE TRIGGER observe_generated_identifier_reservation
             AFTER INSERT ON registry_internal.registry_generated_identifier_reservations
             FOR EACH ROW EXECUTE FUNCTION
               registry_internal.observe_generated_identifier_reservation()",
        )
        .await
        .unwrap();
    let missing_document = BRegActionInvocationRequest::new(
        &document_action,
        map(json!({"name":"Missing document","jurisdiction":"zone-a"})),
        None,
    )
    .unwrap();
    let missing_document_draft = client
        .start_proposal(
            &document_action,
            &missing_document,
            &key("generated-missing-document-start"),
        )
        .await
        .unwrap()
        .value;
    let (status, problem) = send_submit(
        &fixture,
        &missing_document_draft,
        "generated-missing-document-submit",
    )
    .await;
    assert_eq!(status, 422, "{problem}");
    assert_eq!(problem["code"], "attachment.required");
    assert!(!fixture
        .database
        .admin
        .query_one(
            "SELECT is_called FROM registry_internal.generated_identifier_submit_probe",
            &[],
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    assert_eq!(allocation_state(&fixture).await, (0, 0, 0));

    let input = BRegActionInvocationRequest::new(
        &action,
        map(json!({"name":"First target","jurisdiction":"zone-a"})),
        None,
    )
    .unwrap();
    let draft = client
        .start_proposal(&action, &input, &key("generated-start"))
        .await
        .unwrap()
        .value;
    fixture
        .database
        .admin
        .batch_execute(
            "CREATE FUNCTION registry_internal.fail_generated_identifier_submit()
             RETURNS trigger LANGUAGE plpgsql AS $body$
             BEGIN RAISE EXCEPTION 'forced generated identifier Submit failure'; END $body$;
             CREATE TRIGGER fail_generated_identifier_submit
             BEFORE INSERT ON registry_internal.registry_proposal_submissions
             FOR EACH ROW EXECUTE FUNCTION registry_internal.fail_generated_identifier_submit()",
        )
        .await
        .unwrap();
    let (status, problem) = send_submit(&fixture, &draft, "generated-submit-one").await;
    assert!(status.is_server_error(), "{status}: {problem}");
    assert_eq!(
        fixture
            .database
            .admin
            .query_one(
                "SELECT last_value
                 FROM registry_internal.generated_identifier_submit_probe",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        2,
        "both generated fields were reserved before Submit failed"
    );
    assert_eq!(
        allocation_state(&fixture).await,
        (0, 0, 0),
        "a post-allocation Submit failure rolls back reservations and sequence state"
    );
    fixture
        .database
        .admin
        .batch_execute(
            "DROP TRIGGER fail_generated_identifier_submit ON
               registry_internal.registry_proposal_submissions;
             DROP FUNCTION registry_internal.fail_generated_identifier_submit();
             DROP TRIGGER observe_generated_identifier_reservation ON
               registry_internal.registry_generated_identifier_reservations;
             DROP FUNCTION registry_internal.observe_generated_identifier_reservation();
             DROP SEQUENCE registry_internal.generated_identifier_submit_probe",
        )
        .await
        .unwrap();

    let submit = client
        .prepare_proposal(&draft, "submit", json!({}), &key("generated-submit-one"))
        .unwrap();
    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    assert_eq!(submitted.state(), BRegProposalState::Submitted);
    let (first_record_id, first) =
        frozen_target(&fixture, submitted.id(), submitted.submission_version()).await;
    assert_eq!(first["code"], "SEQ-0001");
    assert_eq!(first["jurisdiction"], "zone-a");
    let first_token = first["token"].as_str().unwrap();
    assert!(first_token.starts_with("R-"));
    assert_eq!(first_token.len(), 10);
    // Written out, because fewer characters make a token easier to guess.
    let alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    assert_eq!(
        registry_breg::contract::DEFAULT_GENERATED_IDENTIFIER_ALPHABET,
        alphabet
    );
    assert!(first_token[2..]
        .bytes()
        .all(|byte| alphabet.as_bytes().contains(&byte)));
    let first_frozen =
        frozen_effect_fields(&fixture, submitted.id(), submitted.submission_version()).await;
    assert_eq!(first_frozen["code"], first["code"]);
    assert_eq!(first_frozen["token"], first["token"]);
    assert_eq!(allocation_state(&fixture).await, (2, 1, 2));

    let replay = client.execute_proposal(&submit).await.unwrap().value;
    assert_eq!(
        serde_json::to_value(&replay).unwrap(),
        serde_json::to_value(&submitted).unwrap()
    );
    assert_eq!(allocation_state(&fixture).await, (2, 1, 2));

    // A permanent application refusal returns the frozen submission to the party.
    let first_proposal_id = uuid::Uuid::parse_str(submitted.id()).unwrap();
    let first_submission_version = i64::from(submitted.submission_version());
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_application_jobs
                 SET state='blocked', attempt_count=1, last_error_code='application-refused'
                 WHERE action_id='register-target' AND proposal_id=$1 AND submission_version=$2",
                &[&first_proposal_id, &first_submission_version],
            )
            .await
            .unwrap(),
        1
    );
    let submitted = client.read_proposal(&submitted).await.unwrap().value;
    let revise = client
        .prepare_proposal(&submitted, "revise", json!({}), &key("generated-revise"))
        .unwrap();
    let revised = client.execute_proposal(&revise).await.unwrap().value;
    assert_eq!(revised.state(), BRegProposalState::Draft);
    let second_submit = client
        .prepare_proposal(&revised, "submit", json!({}), &key("generated-submit-two"))
        .unwrap();
    let second = client.execute_proposal(&second_submit).await.unwrap().value;
    let (second_record_id, second_target) =
        frozen_target(&fixture, second.id(), second.submission_version()).await;
    assert_ne!(first_record_id, second_record_id);
    assert_eq!(second_target["code"], "SEQ-0002");
    assert_ne!(second_target["token"], first["token"]);
    assert_ne!(second.effect_digest(), submitted.effect_digest());
    let second_frozen =
        frozen_effect_fields(&fixture, second.id(), second.submission_version()).await;
    assert_eq!(second_frozen["code"], second_target["code"]);
    assert_eq!(second_frozen["token"], second_target["token"]);
    assert_eq!(allocation_state(&fixture).await, (4, 1, 3));

    let table = &fixture.registry.entities()["target"].physical_table;
    fixture
        .database
        .admin
        .batch_execute(&format!(
            "CREATE FUNCTION registry_internal.fail_generated_identifier_apply()
             RETURNS trigger LANGUAGE plpgsql AS $body$
             BEGIN RAISE EXCEPTION 'forced generated identifier Apply failure'; END $body$;
             CREATE TRIGGER fail_generated_identifier_apply
             BEFORE INSERT ON registry_data.\"{table}\"
             FOR EACH ROW EXECUTE FUNCTION registry_internal.fail_generated_identifier_apply()"
        ))
        .await
        .unwrap();
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let proposal_id = uuid::Uuid::parse_str(second.id()).unwrap();
    let failed_job = fixture
        .database
        .admin
        .query_one(
            "SELECT state, attempt_count, last_error_code
             FROM registry_internal.registry_proposal_application_jobs
             WHERE action_id='register-target' AND proposal_id=$1 AND submission_version=$2",
            &[&proposal_id, &i64::from(second.submission_version())],
        )
        .await
        .unwrap();
    assert_eq!(failed_job.get::<_, String>(0), "queued");
    assert_eq!(failed_job.get::<_, i32>(1), 1);
    assert_eq!(failed_job.get::<_, String>(2), "dependency-outage");
    assert_eq!(allocation_state(&fixture).await, (4, 1, 3));
    assert_eq!(
        frozen_target(&fixture, second.id(), second.submission_version()).await,
        (second_record_id, second_target.clone())
    );

    // Transient failures are normally retried automatically. Put the genuine
    // failed job into the operator-blocked state used when an operator elects
    // to resume it through the Proposal Retry operation.
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_application_jobs
             SET state='blocked'
             WHERE action_id='register-target' AND proposal_id=$1 AND submission_version=$2",
            &[&proposal_id, &i64::from(second.submission_version())],
        )
        .await
        .unwrap();
    let blocked = client.read_proposal(&second).await.unwrap().value;
    let retry = client
        .prepare_proposal(&blocked, "retry", json!({}), &key("generated-retry"))
        .unwrap();
    let retried = client.execute_proposal(&retry).await.unwrap().value;
    assert_eq!(retried.state(), BRegProposalState::Submitted);
    assert_eq!(retried.submission_version(), second.submission_version());
    assert_eq!(retried.effect_digest(), second.effect_digest());
    assert_eq!(allocation_state(&fixture).await, (4, 1, 3));
    assert_eq!(
        frozen_target(&fixture, retried.id(), retried.submission_version()).await,
        (second_record_id, second_target.clone())
    );

    fixture
        .database
        .admin
        .batch_execute(&format!(
            "DROP TRIGGER fail_generated_identifier_apply ON registry_data.\"{table}\";
             DROP FUNCTION registry_internal.fail_generated_identifier_apply()"
        ))
        .await
        .unwrap();
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let applied = client.read_proposal(&retried).await.unwrap().value;
    assert_eq!(applied.state(), BRegProposalState::Applied);
    assert_eq!(applied.submission_version(), second.submission_version());
    assert_eq!(applied.effect_digest(), second.effect_digest());
    assert_eq!(allocation_state(&fixture).await, (4, 1, 3));

    let record = client
        .get_record(
            "targets",
            &second_record_id.to_string(),
            &BRegRecordOptions::default()
                .access_profile("clerk")
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(record.value.data.domain_data["code"], second_target["code"]);
    assert_eq!(
        record.value.data.domain_data["token"],
        second_target["token"]
    );
    assert_eq!(record.value.data.domain_data["name"], "First target");
    assert_eq!(
        record.value.data.record_id,
        second_record_id.to_string(),
        "generated business identifiers do not replace the canonical record UUID"
    );

    fixture.finish().await;
}

async fn submit_deferred(
    fixture: &client_http::ClientFixture,
    profile: &str,
    action: &str,
    name: &str,
    attempt: &str,
) -> BRegProposal {
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some(profile)).await.unwrap().value;
    let action = metadata.select_action(action, profile).unwrap();
    let input = BRegActionInvocationRequest::new(
        &action,
        map(json!({(name):attempt,"jurisdiction":"zone-a"})),
        None,
    )
    .unwrap();
    let draft = client
        .start_proposal(&action, &input, &key(&format!("{attempt}-start")))
        .await
        .unwrap()
        .value;
    let submit = client
        .prepare_proposal(
            &draft,
            "submit",
            json!({}),
            &key(&format!("{attempt}-submit")),
        )
        .unwrap();
    client.execute_proposal(&submit).await.unwrap().value
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_apply_allocates_only_at_commit_and_stops_on_exhaustion() {
    let fixture = client_http::ClientFixture::start(registry_with_timing(true), claims()).await;
    let client = &fixture.http.client;
    let submitted =
        submit_deferred(&fixture, "clerk", "register-target", "name", "automatic").await;
    assert_eq!(allocation_state(&fixture).await, (0, 0, 0));
    let target = frozen_target(&fixture, submitted.id(), 1).await;
    assert!(!target.1.contains_key("code") && !target.1.contains_key("token"));
    let db = &fixture.database.admin;
    // A serialization failure during reservation is transient. Release the
    // synthetic fault and advance the job clock without spending a manual Retry.
    db.batch_execute("CREATE FUNCTION registry_internal.transient_reservation() RETURNS trigger LANGUAGE plpgsql AS $body$
        BEGIN RAISE serialization_failure; END $body$;
        CREATE TRIGGER transient_reservation BEFORE INSERT ON registry_internal.registry_generated_identifier_reservations
        FOR EACH ROW EXECUTE FUNCTION registry_internal.transient_reservation()").await.unwrap();
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let job = db.query_one(
        "SELECT state, last_error_code FROM registry_internal.registry_proposal_application_jobs",
        &[],
    ).await.unwrap();
    assert_eq!(job.get::<_, String>(0), "queued");
    assert_eq!(job.get::<_, String>(1), "dependency-outage");
    assert_eq!(allocation_state(&fixture).await, (0, 0, 0));
    db.batch_execute("DROP TRIGGER transient_reservation ON registry_internal.registry_generated_identifier_reservations;
        UPDATE registry_internal.registry_proposal_application_jobs SET next_attempt_at=transaction_timestamp()").await.unwrap();
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let applied = client.read_proposal(&submitted).await.unwrap().value;
    assert_eq!(applied.state(), BRegProposalState::Applied);
    assert_eq!(
        applied.application().unwrap().effect_digest,
        submitted.effect_digest().unwrap()
    );
    assert_eq!(target, frozen_target(&fixture, submitted.id(), 1).await);
    assert_eq!(allocation_state(&fixture).await, (2, 1, 2));

    let next = submit_deferred(&fixture, "clerk", "register-target", "name", "exhaust").await;
    db.batch_execute("UPDATE registry_internal.registry_generated_identifier_counters SET next_value=9223372036854775808").await.unwrap();
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let blocked = client.read_proposal(&next).await.unwrap().value;
    let status = serde_json::to_value(blocked.application_status().unwrap()).unwrap();
    assert_eq!(status["state"], "blocked");
    assert_eq!(status["reason"], "identifier-exhausted");
    assert_eq!(status["recovery"], "retry");
    assert_eq!(status["automaticRetry"]["scheduled"], false);
    assert!(!fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    // Restore the simulated counter fault and explicitly resume the same submission.
    db.batch_execute(
        "UPDATE registry_internal.registry_generated_identifier_counters SET next_value=2",
    )
    .await
    .unwrap();
    assert_eq!(allocation_state(&fixture).await, (2, 1, 2));
    let retry = client
        .prepare_proposal(&blocked, "retry", json!({}), &key("operator-retry"))
        .unwrap();
    client.execute_proposal(&retry).await.unwrap();
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let recovered = client.read_proposal(&next).await.unwrap().value;
    assert_eq!(
        recovered.application().unwrap().effect_digest,
        next.effect_digest().unwrap()
    );
    assert_eq!(allocation_state(&fixture).await, (4, 1, 3));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linked_creates_rollback_and_replay_one_issuance() {
    let project = registry_breg::contract::parse_project_yaml(include_bytes!(
        "../../../products/breg/acceptance/generated-identifiers/registry.yaml"
    ))
    .unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let clerk = VerifiedRequestClaims::authenticated_with_actor_kind(
        "registry_principal",
        "synthetic-clerk-a",
        BTreeSet::from(["registry:applications:write".into()]),
        Some("application-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap();
    let fixture = client_http::ClientFixture::start(registry, clerk).await;
    let client = &fixture.http.client;
    let db = &fixture.database.admin;
    let submit = |attempt| {
        submit_deferred(
            &fixture,
            "application-clerk",
            "issue-application",
            "applicant",
            attempt,
        )
    };
    let binding = |p: &BRegProposal| {
        json!({
            "submissionVersion":p.submission_version(),
            "effectDigest":p.effect_digest().unwrap(),
            "reason":"Issue"
        })
    };
    let apply = |p: &BRegProposal, k: &str| {
        client
            .prepare_proposal(p, "apply", binding(p), &key(k))
            .unwrap()
    };
    let cancelled = submit("cancelled").await;
    let cancel = client
        .prepare_proposal(&cancelled, "cancel", json!({}), &key("withdraw"))
        .unwrap();
    assert_eq!(
        client
            .execute_proposal(&cancel)
            .await
            .unwrap()
            .value
            .state(),
        BRegProposalState::Cancelled
    );
    let first = submit("first").await;
    let second = submit("second").await;
    assert_eq!(allocation_state(&fixture).await, (0, 0, 0));
    let targets = db
        .query(
            "SELECT target_entity_id,target_record_id,after_snapshot
         FROM registry_internal.registry_proposal_targets WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(first.id()).unwrap()],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| {
            (
                row.get::<_, String>(0),
                (
                    row.get::<_, uuid::Uuid>(1).to_string(),
                    row.get::<_, Value>(2),
                ),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(targets["certificate"].1, json!({}));
    assert_eq!(
        targets["application"].1,
        json!({"jurisdiction":"zone-a","applicant":"first"})
    );
    assert_eq!(
        targets["entry"].1,
        json!({"application":targets["application"].0,"certificate":targets["certificate"].0,"jurisdiction":"zone-a"})
    );
    let table = |id: &str| &fixture.registry.entities()[id].physical_table;
    // A sequence survives rollback. Reaching this trigger proves that both
    // earlier rows and all reservations existed before the failure.
    db.batch_execute(&format!(r#"
        CREATE SEQUENCE registry_internal.issued_probe;
        CREATE FUNCTION registry_internal.fail_entry() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$
        BEGIN
          IF (SELECT count(*) FROM registry_internal.registry_generated_identifier_reservations)=3
          AND EXISTS(SELECT FROM registry_data."{}") AND EXISTS(SELECT FROM registry_data."{}") THEN
            PERFORM nextval('registry_internal.issued_probe');
          END IF;
          RAISE EXCEPTION 'forced entry failure';
        END $body$;
        CREATE TRIGGER fail_entry BEFORE INSERT ON registry_data."{}" FOR EACH ROW EXECUTE FUNCTION registry_internal.fail_entry();
    "#,table("application"),table("certificate"),table("entry"))).await.unwrap();
    let command = apply(&first, "issue-first");
    let refusal = client.execute_proposal(&command).await.unwrap_err();
    assert_eq!(refusal.status(), Some(503), "{refusal:?}");
    assert!(db
        .query_one("SELECT is_called FROM registry_internal.issued_probe", &[])
        .await
        .unwrap()
        .get::<_, bool>(0));
    assert_eq!(allocation_state(&fixture).await, (0, 0, 0));
    for id in ["application", "certificate", "entry"] {
        assert_eq!(
            db.query_one(
                &format!(r#"SELECT count(*) FROM registry_data."{}""#, table(id)),
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            0
        );
    }
    db.batch_execute(&format!(
        r#"DROP TRIGGER fail_entry ON registry_data."{}""#,
        table("entry")
    ))
    .await
    .unwrap();
    // Race two independent decisions on the same lifecycle revision.
    let competitor = apply(&first, "competing-apply");
    let (a, b) = tokio::join!(
        client.execute_proposal(&command),
        client.execute_proposal(&competitor)
    );
    let (winner, loser, original) = match (a, b) {
        (Ok(a), Err(b)) => (a.value, b, &command),
        (Err(a), Ok(b)) => (b.value, a, &competitor),
        _ => panic!("exactly one Apply must succeed"),
    };
    assert_eq!(loser.status(), Some(412));
    let receipt = client.execute_proposal(original).await.unwrap().value;
    assert_eq!(
        serde_json::to_value(&receipt).unwrap(),
        serde_json::to_value(winner).unwrap()
    );
    assert_eq!(allocation_state(&fixture).await, (3, 2, 2));
    let result = receipt.application().unwrap();
    assert_eq!(result.effect_digest, first.effect_digest().unwrap());
    assert_eq!(result.result_links.len(), 3);
    for link in &result.result_links {
        assert_eq!(link.record_id, targets[&link.record_type].0);
    }
    let options = BRegRecordOptions::default()
        .access_profile("application-clerk")
        .unwrap();
    let row = client
        .get_record("applications", &targets["application"].0, &options)
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(row.domain_data["number"], "APP-0001");
    assert!(row.domain_data["code"]
        .as_str()
        .unwrap()
        .starts_with("REF-"));
    db.batch_execute("UPDATE registry_internal.registry_generated_identifier_counters SET next_value=9223372036854775808 WHERE entity_id='application'").await.unwrap();
    let exhausted = client
        .execute_proposal(&apply(&second, "manual-exhausted"))
        .await
        .unwrap_err();
    assert_eq!(exhausted.status(), Some(409));
    assert_eq!(exhausted.problem_code_str(), Some("mutation.conflict"));
    db.batch_execute("UPDATE registry_internal.registry_generated_identifier_counters SET next_value=2 WHERE entity_id='application'").await.unwrap();
    assert_eq!(allocation_state(&fixture).await, (3, 2, 2));
    // Lose the successful reply body. Recover with the same key, condition
    // and approved terms, without preparing against a newer revision.
    let recover = apply(&second, "manual-recovered");
    let link = serde_json::to_value(second.link("apply").unwrap()).unwrap();
    let response = registry_platform_httputil::reqwest_client()
        .post(format!(
            "{}/v1/proposals/{}/apply?accessProfile=application-clerk",
            fixture.http.base_url,
            second.id()
        ))
        .header("if-match", link["ifMatch"].as_str().unwrap())
        .header("idempotency-key", "manual-recovered")
        .json(&binding(&second))
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success());
    drop(response);
    assert_eq!(allocation_state(&fixture).await, (6, 2, 3));
    let issued = client.execute_proposal(&recover).await.unwrap().value;
    let id = &issued
        .application()
        .unwrap()
        .result_links
        .iter()
        .find(|link| link.record_type == "application")
        .unwrap()
        .record_id;
    let other = client
        .get_record("applications", id, &options)
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(other.domain_data["number"], "APP-0002");
    assert_ne!(row.domain_data["code"], other.domain_data["code"]);
    assert_eq!(allocation_state(&fixture).await, (6, 2, 3));
    fixture.finish().await;
}
