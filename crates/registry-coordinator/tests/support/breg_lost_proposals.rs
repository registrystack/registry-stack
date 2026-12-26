// SPDX-License-Identifier: Apache-2.0
//! Lose the first committed reply on either side of the draft/submit boundary.
//! Count proposals and transitions at BReg before and after the worker resumes.

use super::{breg_connection, make_retry_due, support, Breg, LostResponse};
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegProposalQuery,
    BRegProposalState::{Cancelled, Draft, Submitted},
    BRegRecordFormat,
};
use registry_coordinator::{
    adapters::HttpAdapters,
    authoring,
    definition::Definition,
    protocol::{AdapterSet, Operation},
    store::{Actor, Store},
    worker::Worker,
};
use serde_json::{json, Value};
use std::sync::Arc;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "native BReg prerequisites; run products/coordinator/scripts/test-breg-action.py"]
async fn worker_recovers_each_lost_proposal_reply_without_a_second_transition() {
    let issuer = support::issuer().await;
    let service = Breg::start(&issuer).await;
    let client = service.client(&issuer);
    let metadata = client
        .registry_contract(Some("writer"))
        .await
        .unwrap()
        .value;
    let BRegDirectWrite::Create(create) = metadata
        .select_direct_write("records.item.create", "writer")
        .unwrap()
    else {
        panic!("native Create binding")
    };
    let collection = metadata.select_proposals("writer").unwrap();
    let url = std::env::var("COORDINATOR_TEST_DATABASE_URL").unwrap();
    let owner = Actor {
        issuer: "https://institution.example.invalid".into(),
        subject: "producer".into(),
        client_id: "producer-client".into(),
        operator: false,
    };
    for (operation, lost, settled) in [
        (Operation::StartProposal, Draft, Draft),
        (Operation::StartProposal, Cancelled, Cancelled),
        (Operation::SubmitProposal, Draft, Submitted),
        (Operation::SubmitProposal, Submitted, Submitted),
    ] {
        let target = client
            .create_record(
                &create,
                &BRegCreateRequest::new(
                    json!({"owner":"coordinator-reader", "label":"Before"})
                        .as_object()
                        .unwrap()
                        .clone(),
                )
                .unwrap(),
                &BRegIdempotencyKey::parse(format!("proposal-seed-{}", uuid::Uuid::new_v4()))
                    .unwrap(),
                BRegRecordFormat::Json,
            )
            .await
            .unwrap()
            .value
            .data
            .record_id;
        let input = json!({"input": {"targetId": target, "label": "After"}});
        let action = metadata.select_action("manual-item", "writer").unwrap();
        let invocation = BRegActionInvocationRequest::new(
            &action,
            input["input"].as_object().unwrap().clone(),
            None,
        )
        .unwrap();
        let mut proxy = match lost {
            Draft => LostResponse::start_for(
                &service.base_url,
                "/v1/actions/manual-item/proposals?accessProfile=writer",
                false,
            ),
            Submitted => LostResponse::submit_proposal(&service.base_url, "{proposal_id}"),
            Cancelled => LostResponse::start_for(
                &service.base_url,
                "/v1/proposals/{proposal_id}/cancel?accessProfile=writer",
                false,
            ),
            _ => unreachable!(),
        };
        let query = BRegProposalQuery {
            target: Some(target),
            ..Default::default()
        };
        let only_proposal = || async {
            let page = client
                .list_proposals(&collection, &query)
                .await
                .unwrap()
                .value;
            assert!(page.next_cursor.is_none());
            assert_eq!(page.items.len(), 1, "one Proposal for this target");
            page.items.into_iter().next().unwrap()
        };
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let mut runtime =
            support::config(root.path(), &issuer, &proxy.base_url, "http://127.0.0.1:1");
        runtime.connections.remove("notices");
        breg_connection(&mut runtime).profile = "writer".into();
        std::fs::copy(
            service
                .root
                .join("action-contracts/generated/action-contracts.json"),
            root.path().join("breg.contract.json"),
        )
        .unwrap();
        let mut project = json!({
            "apiVersion": authoring::API_VERSION, "kind": authoring::KIND,
            "project": {"id": "native-proposal", "version": "1"},
            "contracts": {"source": {"type": "breg", "source": "breg.contract.json"}},
            "operations": {"write": {"uses": operation.as_str(), "connection": "applications",
                "action": {"contract": "source", "id": "manual-item"}}},
            "workflow": {"input": {"operationInput": "write"}, "deadlineSeconds": 300,
                "start": "write", "steps": {
                    "write": {"type": "call", "operation": "write", "input": {"type": "input"}, "next": "done"},
                    "done": {"type": "finish", "outcome": "accepted", "output": {"type": "step", "step": "write"}}
                }, "outcomes": {"accepted": {"operationOutput": "write"}}}
        });
        if lost == Cancelled {
            // A run can cancel only a Proposal it opened itself.
            project["operations"]["cancel"] = json!({"uses": Operation::CancelProposal.as_str(),
                "connection": "applications", "action": {"contract": "source", "id": "manual-item"}});
            let workflow = &mut project["workflow"];
            workflow["steps"]["write"]["next"] = json!("cancel");
            workflow["steps"]["cancel"] = json!({"type": "call", "operation": "cancel",
                "input": {"type": "fields", "fields": {
                    "proposalId": {"type":"step", "step":"write", "path":"/proposalId"}
                }}, "next": "done"});
            workflow["steps"]["done"]["output"]["step"] = json!("cancel");
            workflow["outcomes"]["accepted"]["operationOutput"] = json!("cancel");
        }
        std::fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
        let definition = Definition::load(root.path()).unwrap();
        let adapters = Arc::new(HttpAdapters::new(&runtime).unwrap());
        let binding = adapters.binding_digest_for(&definition.workflow);
        let store = Arc::new(
            Store::connect(&url, &runtime.namespace)
                .await
                .unwrap()
                .with_connections(&runtime.connections),
        );
        store.migrate().await.unwrap();
        let run = store
            .admit_owned(&definition, input, &owner, "native-proposal", &binding)
            .await
            .unwrap();
        let worker = Worker::new(store.clone(), adapters.clone());
        assert!(worker.tick().await.unwrap());
        if lost == Cancelled {
            let opened = only_proposal().await;
            assert_eq!(opened.state(), Draft);
            assert_eq!(opened.revision(), 1);
            assert!(worker.tick().await.unwrap(), "cancel this run's draft");
        }
        let first = only_proposal().await;
        assert_eq!(first.state(), lost);
        assert_eq!(first.revision(), if lost == Draft { 1 } else { 2 });
        let observed = proxy.observations();
        let commands = observed["commands"].as_array().unwrap();
        assert_eq!(commands.len(), 1);
        assert!((200..300).contains(&commands[0]["responseStatus"].as_u64().unwrap()));
        let waiting = store.status_owned(run, &owner).await.unwrap();
        assert_eq!(waiting.state, "running");
        assert!(waiting.uncertain && waiting.next_due_at.is_some());
        assert_eq!(waiting.failure_code.as_deref(), Some("transport-uncertain"));
        assert!(!worker.tick().await.unwrap(), "the repeat is not due yet");
        drop(worker);

        make_retry_due(&url, &runtime.namespace, run).await;
        let worker = Worker::new(store.clone(), adapters);
        assert!(worker.tick().await.unwrap(), "recover the original command");
        assert!(worker.tick().await.unwrap(), "finish with BReg's receipt");
        let finished = store.status_owned(run, &owner).await.unwrap();
        assert_eq!(finished.state, "finished");
        assert!(!finished.uncertain);
        let current = only_proposal().await;
        assert_eq!(current.id(), first.id());
        assert_eq!(current.state(), settled);
        assert_eq!(current.revision(), if settled == Draft { 1 } else { 2 });
        assert_eq!(current.submission_version(), 1);
        assert_eq!(
            finished.output.unwrap(),
            json!({
                "proposalId": first.id(), "actionId": "manual-item", "actionRevision": first.action_revision(),
                "submissionVersion": 1, "state": settled
            })
        );

        let observations = proxy.observations();
        let writes: Vec<&Value> = observations["requests"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|request| request["method"] == "POST" && request["key"].is_string())
            .collect();
        match lost {
            Draft => {
                assert_eq!(writes.len(), if settled == Submitted { 3 } else { 2 });
                assert_eq!(writes[0], writes[1], "replay the exact start");
                if settled == Draft {
                    // The same content under a different key really can start
                    // a second draft. The one-effect check above needs the key.
                    let other = client
                        .start_proposal(
                            &action,
                            &invocation,
                            &BRegIdempotencyKey::parse("independent-proposal-check").unwrap(),
                        )
                        .await
                        .unwrap()
                        .value;
                    assert_ne!(other.id(), first.id());
                    assert_eq!(
                        client
                            .list_proposals(&collection, &query)
                            .await
                            .unwrap()
                            .value
                            .items
                            .len(),
                        2
                    );
                } else {
                    assert_eq!(
                        writes[2]["key"],
                        format!("{}:submit", writes[0]["key"].as_str().unwrap())
                    );
                }
            }
            Submitted => {
                assert_eq!(writes.len(), 4);
                assert_eq!(
                    writes[..2],
                    writes[2..],
                    "replay the exact start and submit"
                );
                assert_eq!(
                    writes[1]["key"],
                    format!("{}:submit", writes[0]["key"].as_str().unwrap())
                );
            }
            Cancelled => {
                assert_eq!(writes.len(), 2, "one start and one cancel");
                let path = format!("/v1/proposals/{}?accessProfile=writer", first.id());
                assert_eq!(
                    observations["requests"].as_array().unwrap().last().unwrap()["path"],
                    path,
                    "a fresh Get settles cancellation"
                );
            }
            _ => unreachable!(),
        }
        drop(worker);
        drop(store);
        let (admin, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .unwrap();
        let task = tokio::spawn(connection);
        admin
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", runtime.namespace))
            .await
            .unwrap();
        drop(admin);
        task.await.unwrap().unwrap();
    }
    drop(client);
    service.finish();
    issuer.stop().await;
}
