// SPDX-License-Identifier: Apache-2.0
//! One synthetic review request and an office that answers it, for tests of
//! the time a case waits. Nothing leaves the process.
#![cfg_attr(not(feature = "postgres-test"), allow(dead_code))]
use async_trait::async_trait;
use registry_coordinator::{
    definition::CompletionDefinition,
    protocol::{AdapterSet, CallOutcome, CallRequest, CompletionObservation, Operation},
    store::Store,
    worker::Worker,
};
use serde_json::{json, Value};
use std::sync::Arc;

pub const BINDING: &str = "review-binding";
const REQUEST: &str = "6f1d4c1e-2b7a-4c55-9a3e-1d2c3b4a5f60";

fn digest(digit: &str) -> String {
    format!("sha256:{}", digit.repeat(64))
}

pub fn input() -> Value {
    json!({"policy":{"id":"notice-review","version":"1","digest":digest("b")},
        "subject":{"source":"notices","type":"notice","id":"notice-7","version":"3","digest":digest("a")},
        "requesterReference":"notice-request-7",
        "context":{"mode":"submitted","snapshot":{"summary":"A notice"}}})
}

pub fn accepted() -> Value {
    json!({"requestId":REQUEST,"subject":input()["subject"],"policy":input()["policy"],
        "submissionDigest":digest("c")})
}

pub fn approval(completed_at: &str) -> Value {
    let mut result = accepted();
    result["resultId"] = json!("0b9e8d7c-6a5f-4e3d-8c2b-1a0f9e8d7c6b");
    result["status"] = json!("approved");
    result["outcome"] = json!("approved");
    result["completedAt"] = json!(completed_at);
    result["availableUntil"] = json!("2126-10-11T10:00:00Z");
    result
}

/// What the office has recorded, and how the case can learn of it.
#[derive(Clone, Default)]
pub struct Office {
    /// The answer a wait reads.
    pub answer: Option<Value>,
    /// The answer a withdrawal finds, because it came first.
    pub before_withdrawal: Option<Value>,
}

#[async_trait]
impl AdapterSet for Office {
    fn binding_digest(&self) -> &str {
        BINDING
    }

    async fn call(&self, request: &CallRequest) -> CallOutcome {
        match request.operation {
            Operation::SubmitReviewRequest => CallOutcome::Success(accepted()),
            Operation::CancelReviewRequest => {
                let mut cancelled = approval("2026-10-11T10:00:00Z");
                cancelled["status"] = json!("cancelled");
                cancelled.as_object_mut().unwrap().remove("outcome");
                CallOutcome::Success(match &self.before_withdrawal {
                    Some(answer) => json!({"outcome":"already-terminal","result":answer}),
                    None => json!({"outcome":"cancelled","result":cancelled}),
                })
            }
            operation => panic!("unexpected operation {}", operation.as_str()),
        }
    }

    async fn observe_completion(
        &self,
        _: &CallRequest,
        _: &Value,
        _: &CompletionDefinition,
    ) -> CompletionObservation {
        match &self.answer {
            Some(answer) => CompletionObservation::Settled(answer.clone()),
            None => CompletionObservation::Pending { retry_after: None },
        }
    }
}

/// Let one worker do everything that is due.
pub async fn work(store: &Arc<Store>, office: Office) {
    let worker = Worker::new(store.clone(), Arc::new(office));
    while worker.tick().await.unwrap() {}
}
