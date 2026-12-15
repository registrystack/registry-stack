// SPDX-License-Identifier: Apache-2.0
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Asserts that every emitted Proposal operation in `api["paths"]` declares
/// `bearerAuth` and that `POST /v1/review-completions`, when present, keeps
/// `reviewCompletion`. Returns the checked `(method, path)` set.
pub fn assert_proposal_openapi_security(api: &Value) -> BTreeSet<(String, String)> {
    let bearer = json!([{"bearerAuth": []}]);
    let review_completion = json!([{"reviewCompletion": []}]);
    let mut operations = BTreeSet::new();
    for (path, item) in api["paths"].as_object().expect("openapi paths") {
        for (method, operation) in item.as_object().expect("path item") {
            if path == "/v1/review-completions" {
                assert_eq!(
                    operation["security"], review_completion,
                    "{method} {path} must keep reviewCompletion security"
                );
                assert_ne!(operation["security"], bearer, "{method} {path}");
                continue;
            }
            let id = operation["operationId"].as_str().unwrap_or_default();
            if path.starts_with("/v1/proposals") || id.ends_with(".start") {
                assert_eq!(
                    operation["security"], bearer,
                    "{method} {path} ({id}) must declare bearerAuth security"
                );
                operations.insert((method.clone(), path.clone()));
            }
        }
    }
    operations
}
