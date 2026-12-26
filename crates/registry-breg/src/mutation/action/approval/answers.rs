// SPDX-License-Identifier: Apache-2.0
//! Check the display and the exact set of answer references. The pinned
//! approval authority verifies their provenance and answer contents.

use registry_review_protocol::{ReviewContext, SubmissionDigest};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmittedAnswers {
    display: Value,
    answers: BTreeMap<String, Answer>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Answer {
    request_id: Uuid,
    result_id: Uuid,
    submission_digest: SubmissionDigest,
}

pub(super) fn matches(
    context: &ReviewContext,
    expected: &Value,
    required: &BTreeSet<String>,
) -> bool {
    let ReviewContext::Submitted { snapshot } = context else {
        return false;
    };
    if required.is_empty() {
        return snapshot == expected;
    }
    let Ok(bound) = serde_json::from_value::<SubmittedAnswers>(snapshot.clone()) else {
        return false;
    };
    if &bound.display != expected || !bound.answers.keys().eq(required.iter()) {
        return false;
    }
    // Reject a repeated answer even if just its name or one identifier changed.
    // The complete original envelope, including each reference, remains in the
    // submission digest the authority must confirm.
    let mut requests = BTreeSet::new();
    let mut results = BTreeSet::new();
    let mut digests = BTreeSet::new();
    bound.answers.values().all(|reference| {
        !reference.request_id.is_nil()
            && !reference.result_id.is_nil()
            && requests.insert(reference.request_id)
            && results.insert(reference.result_id)
            && digests.insert(reference.submission_digest.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_answer_guard_requires_the_full_envelope_and_exact_display() {
        let display = json!({"amount":240,"term":"Condition"});
        let reference = |id: &[u8]| {
            json!({
                "requestId":Uuid::new_v4(), "resultId":Uuid::new_v4(),
                "submissionDigest":SubmissionDigest::for_bytes(id)
            })
        };
        let required = BTreeSet::from(["first".into(), "second".into()]);
        let envelope = json!({"display":display,"answers":{
            "first":reference(b"first"),"second":reference(b"second")
        }});
        let check = |snapshot: &Value, names| {
            matches(
                &ReviewContext::Submitted {
                    snapshot: snapshot.clone(),
                },
                &display,
                names,
            )
        };
        let plain = BTreeSet::new();
        assert!(check(&display, &plain));
        assert!(!check(&envelope, &plain));
        assert!(!check(&display, &required));
        assert!(check(&envelope, &required));
        for (path, replacement) in [
            ("/display/amount", json!(500)),
            ("/display/term", json!("Changed")),
            ("/answers/second", Value::Null),
            ("/answers/second", envelope["answers"]["first"].clone()),
            ("/answers/second/requestId", json!(Uuid::nil())),
            (
                "/answers/second/requestId",
                envelope["answers"]["first"]["requestId"].clone(),
            ),
            (
                "/answers/second/resultId",
                envelope["answers"]["first"]["resultId"].clone(),
            ),
            (
                "/answers/second/submissionDigest",
                envelope["answers"]["first"]["submissionDigest"].clone(),
            ),
            ("/answers/second/submissionDigest", json!("unbound")),
        ] {
            let mut changed = envelope.clone();
            *changed.pointer_mut(path).unwrap() = replacement;
            assert!(!check(&changed, &required), "{path}");
        }
        for path in ["", "/display", "/answers", "/answers/second"] {
            let mut changed = envelope.clone();
            changed.pointer_mut(path).unwrap()["extra"] = json!(true);
            assert!(!check(&changed, &required), "{path}");
        }
        let mut missing = envelope;
        missing["answers"].as_object_mut().unwrap().remove("second");
        assert!(!check(&missing, &required));
    }
}
