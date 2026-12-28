// SPDX-License-Identifier: Apache-2.0

use std::{collections::BTreeMap, env, fs, path::PathBuf, process::ExitCode};

use registry_casework::problem::{
    OperationContract, ProblemCode, FRAMEWORK_PROBLEMS, OPERATION_CONTRACTS,
};
use registry_casework::ReviewTaskDecisionRequest;
use registry_casework_core::{
    OwnReviewDecisionPage, ReviewAcceptance, ReviewCancelRequest, ReviewClockCorrelation,
    ReviewCloseRequest, ReviewCreateRequest, ReviewDecisionReceipt, ReviewRequestAccepted,
    ReviewRequestView, ReviewResultFeedPage, ReviewSubmissionClosure, ReviewTaskState,
    ReviewWorkSubmission, TimedReviewCancelResponse, TimedReviewCreateRequest,
    TimedReviewRequestAccepted, TimedReviewResult,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProblemCatalog<'a> {
    package_version: &'static str,
    entries: Vec<ProblemEntry<'a>>,
    framework_problems: Vec<&'a str>,
    operations: Vec<OperationEntry<'a>>,
    review_wire_examples: BTreeMap<&'static str, Vec<Value>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OperationEntry<'a> {
    method: &'a str,
    path: &'a str,
    success_statuses: &'a [u16],
    extracts_path: bool,
    extracts_query: bool,
    accepts_json: bool,
    problems: Vec<&'a str>,
}

impl<'a> From<&'a OperationContract> for OperationEntry<'a> {
    fn from(operation: &'a OperationContract) -> Self {
        Self {
            method: operation.method,
            path: operation.path,
            success_statuses: operation.success_statuses,
            extracts_path: operation.extracts_path,
            extracts_query: operation.extracts_query,
            accepts_json: operation.accepts_json,
            problems: operation
                .problems
                .iter()
                .map(|problem| problem.code())
                .collect(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProblemEntry<'a> {
    uri: String,
    code: &'a str,
    title: &'a str,
    description: &'a str,
    http_statuses: [u16; 1],
}

fn main() -> ExitCode {
    let mut arguments = env::args_os().skip(1);
    let Some(flag) = arguments.next() else {
        eprintln!("usage: problem-catalog --output <file>");
        return ExitCode::from(2);
    };
    let Some(output) = arguments.next() else {
        eprintln!("usage: problem-catalog --output <file>");
        return ExitCode::from(2);
    };
    if flag != "--output" || arguments.next().is_some() {
        eprintln!("usage: problem-catalog --output <file>");
        return ExitCode::from(2);
    }

    let review_wire_examples = match review_wire_examples() {
        Ok(examples) => examples,
        Err(error) => {
            eprintln!("review wire examples could not be typed: {error}");
            return ExitCode::FAILURE;
        }
    };
    let catalog = ProblemCatalog {
        package_version: env!("CARGO_PKG_VERSION"),
        entries: ProblemCode::ALL
            .iter()
            .copied()
            .map(|problem| ProblemEntry {
                uri: problem.type_uri(),
                code: problem.code(),
                title: problem.title(),
                description: problem.detail(),
                http_statuses: [problem.status().as_u16()],
            })
            .collect(),
        framework_problems: FRAMEWORK_PROBLEMS
            .iter()
            .map(|problem| problem.code())
            .collect(),
        operations: OPERATION_CONTRACTS
            .iter()
            .map(OperationEntry::from)
            .collect(),
        review_wire_examples,
    };
    let mut bytes = match serde_json::to_vec_pretty(&catalog) {
        Ok(bytes) => bytes,
        Err(_) => {
            eprintln!("problem catalog could not be serialized");
            return ExitCode::FAILURE;
        }
    };
    bytes.push(b'\n');
    if fs::write(PathBuf::from(output), bytes).is_err() {
        eprintln!("problem catalog could not be written");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn review_wire_examples() -> Result<BTreeMap<&'static str, Vec<Value>>, serde_json::Error> {
    let digest = format!("sha256:{}", "a".repeat(64));
    let subject = json!({
        "source":"breg-a", "type":"proposal", "id":"request-1",
        "version":"7", "digest":digest
    });
    let policy = json!({"id":"address-review", "version":"1", "digest":digest});
    let receipt = json!({"policy":policy,"decision":"answer","outcome":"confirm","outcomeLabel":"Confirm","decidedAt":"2026-09-20T01:00:00Z"});
    let result = json!({
        "resultId":"00000000-0000-4000-8000-000000000003",
        "requestId":"00000000-0000-4000-8000-000000000002",
        "subject":subject, "policy":policy, "submissionDigest":digest,
        "status":"rejected", "outcome":"not-supported", "result":{"reason":"fixture"},
        "completedAt":"2026-09-20T01:00:00Z", "availableUntil":"2026-10-20T01:00:00Z"
    });
    let mut cancelled = result.clone();
    cancelled["status"] = json!("cancelled");
    cancelled.as_object_mut().unwrap().remove("outcome");
    cancelled.as_object_mut().unwrap().remove("result");
    let mut expired = cancelled.clone();
    expired["status"] = json!("expired");
    let binding = json!({
        "accepted":{"requestId":result["requestId"],"subject":subject,"policy":policy,"submissionDigest":digest},
        "createdAt":"2026-09-20T00:00:00Z", "dueAt":"2026-09-20T01:00:00Z"
    });
    let mut acceptance = binding.clone();
    acceptance["recoveryDeadline"] = json!("2026-10-20T00:00:00Z");
    let mut settled = acceptance.clone();
    settled["availableUntil"] = result["availableUntil"].clone();
    cancelled["completedAt"] = json!("2026-09-20T00:50:00Z");
    Ok(BTreeMap::from([
        (
            "ReviewWorkSubmission",
            typed_examples::<ReviewWorkSubmission>(vec![json!({
                "workId":"00000000-0000-4000-8000-000000000009",
                "request":{"policy":policy,"subject":subject,"requesterReference":"case-2",
                    "work":{"procedure":"permits","step":"review","round":1},
                    "context":{"mode":"submitted","snapshot":{"field":"value"}}},
                "expiresAfterSeconds":3600
            })])?,
        ),
        (
            "TimedReviewCreateRequest",
            typed_examples::<TimedReviewCreateRequest>(vec![json!({
                "request":{"policy":policy,"subject":subject,"requesterReference":"case-2",
                           "context":{"mode":"submitted","snapshot":{"field":"value"}}},
                "expiresAfterSeconds":3600
            })])?,
        ),
        (
            "TimedReviewRequestAccepted",
            typed_examples::<TimedReviewRequestAccepted>(vec![binding])?,
        ),
        (
            "ReviewCloseRequest",
            typed_examples::<ReviewCloseRequest>(vec![
                json!({"producer":"office","source":"breg-a","policy":policy}),
            ])?,
        ),
        (
            "ReviewSubmissionClosure",
            typed_examples::<ReviewSubmissionClosure>(vec![
                json!({"disposition":"prevented","keyDigest":digest,"submissionDigest":digest}),
                json!({"disposition":"cancelled","keyDigest":digest,"submissionDigest":digest,
                       "acceptance":settled,"result":cancelled}),
                json!({"disposition":"already-terminal","keyDigest":digest,"submissionDigest":digest,
                       "acceptance":settled,"result":expired}),
            ])?,
        ),
        (
            "ReviewAcceptance",
            typed_examples::<ReviewAcceptance>(vec![acceptance])?,
        ),
        (
            "ReviewCreateRequest",
            typed_examples::<ReviewCreateRequest>(vec![
                json!({"policy":{"id":"address-review"},"subject":subject,"requesterReference":"case-current-policy","context":{"mode":"submitted","snapshot":{"field":"value"}}}),
                json!({"policy":policy,"subject":subject,"requesterReference":"case-1","context":{"mode":"submitted","snapshot":{"field":"value"}},"resultConstraints":{"type":"object"}}),
                json!({"policy":policy,"subject":subject,"requesterReference":"case-1","title":"Review address correction","initiator":{"issuer":"https://issuer.example","principalClaim":"sub","subject":"person-1"},"context":{"mode":"current-source","binding":{"reference":"source-ref"}}}),
            ])?,
        ),
        (
            "ReviewRequestAccepted",
            typed_examples::<ReviewRequestAccepted>(vec![json!({
                "requestId":"00000000-0000-4000-8000-000000000002",
                "subject":subject,"policy":policy,"submissionDigest":digest
            })])?,
        ),
        (
            "ReviewRequestView",
            typed_examples::<ReviewRequestView>(vec![json!({
                "requestId":"00000000-0000-4000-8000-000000000002",
                "subject":subject,"policy":policy,"submissionDigest":digest,
                "requesterReference":"case-1","lifecycle":"reviewing","activeStage":"supervisor",
                "createdAt":"2026-09-20T00:00:00Z","updatedAt":"2026-09-20T01:00:00Z"
            })])?,
        ),
        (
            "ReviewResult",
            typed_examples::<TimedReviewResult>(vec![
                result.clone(),
                cancelled.clone(),
                expired.clone(),
            ])?,
        ),
        (
            "ReviewResultFeedPage",
            typed_examples::<ReviewResultFeedPage>(vec![json!({
                "items":[{"eventId":"00000000-0000-4000-8000-000000000004","requestId":"00000000-0000-4000-8000-000000000002","resultId":"00000000-0000-4000-8000-000000000003","completedAt":"2026-09-20T01:00:00Z"}],
                "nextCursor":"00000000-0000-4000-8000-000000000004"
            })])?,
        ),
        (
            "ReviewCancelRequest",
            typed_examples::<ReviewCancelRequest>(vec![
                json!({"subject":subject,"reason":"withdrawn"}),
            ])?,
        ),
        (
            "ReviewCancelResponse",
            typed_examples::<TimedReviewCancelResponse>(vec![
                json!({"outcome":"already-terminal","result":expired}),
                json!({"outcome":"cancelled","result":cancelled}),
                json!({"outcome":"already-terminal","result":result}),
            ])?,
        ),
        (
            "ReviewTaskState",
            typed_examples::<ReviewTaskState>(vec![
                json!("open"),
                json!({"held":{"holder":{"issuer":"https://issuer.example","subject":"person-1"}}}),
                json!("decided"),
            ])?,
        ),
        (
            "ReviewDecisionReceipt",
            typed_examples::<ReviewDecisionReceipt>(vec![
                receipt.clone(),
                json!({"policy":policy,"decision":"approve","outcome":"approved","outcomeLabel":"Approve","decidedAt":"2026-09-20T01:00:00Z"}),
            ])?,
        ),
        (
            "OwnReviewDecisionPage",
            typed_examples::<OwnReviewDecisionPage>(vec![json!({
                "items":[{"taskId":"00000000-0000-4000-8000-000000000005","requestId":"00000000-0000-4000-8000-000000000002","queue":"review","requesterReference":"BATCH-0042","title":"Review case batch","decisionReceipt":receipt}],
                "status":"complete"
            })])?,
        ),
        (
            "ReviewTaskDecisionRequest",
            typed_examples::<ReviewTaskDecisionRequest>(vec![
                json!({"decision":{"type":"approve","outcome":"approved","publicReason":"Your notice is approved."}}),
                json!({"decision":{"type":"reject","outcome":"not-supported","reason":"reason","result":{"field":"value"}}}),
                json!({"decision":{"type":"changes-requested","outcome":"needs-change"}}),
                json!({"decision":{"type":"answer","outcome":"answered","result":{"answer":true}}}),
            ])?,
        ),
        (
            "ReviewClockCorrelation",
            typed_examples::<ReviewClockCorrelation>(vec![
                json!({"scope":"subject","source":"breg-a","subjectType":"change-request","id":"request-1"}),
                json!({"scope":"activity","taskId":"00000000-0000-4000-8000-000000000005","stageId":"supervisor"}),
            ])?,
        ),
    ]))
}

fn typed_examples<T>(examples: Vec<Value>) -> Result<Vec<Value>, serde_json::Error>
where
    T: DeserializeOwned + Serialize,
{
    examples
        .into_iter()
        .map(|example| serde_json::from_value::<T>(example).and_then(serde_json::to_value))
        .collect()
}
