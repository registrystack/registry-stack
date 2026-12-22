// SPDX-License-Identifier: Apache-2.0
//! A failed field commit guard on Proposal submit or apply answers the same
//! `action.guard-failed` problem an immediate Action answers, only when the
//! selected profile can read the facts that establish it. A stale Record
//! revision stays `precondition.failed`. A guard that compares a field with an
//! input reads that input from the frozen submission.
#![cfg(feature = "postgres-test")]
#[path = "support/action_evidence_provider.rs"]
#[allow(dead_code)]
mod action_evidence_provider;
#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;
#[path = "support/proposal_commit_evidence.rs"]
mod proposal_commit_evidence;
#[path = "support/proposal_review_authority.rs"]
mod proposal_review_authority;

use registry_breg as breg;
use registry_breg::api::{VerifiedClaimValue, VerifiedRequestClaims};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegProblemCode, BRegProposal, BRegRecordFormat,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

fn claims() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "author",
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

/// The guards read `status` and compare `capacity` with the `minimum` input;
/// `readable` lists what the profile may read.
fn registry(readable: &[&str]) -> registry_breg::CompiledRegistry {
    registry_with_current_date_offset(readable, None)
}

/// `offset` names a `today` offset member and its value: either
/// `offsetDays` or `offsetMonths`.
fn registry_with_current_date_offset(
    readable: &[&str],
    offset: Option<(&str, i32)>,
) -> registry_breg::CompiledRegistry {
    compile_source(guard_project(readable, offset))
}

const TARGET_NOT_OPEN_LABEL: &str = "Only an open target can be corrected.";
const BELOW_MINIMUM_LABEL: &str = "The target is below the requested capacity.";

/// The guards of `registry` with an authored label on each.
fn registry_with_guard_labels(readable: &[&str]) -> registry_breg::CompiledRegistry {
    let mut source = guard_project(readable, None);
    let guards = &mut source["actions"]["correct-name"]["commitGuards"]["targets"];
    guards[1]["label"] = json!(TARGET_NOT_OPEN_LABEL);
    guards[2]["label"] = json!(BELOW_MINIMUM_LABEL);
    compile_source(source)
}

fn compile_source(source: Value) -> registry_breg::CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).expect("guard project compiles")
}

fn guard_project(readable: &[&str], offset: Option<(&str, i32)>) -> Value {
    let mut source = json!({"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
        "project":{"id":"guard-failure-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://guard.example.test"},
        "datasets":{"directory": {}},
        "recordTypes":{"target": {"primaryDataset":"directory","route":"targets","mutationMode":"mutable",
            "mutationPolicy":{"patch":"proposal-required"},
            "fields":[{"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                {"id":"status","type":"string","required":true,"maximumLength":16,"classification":"internal"},
                {"id":"capacity","type":"int64","required":true,"classification":"internal"},
                {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"}]}},
        "actions":{"correct-name": {"execution":{"mode":"proposal","proposal":{
            "review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"operator-erase"}}},
            "inputs":[{"id":"target","type":"reference","target":"target","required":true,"classification":"internal"},
                {"id":"value","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                {"id":"minimum","type":"int64","required":true,"classification":"internal"}],
            "commitGuards":{"targets":[
                {"input":"target","revision":"unchanged"},
                {"input":"target","when":{"field":"status","equals":"open"},"reason":"target-not-open"},
                {"input":"target","when":{"field":"capacity","atLeast":{"input":"minimum"}},"reason":"below-minimum"}]},
            "plan":{"type":"fixed","effects":[{"id":"name","target":{"fromInput":"target"},"operation":"patch","set":{"name":{"fromInput":"value"}}}]}}},
        "accessProfiles":{"clerk": {"default":true,"principalClaim":"sub","requiredScopes":["proposal:manage"],
            "requiredPurposes":["registry-administration"],"permissions":{
                "records":[{"recordType":"target","operations":["create","get","list"],"readableFields":readable,
                    "writableFields":["name","status","capacity","jurisdiction"],
                    "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}],
                "actions":[{"action":"correct-name","operations":["start"],"targets":[{"recordType":"target",
                    "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]}],
                "proposals":[{"action":"correct-name","operations":["get","list","edit","submit","revise","rebase","retry","cancel","apply"],
                    "party":"owner","readableInputs":["target","value","minimum"],"targets":[{"recordType":"target",
                    "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]}]}}}});
    if let Some((member, offset)) = offset {
        source["project"]["timezone"] = json!("UTC");
        source["recordTypes"]["target"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id":"eligible-on", "type":"date", "classification":"internal"
            }));
        source["actions"]["correct-name"]["commitGuards"]["targets"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "input":"target",
                "when":{"field":"eligible-on","atLeast":{"today":{member:offset}}},
                "reason":"outside-date-window"
            }));
    }
    source
}

/// A draft over a fresh target Record whose status is `status` and whose
/// capacity is `capacity`, asking for a minimum capacity of 5.
async fn draft(
    fixture: &client_http::ClientFixture,
    status: &str,
    capacity: i64,
    name: &str,
) -> (BRegProposal, String) {
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("clerk")).await.unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.target.create", "clerk")
        .unwrap()
    else {
        panic!("create");
    };
    let record = client
        .create_record(
            &create,
            &BRegCreateRequest::new(map(
                json!({"name":"Before","status":status,"capacity":capacity,"jurisdiction":"zone-a"}),
            ))
            .unwrap(),
            &key(&format!("{name}-record")),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let record_id = record.value.data.record_id.clone();
    let action = metadata
        .value
        .select_action("correct-name", "clerk")
        .unwrap();
    let input = BRegActionInvocationRequest::new(
        &action,
        map(json!({"target":record_id,"value":"After","minimum":5})),
        None,
    )
    .unwrap();
    let draft = client
        .start_proposal(&action, &input, &key(name))
        .await
        .unwrap()
        .value;
    (draft, record_id)
}

async fn set_status(fixture: &client_http::ClientFixture, record_id: &str, status: &str) {
    let entity = &fixture.registry.entities()["target"];
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\" = $2 WHERE record_id = $1::text::uuid",
                entity.physical_table, entity.fields["status"].physical_name
            ),
            &[&record_id, &status],
        )
        .await
        .unwrap();
}

async fn bump_revision(fixture: &client_http::ClientFixture, record_id: &str) {
    let entity = &fixture.registry.entities()["target"];
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET record_revision = record_revision + 1 WHERE record_id = $1::text::uuid",
                entity.physical_table
            ),
            &[&record_id],
        )
        .await
        .unwrap();
}

async fn set_eligible_on(
    fixture: &client_http::ClientFixture,
    record_id: &str,
    date: chrono::NaiveDate,
) {
    let entity = &fixture.registry.entities()["target"];
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\" = $2::text::date WHERE record_id = $1::text::uuid",
                entity.physical_table, entity.fields["eligible-on"].physical_name
            ),
            &[&record_id, &date.format("%Y-%m-%d").to_string()],
        )
        .await
        .unwrap();
}

async fn submit(
    fixture: &client_http::ClientFixture,
    draft: &BRegProposal,
    name: &str,
) -> Result<BRegProposal, registry_breg_client::BaseRegistryClientError> {
    let client = &fixture.http.client;
    let prepared = client
        .prepare_proposal(draft, "submit", json!({}), &key(name))
        .unwrap();
    client.execute_proposal(&prepared).await.map(|v| v.value)
}

async fn apply(
    fixture: &client_http::ClientFixture,
    submitted: &BRegProposal,
    name: &str,
) -> Result<BRegProposal, registry_breg_client::BaseRegistryClientError> {
    let client = &fixture.http.client;
    let prepared = client
        .prepare_proposal(
            submitted,
            "apply",
            json!({"submissionVersion":submitted.submission_version(),
                "effectDigest":submitted.effect_digest().unwrap()}),
            &key(name),
        )
        .unwrap();
    client.execute_proposal(&prepared).await.map(|v| v.value)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submit_names_a_failed_field_guard_when_the_profile_can_read_it() {
    let fixture = client_http::ClientFixture::start(
        registry(&["name", "status", "capacity", "jurisdiction"]),
        claims(),
    )
    .await;
    let (draft, _) = draft(&fixture, "retired", 10, "guard-submit").await;
    let refusal = submit(&fixture, &draft, "guard-submit-key")
        .await
        .unwrap_err();
    assert_eq!(
        refusal.problem_code(),
        Some(BRegProblemCode::ActionGuardFailed)
    );
    assert_eq!(refusal.guard_reason(), Some("target-not-open"));
    assert!(!format!("{refusal:?}").contains("retired"));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_names_a_failed_field_guard_and_keeps_stale_revisions_generic() {
    let fixture = client_http::ClientFixture::start(
        registry(&["name", "status", "capacity", "jurisdiction"]),
        claims(),
    )
    .await;
    let (open, open_id) = draft(&fixture, "open", 10, "guard-apply").await;
    let submitted = submit(&fixture, &open, "guard-apply-submit").await.unwrap();
    set_status(&fixture, &open_id, "retired").await;
    let refusal = apply(&fixture, &submitted, "guard-apply-key")
        .await
        .unwrap_err();
    assert_eq!(
        refusal.problem_code(),
        Some(BRegProblemCode::ActionGuardFailed)
    );
    assert_eq!(refusal.guard_reason(), Some("target-not-open"));
    let blocked = fixture
        .http
        .client
        .read_proposal(&submitted)
        .await
        .unwrap()
        .value;
    assert_eq!(
        blocked.status(),
        Some(registry_breg_client::BRegProposalStatus::AwaitingParty)
    );
    assert_eq!(
        serde_json::to_value(&blocked).unwrap()["applicationStatus"]["recovery"],
        "rebase"
    );
    assert!(
        blocked
            .link("rebase")
            .unwrap()
            .availability()
            .unwrap()
            .available
    );

    let (_, replacement_id) = draft(&fixture, "open", 10, "guard-replacement").await;
    let client = &fixture.http.client;
    let rebased = client
        .execute_proposal(
            &client
                .prepare_proposal(
                    &blocked,
                    "rebase",
                    json!({"input":{"target":replacement_id,"value":"After","minimum":5}}),
                    &key("guard-rebase"),
                )
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    let resubmitted = submit(&fixture, &rebased, "guard-resubmit").await.unwrap();
    let applied = apply(&fixture, &resubmitted, "guard-reapply")
        .await
        .unwrap();
    assert_eq!(
        applied.state(),
        registry_breg_client::BRegProposalState::Applied
    );

    // A revision mismatch is concurrency, never a business-state refusal, even
    // while the guard would also fail.
    let (other, other_id) = draft(&fixture, "open", 10, "guard-stale").await;
    let submitted = submit(&fixture, &other, "guard-stale-submit")
        .await
        .unwrap();
    bump_revision(&fixture, &other_id).await;
    set_status(&fixture, &other_id, "retired").await;
    let stale = apply(&fixture, &submitted, "guard-stale-key")
        .await
        .unwrap_err();
    assert_eq!(
        stale.problem_code(),
        Some(BRegProblemCode::PreconditionFailed)
    );
    assert_eq!(stale.guard_reason(), None);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_apply_reevaluates_the_configured_current_date_offset() {
    let fixture = client_http::ClientFixture::start(
        registry_with_current_date_offset(
            &["name", "status", "capacity", "eligible-on", "jurisdiction"],
            Some(("offsetDays", 30)),
        ),
        claims(),
    )
    .await;
    let today = fixture
        .registry
        .local_date_at(time::OffsetDateTime::now_utc())
        .unwrap();
    let threshold = today.checked_add_days(chrono::Days::new(30)).unwrap();
    let (draft, target_id) = draft(&fixture, "open", 10, "date-guard-apply").await;
    set_eligible_on(&fixture, &target_id, threshold).await;
    let submitted = submit(&fixture, &draft, "date-guard-submit").await.unwrap();

    // Change only the guarded date, not the record revision. Apply must read
    // current state and enforce the same offset again instead of trusting the
    // guard result observed at Submit.
    set_eligible_on(&fixture, &target_id, today).await;
    let refusal = apply(&fixture, &submitted, "date-guard-apply-key")
        .await
        .unwrap_err();
    assert_eq!(
        refusal.problem_code(),
        Some(BRegProblemCode::ActionGuardFailed)
    );
    assert_eq!(refusal.guard_reason(), Some("outside-date-window"));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_apply_reevaluates_the_configured_current_date_month_offset() {
    let fixture = client_http::ClientFixture::start(
        registry_with_current_date_offset(
            &["name", "status", "capacity", "eligible-on", "jurisdiction"],
            Some(("offsetMonths", 1)),
        ),
        claims(),
    )
    .await;
    let today = fixture
        .registry
        .local_date_at(time::OffsetDateTime::now_utc())
        .unwrap();
    let threshold = today.checked_add_months(chrono::Months::new(1)).unwrap();
    let (draft, target_id) = draft(&fixture, "open", 10, "month-guard-apply").await;
    set_eligible_on(&fixture, &target_id, threshold).await;
    let submitted = submit(&fixture, &draft, "month-guard-submit")
        .await
        .unwrap();

    // Change only the guarded date. Apply reads current state and enforces the
    // same month offset again.
    set_eligible_on(&fixture, &target_id, today).await;
    let refusal = apply(&fixture, &submitted, "month-guard-apply-key")
        .await
        .unwrap_err();
    assert_eq!(
        refusal.problem_code(),
        Some(BRegProblemCode::ActionGuardFailed)
    );
    assert_eq!(refusal.guard_reason(), Some("outside-date-window"));
    fixture.finish().await;
}

/// The refusal a transition answers on the wire: its status and problem body.
/// The client error type keeps only the problem code and reason, so the
/// authored label is read from the raw response.
async fn raw_transition(
    fixture: &client_http::ClientFixture,
    proposal: &BRegProposal,
    operation: &str,
    body: Value,
    key: &str,
) -> (u16, Value) {
    let link = serde_json::to_value(proposal).unwrap()["links"][operation].clone();
    let response = registry_platform_httputil::reqwest_client()
        .post(format!(
            "{}{}",
            fixture.http.base_url,
            link["path"].as_str().unwrap()
        ))
        .query(&[("accessProfile", link["accessProfile"].as_str().unwrap())])
        .header("idempotency-key", key)
        .header("if-match", link["ifMatch"].as_str().unwrap_or("*"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submit_and_apply_carry_the_guard_label_only_where_the_reason_rides() {
    let fixture = client_http::ClientFixture::start(
        registry_with_guard_labels(&["name", "status", "capacity", "jurisdiction"]),
        claims(),
    )
    .await;
    let (retired, _) = draft(&fixture, "retired", 10, "label-submit").await;
    let (status, problem) =
        raw_transition(&fixture, &retired, "submit", json!({}), "label-submit-key").await;
    assert_eq!(status, 412, "{problem}");
    assert_eq!(problem["code"], "action.guard-failed");
    assert_eq!(problem["guardReason"], "target-not-open");
    assert_eq!(problem["detail"], TARGET_NOT_OPEN_LABEL);

    // Apply holds its guards without labels, so a reworded label never
    // strands a frozen Proposal, and the refusal names the current label.
    let (open, open_id) = draft(&fixture, "open", 10, "label-apply").await;
    let submitted = submit(&fixture, &open, "label-apply-submit").await.unwrap();
    set_status(&fixture, &open_id, "retired").await;
    let (status, problem) = raw_transition(
        &fixture,
        &submitted,
        "apply",
        json!({"submissionVersion":submitted.submission_version(),
            "effectDigest":submitted.effect_digest().unwrap()}),
        "label-apply-key",
    )
    .await;
    assert_eq!(status, 412, "{problem}");
    assert_eq!(problem["code"], "action.guard-failed");
    assert_eq!(problem["guardReason"], "target-not-open");
    assert_eq!(problem["detail"], TARGET_NOT_OPEN_LABEL);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submit_names_a_failed_input_comparison_guard() {
    let fixture = client_http::ClientFixture::start(
        registry(&["name", "status", "capacity", "jurisdiction"]),
        claims(),
    )
    .await;
    let (draft, _) = draft(&fixture, "open", 3, "guard-minimum").await;
    let refusal = submit(&fixture, &draft, "guard-minimum-key")
        .await
        .unwrap_err();
    assert_eq!(
        refusal.problem_code(),
        Some(BRegProblemCode::ActionGuardFailed)
    );
    assert_eq!(refusal.guard_reason(), Some("below-minimum"));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_guard_field_stays_a_generic_precondition_refusal() {
    // The profile cannot read `status`, so naming the failed guard would
    // disclose a fact it cannot read.
    let fixture =
        client_http::ClientFixture::start(registry(&["name", "jurisdiction"]), claims()).await;
    let (draft, _) = draft(&fixture, "retired", 10, "guard-hidden").await;
    let refusal = submit(&fixture, &draft, "guard-hidden-key")
        .await
        .unwrap_err();
    assert_eq!(
        refusal.problem_code(),
        Some(BRegProblemCode::PreconditionFailed)
    );
    assert_eq!(refusal.guard_reason(), None);
    fixture.finish().await;
}

/// Remove the per-request `traceId` from a JSON problem body and normalize its
/// raw wire bytes so two refusals can be compared for byte-identity.
fn strip_trace_bytes(raw: &[u8]) -> (Vec<u8>, Value) {
    let body: Value = serde_json::from_slice(raw).expect("problem body is JSON");
    let trace_id = body["traceId"]
        .as_str()
        .expect("problem body carries traceId");
    let text = std::str::from_utf8(raw).expect("problem body is UTF-8");
    let normalized_bytes = text.replacen(trace_id, "<trace>", 1).into_bytes();
    let mut normalized_json = body;
    if let Some(object) = normalized_json.as_object_mut() {
        object.remove("traceId");
    }
    (normalized_bytes, normalized_json)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concealed_guard_in_development_posture_matches_an_unknown_target() {
    let fixture =
        client_http::ClientFixture::start(registry(&["name", "jurisdiction"]), claims()).await;
    let dev_service =
        std::sync::Arc::new((*fixture.service()).clone().with_declared_posture_for_test(
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        ));
    let dev_http =
        client_http::ClientHttp::start(registry_breg::api::router(dev_service), claims()).await;
    let http = registry_platform_httputil::reqwest_client();

    // Control: development posture attaches `failedCheck` on ordinary refusals
    // served through this router.
    let control = http
        .get(format!(
            "{}/v1/proposals?accessProfile=no-such-profile",
            dev_http.base_url
        ))
        .send()
        .await
        .unwrap();
    let control_status = control.status().as_u16();
    let control_body: Value = control.json().await.unwrap();
    assert_eq!(control_status, 403, "{control_body}");
    assert!(
        control_body.get("failedCheck").is_some(),
        "development router must attach failedCheck to non-concealed refusals: {control_body}"
    );

    // Concealed guard: the profile cannot read `status`, so submit takes the
    // concealed guard branch and must not attach `failedCheck`.
    let (concealed_draft, _) = draft(&fixture, "retired", 10, "dev-guard-hidden").await;
    let link = serde_json::to_value(&concealed_draft).unwrap()["links"]["submit"].clone();
    let concealed_response = http
        .post(format!(
            "{}{}",
            dev_http.base_url,
            link["path"].as_str().unwrap()
        ))
        .query(&[("accessProfile", link["accessProfile"].as_str().unwrap())])
        .header("idempotency-key", "dev-guard-hidden-submit")
        .header("if-match", link["ifMatch"].as_str().unwrap_or("*"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let concealed_status = concealed_response.status().as_u16();
    let concealed_bytes = concealed_response.bytes().await.unwrap();

    // Unknown target: starting the proposal action against a nonexistent target
    // UUID answers generic precondition failure with no `failedCheck`.
    let unknown_response = http
        .post(format!(
            "{}/v1/actions/correct-name/proposals?accessProfile=clerk",
            dev_http.base_url
        ))
        .header("idempotency-key", "dev-guard-unknown-target")
        .json(&json!({
            "input": {
                "target": "7f3c9a52-4f0e-4d8b-9a61-2b5e8c1d0f47",
                "value": "After",
                "minimum": 5,
            }
        }))
        .send()
        .await
        .unwrap();
    let unknown_status = unknown_response.status().as_u16();
    let unknown_bytes = unknown_response.bytes().await.unwrap();

    assert_eq!(concealed_status, 412);
    assert_eq!(unknown_status, 412);
    let (concealed_norm_bytes, concealed_json) = strip_trace_bytes(&concealed_bytes);
    let (unknown_norm_bytes, unknown_json) = strip_trace_bytes(&unknown_bytes);
    assert_eq!(concealed_json["code"], "precondition.failed");
    assert!(
        concealed_json.get("failedCheck").is_none(),
        "concealed guard 412 must carry no failedCheck in development posture: {concealed_json}"
    );
    assert_eq!(
        concealed_json, unknown_json,
        "concealed guard and unknown target must answer with identical problem bodies"
    );
    assert_eq!(
        concealed_norm_bytes, unknown_norm_bytes,
        "concealed guard and unknown target must be byte-identical ignoring traceId"
    );

    drop(dev_http);
    fixture.finish().await;
}

#[test]
fn proposal_commit_evidence_projects_compile_for_manual_and_automatic_modes() {
    use registry_breg::model::{CompiledActionExecution, CompiledCommitEvidenceSelector};

    for automatic in [false, true] {
        let compiled = proposal_commit_evidence::registry(automatic);
        let action = compiled
            .actions()
            .actions
            .iter()
            .find(|action| action.id == "correct-name")
            .expect("correct-name action is compiled");
        assert!(action.evidence.is_empty());
        assert_eq!(action.commit_evidence.len(), 1);
        assert_eq!(
            action.commit_evidence[0].subjects["farmer"].selectors["farmer-number"],
            CompiledCommitEvidenceSelector::TargetField {
                input: "target".into(),
                field: "farmer-number".into(),
            }
        );
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            panic!("expected Proposal execution");
        };
        if automatic {
            let grant = proposal
                .system_apply_grant
                .as_ref()
                .expect("automatic Proposal compiles a system apply grant");
            assert!(grant.targets.iter().any(|target| {
                target.entity_id == "target" && target.read_fields.contains("farmer-number")
            }));
        } else {
            assert!(proposal.system_apply_grant.is_none());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_proposal_commit_evidence_resolves_frozen_selector_at_apply_and_replays_locally() {
    use proposal_commit_evidence::{
        ProposalCommitEvidenceHarness, EVIDENCE_REQUIREMENT, FARMER_NUMBER,
    };
    use registry_breg_client::{
        BRegProposalApplicationMode, BRegProposalApplicationState, BRegProposalState,
        BRegProposalStatus,
    };

    let harness = ProposalCommitEvidenceHarness::start(false).await;

    // Start and Submit must never contact the Evidence provider even if it is unavailable.
    harness.provider.mode("unavailable");
    let (draft, target_id) = harness
        .create_and_start(FARMER_NUMBER, "commit-evidence-ok")
        .await;
    assert_eq!(harness.provider.calls(), 0);
    let submitted = harness
        .submit(&draft, "commit-evidence-ok-submit")
        .await
        .expect("submit succeeds without contacting the Evidence provider");
    ProposalCommitEvidenceHarness::assert_manual_submitted_unblocked(&submitted);
    assert_eq!(harness.provider.calls(), 0);
    assert_eq!(harness.application_count(submitted.id()).await, 0);
    assert_eq!(harness.total_evidence_use_count().await, 0);

    // Apply resolves the frozen target-field selector exactly once and commits
    // the business write and protected evidence-use record in one application.
    harness.provider.mode("");
    let applied = harness
        .apply_once(&submitted, "commit-evidence-ok-apply")
        .await
        .expect("manual apply succeeds when commit Evidence holds");
    assert_eq!(applied.state(), BRegProposalState::Applied);
    assert_eq!(applied.status(), Some(BRegProposalStatus::Applied));
    let status = applied
        .application_status()
        .expect("applied proposal reports applicationStatus");
    assert_eq!(status.state, BRegProposalApplicationState::Applied);
    assert_eq!(status.mode, BRegProposalApplicationMode::Manual);
    assert_eq!(harness.provider.calls(), 1);
    let requests = harness.provider.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["requirement"], EVIDENCE_REQUIREMENT);
    assert_eq!(
        requests[0]["subjects"][0]["selector"]["values"]["farmer-number"],
        FARMER_NUMBER
    );

    let record = harness.read_target(&target_id).await;
    assert_eq!(record.domain_data["name"], "After");
    assert_eq!(record.domain_data["farmerNumber"], FARMER_NUMBER);
    assert_eq!(record.revision_id, "2");

    let application = applied
        .application()
        .expect("applied proposal exposes application receipt");
    let application_id = uuid::Uuid::parse_str(&application.application_id).unwrap();
    assert_eq!(application.result_links.len(), 1);
    assert_eq!(application.result_links[0].record_type, "target");
    assert_eq!(application.result_links[0].record_id, target_id);
    assert_eq!(application.result_links[0].revision, 2);

    assert_eq!(harness.application_count(applied.id()).await, 1);
    let uses = harness.evidence_uses(applied.id()).await;
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0].application_id, application_id);
    assert_eq!(uses[0].ordinal, 0);
    assert!(uses[0].expires_after_creation);
    ProposalCommitEvidenceHarness::assert_retained_use_valid(&uses[0].retained, FARMER_NUMBER);
    assert_eq!(harness.total_evidence_use_count().await, 1);
    harness
        .assert_runtime_cannot_read_or_delete_evidence_uses()
        .await;

    // Replaying Apply with the same idempotency key returns the identical
    // receipt without re-acquiring Evidence even while the provider is unavailable.
    harness.provider.mode("unavailable");
    let replayed = harness
        .apply_once(&submitted, "commit-evidence-ok-apply")
        .await
        .expect("exact replay succeeds while provider is unavailable");
    assert_eq!(
        serde_json::to_value(&replayed).unwrap(),
        serde_json::to_value(&applied).unwrap()
    );
    assert_eq!(harness.provider.calls(), 1);
    assert_eq!(harness.total_evidence_use_count().await, 1);

    // Local receipt recovery also succeeds on a router with no Evidence evaluator.
    let without_evaluator = harness.client_without_evidence_evaluator().await;
    let (status, body) = ProposalCommitEvidenceHarness::replay_apply_over_http(
        &without_evaluator.base_url,
        &submitted,
        "commit-evidence-ok-apply",
    )
    .await;
    assert_eq!(status, 200);
    let local_replay: BRegProposal = serde_json::from_value(body).unwrap();
    assert_eq!(
        serde_json::to_value(&local_replay).unwrap(),
        serde_json::to_value(&applied).unwrap()
    );
    assert_eq!(harness.provider.calls(), 1);
    assert_eq!(harness.total_evidence_use_count().await, 1);

    drop(without_evaluator);
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_proposal_commit_evidence_refuses_unmet_predicate_without_effects_or_retained_use() {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_manual_submitted("commit-evidence-inactive").await;

    harness.provider.mode("inactive");
    let refusal = harness
        .apply_once(&submitted, "commit-evidence-inactive-apply")
        .await
        .unwrap_err();
    assert_eq!(refusal.status(), Some(412));
    assert_eq!(
        refusal.problem_code(),
        Some(BRegProblemCode::PreconditionFailed)
    );
    assert_eq!(refusal.problem_code_str(), Some("precondition.failed"));
    assert_eq!(refusal.guard_reason(), None);
    assert_eq!(harness.provider.calls(), 1);

    harness
        .assert_manual_refusal_had_no_effect(&submitted, &target_id, FARMER_NUMBER)
        .await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_proposal_commit_evidence_refuses_unavailable_provider_without_effects_or_retained_use(
) {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_manual_submitted("commit-evidence-unavailable").await;

    harness.provider.mode("unavailable");
    let refusal = harness
        .apply_once(&submitted, "commit-evidence-unavailable-apply")
        .await
        .unwrap_err();
    assert_eq!(refusal.status(), Some(503));
    assert_eq!(
        refusal.problem_code(),
        Some(BRegProblemCode::ActionEvidenceFailed)
    );
    assert_eq!(refusal.problem_code_str(), Some("action.evidence-failed"));
    assert_eq!(refusal.guard_reason(), None);
    assert_eq!(refusal.field_path(), None);
    assert_eq!(harness.provider.calls(), 1);

    harness
        .assert_manual_refusal_had_no_effect(&submitted, &target_id, FARMER_NUMBER)
        .await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_apply_evidence_deadline_returns_service_unavailable_without_blocking() {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};
    use std::time::Duration;

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_manual_submitted("manual-evidence-deadline").await;
    let mutations = (*harness.fixture.mutations)
        .clone()
        .with_action_timeout_for_test(Duration::from_millis(500));
    let http = harness
        .fixture
        .client_with_mutations(proposal_commit_evidence::claims(), mutations)
        .await;

    // Keep the provider silent through the HTTP response, even if Apply fails early.
    let proposal = submitted.clone();
    let before = harness.fixture.audit_capture.entries().len();
    harness.provider.pause();
    let result = tokio::spawn(async move {
        tokio::time::timeout(
            Duration::from_secs(3),
            ProposalCommitEvidenceHarness::replay_apply_over_http(
                &http.base_url,
                &proposal,
                "manual-deadline-apply",
            ),
        )
        .await
    })
    .await;
    harness.provider.resume();

    let (status, problem) = result
        .unwrap()
        .expect("Apply answers while Evidence is paused");
    harness.assert_single_provider_request(FARMER_NUMBER);
    assert_eq!(status, 503);
    assert_eq!(problem["code"], "service.unavailable");
    harness.assert_refusal_without_answer(before, "evidence_outage", FARMER_NUMBER);
    harness
        .assert_manual_refusal_had_no_effect(&submitted, &target_id, FARMER_NUMBER)
        .await;
    harness.assert_fresh_manual_apply(&submitted).await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_apply_evidence_failures_keep_the_static_503_and_leave_the_proposal_submitted_and_unblocked(
) {
    use action_evidence_provider::{assert_commit_evidence_problem, COMMIT_EVIDENCE_FAILURES};
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};

    for (mode, expected_status, reason) in COMMIT_EVIDENCE_FAILURES {
        let (harness, submitted, target_id) =
            ProposalCommitEvidenceHarness::start_manual_submitted("manual-evidence").await;
        harness.provider.mode(mode);
        let before = harness.fixture.audit_capture.entries().len();
        let (status, problem) = harness.apply_over_http(&submitted, "manual-refusal").await;
        assert_commit_evidence_problem(mode, expected_status, status, &problem);
        harness.assert_single_provider_request(FARMER_NUMBER);
        harness.provider.assert_refusal_audit(
            &harness.fixture.audit_capture.entries()[before..],
            Some(reason),
            None,
        );
        harness
            .assert_manual_refusal_had_no_effect(&submitted, &target_id, FARMER_NUMBER)
            .await;

        harness.provider.mode("");
        harness.assert_fresh_manual_apply(&submitted).await;
        harness.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_refusals_record_a_fixed_reason_and_no_provider_or_selector_values() {
    use action_evidence_provider::COMMIT_EVIDENCE_FAILURES;
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};

    for (mode, _, reason) in COMMIT_EVIDENCE_FAILURES {
        let (harness, _, _) =
            ProposalCommitEvidenceHarness::start_automatic_submitted("audit-evidence").await;
        harness.provider.mode(mode);
        let before = harness.fixture.audit_capture.entries().len();
        assert!(harness.run_automatic_once().await);
        harness.assert_single_provider_request(FARMER_NUMBER);
        let mut entries = harness.fixture.audit_capture.entries()[before..].to_vec();
        // Only an answer no retry can change blocks, and the Apply commits the
        // terminal refused entry of a refused Apply with the block.
        if reason == "evidence_not_satisfied" {
            assert_eq!(entries.len(), 3, "{mode}");
            let terminal = entries.remove(1);
            assert_eq!(terminal["record"]["phase"], "terminal", "{mode}");
            assert_eq!(terminal["record"]["outcome"], "refused", "{mode}");
            assert_eq!(terminal["correlation"], entries[0]["correlation"], "{mode}");
        }
        harness
            .provider
            .assert_refusal_audit(&entries, Some(reason), None);
        harness.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_proposal_changed_target_selector_returns_the_generic_412_and_blocks_for_rebase() {
    use proposal_commit_evidence::{
        ProposalCommitEvidenceHarness, CHANGED_FARMER_NUMBER, FARMER_NUMBER,
    };

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_manual_submitted("commit-evidence-selector-drift")
            .await;

    // Mutate only the selector field on the target row without bumping
    // record_revision. Apply queries the frozen selector from Submit, answers
    // generic 412 with no guard name or field path, and blocks for Rebase.
    harness
        .set_farmer_number(&target_id, CHANGED_FARMER_NUMBER)
        .await;
    let before = harness.fixture.audit_capture.entries().len();
    let (status, problem) = harness
        .apply_over_http(&submitted, "commit-evidence-selector-drift-apply")
        .await;
    assert_eq!(status, 412, "{problem}");
    assert_eq!(problem["code"], "precondition.failed");
    assert_eq!(problem["detail"], "The mutation precondition failed.");
    assert!(problem.get("guardReason").is_none(), "{problem}");
    assert!(problem.get("fieldPath").is_none(), "{problem}");
    assert!(problem.get("failedCheck").is_none(), "{problem}");
    let serialized = problem.to_string();
    assert!(!serialized.contains("farmer-number"), "{problem}");
    assert!(!serialized.contains("farmerNumber"), "{problem}");
    assert!(!serialized.contains(FARMER_NUMBER), "{problem}");
    assert!(!serialized.contains(CHANGED_FARMER_NUMBER), "{problem}");

    harness.assert_single_provider_request(FARMER_NUMBER);

    let entries = harness.fixture.audit_capture.entries();
    let attempt = &entries[before..];
    assert_eq!(attempt.len(), 3);
    assert_eq!(attempt[1]["record"]["phase"], "terminal");
    assert_eq!(attempt[1]["record"]["outcome"], "refused");
    harness
        .provider
        .assert_refusal_audit(attempt, None, Some(CHANGED_FARMER_NUMBER));
    let _blocked = harness
        .assert_manual_blocked_for_rebase(&submitted, &target_id, CHANGED_FARMER_NUMBER)
        .await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_commit_evidence_queues_on_submit_applies_once_and_does_not_duplicate() {
    use proposal_commit_evidence::{
        AutomaticApplicationJob, ProposalCommitEvidenceHarness, AUTOMATIC_MAXIMUM_ATTEMPTS,
        FARMER_NUMBER,
    };
    use registry_breg_client::{
        BRegProposalApplicationMode, BRegProposalApplicationState, BRegProposalState,
        BRegProposalStatus,
    };

    // Start and Submit queue automatic application without contacting the
    // Evidence provider even while it is unavailable, leaving zero provider
    // calls and one initial queued job row.
    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("auto-commit-evidence-ok").await;

    // One automatic worker run resolves the frozen target-field selector once,
    // commits business effects and retained Evidence together, and marks the
    // application job terminally applied.
    assert!(harness.run_automatic_once().await);
    harness.assert_single_provider_request(FARMER_NUMBER);

    let record = harness.read_target(&target_id).await;
    assert_eq!(record.domain_data["name"], "After");
    assert_eq!(record.domain_data["farmerNumber"], FARMER_NUMBER);
    assert_eq!(record.revision_id, "2");

    let applied = harness.read_proposal(&submitted).await;
    assert_eq!(applied.state(), BRegProposalState::Applied);
    assert_eq!(applied.status(), Some(BRegProposalStatus::Applied));
    let status = applied
        .application_status()
        .expect("applied automatic proposal reports applicationStatus");
    assert_eq!(status.state, BRegProposalApplicationState::Applied);
    assert_eq!(status.mode, BRegProposalApplicationMode::Automatic);
    assert_eq!(status.reason, None);
    assert_eq!(status.recovery, None);
    assert_eq!(status.automatic_retry, None);

    let application = applied
        .application()
        .expect("applied automatic proposal exposes application receipt");
    let application_id = uuid::Uuid::parse_str(&application.application_id).unwrap();
    assert_eq!(application.result_links.len(), 1);
    assert_eq!(application.result_links[0].record_type, "target");
    assert_eq!(application.result_links[0].record_id, target_id);
    assert_eq!(application.result_links[0].revision, 2);

    let applied_job = harness.application_job(&submitted).await;
    assert_eq!(
        applied_job,
        AutomaticApplicationJob {
            state: "applied".into(),
            attempt_count: 1,
            maximum_attempts: AUTOMATIC_MAXIMUM_ATTEMPTS,
            last_error_code: None,
            claim_token: None,
            application_id: Some(application_id),
        }
    );
    assert_eq!(harness.application_count(applied.id()).await, 1);
    let uses = harness.evidence_uses(applied.id()).await;
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0].application_id, application_id);
    assert_eq!(uses[0].ordinal, 0);
    assert!(uses[0].expires_after_creation);
    ProposalCommitEvidenceHarness::assert_retained_use_valid(&uses[0].retained, FARMER_NUMBER);
    assert_eq!(harness.total_evidence_use_count().await, 1);
    harness
        .assert_runtime_cannot_read_or_delete_evidence_uses()
        .await;

    // A second automatic worker cycle finds no claimable work and performs no
    // duplicate provider call, business write, or retained Evidence insert.
    harness.provider.mode("unavailable");
    assert!(!harness.run_automatic_once().await);
    assert_eq!(harness.provider.calls(), 1);
    assert_eq!(harness.application_job(&submitted).await, applied_job);
    let record_after = harness.read_target(&target_id).await;
    assert_eq!(record_after.domain_data["name"], "After");
    assert_eq!(record_after.revision_id, "2");
    assert_eq!(harness.application_count(applied.id()).await, 1);
    assert_eq!(harness.total_evidence_use_count().await, 1);

    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_commit_evidence_blocks_unmet_predicate_without_effects_or_retained_use()
{
    assert_automatic_evidence_blocks_for_revise("inactive", "auto-commit-evidence-inactive").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_invalid_selector_blocks_for_revise_before_provider_call() {
    use proposal_commit_evidence::ProposalCommitEvidenceHarness;
    use registry_breg_client::BRegApplicationRecoveryHint;

    // The target permits 77 characters, but the selector permits only 77 bytes.
    let number = "é".repeat(39);
    let harness = ProposalCommitEvidenceHarness::start(true).await;
    let (draft, target_id) = harness.create_and_start(&number, "invalid-selector").await;
    let submitted = harness
        .submit(&draft, "invalid-selector-submit")
        .await
        .unwrap();
    let before = harness.fixture.audit_capture.entries().len();
    assert!(harness.run_automatic_once().await);
    assert_eq!(harness.provider.calls(), 0);
    harness.assert_automatic_refusal_audit(before, "evidence_not_satisfied", &number);
    let (current, job) = harness
        .assert_automatic_refusal_had_no_effect(&submitted, &target_id, &number)
        .await;
    assert_eq!(job.state, "blocked");
    assert_eq!(job.last_error_code.as_deref(), Some("application-refused"));
    assert_eq!(
        harness
            .proposal_state(submitted.id())
            .await
            .blocked_reason
            .as_deref(),
        Some("application-refused")
    );
    let status = current.application_status().unwrap();
    assert_eq!(status.recovery, Some(BRegApplicationRecoveryHint::Revise));
    assert!(!status.automatic_retry.as_ref().unwrap().scheduled);
    harness.make_application_job_due(&submitted).await;
    assert!(!harness.run_automatic_once().await);
    assert_eq!(harness.provider.calls(), 0);
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_expired_observation_holds_without_retry() {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};

    // The provider signs a valid assertion with observedAt one second before signing.
    let mut source = proposal_commit_evidence::project_source(true);
    source["actions"]["correct-name"]["commitGuards"]["evidence"][0]
        ["maximumObservationAgeSeconds"] = json!(1);
    let harness = ProposalCommitEvidenceHarness::start_with_registry(
        proposal_commit_evidence::compile_source(source),
    )
    .await;
    let (draft, target_id) = harness
        .create_and_start(FARMER_NUMBER, "old-observation")
        .await;
    let submitted = harness
        .submit(&draft, "old-observation-submit")
        .await
        .unwrap();
    let before = harness.fixture.audit_capture.entries().len();
    assert!(harness.run_automatic_once().await);
    harness.provider.assert_refusal_audit(
        &harness.fixture.audit_capture.entries()[before..],
        Some("evidence_not_accepted"),
        None,
    );
    harness
        .assert_automatic_evidence_fault_held(&submitted, &target_id)
        .await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_not_available_answer_blocks_for_revise_without_retry() {
    assert_automatic_evidence_blocks_for_revise(
        "not-available-problem",
        "auto-commit-evidence-422",
    )
    .await;
}

async fn assert_automatic_evidence_blocks_for_revise(provider_mode: &str, name: &str) {
    use proposal_commit_evidence::{
        ProposalCommitEvidenceHarness, AUTOMATIC_MAXIMUM_ATTEMPTS, FARMER_NUMBER,
    };
    use registry_breg_client::{
        BRegApplicationRecoveryHint, BRegProposalApplicationReason, BRegProposalApplicationState,
        BRegProposalAutomaticRetry, BRegProposalStatus,
    };

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted(name).await;

    harness.provider.mode(provider_mode);
    let before = harness.fixture.audit_capture.entries().len();
    assert!(harness.run_automatic_once().await);
    harness.assert_single_provider_request(FARMER_NUMBER);
    harness.assert_automatic_refusal_audit(before, "evidence_not_satisfied", FARMER_NUMBER);

    let (current, job) = harness
        .assert_automatic_refusal_had_no_effect(&submitted, &target_id, FARMER_NUMBER)
        .await;
    assert_eq!(job.state, "blocked");
    assert_eq!(job.last_error_code.as_deref(), Some("application-refused"));
    // An answer no retry can change blocks the Proposal for Revise.
    assert_eq!(
        harness
            .proposal_state(submitted.id())
            .await
            .blocked_reason
            .as_deref(),
        Some("application-refused")
    );
    assert_eq!(current.status(), Some(BRegProposalStatus::AwaitingParty));
    let status = current.application_status().unwrap();
    assert_eq!(status.state, BRegProposalApplicationState::Blocked);
    assert_eq!(
        status.reason,
        Some(BRegProposalApplicationReason::ApplicationRefused)
    );
    assert_eq!(status.recovery, Some(BRegApplicationRecoveryHint::Revise));
    assert_eq!(
        status.automatic_retry,
        Some(BRegProposalAutomaticRetry {
            scheduled: false,
            attempts: 1,
            maximum_attempts: u16::try_from(AUTOMATIC_MAXIMUM_ATTEMPTS).unwrap(),
        })
    );

    // Neither an unmet predicate nor a 422 permits another provider call.
    harness
        .assert_no_automatic_retry(&submitted, &target_id, &job)
        .await;

    harness.finish().await;
}

/// An Evidence fault holds one failed attempt for an official, with no live
/// claim, business write, application, retained use or automatic retry.
async fn start_held_evidence_fault(
    provider_mode: &str,
    name: &str,
) -> (
    proposal_commit_evidence::ProposalCommitEvidenceHarness,
    BRegProposal,
    String,
) {
    use proposal_commit_evidence::ProposalCommitEvidenceHarness;

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted(name).await;

    harness.provider.mode(provider_mode);
    assert!(harness.run_automatic_once().await);
    harness
        .assert_automatic_evidence_fault_held(&submitted, &target_id)
        .await;

    (harness, submitted, target_id)
}

async fn assert_automatic_evidence_fault_holds(provider_mode: &str, name: &str) {
    let (harness, _, _) = start_held_evidence_fault(provider_mode, name).await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_503_without_a_valid_problem_holds_with_no_scheduled_retry() {
    // `unavailable` answers HTTP 503 with an `application/jose+json` body
    // rather than `application/problem+json`, which `registry-evidence-client`
    // classifies as a `Protocol` failure.
    assert_automatic_evidence_fault_holds("unavailable", "auto-commit-evidence-503").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retry_that_cannot_journal_its_attempt_makes_no_further_provider_request() {
    let (harness, submitted, _target_id, _authority) = requeue_after_refusal_audit_failure().await;
    let capture = &harness.fixture.audit_capture;
    capture.fail_on(breg::audit::AUDIT_SCHEMA, "attempt");
    assert!(harness.run_automatic_once().await);
    assert_eq!(capture.matched_refusal_count(), 2);
    harness.assert_single_provider_request(proposal_commit_evidence::FARMER_NUMBER);
    assert_eq!(harness.application_job(&submitted).await.attempt_count, 2);
    capture.restore();
    harness.finish().await;
}

async fn requeue_after_refusal_audit_failure() -> (
    proposal_commit_evidence::ProposalCommitEvidenceHarness,
    BRegProposal,
    String,
    proposal_review_authority::LocalAuthority,
) {
    use breg::action_evidence::ActionEvidenceEvaluator;
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};
    use std::sync::Arc;

    let mut source = proposal_commit_evidence::project_source(true);
    let policy =
        json!({"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))});
    source["reviewAuthorities"] =
        json!({"local-review":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    source["actions"]["correct-name"]["execution"]["proposal"]["review"] = json!({
        "type":"required", "authority":"local-review", "source":"proposal-test", "policy":policy
    });
    let authority =
        proposal_review_authority::LocalAuthority::start(serde_json::from_value(policy).unwrap())
            .await;
    let provider = action_evidence_provider::EvidenceProvider::start().await;
    let evaluator = Arc::new(ActionEvidenceEvaluator::new(provider.client()));
    let fixture = client_http::ClientFixture::start_with_mutations(
        proposal_commit_evidence::compile_source(source),
        proposal_commit_evidence::claims(),
        |mutations| {
            mutations
                .with_review_result_source(authority.registry.clone())
                .with_evidence_evaluator(evaluator.clone())
        },
    )
    .await;
    let harness = ProposalCommitEvidenceHarness {
        fixture,
        provider,
        expected_outage_status: registry_breg_client::BRegProposalStatus::Approved,
    };
    let (draft, target_id) = harness.create_and_start(FARMER_NUMBER, "audit-fault").await;
    let submitted = harness.submit(&draft, "audit-fault-submit").await.unwrap();
    for _ in 0..2 {
        assert!(breg::review_store::run_review_authority_once_for_test(
            &harness.fixture.pool,
            &authority.registry,
            &harness.fixture.mutations,
        )
        .await
        .unwrap());
    }
    let (_, _, result_reads) = authority.counts();
    assert!(
        result_reads > 0,
        "Review must deliver the approval before Apply"
    );
    assert_eq!(harness.provider.calls(), 0);

    // A failed writer stays failed. Keep the fixture's writer healthy for the
    // next cycle so the worker can journal the retry.
    let worker = harness
        .mutations_with_fresh_writer()
        .with_review_result_source(authority.registry.clone())
        .with_evidence_evaluator(evaluator);
    let capture = &harness.fixture.audit_capture;
    let before = capture.entries().len();
    harness.provider.mode("unavailable");
    capture.fail_on(breg::audit::AUDIT_SCHEMA, "refusal");
    assert!(worker.run_automatic_proposal_once_for_test().await.unwrap());
    assert_eq!(capture.matched_refusal_count(), 1);
    assert_eq!(capture.entries()[before]["record"]["phase"], "attempt");
    harness.assert_single_provider_request(FARMER_NUMBER);
    capture.restore();
    harness
        .assert_automatic_requeued_for_dependency_outage(&submitted, &target_id, FARMER_NUMBER, 1)
        .await;
    let job = harness.application_job(&submitted).await;
    assert_eq!(job.attempt_count, 1);
    assert!(job.attempt_count < job.maximum_attempts);

    harness.make_application_job_due(&submitted).await;
    (harness, submitted, target_id, authority)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_the_journal_cannot_record_requeues_as_an_outage_and_the_next_attempt_is_audited_before_the_provider_call(
) {
    let (harness, submitted, target_id, _authority) = requeue_after_refusal_audit_failure().await;
    let capture = &harness.fixture.audit_capture;
    let retry = capture.entries().len();
    assert!(
        harness
            .run_automatic_once_while_provider_paused(|| async {
                // The provider has the request but cannot yet return the unsupported response.
                let entries = capture.entries();
                assert_eq!(entries.len(), retry + 1);
                assert_eq!(entries[retry]["record"]["phase"], "attempt");
                assert_eq!(harness.provider.calls(), 2);
            })
            .await
    );
    harness.provider.assert_refusal_audit(
        &capture.entries()[retry..],
        Some("evidence_not_accepted"),
        None,
    );
    harness
        .assert_blocked_evidence_not_accepted(&submitted, &target_id, 2, 2)
        .await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_unverifiable_assertion_holds_with_no_scheduled_retry() {
    assert_automatic_evidence_fault_holds("nonce", "auto-commit-evidence-nonce").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_denied_credential_holds_with_no_scheduled_retry() {
    assert_automatic_evidence_fault_holds("denied-problem", "auto-commit-evidence-403").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_revision_mismatch_holds_for_an_official_retry() {
    // Evidence signs another configuration revision than the one the active
    // Action and the frozen submission both name. Nothing the requester can
    // change fixes that, so the job holds for an official's Retry.
    let (harness, submitted, target_id) =
        start_held_evidence_fault("revision", "auto-evidence-revision-mismatch").await;
    harness.provider.mode("");
    operator_retry_application(&harness, &submitted, "evidence-not-accepted").await;
    assert_released_evidence_job_applies_once(harness, &submitted, &target_id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_frozen_under_an_earlier_evidence_revision_returns_to_the_party_to_revise(
) {
    use proposal_commit_evidence::{
        ProposalCommitEvidenceHarness, AUTOMATIC_MAXIMUM_ATTEMPTS, FARMER_NUMBER,
    };
    use registry_breg::review_recovery::{ReviewRecoveryError, ReviewRecoveryRefusal};
    use registry_breg_client::{
        BRegApplicationRecoveryHint, BRegProposalApplicationReason, BRegProposalApplicationState,
        BRegProposalAutomaticRetry, BRegProposalStatus, BRegProposalTurn,
    };
    use std::sync::Arc;

    let (mut harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("auto-evidence-earlier-revision")
            .await;
    // The submission froze the capability under revision 1. Serve the worker
    // an active Action that names revision 2 for the same capability, as a
    // carried submission meets after the Evidence configuration moved, and
    // let the provider sign revision 2.
    let earlier = format!("sha256:{}", "1".repeat(64));
    let served = serde_json::to_string(&*harness.fixture.registry).unwrap();
    assert!(served.contains(&earlier));
    let active: registry_breg::CompiledRegistry =
        serde_json::from_str(&served.replace(&earlier, &format!("sha256:{}", "2".repeat(64))))
            .unwrap();
    harness.fixture.mutations = Arc::new(
        registry_breg::postgres::PostgresRecordMutationService::new(
            harness.fixture.pool.clone(),
            Arc::new(active),
            harness.fixture.identity.clone(),
            "client-capability-test",
            registry_breg::postgres::RegistryLockKey::derive(
                harness.fixture.registry.registry_id(),
            )
            .unwrap(),
            std::time::Duration::from_secs(2),
            harness.fixture.audit_capture.audit(
                registry_platform_audit::AuditProfile::production_from_secret_bytes(
                    vec![0x61; 32].into(),
                )
                .unwrap(),
            ),
        )
        .with_evidence_evaluator(Arc::new(
            registry_breg::action_evidence::ActionEvidenceEvaluator::new(harness.provider.client()),
        )),
    );
    harness.provider.mode("revision");
    let before = harness.fixture.audit_capture.entries().len();
    assert!(harness.run_automatic_once().await);
    harness.assert_single_provider_request(FARMER_NUMBER);
    harness.assert_automatic_refusal_audit(before, "evidence_not_accepted", FARMER_NUMBER);
    harness
        .assert_refusal_left_no_effects_or_retained_use(&submitted, &target_id, FARMER_NUMBER)
        .await;

    let job = harness.application_job(&submitted).await;
    assert_eq!(job.state, "blocked");
    assert_eq!(job.attempt_count, 1);
    assert_eq!(
        job.last_error_code.as_deref(),
        Some("evidence-revision-changed")
    );
    assert_eq!(job.claim_token, None);
    let current = harness.read_proposal(&submitted).await;
    // No retry can be accepted, so the Proposal is blocked for Revise; the
    // public marker stays `package-changed` only.
    assert_eq!(current.blocked_reason(), None);
    assert_eq!(
        harness
            .proposal_state(submitted.id())
            .await
            .blocked_reason
            .as_deref(),
        Some("evidence-revision-changed")
    );
    assert_eq!(current.status(), Some(BRegProposalStatus::AwaitingParty));
    assert_eq!(current.turn(), Some(BRegProposalTurn::Party));
    let status = current.application_status().unwrap();
    assert_eq!(status.state, BRegProposalApplicationState::Blocked);
    assert_eq!(
        status.reason,
        Some(BRegProposalApplicationReason::EvidenceNotAccepted)
    );
    assert_eq!(status.recovery, Some(BRegApplicationRecoveryHint::Revise));
    assert_eq!(
        status.automatic_retry,
        Some(BRegProposalAutomaticRetry {
            scheduled: false,
            attempts: 1,
            maximum_attempts: u16::try_from(AUTOMATIC_MAXIMUM_ATTEMPTS).unwrap(),
        })
    );

    // A retry would send the same frozen revision again, so neither the
    // worker nor an operator may release the job.
    harness
        .assert_no_automatic_retry(&submitted, &target_id, &job)
        .await;
    assert_eq!(
        try_operator_retry_application(&harness, &submitted)
            .await
            .unwrap_err(),
        ReviewRecoveryError::Ineligible {
            reason: ReviewRecoveryRefusal::ApplicationRefused,
            state: "blocked".into(),
            code: Some("evidence-revision-changed".into()),
        }
    );
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_fault_holds_even_when_the_attempt_outlived_its_lease() {
    use proposal_commit_evidence::ProposalCommitEvidenceHarness;
    use std::time::Duration;

    let (mut harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("auto-commit-evidence-lease")
            .await;
    harness.provider.mode("unavailable");
    let lease = Duration::from_millis(250);
    harness.fixture.mutations = (*harness.fixture.mutations)
        .clone()
        .with_automatic_proposal_lease_for_test(lease)
        .into();
    assert!(
        harness
            .run_automatic_once_while_provider_paused(|| async {
                // The claim predates the request. Confirm expiry on the database
                // clock before letting the malformed response reach the worker.
                tokio::time::sleep(lease).await;
                harness
                    .assert_application_lease_expired(&submitted, 1)
                    .await;
            })
            .await
    );
    harness
        .assert_automatic_evidence_fault_held(&submitted, &target_id)
        .await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reclaimed_application_uses_the_second_workers_fresh_evidence_once() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("auto-evidence-reclaim").await;
    harness.provider.mode("nonce");
    harness.provider.pause();
    let (first_claimed, second_claimed, ()) = tokio::join!(
        harness.run_automatic_once(),
        async {
            harness.provider.wait_for_calls(1).await;
            harness.make_application_job_due(&submitted).await;
            harness
                .assert_application_lease_expired(&submitted, 1)
                .await;
            harness.provider.mode("");
            harness.run_automatic_once().await
        },
        async {
            harness.provider.wait_for_calls(2).await;
            harness.provider.resume();
        }
    );
    assert!(first_claimed && second_claimed);
    harness.assert_provider_requests(&[FARMER_NUMBER; 2]);
    harness
        .assert_automatic_applied_once(&submitted, &target_id, FARMER_NUMBER, 2, 2)
        .await;
    let uses = harness.evidence_uses(submitted.id()).await;
    let signed: Value =
        serde_json::from_str(uses[0].retained["signedResponse"].as_str().unwrap()).unwrap();
    let payload = URL_SAFE_NO_PAD
        .decode(signed["payload"].as_str().unwrap())
        .unwrap();
    let assertion: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(
        assertion["requestNonce"],
        harness.provider.requests()[1]["requestNonce"]
    );
    harness.finish().await;
}

async fn assert_released_evidence_job_applies_once(
    harness: proposal_commit_evidence::ProposalCommitEvidenceHarness,
    submitted: &BRegProposal,
    target_id: &str,
) {
    use proposal_commit_evidence::{
        AutomaticApplicationJob, AUTOMATIC_MAXIMUM_ATTEMPTS, FARMER_NUMBER,
    };

    assert_eq!(
        harness.application_job(submitted).await,
        AutomaticApplicationJob {
            state: "queued".into(),
            attempt_count: 1,
            maximum_attempts: AUTOMATIC_MAXIMUM_ATTEMPTS,
            last_error_code: None,
            claim_token: None,
            application_id: None,
        }
    );
    harness.assert_single_provider_request(FARMER_NUMBER);
    harness
        .assert_refusal_left_no_effects_or_retained_use(submitted, target_id, FARMER_NUMBER)
        .await;

    assert!(harness.run_automatic_once().await);
    harness.assert_provider_requests(&[FARMER_NUMBER, FARMER_NUMBER]);
    harness
        .assert_automatic_applied_once(submitted, target_id, FARMER_NUMBER, 2, 2)
        .await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn human_retry_of_a_held_evidence_fault_sends_one_fresh_request_and_applies_when_the_provider_recovers(
) {
    let (harness, submitted, target_id) =
        start_held_evidence_fault("nonce", "auto-evidence-human-retry").await;
    harness.provider.mode("");

    // The fixture's verified human clerk holds the explicit Retry grant.
    let held = harness.read_proposal(&submitted).await;
    let client = &harness.fixture.http.client;
    let retry = client
        .prepare_proposal(&held, "retry", json!({}), &key("human-evidence-retry"))
        .unwrap();
    let retried = client.execute_proposal(&retry).await.unwrap().value;
    assert_eq!(retried.submission_version(), submitted.submission_version());
    assert_eq!(retried.effect_digest(), submitted.effect_digest());
    let status = retried.application_status().unwrap();
    assert_eq!(
        status.state,
        registry_breg_client::BRegProposalApplicationState::Pending
    );
    assert_eq!(status.automatic_retry.as_ref().unwrap().attempts, 1);
    assert_released_evidence_job_applies_once(harness, &submitted, &target_id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_retry_application_requeues_a_held_evidence_fault_without_resetting_attempts() {
    let (harness, submitted, target_id) =
        start_held_evidence_fault("nonce", "auto-evidence-operator-retry").await;
    harness.provider.mode("");

    operator_retry_application(&harness, &submitted, "evidence-not-accepted").await;
    assert_released_evidence_job_applies_once(harness, &submitted, &target_id).await;
}

async fn operator_retry_application(
    harness: &proposal_commit_evidence::ProposalCommitEvidenceHarness,
    submitted: &BRegProposal,
    previous_code: &str,
) {
    let recovery = try_operator_retry_application(harness, submitted)
        .await
        .unwrap();
    assert_eq!(recovery.previous_state, "blocked");
    assert_eq!(recovery.previous_code.as_deref(), Some(previous_code));
    assert_eq!(recovery.state, "queued");
}

async fn try_operator_retry_application(
    harness: &proposal_commit_evidence::ProposalCommitEvidenceHarness,
    submitted: &BRegProposal,
) -> breg::review_recovery::Result<breg::review_recovery::ReviewRecovery> {
    use registry_breg::review_recovery::{retry_application_for_test, ReviewRecoveryScope};

    let (mut migration, task) = harness.fixture.database.connect_migration().await;
    let tx = migration.transaction().await.unwrap();
    let recovery = retry_application_for_test(
        &tx,
        ReviewRecoveryScope {
            action_id: submitted.action_id(),
            proposal_id: uuid::Uuid::parse_str(submitted.id()).unwrap(),
            submission_version: i64::from(submitted.submission_version()),
        },
    )
    .await;
    if recovery.is_ok() {
        tx.commit().await.unwrap();
    } else {
        tx.rollback().await.unwrap();
    }
    drop(migration);
    task.abort();
    recovery
}

/// Verify a transient Evidence outage mode records one failed automatic
/// attempt with a fresh request for the frozen selector, leaves no business
/// effects or retained Evidence use, requeues the job as `dependency-outage`
/// with the R3 reading, and does not re-claim immediately.
async fn assert_automatic_outage_mode_requeues(provider_mode: &str, name: &str) {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted(name).await;

    harness.provider.mode(provider_mode);
    assert!(harness.run_automatic_once().await);
    harness.assert_single_provider_request(FARMER_NUMBER);

    harness
        .assert_automatic_requeued_for_dependency_outage(&submitted, &target_id, FARMER_NUMBER, 1)
        .await;

    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_outage_requeues_as_dependency_outage_and_counts_the_attempt() {
    // `service-unavailable-problem` answers a registered HTTP 503
    // `service.unavailable` `application/problem+json` response with matching
    // `traceparent` and `traceId`, which `registry-evidence-client` classifies
    // as `Unavailable`.
    assert_automatic_outage_mode_requeues(
        "service-unavailable-problem",
        "auto-commit-evidence-503-problem",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_outage_retry_sends_a_fresh_request_for_the_frozen_selector_and_applies_once(
) {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};

    let (harness, submitted, target_id) = ProposalCommitEvidenceHarness::start_automatic_submitted(
        "auto-commit-evidence-outage-retry",
    )
    .await;

    harness.provider.mode("service-unavailable-problem");
    assert!(harness.run_automatic_once().await);
    harness.assert_single_provider_request(FARMER_NUMBER);
    harness
        .assert_automatic_requeued_for_dependency_outage(&submitted, &target_id, FARMER_NUMBER, 1)
        .await;

    // Once the provider recovers and the retry delay elapses, the next attempt
    // sends a fresh request with a distinct nonce for the same frozen selector
    // and applies once with one retained Evidence use.
    harness.provider.mode("");
    harness.make_application_job_due(&submitted).await;
    assert!(harness.run_automatic_once().await);
    harness.assert_provider_requests(&[FARMER_NUMBER, FARMER_NUMBER]);
    harness
        .assert_automatic_applied_once(&submitted, &target_id, FARMER_NUMBER, 2, 2)
        .await;

    harness.finish().await;
}

async fn sweep_stalled_final_attempt(
    harness: &proposal_commit_evidence::ProposalCommitEvidenceHarness,
    submitted: &BRegProposal,
) {
    use proposal_commit_evidence::AUTOMATIC_MAXIMUM_ATTEMPTS;

    harness.make_application_job_due(submitted).await;
    assert!(
        harness
            .run_automatic_once_while_provider_paused(|| async {
                harness.make_application_job_due(submitted).await;
                harness
                    .assert_application_lease_expired(submitted, AUTOMATIC_MAXIMUM_ATTEMPTS)
                    .await;
                assert!(!harness.run_automatic_once().await);
                assert_eq!(harness.application_job(submitted).await.state, "blocked");
            })
            .await
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_final_attempt_after_an_outage_preserves_one_human_retry() {
    use proposal_commit_evidence::{
        ProposalCommitEvidenceHarness, AUTOMATIC_MAXIMUM_ATTEMPTS, FARMER_NUMBER,
    };

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("auto-outage-stall").await;
    harness.provider.mode("service-unavailable-problem");
    assert!(harness.run_automatic_once().await);
    harness
        .assert_automatic_requeued_for_dependency_outage(&submitted, &target_id, FARMER_NUMBER, 1)
        .await;
    sweep_stalled_final_attempt(&harness, &submitted).await;
    let held = harness
        .assert_blocked_dependency_outage(&submitted, &target_id, AUTOMATIC_MAXIMUM_ATTEMPTS, 2)
        .await;
    let client = &harness.fixture.http.client;
    let retry = client
        .prepare_proposal(&held, "retry", json!({}), &key("human-stalled-retry"))
        .unwrap();
    let retried = client.execute_proposal(&retry).await.unwrap().value;
    assert_eq!(retried.effect_digest(), held.effect_digest());
    assert_eq!(retried.submission_version(), held.submission_version());
    let job = harness.application_job(&retried).await;
    assert_eq!(job.state, "queued");
    assert_eq!(job.attempt_count, AUTOMATIC_MAXIMUM_ATTEMPTS);
    assert_eq!(job.maximum_attempts, AUTOMATIC_MAXIMUM_ATTEMPTS + 1);
    assert!(harness.run_automatic_once().await);
    harness
        .assert_blocked_dependency_outage(&retried, &target_id, AUTOMATIC_MAXIMUM_ATTEMPTS + 1, 3)
        .await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_final_attempt_after_lease_expiry_still_exhausts_the_budget() {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};
    use registry_breg_client::{
        BRegApplicationRecoveryHint, BRegProposalApplicationReason, BRegProposalTurn,
    };

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("auto-lease-stall").await;
    assert!(
        harness
            .run_automatic_once_while_provider_paused(|| async {
                harness.make_application_job_due(&submitted).await;
                harness
                    .assert_application_lease_expired(&submitted, 1)
                    .await;
            })
            .await
    );
    let first = harness.application_job(&submitted).await;
    assert_eq!(first.state, "queued");
    assert_eq!(first.last_error_code.as_deref(), Some("lease-expired"));
    sweep_stalled_final_attempt(&harness, &submitted).await;
    harness.assert_provider_requests(&[FARMER_NUMBER; 2]);
    let job = harness.application_job(&submitted).await;
    assert_eq!(
        job.last_error_code.as_deref(),
        Some("application-attempts-exhausted")
    );
    let current = harness.read_proposal(&submitted).await;
    assert_eq!(current.turn(), Some(BRegProposalTurn::Party));
    let status = current.application_status().unwrap();
    assert_eq!(
        status.reason,
        Some(BRegProposalApplicationReason::AttemptsExhausted)
    );
    assert_eq!(
        status.recovery,
        Some(BRegApplicationRecoveryHint::CorrectInput)
    );
    harness
        .assert_no_automatic_retry(&submitted, &target_id, &job)
        .await;
    harness.finish().await;
}

async fn exhaust_evidence_budget(
    name: &str,
    final_mode: &str,
    final_reason: registry_breg_client::BRegProposalApplicationReason,
) -> (
    proposal_commit_evidence::ProposalCommitEvidenceHarness,
    BRegProposal,
    String,
) {
    use proposal_commit_evidence::{
        ProposalCommitEvidenceHarness, AUTOMATIC_MAXIMUM_ATTEMPTS, FARMER_NUMBER,
    };

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted(name).await;
    harness.provider.mode("service-unavailable-problem");
    assert!(harness.run_automatic_once().await);
    harness.assert_single_provider_request(FARMER_NUMBER);
    harness
        .assert_automatic_requeued_for_dependency_outage(&submitted, &target_id, FARMER_NUMBER, 1)
        .await;
    harness.provider.mode(final_mode);
    harness.make_application_job_due(&submitted).await;
    assert!(harness.run_automatic_once().await);
    let held = harness
        .assert_blocked_for_official_retry(
            &submitted,
            &target_id,
            AUTOMATIC_MAXIMUM_ATTEMPTS,
            2,
            final_reason,
        )
        .await;
    (harness, held, target_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_outage_stops_at_the_attempt_budget_with_no_effects() {
    use proposal_commit_evidence::AUTOMATIC_MAXIMUM_ATTEMPTS;

    let (harness, held, target_id) = exhaust_evidence_budget(
        "auto-outage-budget",
        "service-unavailable-problem",
        registry_breg_client::BRegProposalApplicationReason::DependencyOutage,
    )
    .await;
    let state = harness.proposal_state(held.id()).await;
    assert_eq!(state.state, "submitted");
    assert_eq!(state.blocked_reason, None);
    assert_manual_apply_after_outage(harness, &held, &target_id, AUTOMATIC_MAXIMUM_ATTEMPTS).await;
}

async fn assert_manual_apply_after_outage(
    harness: proposal_commit_evidence::ProposalCommitEvidenceHarness,
    held: &BRegProposal,
    target_id: &str,
    attempts: i32,
) {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};
    use registry_breg_client::BRegProposalState;

    harness.provider.mode("");
    let applied = harness
        .apply_once(held, "human-apply-after-outage")
        .await
        .unwrap();
    assert_eq!(applied.state(), BRegProposalState::Applied);
    let receipt = applied.application().unwrap();
    assert_eq!(receipt.submission_version, held.submission_version());
    assert!(!harness.run_automatic_once().await);
    harness.assert_provider_requests(&[FARMER_NUMBER; 3]);
    let job = harness.application_job(held).await;
    assert_eq!(job.attempt_count, attempts);
    assert_eq!(job.maximum_attempts, attempts);
    let record = harness.read_target(target_id).await;
    assert_eq!(record.domain_data["name"], "After");
    assert_eq!(record.revision_id, "2");
    assert_eq!(harness.application_count(held.id()).await, 1);
    assert_eq!(harness.total_evidence_use_count().await, 1);
    let uses = harness.evidence_uses(held.id()).await;
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0].application_id.to_string(), receipt.application_id);
    ProposalCommitEvidenceHarness::assert_retained_use_valid(&uses[0].retained, FARMER_NUMBER);
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outage_exhausted_job_reads_dependency_outage_retry_and_each_human_retry_grants_one_attempt(
) {
    use proposal_commit_evidence::{AUTOMATIC_MAXIMUM_ATTEMPTS, FARMER_NUMBER};

    // A verification fault on the last budgeted attempt holds the same job.
    // Keep the provider down through both explicit releases.
    let (harness, held, target_id) = exhaust_evidence_budget(
        "auto-outage-releases",
        "nonce",
        registry_breg_client::BRegProposalApplicationReason::EvidenceNotAccepted,
    )
    .await;
    harness.provider.mode("service-unavailable-problem");
    let client = &harness.fixture.http.client;
    let retry = client
        .prepare_proposal(&held, "retry", json!({}), &key("human-outage-retry"))
        .unwrap();
    let retried = client.execute_proposal(&retry).await.unwrap().value;
    assert_eq!(retried.effect_digest(), held.effect_digest());
    assert_eq!(retried.submission_version(), held.submission_version());

    for consumed in [AUTOMATIC_MAXIMUM_ATTEMPTS, AUTOMATIC_MAXIMUM_ATTEMPTS + 1] {
        if consumed > AUTOMATIC_MAXIMUM_ATTEMPTS {
            operator_retry_application(&harness, &held, "dependency-outage").await;
        }
        let job = harness.application_job(&held).await;
        assert_eq!(job.state, "queued");
        assert_eq!(job.attempt_count, consumed);
        assert_eq!(job.last_error_code, None);
        assert_eq!(job.claim_token, None);
        assert_eq!(job.application_id, None);
        assert_eq!(harness.provider.calls(), usize::try_from(consumed).unwrap());
        harness
            .assert_refusal_left_no_effects_or_retained_use(&held, &target_id, FARMER_NUMBER)
            .await;
        assert!(harness.run_automatic_once().await);
        harness
            .assert_blocked_dependency_outage(
                &held,
                &target_id,
                consumed + 1,
                usize::try_from(consumed + 1).unwrap(),
            )
            .await;
    }
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_at_the_stored_attempt_ceiling_refuses_retry_and_still_allows_manual_apply() {
    use proposal_commit_evidence::FARMER_NUMBER;
    use registry_breg::review_recovery::{ReviewRecoveryError, ReviewRecoveryRefusal};

    let (harness, held, target_id) = exhaust_evidence_budget(
        "auto-outage-ceiling",
        "service-unavailable-problem",
        registry_breg_client::BRegProposalApplicationReason::DependencyOutage,
    )
    .await;
    let updated = harness
        .fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_application_jobs
             SET attempt_count = 1000, maximum_attempts = 1000
             WHERE action_id = $1 AND proposal_id = $2 AND submission_version = $3
               AND state = 'blocked' AND last_error_code = 'dependency-outage'",
            &[
                &held.action_id(),
                &uuid::Uuid::parse_str(held.id()).unwrap(),
                &i64::from(held.submission_version()),
            ],
        )
        .await
        .unwrap();
    assert_eq!(updated, 1);
    harness.provider.mode("");
    let current = harness
        .assert_blocked_dependency_outage(&held, &target_id, 1000, 2)
        .await;
    let job = harness.application_job(&current).await;
    assert_eq!(job.maximum_attempts, 1000);

    // Exercise the server even though the current link marks Retry unavailable.
    let (status, problem) = raw_transition(
        &harness.fixture,
        &current,
        "retry",
        json!({}),
        "human-ceiling-retry",
    )
    .await;
    assert_eq!(status, 412);
    assert_eq!(problem["code"], "precondition.failed");
    assert_eq!(problem["detail"], "The mutation precondition failed.");
    assert_eq!(harness.application_job(&current).await, job);
    assert_eq!(
        try_operator_retry_application(&harness, &current)
            .await
            .unwrap_err(),
        ReviewRecoveryError::Ineligible {
            reason: ReviewRecoveryRefusal::ApplicationState,
            state: "blocked".into(),
            code: Some("dependency-outage".into()),
        }
    );
    harness
        .assert_no_automatic_retry(&current, &target_id, &job)
        .await;
    harness.assert_provider_requests(&[FARMER_NUMBER; 2]);
    assert_manual_apply_after_outage(harness, &current, &target_id, 1000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_connection_failure_requeues_as_dependency_outage() {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};

    let (harness, submitted, target_id) = ProposalCommitEvidenceHarness::start_automatic_submitted(
        "auto-commit-evidence-connect-failure",
    )
    .await;

    harness.provider.stop().await;
    assert!(harness.run_automatic_once().await);
    assert_eq!(harness.provider.calls(), 0);
    harness
        .assert_automatic_requeued_for_dependency_outage(&submitted, &target_id, FARMER_NUMBER, 0)
        .await;

    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_timeout_requeues_as_dependency_outage() {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};

    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("auto-commit-evidence-timeout")
            .await;

    assert!(
        harness
            .run_automatic_once_with_paused_provider_timeout(std::time::Duration::from_millis(500))
            .await
    );
    harness.assert_single_provider_request(FARMER_NUMBER);
    harness
        .assert_automatic_requeued_for_dependency_outage(&submitted, &target_id, FARMER_NUMBER, 1)
        .await;

    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_rate_limit_requeues_as_dependency_outage() {
    // `rate-limited-problem` answers a registered HTTP 429
    // `evidence.rate-limited` `application/problem+json` response with matching
    // `traceparent` and `traceId`, which `registry-evidence-client` classifies
    // as `Denied { status: 429, .. }`.
    assert_automatic_outage_mode_requeues(
        "rate-limited-problem",
        "auto-commit-evidence-429-problem",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_evidence_other_valid_5xx_problem_requeues_as_dependency_outage() {
    // `source-unavailable-problem` answers a registered HTTP 503
    // `source.unavailable` `application/problem+json` response with matching
    // `traceparent` and `traceId`, which `registry-evidence-client` classifies
    // as `Unavailable`.
    assert_automatic_outage_mode_requeues(
        "source-unavailable-problem",
        "auto-commit-evidence-source-503",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_proposal_changed_target_selector_blocks_for_rebase() {
    use proposal_commit_evidence::{
        ProposalCommitEvidenceHarness, CHANGED_FARMER_NUMBER, FARMER_NUMBER,
    };

    let (harness, submitted, target_id) = ProposalCommitEvidenceHarness::start_automatic_submitted(
        "auto-commit-evidence-selector-drift",
    )
    .await;

    // Mutate only the selector field on the target row without bumping
    // record_revision. Apply queries the frozen selector from Submit and blocks
    // the job as `application-rebase` without applying effects or retaining use.
    harness
        .set_farmer_number(&target_id, CHANGED_FARMER_NUMBER)
        .await;
    let before = harness.fixture.audit_capture.entries().len();
    assert!(harness.run_automatic_once().await);
    harness.assert_single_provider_request(FARMER_NUMBER);
    let entries = harness.fixture.audit_capture.entries();
    // The refusal blocks the Proposal as a manual Apply refusal does, with
    // the same terminal `refused` record beside the refusal record.
    assert_eq!(entries.len() - before, 3);
    assert_eq!(
        entries[before..]
            .iter()
            .filter(|entry| entry["record"]["phase"] == "terminal"
                && entry["record"]["outcome"] == "refused")
            .count(),
        1
    );
    harness
        .provider
        .assert_refusal_audit(&entries[before..], None, Some(CHANGED_FARMER_NUMBER));

    let (_blocked, job) = harness
        .assert_automatic_blocked_for_rebase(&submitted, &target_id, CHANGED_FARMER_NUMBER)
        .await;

    assert!(!harness.run_automatic_once().await);
    assert_eq!(harness.provider.calls(), 1);
    assert_eq!(harness.application_job(&submitted).await, job);
    assert_eq!(harness.application_count(submitted.id()).await, 0);
    assert_eq!(harness.total_evidence_use_count().await, 0);

    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebase_after_selector_drift_refreezes_the_selector_and_the_next_apply_asks_with_the_live_value(
) {
    use proposal_commit_evidence::{
        AutomaticApplicationJob, ProposalCommitEvidenceHarness, AUTOMATIC_MAXIMUM_ATTEMPTS,
        CHANGED_FARMER_NUMBER, FARMER_NUMBER,
    };
    use registry_breg_client::{
        BRegProposalApplicationMode, BRegProposalApplicationState, BRegProposalApplicationStatus,
        BRegProposalState, BRegProposalStatus,
    };

    for automatic in [false, true] {
        let label = if automatic { "auto" } else { "manual" };
        let (harness, submitted, target_id) = if automatic {
            ProposalCommitEvidenceHarness::start_automatic_submitted(&format!(
                "rebase-selector-drift-{label}"
            ))
            .await
        } else {
            ProposalCommitEvidenceHarness::start_manual_submitted(&format!(
                "rebase-selector-drift-{label}"
            ))
            .await
        };

        // Mutate only the selector field on the target row without bumping
        // record_revision. The first Apply queries the frozen selector and
        // blocks the Proposal for Rebase.
        harness
            .set_farmer_number(&target_id, CHANGED_FARMER_NUMBER)
            .await;
        let blocked = if automatic {
            assert!(harness.run_automatic_once().await);
            harness.assert_single_provider_request(FARMER_NUMBER);
            harness
                .assert_automatic_blocked_for_rebase(&submitted, &target_id, CHANGED_FARMER_NUMBER)
                .await
                .0
        } else {
            let refusal = harness
                .apply_once(&submitted, "rebase-selector-drift-manual-apply-1")
                .await
                .unwrap_err();
            assert_eq!(refusal.status(), Some(412));
            assert_eq!(
                refusal.problem_code(),
                Some(BRegProblemCode::PreconditionFailed)
            );
            assert_eq!(refusal.problem_code_str(), Some("precondition.failed"));
            assert_eq!(refusal.guard_reason(), None);
            assert_eq!(refusal.field_path(), None);
            harness.assert_single_provider_request(FARMER_NUMBER);
            harness
                .assert_manual_blocked_for_rebase(&submitted, &target_id, CHANGED_FARMER_NUMBER)
                .await
        };

        // Rebase and resubmit while the provider is unavailable to prove neither
        // contacts Evidence and that Submit re-freezes the live selector value.
        harness.provider.mode("unavailable");
        let rebased = harness
            .rebase(
                &blocked,
                &target_id,
                "After",
                &format!("rebase-selector-drift-{label}-rebase"),
            )
            .await;
        assert_eq!(rebased.state(), BRegProposalState::Draft);
        assert_eq!(rebased.submission_version(), 2);
        assert_eq!(harness.provider.calls(), 1);
        if automatic {
            assert_eq!(
                harness.application_job(&submitted).await,
                AutomaticApplicationJob {
                    state: "cancelled".into(),
                    attempt_count: 1,
                    maximum_attempts: AUTOMATIC_MAXIMUM_ATTEMPTS,
                    last_error_code: Some("application-rebase".into()),
                    claim_token: None,
                    application_id: None,
                }
            );
        }

        let resubmitted = harness
            .submit(&rebased, &format!("rebase-selector-drift-{label}-resubmit"))
            .await
            .expect("resubmit after rebase succeeds without contacting Evidence");
        assert_eq!(resubmitted.submission_version(), 2);
        assert_eq!(harness.provider.calls(), 1);
        assert_eq!(harness.application_count(resubmitted.id()).await, 0);
        assert_eq!(harness.total_evidence_use_count().await, 0);

        harness.provider.mode("");
        let applied = if automatic {
            ProposalCommitEvidenceHarness::assert_automatic_submitted_queued(&resubmitted);
            assert_eq!(
                harness.application_job(&resubmitted).await,
                AutomaticApplicationJob {
                    state: "queued".into(),
                    attempt_count: 0,
                    maximum_attempts: AUTOMATIC_MAXIMUM_ATTEMPTS,
                    last_error_code: None,
                    claim_token: None,
                    application_id: None,
                }
            );
            assert!(harness.run_automatic_once().await);
            harness.read_proposal(&resubmitted).await
        } else {
            ProposalCommitEvidenceHarness::assert_manual_submitted_unblocked(&resubmitted);
            harness
                .apply_once(&resubmitted, "rebase-selector-drift-manual-apply-2")
                .await
                .expect("manual apply after rebase succeeds with live selector")
        };

        // The second Apply asks the provider with a fresh nonce and the newly
        // frozen live selector, commits the business write once, and retains
        // one verified Evidence use without persisting either selector value.
        harness.assert_provider_requests(&[FARMER_NUMBER, CHANGED_FARMER_NUMBER]);
        assert_eq!(applied.state(), BRegProposalState::Applied);
        assert_eq!(applied.status(), Some(BRegProposalStatus::Applied));
        assert_eq!(
            applied.application_status(),
            Some(&BRegProposalApplicationStatus {
                state: BRegProposalApplicationState::Applied,
                mode: if automatic {
                    BRegProposalApplicationMode::Automatic
                } else {
                    BRegProposalApplicationMode::Manual
                },
                reason: None,
                recovery: None,
                automatic_retry: None,
            })
        );

        let record = harness.read_target(&target_id).await;
        assert_eq!(record.domain_data["name"], "After");
        assert_eq!(record.domain_data["farmerNumber"], CHANGED_FARMER_NUMBER);
        assert_eq!(record.revision_id, "2");

        let application = applied
            .application()
            .expect("applied proposal exposes application receipt");
        assert_eq!(application.submission_version, 2);
        let application_id = uuid::Uuid::parse_str(&application.application_id).unwrap();
        assert_eq!(application.result_links.len(), 1);
        assert_eq!(application.result_links[0].record_type, "target");
        assert_eq!(application.result_links[0].record_id, target_id);
        assert_eq!(application.result_links[0].revision, 2);

        if automatic {
            assert_eq!(
                harness.application_job(&resubmitted).await,
                AutomaticApplicationJob {
                    state: "applied".into(),
                    attempt_count: 1,
                    maximum_attempts: AUTOMATIC_MAXIMUM_ATTEMPTS,
                    last_error_code: None,
                    claim_token: None,
                    application_id: Some(application_id),
                }
            );
            assert!(!harness.run_automatic_once().await);
            assert_eq!(harness.provider.calls(), 2);
        }

        assert_eq!(harness.application_count(applied.id()).await, 1);
        let uses = harness.evidence_uses(applied.id()).await;
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].application_id, application_id);
        assert_eq!(uses[0].ordinal, 0);
        assert!(uses[0].expires_after_creation);
        ProposalCommitEvidenceHarness::assert_retained_use_valid(
            &uses[0].retained,
            CHANGED_FARMER_NUMBER,
        );
        assert!(!uses[0].retained.to_string().contains(FARMER_NUMBER));
        assert_eq!(harness.total_evidence_use_count().await, 1);

        harness.finish().await;
    }
}

fn assert_generic_precondition_412_matches_control(
    control_norm_bytes: &[u8],
    control_norm_json: &Value,
    status: u16,
    raw_bytes: &[u8],
) {
    use proposal_commit_evidence::{CHANGED_FARMER_NUMBER, FARMER_NUMBER, OTHER_JURISDICTION};

    assert_eq!(status, 412);
    let (norm_bytes, norm_json) = strip_trace_bytes(raw_bytes);
    assert_eq!(norm_json, *control_norm_json);
    assert_eq!(norm_bytes.as_slice(), control_norm_bytes);
    assert_eq!(norm_json["code"], "precondition.failed");
    assert_eq!(norm_json["detail"], "The mutation precondition failed.");
    assert!(norm_json.get("guardReason").is_none(), "{norm_json}");
    assert!(norm_json.get("fieldPath").is_none(), "{norm_json}");
    assert!(norm_json.get("failedCheck").is_none(), "{norm_json}");
    let serialized = norm_json.to_string();
    assert!(!serialized.contains("farmer-number"), "{norm_json}");
    assert!(!serialized.contains("farmerNumber"), "{norm_json}");
    assert!(!serialized.contains(FARMER_NUMBER), "{norm_json}");
    assert!(!serialized.contains(CHANGED_FARMER_NUMBER), "{norm_json}");
    assert!(!serialized.contains("tombstoned"), "{norm_json}");
    assert!(!serialized.contains(OTHER_JURISDICTION), "{norm_json}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_apply_on_a_concealed_target_with_a_changed_selector_returns_the_same_412_as_an_unmet_predicate_and_records_no_block(
) {
    use proposal_commit_evidence::{
        ProposalCommitEvidenceHarness, ProposalStateRow, TargetRowState, CHANGED_FARMER_NUMBER,
        FARMER_NUMBER, INITIAL_JURISDICTION, OTHER_JURISDICTION,
    };

    // Control: unmet Evidence predicate on an active, in-boundary target under
    // `clerk` (`jurisdiction = zone-a`) returns generic 412 and leaves the
    // Proposal submitted and unblocked.
    let (control_harness, control_submitted, control_target_id) =
        ProposalCommitEvidenceHarness::start_manual_submitted("concealed-manual-control").await;
    control_harness.provider.mode("inactive");
    let (control_status, control_bytes) = control_harness
        .apply_over_http_bytes(&control_submitted, "concealed-manual-control-apply")
        .await;
    assert_eq!(control_status, 412);
    let (control_norm_bytes, control_norm_json) = strip_trace_bytes(&control_bytes);
    assert_generic_precondition_412_matches_control(
        &control_norm_bytes,
        &control_norm_json,
        control_status,
        &control_bytes,
    );
    control_harness.assert_single_provider_request(FARMER_NUMBER);
    control_harness
        .assert_manual_refusal_had_no_effect(&control_submitted, &control_target_id, FARMER_NUMBER)
        .await;
    control_harness.finish().await;

    // Case 1: tombstoned (deleted) target with a drifted selector field.
    // Manual Apply runs under `clerk` (`jurisdiction = zone-a`), whose target
    // load requires `record_lifecycle = 'active'`. Pausing the Evidence
    // provider after preflight lets Apply send one request with the frozen
    // selector, then tombstones the target and mutates `farmer-number` before
    // `execute_proposal` checks target visibility ahead of `verify_frozen_guards`.
    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_manual_submitted("concealed-manual-tombstoned").await;
    let submitted_state = harness.proposal_state(submitted.id()).await;
    assert_eq!(
        submitted_state,
        ProposalStateRow {
            state: "submitted".into(),
            submission_version: 1,
            workflow_revision: i64::try_from(submitted.revision()).unwrap(),
            blocked_reason: None,
        }
    );
    let (status, raw_bytes) = harness
        .apply_while_provider_paused(&submitted, "concealed-manual-tombstoned-apply", || async {
            harness
                .set_farmer_number(&target_id, CHANGED_FARMER_NUMBER)
                .await;
            harness.set_target_lifecycle(&target_id, "tombstoned").await;
        })
        .await;
    assert_generic_precondition_412_matches_control(
        &control_norm_bytes,
        &control_norm_json,
        status,
        &raw_bytes,
    );
    harness.assert_single_provider_request(FARMER_NUMBER);
    assert_eq!(harness.application_count(submitted.id()).await, 0);
    assert_eq!(harness.total_evidence_use_count().await, 0);
    assert_eq!(
        harness.target_row_state(&target_id).await,
        TargetRowState {
            name: "Before".into(),
            farmer_number: CHANGED_FARMER_NUMBER.into(),
            jurisdiction: INITIAL_JURISDICTION.into(),
            record_revision: 1,
            record_lifecycle: "tombstoned".into(),
        }
    );
    assert_eq!(
        harness.proposal_state(submitted.id()).await,
        submitted_state
    );
    harness
        .assert_proposal_concealed_from_clerk(&submitted)
        .await;

    // Pre-concealed control: once the target is already tombstoned, preflight
    // refuses with the exact same generic 412 and records no block before
    // contacting the Evidence provider.
    let (pre_status, pre_bytes) = harness
        .apply_over_http_bytes(&submitted, "concealed-manual-tombstoned-pre")
        .await;
    assert_generic_precondition_412_matches_control(
        &control_norm_bytes,
        &control_norm_json,
        pre_status,
        &pre_bytes,
    );
    assert_eq!(harness.provider.calls(), 1);
    assert_eq!(
        harness.proposal_state(submitted.id()).await,
        submitted_state
    );
    assert_eq!(harness.application_count(submitted.id()).await, 0);
    assert_eq!(harness.total_evidence_use_count().await, 0);

    // Restoring target visibility alone confirms over HTTP that no manual
    // block was recorded on the Proposal.
    harness.set_target_lifecycle(&target_id, "active").await;
    let current = harness.read_proposal(&submitted).await;
    ProposalCommitEvidenceHarness::assert_manual_submitted_unblocked(&current);
    harness.finish().await;

    // Case 2: target moved outside `clerk`'s row boundary (`jurisdiction = zone-b`)
    // with a drifted selector field. Manual Apply runs under `clerk`'s
    // `jurisdiction = zone-a` row boundary, so post-preflight concealment keeps
    // the exact generic 412 and records no block instead of disclosing drift.
    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_manual_submitted("concealed-manual-boundary").await;
    let submitted_state = harness.proposal_state(submitted.id()).await;
    assert_eq!(submitted_state.blocked_reason, None);
    let (status, raw_bytes) = harness
        .apply_while_provider_paused(&submitted, "concealed-manual-boundary-apply", || async {
            harness
                .set_farmer_number(&target_id, CHANGED_FARMER_NUMBER)
                .await;
            harness
                .set_target_jurisdiction(&target_id, OTHER_JURISDICTION)
                .await;
        })
        .await;
    assert_generic_precondition_412_matches_control(
        &control_norm_bytes,
        &control_norm_json,
        status,
        &raw_bytes,
    );
    harness.assert_single_provider_request(FARMER_NUMBER);
    assert_eq!(harness.application_count(submitted.id()).await, 0);
    assert_eq!(harness.total_evidence_use_count().await, 0);
    assert_eq!(
        harness.target_row_state(&target_id).await,
        TargetRowState {
            name: "Before".into(),
            farmer_number: CHANGED_FARMER_NUMBER.into(),
            jurisdiction: OTHER_JURISDICTION.into(),
            record_revision: 1,
            record_lifecycle: "active".into(),
        }
    );
    assert_eq!(
        harness.proposal_state(submitted.id()).await,
        submitted_state
    );
    harness
        .assert_proposal_concealed_from_clerk(&submitted)
        .await;

    // Pre-concealed control: an already out-of-boundary target fails in
    // preflight with the exact same generic 412 and zero new provider calls.
    let (pre_status, pre_bytes) = harness
        .apply_over_http_bytes(&submitted, "concealed-manual-boundary-pre")
        .await;
    assert_generic_precondition_412_matches_control(
        &control_norm_bytes,
        &control_norm_json,
        pre_status,
        &pre_bytes,
    );
    assert_eq!(harness.provider.calls(), 1);
    assert_eq!(
        harness.proposal_state(submitted.id()).await,
        submitted_state
    );
    assert_eq!(harness.application_count(submitted.id()).await, 0);
    assert_eq!(harness.total_evidence_use_count().await, 0);

    // The owner holding `jurisdiction = zone-b` can read the Proposal and
    // confirms over HTTP that manual Apply recorded no block.
    let zone_b = harness.client_for_jurisdiction(OTHER_JURISDICTION).await;
    let (read_status, read_body) =
        ProposalCommitEvidenceHarness::get_proposal_over_http(&zone_b.base_url, submitted.id())
            .await;
    assert_eq!(read_status, 200, "{read_body}");
    let observed: BRegProposal = serde_json::from_value(read_body).unwrap();
    ProposalCommitEvidenceHarness::assert_manual_submitted_unblocked(&observed);
    drop(zone_b);
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_apply_on_a_concealed_target_reads_the_same_as_an_unmet_predicate() {
    use proposal_commit_evidence::{
        AutomaticApplicationJob, ProposalCommitEvidenceHarness, TargetRowState,
        AUTOMATIC_MAXIMUM_ATTEMPTS, CHANGED_FARMER_NUMBER, FARMER_NUMBER, INITIAL_JURISDICTION,
        OTHER_JURISDICTION,
    };
    use registry_breg_client::{
        BRegApplicationRecoveryHint, BRegProposalApplicationMode, BRegProposalApplicationReason,
        BRegProposalApplicationState, BRegProposalApplicationStatus, BRegProposalAutomaticRetry,
        BRegProposalState, BRegProposalStatus,
    };

    // Control: unmet Evidence predicate on an active target under the built-in
    // automatic executor (`system-proposal-apply`) blocks the job with
    // `application-refused` and exposes `recovery: revise`.
    let (control_harness, control_submitted, control_target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("concealed-auto-control").await;
    control_harness.provider.mode("inactive");
    assert!(control_harness.run_automatic_once().await);
    control_harness.assert_single_provider_request(FARMER_NUMBER);
    let (control_current, control_job) = control_harness
        .assert_automatic_refusal_had_no_effect(
            &control_submitted,
            &control_target_id,
            FARMER_NUMBER,
        )
        .await;
    assert_eq!(control_job.state, "blocked");
    assert_eq!(
        control_job.last_error_code.as_deref(),
        Some("application-refused")
    );
    assert_eq!(
        control_current.status(),
        Some(BRegProposalStatus::AwaitingParty)
    );
    let control_status = control_current
        .application_status()
        .cloned()
        .expect("control automatic proposal reports applicationStatus");
    assert_eq!(
        control_status,
        BRegProposalApplicationStatus {
            state: BRegProposalApplicationState::Blocked,
            mode: BRegProposalApplicationMode::Automatic,
            reason: Some(BRegProposalApplicationReason::ApplicationRefused),
            recovery: Some(BRegApplicationRecoveryHint::Revise),
            automatic_retry: Some(BRegProposalAutomaticRetry {
                scheduled: false,
                attempts: 1,
                maximum_attempts: u16::try_from(AUTOMATIC_MAXIMUM_ATTEMPTS).unwrap(),
            }),
        }
    );
    let control_status_json = serde_json::to_value(&control_status).unwrap();
    control_harness.finish().await;

    // Case 1: tombstoned (deleted) target with a drifted selector field.
    // The built-in automatic executor runs under `system-proposal-apply`, whose
    // target load requires `record_lifecycle = 'active'`. Pausing the provider
    // after preflight lets the worker send one request with the frozen selector,
    // then tombstones the target and mutates `farmer-number` before
    // `execute_proposal` checks target visibility ahead of `verify_frozen_guards`.
    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("concealed-auto-tombstoned").await;
    assert!(
        harness
            .run_automatic_once_while_provider_paused(|| async {
                harness
                    .set_farmer_number(&target_id, CHANGED_FARMER_NUMBER)
                    .await;
                harness.set_target_lifecycle(&target_id, "tombstoned").await;
            })
            .await
    );
    harness.assert_single_provider_request(FARMER_NUMBER);
    assert_eq!(harness.application_count(submitted.id()).await, 0);
    assert_eq!(harness.total_evidence_use_count().await, 0);
    assert_eq!(
        harness.target_row_state(&target_id).await,
        TargetRowState {
            name: "Before".into(),
            farmer_number: CHANGED_FARMER_NUMBER.into(),
            jurisdiction: INITIAL_JURISDICTION.into(),
            record_revision: 1,
            record_lifecycle: "tombstoned".into(),
        }
    );
    let job = harness.application_job(&submitted).await;
    assert_eq!(job, control_job);
    assert!(!harness.run_automatic_once().await);
    assert_eq!(harness.provider.calls(), 1);
    assert_eq!(harness.application_job(&submitted).await, control_job);
    // While tombstoned, `clerk` cannot read the Proposal (404 resource.not-found).
    harness
        .assert_proposal_concealed_from_clerk(&submitted)
        .await;

    // Restoring target visibility alone (touching no Proposal or job tables)
    // lets `GET /v1/proposals/{id}` project the exact stored job row into
    // `applicationStatus`, matching the unmet-predicate control identically.
    harness.set_target_lifecycle(&target_id, "active").await;
    let current = harness.read_proposal(&submitted).await;
    assert_eq!(current.state(), BRegProposalState::Submitted);
    assert_eq!(current.status(), Some(BRegProposalStatus::AwaitingParty));
    assert_eq!(current.blocked_reason(), None);
    assert!(current.application().is_none());
    assert_eq!(current.application_status(), Some(&control_status));
    assert_eq!(
        serde_json::to_value(current.application_status().unwrap()).unwrap(),
        control_status_json
    );
    harness.finish().await;

    // Pre-concealed control: an already-tombstoned target fails in preflight
    // with zero Evidence provider calls, records the same `application-refused`
    // job row, conceals the Proposal from `clerk`, and projects the exact same
    // `applicationStatus` when target visibility alone is restored.
    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("concealed-auto-tombstoned-pre")
            .await;
    harness
        .set_farmer_number(&target_id, CHANGED_FARMER_NUMBER)
        .await;
    harness.set_target_lifecycle(&target_id, "tombstoned").await;
    assert!(harness.run_automatic_once().await);
    assert_eq!(harness.provider.calls(), 0);
    assert_eq!(harness.application_count(submitted.id()).await, 0);
    assert_eq!(harness.total_evidence_use_count().await, 0);
    assert_eq!(harness.application_job(&submitted).await, control_job);
    assert!(!harness.run_automatic_once().await);
    assert_eq!(harness.provider.calls(), 0);
    harness
        .assert_proposal_concealed_from_clerk(&submitted)
        .await;
    harness.set_target_lifecycle(&target_id, "active").await;
    let current = harness.read_proposal(&submitted).await;
    assert_eq!(current.application_status(), Some(&control_status));
    assert_eq!(
        serde_json::to_value(current.application_status().unwrap()).unwrap(),
        control_status_json
    );
    harness.finish().await;

    // Case 2 (characterization): target moved outside `clerk`'s row boundary
    // (`jurisdiction = zone-b`) with a drifted selector field.
    // `clerk`'s `Get` grant enforces `jurisdiction = zone-a`, so `zone-b`
    // conceals the Proposal from `clerk` with 404 resource.not-found. By
    // contrast, the built-in automatic executor runs under `system-proposal-apply`
    // (`ProposalAuthority::for_system`), which holds exact-target authority for
    // the frozen submission with no caller row boundaries (`rowBoundaries: []`).
    // The system executor therefore reads the active `zone-b` target, sends one
    // Evidence request with the frozen selector, detects selector drift, and
    // blocks the job for Rebase with no effects and no retained Evidence use.
    let (harness, submitted, target_id) =
        ProposalCommitEvidenceHarness::start_automatic_submitted("concealed-auto-boundary").await;
    assert!(
        harness
            .run_automatic_once_while_provider_paused(|| async {
                harness
                    .set_farmer_number(&target_id, CHANGED_FARMER_NUMBER)
                    .await;
                harness
                    .set_target_jurisdiction(&target_id, OTHER_JURISDICTION)
                    .await;
            })
            .await
    );
    harness.assert_single_provider_request(FARMER_NUMBER);
    assert_eq!(harness.application_count(submitted.id()).await, 0);
    assert_eq!(harness.total_evidence_use_count().await, 0);
    assert_eq!(
        harness.target_row_state(&target_id).await,
        TargetRowState {
            name: "Before".into(),
            farmer_number: CHANGED_FARMER_NUMBER.into(),
            jurisdiction: OTHER_JURISDICTION.into(),
            record_revision: 1,
            record_lifecycle: "active".into(),
        }
    );
    harness
        .assert_proposal_concealed_from_clerk(&submitted)
        .await;
    let rebase_job = AutomaticApplicationJob {
        state: "blocked".into(),
        attempt_count: 1,
        maximum_attempts: AUTOMATIC_MAXIMUM_ATTEMPTS,
        last_error_code: Some("application-rebase".into()),
        claim_token: None,
        application_id: None,
    };
    assert_eq!(harness.application_job(&submitted).await, rebase_job);
    assert!(!harness.run_automatic_once().await);
    assert_eq!(harness.provider.calls(), 1);
    assert_eq!(harness.application_job(&submitted).await, rebase_job);

    // A caller whose row boundary covers `zone-b` observes the system executor's
    // Rebase reading (distinct from the unmet-predicate `revise` control), while
    // `clerk` (`zone-a`) remains concealed behind 404.
    let zone_b = harness.client_for_jurisdiction(OTHER_JURISDICTION).await;
    let (read_status, read_body) =
        ProposalCommitEvidenceHarness::get_proposal_over_http(&zone_b.base_url, submitted.id())
            .await;
    assert_eq!(read_status, 200, "{read_body}");
    let observed: BRegProposal = serde_json::from_value(read_body).unwrap();
    assert_eq!(observed.state(), BRegProposalState::Submitted);
    assert_eq!(observed.status(), Some(BRegProposalStatus::AwaitingParty));
    assert_eq!(
        observed.application_status(),
        Some(&BRegProposalApplicationStatus {
            state: BRegProposalApplicationState::Blocked,
            mode: BRegProposalApplicationMode::Automatic,
            reason: Some(BRegProposalApplicationReason::ApplicationRefused),
            recovery: Some(BRegApplicationRecoveryHint::Rebase),
            automatic_retry: Some(BRegProposalAutomaticRetry {
                scheduled: false,
                attempts: 1,
                maximum_attempts: u16::try_from(AUTOMATIC_MAXIMUM_ATTEMPTS).unwrap(),
            }),
        })
    );
    assert_ne!(observed.application_status(), Some(&control_status));
    drop(zone_b);
    harness.finish().await;
}

/// A carried submission froze its Evidence rule, so the plan counts it when
/// the candidate names another configuration revision for the same
/// capability, and only then. Nothing asks Evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_open_proposal_report_counts_a_changed_evidence_configuration_revision() {
    use proposal_commit_evidence::{ProposalCommitEvidenceHarness, FARMER_NUMBER};
    use registry_breg::migration_plan::{OpenWorkMode, OpenWorkStatement};
    use registry_breg::open_work_report::open_proposal_impacts;
    use registry_breg::package::CompiledRegistryMigrationBaseline;
    use registry_breg::CompiledRegistry;

    let harness = ProposalCommitEvidenceHarness::start(false).await;
    let (draft, _) = harness
        .create_and_start(FARMER_NUMBER, "evidence-report")
        .await;
    harness
        .submit(&draft, "evidence-report-submit")
        .await
        .expect("submit succeeds");
    let fixture = &harness.fixture;
    let predecessor = CompiledRegistryMigrationBaseline::from_compiled(
        &fixture.identity.package_digest,
        &fixture.registry,
    );
    let statements = BTreeMap::from([(
        "correct-name".to_owned(),
        OpenWorkStatement {
            action: "correct-name".to_owned(),
            mode: OpenWorkMode::Continue,
            revisions: None,
        },
    )]);
    let edited = |edit: &dyn Fn(&mut Value)| -> CompiledRegistry {
        let mut model = serde_json::to_value(&*fixture.registry).unwrap();
        let action = model["actionInventory"]["actions"]
            .as_array_mut()
            .expect("the compiled model lists its Actions")
            .iter_mut()
            .find(|action| action["id"] == "correct-name")
            .unwrap();
        action["definitionRevision"] = json!(format!("sha256:{}", "e".repeat(64)));
        edit(action);
        serde_json::from_value(model).unwrap()
    };
    for (name, candidate, affected) in [
        ("the same Evidence rule", edited(&|_| {}), 0),
        (
            "another configuration revision",
            edited(&|action| {
                action["commitEvidence"][0]["capability"]["definition"]["configurationRevision"] =
                    json!(format!("sha256:{}", "d".repeat(64)));
            }),
            1,
        ),
        (
            "the capability no longer declared",
            edited(&|action| action["commitEvidence"] = json!([])),
            0,
        ),
    ] {
        let impacts = open_proposal_impacts(
            &fixture.database.admin,
            &candidate,
            Some(&predecessor),
            &fixture.identity,
            &statements,
        )
        .await
        .unwrap();
        assert_eq!(impacts.len(), 1, "{name}");
        assert_eq!(impacts[0].carried, 1, "{name}: {impacts:?}");
        assert_eq!(impacts[0].blocked, 0, "{name}: {impacts:?}");
        assert_eq!(
            impacts[0].evidence_revision_changed, affected,
            "{name}: {impacts:?}"
        );
    }
    assert_eq!(harness.provider.calls(), 0);
    harness.fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_apply_refuses_retired_or_missing_evaluation_contract() {
    for (label, contract) in [("absent", None), ("different", Some(2u32))] {
        let fixture = client_http::ClientFixture::start(
            registry(&["name", "status", "capacity", "jurisdiction"]),
            claims(),
        )
        .await;
        let (draft, _) = draft(&fixture, "open", 10, &format!("retired-contract-{label}")).await;
        let submitted = submit(&fixture, &draft, &format!("retired-submit-{label}"))
            .await
            .unwrap();
        let proposal_id = uuid::Uuid::parse_str(submitted.id()).unwrap();
        let row = fixture
            .database
            .admin
            .query_one(
                "SELECT action_id, snapshot FROM registry_internal.registry_proposal_submissions \
                  WHERE proposal_id=$1",
                &[&proposal_id],
            )
            .await
            .unwrap();
        let action_id: String = row.get(0);
        let stored_snapshot: Value = row.get(1);
        let mut typed_snapshot: breg::proposal_workflow::ProposalSnapshot =
            serde_json::from_value(stored_snapshot).unwrap();
        let proposal_key = breg::proposal_workflow::ProposalKey::new(
            breg::proposal_workflow::EntityId::new(action_id).unwrap(),
            breg::proposal_workflow::RecordId::new(submitted.id()).unwrap(),
        );
        typed_snapshot
            .with_evaluation_contract_for_test(&proposal_key, contract)
            .unwrap();
        let digest_str = typed_snapshot.effect_digest().as_str().to_owned();
        let snapshot = serde_json::to_value(&typed_snapshot).unwrap();
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_submissions \
                    SET snapshot=$2, effect_digest=$3 WHERE proposal_id=$1",
                &[&proposal_id, &snapshot, &digest_str],
            )
            .await
            .unwrap();

        let (status, problem) = raw_transition(
            &fixture,
            &submitted,
            "apply",
            json!({
                "submissionVersion": submitted.submission_version(),
                "effectDigest": digest_str,
            }),
            &format!("retired-apply-{label}"),
        )
        .await;
        assert_eq!(status, 410, "{label}: {problem}");
        assert_eq!(
            problem["code"].as_str(),
            Some("proposal.evaluation-contract-retired"),
            "{label}: {problem}"
        );
        fixture.finish().await;
    }
}

const RETIRED_CONTRACT_DETAIL: &str = "This submission was made before an upgrade that changed how guards are checked, so it can no longer be applied. File a new Proposal.";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_apply_refuses_legacy_pre_3522_snapshot_with_410() {
    for (label, mutate_evidence_only) in [("legacy-guard", false), ("legacy-evidence", true)] {
        let fixture = client_http::ClientFixture::start(
            registry(&["name", "status", "capacity", "jurisdiction"]),
            claims(),
        )
        .await;
        let (draft, record_id) =
            draft(&fixture, "open", 10, &format!("legacy-draft-{label}")).await;
        let submitted = submit(&fixture, &draft, &format!("legacy-submit-{label}"))
            .await
            .unwrap();
        let proposal_id = uuid::Uuid::parse_str(submitted.id()).unwrap();
        let row = fixture
            .database
            .admin
            .query_one(
                "SELECT snapshot, effect_digest FROM registry_internal.registry_proposal_submissions \
                  WHERE proposal_id=$1",
                &[&proposal_id],
            )
            .await
            .unwrap();
        let mut snapshot: Value = row.get(0);
        let digest_str: String = row.get(1);
        snapshot
            .as_object_mut()
            .expect("snapshot is object")
            .remove("evaluationContract");
        if mutate_evidence_only {
            snapshot["applicationPreconditions"]["evidence"] = json!([{
                "capability": "verify",
                "subjects": {},
                "requires": [{ "field": "status", "equals": "open" }]
            }]);
        } else {
            snapshot["applicationPreconditions"]["contract"][0] = json!({
                "input": "target",
                "recordType": "target",
                "revisionUnchanged": false,
                "reason": "target-not-open",
                "field": "status",
                "equals": "open",
                "currentDate": "on-or-after"
            });
            snapshot["applicationPreconditions"]["evidence"] = json!([{
                "capability": "verify",
                "subjects": {},
                "requires": [{ "field": "status", "equals": "open" }]
            }]);
        }
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_submissions \
                    SET snapshot=$2 WHERE proposal_id=$1",
                &[&proposal_id, &snapshot],
            )
            .await
            .unwrap();

        let (status, problem) = raw_transition(
            &fixture,
            &submitted,
            "apply",
            json!({
                "submissionVersion": submitted.submission_version(),
                "effectDigest": digest_str,
            }),
            &format!("legacy-apply-{label}"),
        )
        .await;
        assert_eq!(status, 410, "{label}: {problem}");
        assert_eq!(
            problem["code"].as_str(),
            Some("proposal.evaluation-contract-retired"),
            "{label}: {problem}"
        );
        assert_eq!(
            problem["detail"].as_str(),
            Some(RETIRED_CONTRACT_DETAIL),
            "{label}: {problem}"
        );

        // The retired submission cannot be cancelled either, so the detail
        // must not send the caller back to it.
        let (status, problem) = raw_transition(
            &fixture,
            &submitted,
            "cancel",
            json!({}),
            &format!("legacy-cancel-{label}"),
        )
        .await;
        assert_eq!(status, 410, "{label}: {problem}");
        assert_eq!(
            problem["detail"].as_str(),
            Some(RETIRED_CONTRACT_DETAIL),
            "{label}: {problem}"
        );

        // A new Proposal for the same target works while the retired one is open.
        let client = &fixture.http.client;
        let metadata = client.registry_contract(Some("clerk")).await.unwrap();
        let action = metadata
            .value
            .select_action("correct-name", "clerk")
            .unwrap();
        let input = BRegActionInvocationRequest::new(
            &action,
            map(json!({"target":record_id,"value":"Again","minimum":5})),
            None,
        )
        .unwrap();
        let replacement = client
            .start_proposal(&action, &input, &key(&format!("legacy-again-{label}")))
            .await
            .unwrap()
            .value;
        let replacement = submit(&fixture, &replacement, &format!("legacy-resubmit-{label}"))
            .await
            .unwrap();
        apply(&fixture, &replacement, &format!("legacy-reapply-{label}"))
            .await
            .unwrap();
        fixture.finish().await;
    }
}
