// SPDX-License-Identifier: Apache-2.0
//! Shared fixture for Proposal `commitGuards.evidence` PostgreSQL tests.
//!
//! Supports both manual and automatic application modes over the reviewed
//! `farmer-contracts.json` fixture, synthetic `EvidenceProvider`, and real
//! loopback HTTP via `ClientFixture::start_with_mutations`.

use super::action_evidence_provider::EvidenceProvider;
use super::client_http::{ClientFixture, ClientHttp};
use registry_breg::action_evidence::ActionEvidenceEvaluator;
use registry_breg::api::{VerifiedClaimValue, VerifiedRequestClaims};
use registry_breg::compiler::{compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_project_json, ModuleAssetSource};
use registry_breg::postgres::{PostgresRecordMutationService, RegistryLockKey};
use registry_breg::CompiledRegistry;
use registry_breg_client::{
    BRegActionInvocationRequest, BRegApplicationRecoveryHint, BRegAvailabilityReason,
    BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey, BRegProblemCode, BRegProposal,
    BRegProposalApplicationMode, BRegProposalApplicationReason, BRegProposalApplicationState,
    BRegProposalApplicationStatus, BRegProposalAutomaticRetry, BRegProposalState,
    BRegProposalStatus, BRegProposalTurn, BRegRecordFormat, BRegRecordOptions, BRegRecoveryHint,
    BaseRegistryClient, BaseRegistryClientConfig, BaseRegistryClientError, RegistryRecord,
};
use registry_evidence_client::RetainedEvidenceVerification;
use registry_platform_audit::AuditProfile;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

pub const FARMER_NUMBER: &str = "FR-12345";
pub const CHANGED_FARMER_NUMBER: &str = "FR-99999";
pub const INITIAL_JURISDICTION: &str = "zone-a";
pub const OTHER_JURISDICTION: &str = "zone-b";
pub const EVIDENCE_CAPABILITY_ID: &str = "farmer-status";
pub const EVIDENCE_REQUIREMENT: &str = "urn:example:farmer:status-v1";
pub const RETAINED_EVIDENCE_SCHEMA: &str = "registry.breg.proposal-commit-evidence-use/v1";
pub const AUTOMATIC_MAXIMUM_ATTEMPTS: i32 = 2;

pub fn claims_for_jurisdiction(jurisdiction: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "author",
        BTreeSet::from(["proposal:manage".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string(jurisdiction).unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap()
}

pub fn claims() -> VerifiedRequestClaims {
    claims_for_jurisdiction(INITIAL_JURISDICTION)
}

pub fn key(value: &str) -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(value).unwrap()
}

fn map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

pub fn farmer_contracts_asset() -> ModuleAssetSource {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../products/breg/acceptance/farmer-landholding-evidence/evidence/farmer-contracts.json",
    );
    let bytes = std::fs::read(&path).expect("reviewed farmer-contracts.json fixture is readable");
    ModuleAssetSource {
        module: None,
        path: "evidence/farmer-contracts.json".into(),
        bytes,
    }
}

pub fn project_source(automatic: bool) -> Value {
    let application = if automatic {
        json!({"mode": "automatic", "maximumAttempts": AUTOMATIC_MAXIMUM_ATTEMPTS})
    } else {
        json!({"mode": "manual"})
    };
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "proposal-commit-evidence-test",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://guard.example.test"
        },
        "datasets": {"directory": {}},
        "evidenceProviders": {
            "farmer-registry": {
                "contracts": "evidence/farmer-contracts.json",
                "subjectResolution": "trusted-provider-exact-selector"
            }
        },
        "recordTypes": {
            "target": {
                "primaryDataset": "directory",
                "route": "targets",
                "mutationMode": "mutable",
                "mutationPolicy": {"patch": "proposal-required"},
                "fields": [
                    {"id": "name", "type": "string", "required": true, "maximumLength": 64, "classification": "internal"},
                    {"id": "farmer-number", "apiName": "farmerNumber", "type": "string", "required": true, "minimumLength": 3, "maximumLength": 77, "classification": "restricted"},
                    {"id": "jurisdiction", "type": "string", "required": true, "maximumLength": 64, "classification": "internal"}
                ]
            }
        },
        "actions": {
            "correct-name": {
                "execution": {
                    "mode": "proposal",
                    "proposal": {
                        "review": {"type": "none"},
                        "application": application,
                        "retention": {"mode": "operator-erase"}
                    }
                },
                "inputs": [
                    {"id": "target", "type": "reference", "target": "target", "required": true, "classification": "internal"},
                    {"id": "value", "type": "string", "required": true, "maximumLength": 64, "classification": "internal"}
                ],
                "commitGuards": {
                    "evidence": [{
                        "id": EVIDENCE_CAPABILITY_ID,
                        "provider": "farmer-registry",
                        "requirement": EVIDENCE_REQUIREMENT,
                        "subjects": {
                            "farmer": {
                                "profile": "farmer-number-v1",
                                "selectors": {
                                    "farmer-number": {
                                        "type": "target-field",
                                        "input": "target",
                                        "field": "farmer-number"
                                    }
                                }
                            }
                        },
                        "when": {"output": "active", "equals": true},
                        "maximumObservationAgeSeconds": 60
                    }]
                },
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "name",
                        "target": {"fromInput": "target"},
                        "operation": "patch",
                        "set": {"name": {"fromInput": "value"}}
                    }]
                }
            }
        },
        "accessProfiles": {
            "clerk": {
                "default": true,
                "principalClaim": "sub",
                "requiredScopes": ["proposal:manage"],
                "requiredPurposes": ["registry-administration"],
                "permissions": {
                    "records": [{
                        "recordType": "target",
                        "operations": ["create", "get", "list"],
                        "readableFields": ["name", "farmer-number", "jurisdiction"],
                        "writableFields": ["name", "farmer-number", "jurisdiction"],
                        "rowBoundaries": [{"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}]
                    }],
                    "actions": [{
                        "action": "correct-name",
                        "operations": ["start"],
                        "targets": [{
                            "recordType": "target",
                            "rowBoundaries": [{"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}]
                        }]
                    }],
                    "proposals": [{
                        "action": "correct-name",
                        "operations": ["get", "list", "edit", "submit", "revise", "rebase", "retry", "cancel", "apply"],
                        "party": "owner",
                        "readableInputs": ["target", "value"],
                        "targets": [{
                            "recordType": "target",
                            "rowBoundaries": [{"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}]
                        }]
                    }]
                }
            }
        }
    })
}

pub fn registry(automatic: bool) -> CompiledRegistry {
    compile_source(project_source(automatic))
}

pub fn compile_source(source: Value) -> CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap())
        .expect("proposal commit-evidence project parses");
    let assets = [farmer_contracts_asset()];
    compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring)
        .expect("proposal commit-evidence project compiles")
}

pub struct RetainedEvidenceUse {
    pub application_id: Uuid,
    pub ordinal: i16,
    pub retained: Value,
    pub expires_after_creation: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct AutomaticApplicationJob {
    pub state: String,
    pub attempt_count: i32,
    pub maximum_attempts: i32,
    pub last_error_code: Option<String>,
    pub claim_token: Option<Uuid>,
    pub application_id: Option<Uuid>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ProposalStateRow {
    pub state: String,
    pub submission_version: i64,
    pub workflow_revision: i64,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct TargetRowState {
    pub name: String,
    pub farmer_number: String,
    pub jurisdiction: String,
    pub record_revision: i64,
    pub record_lifecycle: String,
}

pub struct ProposalCommitEvidenceHarness {
    pub fixture: ClientFixture,
    pub provider: EvidenceProvider,
    pub expected_outage_status: BRegProposalStatus,
}

impl ProposalCommitEvidenceHarness {
    pub async fn start(automatic: bool) -> Self {
        Self::start_with_registry(registry(automatic)).await
    }

    pub async fn start_with_registry(registry: CompiledRegistry) -> Self {
        let provider = EvidenceProvider::start().await;
        let provider_client = provider.client();
        let fixture = ClientFixture::start_with_mutations(registry, claims(), move |mutations| {
            mutations
                .with_evidence_evaluator(Arc::new(ActionEvidenceEvaluator::new(provider_client)))
        })
        .await;
        Self {
            fixture,
            provider,
            expected_outage_status: BRegProposalStatus::Processing,
        }
    }

    /// Start a manual Proposal harness, create a target with `FARMER_NUMBER`,
    /// start and submit a Proposal, and verify Submit never called Evidence.
    pub async fn start_manual_submitted(name: &str) -> (Self, BRegProposal, String) {
        let harness = Self::start(false).await;
        let (draft, target_id) = harness.create_and_start(FARMER_NUMBER, name).await;
        let submitted = harness
            .submit(&draft, &format!("{name}-submit"))
            .await
            .unwrap();
        assert_eq!(harness.provider.calls(), 0);
        (harness, submitted, target_id)
    }

    /// Start an automatic Proposal harness, submit a Proposal while the
    /// Evidence provider is unavailable, and verify Start and Submit called
    /// the provider zero times and queued one application job.
    pub async fn start_automatic_submitted(name: &str) -> (Self, BRegProposal, String) {
        let harness = Self::start(true).await;
        harness.provider.mode("unavailable");
        let (draft, target_id) = harness.create_and_start(FARMER_NUMBER, name).await;
        assert_eq!(harness.provider.calls(), 0);
        let submitted = harness
            .submit(&draft, &format!("{name}-submit"))
            .await
            .expect("automatic submit succeeds without contacting the Evidence provider");
        harness.provider.mode("");
        assert_eq!(harness.provider.calls(), 0);
        Self::assert_automatic_submitted_queued(&submitted);
        assert_eq!(
            harness.application_job(&submitted).await,
            AutomaticApplicationJob {
                state: "queued".into(),
                attempt_count: 0,
                maximum_attempts: AUTOMATIC_MAXIMUM_ATTEMPTS,
                last_error_code: None,
                claim_token: None,
                application_id: None,
            }
        );
        assert_eq!(harness.application_count(submitted.id()).await, 0);
        assert_eq!(harness.total_evidence_use_count().await, 0);
        (harness, submitted, target_id)
    }

    pub async fn run_automatic_once(&self) -> bool {
        self.fixture
            .mutations
            .run_automatic_proposal_once_for_test()
            .await
            .expect("automatic proposal worker cycle succeeds")
    }

    /// Pause the synthetic Evidence provider, run one automatic worker cycle
    /// under `timeout`, wait until the provider receives the Evidence request,
    /// let the Action deadline cancel the in-flight acquisition, then resume
    /// the provider so its handler task exits cleanly.
    pub async fn run_automatic_once_with_paused_provider_timeout(&self, timeout: Duration) -> bool {
        self.provider.pause();
        let worker = (*self.fixture.mutations)
            .clone()
            .with_action_timeout_for_test(timeout);
        let worker_task = tokio::spawn(async move {
            worker
                .run_automatic_proposal_once_for_test()
                .await
                .expect("automatic proposal worker cycle succeeds")
        });
        self.provider.wait_for_calls(1).await;
        let result = worker_task.await;
        self.provider.resume();
        result.unwrap()
    }

    pub async fn assert_application_lease_expired(&self, proposal: &BRegProposal, attempt: i32) {
        let proposal_uuid = Uuid::parse_str(proposal.id()).unwrap();
        let submission_version = i64::from(proposal.submission_version());
        let row = self
            .fixture
            .database
            .admin
            .query_one(
                "SELECT next_attempt_at <= clock_timestamp()
                 FROM registry_internal.registry_proposal_application_jobs
                 WHERE action_id = 'correct-name' AND proposal_id = $1 AND submission_version = $2
                   AND state = 'applying' AND claim_token IS NOT NULL AND attempt_count = $3",
                &[&proposal_uuid, &submission_version, &attempt],
            )
            .await
            .unwrap();
        assert!(row.get::<_, bool>(0), "worker still holds a live lease");
    }

    /// Move the automatic application job's `next_attempt_at` into the past
    /// with the admin connection so an eligible job can be claimed immediately.
    pub async fn make_application_job_due(&self, proposal: &BRegProposal) {
        let proposal_uuid = Uuid::parse_str(proposal.id()).unwrap();
        let submission_version = i64::from(proposal.submission_version());
        let updated = self
            .fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_application_jobs
                 SET next_attempt_at = transaction_timestamp() - interval '1 second'
                 WHERE action_id = 'correct-name' AND proposal_id = $1 AND submission_version = $2",
                &[&proposal_uuid, &submission_version],
            )
            .await
            .unwrap();
        assert_eq!(
            updated, 1,
            "expected exactly one automatic application job row to make due"
        );
    }

    async fn application_job_retry_delay_is_five_seconds(&self, proposal: &BRegProposal) -> bool {
        let proposal_uuid = Uuid::parse_str(proposal.id()).unwrap();
        let submission_version = i64::from(proposal.submission_version());
        self.fixture
            .database
            .admin
            .query_one(
                "SELECT next_attempt_at = updated_at + interval '5 seconds'
                 FROM registry_internal.registry_proposal_application_jobs
                 WHERE action_id = 'correct-name' AND proposal_id = $1 AND submission_version = $2",
                &[&proposal_uuid, &submission_version],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// A client against the same loopback router with retries disabled so
    /// 5xx refusals such as `action.evidence-failed` perform one exact attempt.
    fn single_attempt_client(&self) -> BaseRegistryClient {
        BaseRegistryClient::new(
            BaseRegistryClientConfig::new_without_peer_policy(
                self.fixture.http.base_url.parse().unwrap(),
            )
            .with_maximum_mutation_retries(0),
        )
        .expect("single-attempt loopback SDK config is valid")
    }

    pub async fn create_and_start(
        &self,
        farmer_number: &str,
        name: &str,
    ) -> (BRegProposal, String) {
        self.create_and_start_with(farmer_number, name, json!({}))
            .await
    }

    /// [`Self::create_and_start`], whose Proposal input also holds `inputs`.
    pub async fn create_and_start_with(
        &self,
        farmer_number: &str,
        name: &str,
        inputs: Value,
    ) -> (BRegProposal, String) {
        let client = &self.fixture.http.client;
        let metadata = client.registry_contract(Some("clerk")).await.unwrap();
        let BRegDirectWrite::Create(create) = metadata
            .value
            .select_direct_write("records.target.create", "clerk")
            .unwrap()
        else {
            panic!("expected direct create route for target");
        };
        let record = client
            .create_record(
                &create,
                &BRegCreateRequest::new(map(json!({
                    "name": "Before",
                    "farmerNumber": farmer_number,
                    "jurisdiction": INITIAL_JURISDICTION
                })))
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
        let mut input = map(json!({"target": record_id, "value": "After"}));
        input.extend(map(inputs));
        let input = BRegActionInvocationRequest::new(&action, input, None).unwrap();
        let draft = client
            .start_proposal(&action, &input, &key(name))
            .await
            .unwrap()
            .value;
        (draft, record_id)
    }

    pub async fn submit(
        &self,
        draft: &BRegProposal,
        key_name: &str,
    ) -> Result<BRegProposal, BaseRegistryClientError> {
        let client = &self.fixture.http.client;
        let prepared = client
            .prepare_proposal(draft, "submit", json!({}), &key(key_name))
            .unwrap();
        client.execute_proposal(&prepared).await.map(|v| v.value)
    }

    pub async fn rebase(
        &self,
        proposal: &BRegProposal,
        target_id: &str,
        value: &str,
        key_name: &str,
    ) -> BRegProposal {
        let client = &self.fixture.http.client;
        let prepared = client
            .prepare_proposal(
                proposal,
                "rebase",
                json!({"input": {"target": target_id, "value": value}}),
                &key(key_name),
            )
            .unwrap();
        client.execute_proposal(&prepared).await.unwrap().value
    }

    pub async fn apply_once(
        &self,
        submitted: &BRegProposal,
        key_name: &str,
    ) -> Result<BRegProposal, BaseRegistryClientError> {
        let client = self.single_attempt_client();
        let prepared = client
            .prepare_proposal(
                submitted,
                "apply",
                json!({
                    "submissionVersion": submitted.submission_version(),
                    "effectDigest": submitted.effect_digest().unwrap()
                }),
                &key(key_name),
            )
            .unwrap();
        client.execute_proposal(&prepared).await.map(|v| v.value)
    }

    pub fn assert_refusal_without_answer(&self, before: usize, reason: &str, selector: &str) {
        let entries = self.fixture.audit_capture.entries();
        let attempt = &entries[before..];
        assert_eq!(attempt.len(), 2);
        assert_eq!(attempt[0]["record"]["phase"], "attempt");
        assert_eq!(attempt[1]["correlation"], attempt[0]["correlation"]);
        assert_eq!(attempt[1]["record"]["phase"], "refusal");
        assert_eq!(attempt[1]["record"]["refusalReason"], reason);
        assert!(!serde_json::to_string(attempt).unwrap().contains(selector));
    }

    /// The journal of a leased automatic Apply that an Evidence answer refused
    /// for good: the attempt, the terminal refused entry the Apply
    /// transaction commits with the block, and the refusal, as every other
    /// refused Apply writes them, with no Evidence value.
    pub fn assert_automatic_refusal_audit(&self, before: usize, reason: &str, selector: &str) {
        let entries = self.fixture.audit_capture.entries();
        let attempt = &entries[before..];
        assert_eq!(attempt.len(), 3, "{attempt:?}");
        assert_eq!(attempt[0]["record"]["phase"], "attempt");
        assert_eq!(attempt[1]["record"]["phase"], "terminal");
        assert_eq!(attempt[1]["record"]["outcome"], "refused");
        assert_eq!(attempt[2]["record"]["phase"], "refusal");
        assert_eq!(attempt[2]["record"]["refusalReason"], reason);
        for entry in &attempt[1..] {
            assert_eq!(entry["correlation"], attempt[0]["correlation"]);
        }
        assert!(!serde_json::to_string(attempt).unwrap().contains(selector));
    }

    pub async fn assert_fresh_manual_apply(&self, submitted: &BRegProposal) {
        let applied = self.apply_once(submitted, "manual-retry").await.unwrap();
        self.assert_provider_requests(&[FARMER_NUMBER, FARMER_NUMBER]);
        assert_eq!(applied.state(), BRegProposalState::Applied);
        assert_eq!(self.application_count(submitted.id()).await, 1);
        assert_eq!(self.total_evidence_use_count().await, 1);
    }

    pub async fn apply_over_http(&self, submitted: &BRegProposal, key_name: &str) -> (u16, Value) {
        Self::replay_apply_over_http(&self.fixture.http.base_url, submitted, key_name).await
    }

    pub async fn apply_over_http_bytes(
        &self,
        submitted: &BRegProposal,
        key_name: &str,
    ) -> (u16, Vec<u8>) {
        Self::replay_apply_over_http_bytes(&self.fixture.http.base_url, submitted, key_name).await
    }

    /// Pause the synthetic Evidence provider, start one manual HTTP Apply until
    /// it sends its Evidence request, run `while_paused` before the provider
    /// answers, then resume and return the raw HTTP status and body bytes.
    pub async fn apply_while_provider_paused<F, Fut>(
        &self,
        submitted: &BRegProposal,
        key_name: &str,
        while_paused: F,
    ) -> (u16, Vec<u8>)
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = ()>,
    {
        self.provider.pause();
        let base_url = self.fixture.http.base_url.clone();
        let submitted = submitted.clone();
        let key_name = key_name.to_owned();
        let apply_task = tokio::spawn(async move {
            Self::replay_apply_over_http_bytes(&base_url, &submitted, &key_name).await
        });
        self.provider.wait_for_calls(1).await;
        while_paused().await;
        self.provider.resume();
        apply_task.await.unwrap()
    }

    /// Pause the synthetic Evidence provider, run one automatic worker cycle
    /// until it sends its Evidence request, run `while_paused` before the
    /// provider answers, then resume and return whether the worker claimed work.
    pub async fn run_automatic_once_while_provider_paused<F, Fut>(&self, while_paused: F) -> bool
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = ()>,
    {
        let next_call = self.provider.calls() + 1;
        self.provider.pause();
        let mutations = Arc::clone(&self.fixture.mutations);
        let worker_task = tokio::spawn(async move {
            mutations
                .run_automatic_proposal_once_for_test()
                .await
                .expect("automatic proposal worker cycle succeeds")
        });
        self.provider.wait_for_calls(next_call).await;
        while_paused().await;
        self.provider.resume();
        worker_task.await.unwrap()
    }

    pub async fn client_for_jurisdiction(&self, jurisdiction: &str) -> ClientHttp {
        self.fixture
            .client_for(claims_for_jurisdiction(jurisdiction))
            .await
    }

    pub async fn get_proposal_over_http(base_url: &str, proposal_id: &str) -> (u16, Value) {
        let response = registry_platform_httputil::reqwest_client()
            .get(format!("{base_url}/v1/proposals/{proposal_id}"))
            .query(&[("accessProfile", "clerk")])
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap())
    }

    pub async fn assert_proposal_concealed_from_clerk(&self, proposal: &BRegProposal) {
        let err = self
            .fixture
            .http
            .client
            .read_proposal(proposal)
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(404));
        assert_eq!(err.problem_code(), Some(BRegProblemCode::ResourceNotFound));
        assert_eq!(err.problem_code_str(), Some("resource.not-found"));

        let (status, body) =
            Self::get_proposal_over_http(&self.fixture.http.base_url, proposal.id()).await;
        assert_eq!(status, 404, "{body}");
        assert_eq!(body["code"], "resource.not-found");
        assert!(body.get("guardReason").is_none(), "{body}");
        assert!(body.get("fieldPath").is_none(), "{body}");
        assert!(body.get("failedCheck").is_none(), "{body}");
        let serialized = body.to_string();
        assert!(!serialized.contains(FARMER_NUMBER), "{body}");
        assert!(!serialized.contains(CHANGED_FARMER_NUMBER), "{body}");
        assert!(!serialized.contains(OTHER_JURISDICTION), "{body}");
    }

    pub async fn read_proposal(&self, proposal: &BRegProposal) -> BRegProposal {
        self.fixture
            .http
            .client
            .read_proposal(proposal)
            .await
            .unwrap()
            .value
    }

    pub async fn read_target(&self, record_id: &str) -> RegistryRecord {
        let options = BRegRecordOptions::default()
            .access_profile("clerk")
            .unwrap();
        self.fixture
            .http
            .client
            .get_record("targets", record_id, &options)
            .await
            .unwrap()
            .value
            .data
    }

    /// Mutate only the frozen Evidence selector field on the target row without
    /// changing `record_revision`.
    pub async fn set_farmer_number(&self, record_id: &str, farmer_number: &str) {
        let entity = &self.fixture.registry.entities()["target"];
        self.fixture
            .database
            .admin
            .execute(
                &format!(
                    "UPDATE registry_data.\"{}\" SET \"{}\" = $2 WHERE record_id = $1::text::uuid",
                    entity.physical_table, entity.fields["farmer-number"].physical_name
                ),
                &[&record_id, &farmer_number],
            )
            .await
            .unwrap();
    }

    /// Mutate only `jurisdiction` on the target row without changing
    /// `record_revision` or touching Proposal or application-job tables.
    pub async fn set_target_jurisdiction(&self, record_id: &str, jurisdiction: &str) {
        let entity = &self.fixture.registry.entities()["target"];
        self.fixture
            .database
            .admin
            .execute(
                &format!(
                    "UPDATE registry_data.\"{}\" SET \"{}\" = $2 WHERE record_id = $1::text::uuid",
                    entity.physical_table, entity.fields["jurisdiction"].physical_name
                ),
                &[&record_id, &jurisdiction],
            )
            .await
            .unwrap();
    }

    /// Mutate only `record_lifecycle` (`active` or `tombstoned`) on the target
    /// row without touching Proposal or application-job tables.
    pub async fn set_target_lifecycle(&self, record_id: &str, lifecycle: &str) {
        let entity = &self.fixture.registry.entities()["target"];
        self.fixture
            .database
            .admin
            .execute(
                &format!(
                    "UPDATE registry_data.\"{}\" SET record_lifecycle = $2 WHERE record_id = $1::text::uuid",
                    entity.physical_table
                ),
                &[&record_id, &lifecycle],
            )
            .await
            .unwrap();
    }

    pub async fn target_row_state(&self, record_id: &str) -> TargetRowState {
        let entity = &self.fixture.registry.entities()["target"];
        let row = self
            .fixture
            .database
            .admin
            .query_one(
                &format!(
                    "SELECT \"{}\", \"{}\", \"{}\", record_revision, record_lifecycle
                     FROM registry_data.\"{}\"
                     WHERE record_id = $1::text::uuid",
                    entity.fields["name"].physical_name,
                    entity.fields["farmer-number"].physical_name,
                    entity.fields["jurisdiction"].physical_name,
                    entity.physical_table,
                ),
                &[&record_id],
            )
            .await
            .unwrap();
        TargetRowState {
            name: row.get(0),
            farmer_number: row.get(1),
            jurisdiction: row.get(2),
            record_revision: row.get(3),
            record_lifecycle: row.get(4),
        }
    }

    pub async fn proposal_state(&self, proposal_id: &str) -> ProposalStateRow {
        let proposal_uuid = Uuid::parse_str(proposal_id).unwrap();
        let row = self
            .fixture
            .database
            .admin
            .query_one(
                "SELECT state, submission_version, workflow_revision, blocked_reason
                 FROM registry_internal.registry_proposal_state
                 WHERE action_id = 'correct-name' AND proposal_id = $1",
                &[&proposal_uuid],
            )
            .await
            .unwrap();
        ProposalStateRow {
            state: row.get(0),
            submission_version: row.get(1),
            workflow_revision: row.get(2),
            blocked_reason: row.get(3),
        }
    }

    pub async fn application_count(&self, proposal_id: &str) -> i64 {
        let proposal_uuid = Uuid::parse_str(proposal_id).unwrap();
        self.fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_proposal_applications WHERE proposal_id = $1",
                &[&proposal_uuid],
            )
            .await
            .unwrap()
            .get(0)
    }

    pub async fn application_job(&self, proposal: &BRegProposal) -> AutomaticApplicationJob {
        let proposal_uuid = Uuid::parse_str(proposal.id()).unwrap();
        let submission_version = i64::from(proposal.submission_version());
        let rows = self
            .fixture
            .database
            .admin
            .query(
                "SELECT action_id, submission_version, state, attempt_count, maximum_attempts,
                        last_error_code, claim_token, application_id
                 FROM registry_internal.registry_proposal_application_jobs
                 WHERE proposal_id = $1 AND submission_version = $2",
                &[&proposal_uuid, &submission_version],
            )
            .await
            .unwrap();
        assert_eq!(
            rows.len(),
            1,
            "expected exactly one automatic application job row for proposal submission version {submission_version}"
        );
        let row = &rows[0];
        assert_eq!(row.get::<_, String>(0), "correct-name");
        assert_eq!(row.get::<_, i64>(1), submission_version);
        AutomaticApplicationJob {
            state: row.get(2),
            attempt_count: row.get(3),
            maximum_attempts: row.get(4),
            last_error_code: row.get(5),
            claim_token: row.get(6),
            application_id: row.get(7),
        }
    }

    pub fn assert_single_provider_request(&self, expected_farmer_number: &str) {
        self.assert_provider_requests(&[expected_farmer_number]);
    }

    pub fn assert_provider_requests(&self, expected_farmer_numbers: &[&str]) {
        assert_eq!(self.provider.calls(), expected_farmer_numbers.len());
        let requests = self.provider.requests();
        assert_eq!(requests.len(), expected_farmer_numbers.len());
        let mut nonces = BTreeSet::new();
        for (request, expected) in requests.iter().zip(expected_farmer_numbers) {
            assert_eq!(request["requirement"], EVIDENCE_REQUIREMENT);
            assert_eq!(
                request["subjects"][0]["selector"]["values"]["farmer-number"],
                *expected
            );
            let nonce = request["requestNonce"]
                .as_str()
                .expect("provider request carries requestNonce");
            assert!(!nonce.is_empty());
            assert!(
                nonces.insert(nonce.to_owned()),
                "each provider request must carry a distinct requestNonce"
            );
        }
    }

    pub async fn evidence_uses(&self, proposal_id: &str) -> Vec<RetainedEvidenceUse> {
        let proposal_uuid = Uuid::parse_str(proposal_id).unwrap();
        let rows = self
            .fixture
            .database
            .admin
            .query(
                "SELECT u.application_id, u.ordinal, u.retained, (u.expires_at > u.created_at)
                 FROM registry_internal.registry_proposal_evidence_uses u
                 JOIN registry_internal.registry_proposal_applications a
                   ON a.application_id = u.application_id
                 WHERE a.proposal_id = $1
                 ORDER BY u.ordinal",
                &[&proposal_uuid],
            )
            .await
            .unwrap();
        rows.into_iter()
            .map(|row| RetainedEvidenceUse {
                application_id: row.get(0),
                ordinal: row.get(1),
                retained: row.get(2),
                expires_after_creation: row.get(3),
            })
            .collect()
    }

    pub async fn total_evidence_use_count(&self) -> i64 {
        self.fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_proposal_evidence_uses",
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }

    pub async fn assert_runtime_cannot_read_or_delete_evidence_uses(&self) {
        let runtime = self.fixture.pool.get_for_test().await.unwrap();
        let select_err = match runtime
            .query(
                "SELECT retained FROM registry_internal.registry_proposal_evidence_uses",
                &[],
            )
            .await
        {
            Ok(rows) => panic!(
                "runtime role must not read protected proposal evidence uses (returned {} row(s))",
                rows.len()
            ),
            Err(error) => error,
        };
        assert_eq!(
            select_err.code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE),
            "runtime SELECT on protected proposal evidence uses must fail with SQLSTATE 42501"
        );
        let delete_err = match runtime
            .execute(
                "DELETE FROM registry_internal.registry_proposal_evidence_uses",
                &[],
            )
            .await
        {
            Ok(count) => panic!(
                "runtime role must not delete protected proposal evidence uses (deleted {count} row(s))"
            ),
            Err(error) => error,
        };
        assert_eq!(
            delete_err.code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE),
            "runtime DELETE on protected proposal evidence uses must fail with SQLSTATE 42501"
        );
    }

    pub fn assert_retained_use_valid(retained: &Value, forbidden_selector: &str) {
        assert_eq!(retained["schema"], RETAINED_EVIDENCE_SCHEMA);
        assert_eq!(retained["capability"], EVIDENCE_CAPABILITY_ID);
        assert_eq!(retained["trustBinding"], "synthetic-trust-v1");
        assert_eq!(
            retained["subjectResolution"],
            "trusted-provider-exact-selector"
        );
        let signed = retained["signedResponse"]
            .as_str()
            .expect("retained evidence carries signedResponse");
        assert!(signed.contains("signature"));
        let verification: RetainedEvidenceVerification =
            serde_json::from_value(retained["verification"].clone())
                .expect("retained evidence carries valid verification metadata");
        verification
            .verify(signed.as_bytes())
            .expect("retained signed response verifies offline");
        let serialized = retained.to_string();
        assert!(!serialized.contains("synthetic-test-token"));
        assert!(!serialized.contains(forbidden_selector));
    }

    pub fn assert_manual_submitted_unblocked(current: &BRegProposal) {
        assert_eq!(current.state(), BRegProposalState::Submitted);
        assert_eq!(current.status(), Some(BRegProposalStatus::Processing));
        assert_eq!(current.blocked_reason(), None);
        assert!(current.application().is_none());
        let status = current
            .application_status()
            .expect("submitted proposal reports applicationStatus");
        assert_eq!(status.state, BRegProposalApplicationState::Pending);
        assert_eq!(status.mode, BRegProposalApplicationMode::Manual);
        assert_eq!(status.reason, None);
        assert_eq!(status.recovery, None);
    }

    /// Assert a refused Apply left the target record at revision 1 and
    /// persisted no application or retained Evidence use.
    pub async fn assert_refusal_left_no_effects_or_retained_use(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        expected_farmer_number: &str,
    ) {
        let record = self.read_target(target_id).await;
        assert_eq!(record.domain_data["name"], "Before");
        assert_eq!(record.domain_data["farmerNumber"], expected_farmer_number);
        assert_eq!(record.revision_id, "1");
        assert_eq!(self.application_count(submitted.id()).await, 0);
        assert_eq!(self.total_evidence_use_count().await, 0);
    }

    /// Assert a refused manual Apply left the target record at revision 1,
    /// persisted no application or retained Evidence use, and kept the
    /// Proposal submitted and unblocked.
    pub async fn assert_manual_refusal_had_no_effect(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        expected_farmer_number: &str,
    ) {
        self.assert_refusal_left_no_effects_or_retained_use(
            submitted,
            target_id,
            expected_farmer_number,
        )
        .await;
        let current = self.read_proposal(submitted).await;
        Self::assert_manual_submitted_unblocked(&current);
    }

    /// Assert a manual Apply whose Evidence answer BReg did not accept wrote
    /// nothing and left the submission waiting for staff, who apply again.
    /// The submission itself carries no block, and `before` is its stored
    /// state from before the Apply.
    pub async fn assert_manual_held_for_retry(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        before: &ProposalStateRow,
    ) -> BRegProposal {
        self.assert_refusal_left_no_effects_or_retained_use(submitted, target_id, FARMER_NUMBER)
            .await;
        assert_eq!(
            self.proposal_state(submitted.id()).await,
            ProposalStateRow {
                state: before.state.clone(),
                submission_version: before.submission_version,
                workflow_revision: before.workflow_revision + 1,
                blocked_reason: None,
            }
        );
        let current = self.read_proposal(submitted).await;
        assert_eq!(current.state(), BRegProposalState::Submitted);
        assert_eq!(current.blocked_reason(), Some("evidence-not-accepted"));
        assert_eq!(current.effect_digest(), submitted.effect_digest());
        assert_eq!(current.status(), Some(self.expected_outage_status));
        assert_eq!(current.turn(), Some(BRegProposalTurn::Official));
        assert_eq!(
            current.application_status(),
            Some(&BRegProposalApplicationStatus {
                state: BRegProposalApplicationState::Blocked,
                mode: BRegProposalApplicationMode::Manual,
                reason: Some(BRegProposalApplicationReason::EvidenceNotAccepted),
                recovery: Some(BRegApplicationRecoveryHint::Retry),
                automatic_retry: None,
            })
        );
        assert!(
            current
                .link("apply")
                .expect("a held manual Proposal keeps its apply link")
                .availability()
                .expect("the apply link reports availability")
                .available,
            "applying again is the way on"
        );
        current
    }

    /// Assert a refused manual Apply left no effects or retained Evidence use
    /// and blocked the Proposal for Rebase.
    pub async fn assert_manual_blocked_for_rebase(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        expected_farmer_number: &str,
    ) -> BRegProposal {
        self.assert_refusal_left_no_effects_or_retained_use(
            submitted,
            target_id,
            expected_farmer_number,
        )
        .await;
        let current = self.read_proposal(submitted).await;
        assert_eq!(current.state(), BRegProposalState::Submitted);
        assert_eq!(current.status(), Some(BRegProposalStatus::AwaitingParty));
        assert_eq!(current.blocked_reason(), Some("application-rebase"));
        assert!(current.application().is_none());
        assert_eq!(
            current.application_status(),
            Some(&BRegProposalApplicationStatus {
                state: BRegProposalApplicationState::Blocked,
                mode: BRegProposalApplicationMode::Manual,
                reason: Some(BRegProposalApplicationReason::ApplicationRefused),
                recovery: Some(BRegApplicationRecoveryHint::Rebase),
                automatic_retry: None,
            })
        );
        let apply_availability = current
            .link("apply")
            .expect("blocked manual proposal keeps apply link")
            .availability()
            .expect("apply link reports availability");
        assert!(!apply_availability.available);
        assert_eq!(
            apply_availability.reason,
            Some(BRegAvailabilityReason::StaleRevision)
        );
        assert_eq!(apply_availability.recovery, Some(BRegRecoveryHint::Rebase));
        let rebase_availability = current
            .link("rebase")
            .expect("blocked manual proposal offers rebase link")
            .availability()
            .expect("rebase link reports availability");
        assert!(rebase_availability.available);
        assert_eq!(rebase_availability.reason, None);
        assert_eq!(rebase_availability.recovery, None);
        current
    }

    pub fn assert_automatic_submitted_queued(current: &BRegProposal) {
        assert_eq!(current.state(), BRegProposalState::Submitted);
        assert_eq!(current.status(), Some(BRegProposalStatus::Processing));
        assert_eq!(current.blocked_reason(), None);
        assert!(current.application().is_none());
        let status = current
            .application_status()
            .expect("submitted automatic proposal reports applicationStatus");
        assert_eq!(status.state, BRegProposalApplicationState::Pending);
        assert_eq!(status.mode, BRegProposalApplicationMode::Automatic);
        assert_eq!(status.reason, None);
        assert_eq!(status.recovery, None);
        assert_eq!(
            status.automatic_retry,
            Some(BRegProposalAutomaticRetry {
                scheduled: true,
                attempts: 0,
                maximum_attempts: u16::try_from(AUTOMATIC_MAXIMUM_ATTEMPTS).unwrap(),
            })
        );
    }

    /// Assert a refused automatic Apply left the target record at revision 1,
    /// persisted no application or retained Evidence use, kept the Proposal
    /// submitted, and recorded one failed attempt with no live claim.
    pub async fn assert_automatic_refusal_had_no_effect(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        expected_farmer_number: &str,
    ) -> (BRegProposal, AutomaticApplicationJob) {
        self.assert_refusal_left_no_effects_or_retained_use(
            submitted,
            target_id,
            expected_farmer_number,
        )
        .await;

        let job = self.application_job(submitted).await;
        assert_ne!(job.state, "applied");
        assert_ne!(job.state, "applying");
        assert_eq!(job.attempt_count, 1);
        assert_eq!(job.maximum_attempts, AUTOMATIC_MAXIMUM_ATTEMPTS);
        assert_eq!(job.claim_token, None);
        assert_eq!(job.application_id, None);
        assert!(job.last_error_code.is_some());

        let current = self.read_proposal(submitted).await;
        assert_eq!(current.state(), BRegProposalState::Submitted);
        assert!(current.application().is_none());
        let status = current
            .application_status()
            .expect("open automatic proposal reports applicationStatus");
        assert_eq!(status.mode, BRegProposalApplicationMode::Automatic);
        assert_ne!(status.state, BRegProposalApplicationState::Applied);
        assert_ne!(status.state, BRegProposalApplicationState::Applying);
        assert_eq!(
            current.blocked_reason().is_some(),
            status.state == BRegProposalApplicationState::Blocked,
            "only a blocked application names a reason: {current:?}"
        );
        let retry = status
            .automatic_retry
            .as_ref()
            .expect("open automatic proposal reports automaticRetry");
        assert_eq!(retry.attempts, 1);
        assert_eq!(
            retry.maximum_attempts,
            u16::try_from(AUTOMATIC_MAXIMUM_ATTEMPTS).unwrap()
        );
        (current, job)
    }

    pub async fn assert_automatic_evidence_fault_held(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
    ) {
        self.assert_blocked_evidence_not_accepted(submitted, target_id, 1, 1)
            .await;
    }

    pub async fn assert_blocked_dependency_outage(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        attempts: i32,
        provider_calls: usize,
    ) -> BRegProposal {
        self.assert_blocked_for_official_retry(
            submitted,
            target_id,
            attempts,
            provider_calls,
            BRegProposalApplicationReason::DependencyOutage,
        )
        .await
    }

    pub async fn assert_blocked_evidence_not_accepted(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        attempts: i32,
        provider_calls: usize,
    ) -> BRegProposal {
        self.assert_blocked_for_official_retry(
            submitted,
            target_id,
            attempts,
            provider_calls,
            BRegProposalApplicationReason::EvidenceNotAccepted,
        )
        .await
    }

    /// The job holds for an official's Retry: blocked with no live claim,
    /// business write, application, retained use or scheduled retry. The job
    /// code and the status reason are the same kebab-case value.
    pub async fn assert_blocked_for_official_retry(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        attempts: i32,
        provider_calls: usize,
        reason: BRegProposalApplicationReason,
    ) -> BRegProposal {
        let code = serde_json::to_value(reason).unwrap();
        self.assert_provider_requests(&vec![FARMER_NUMBER; provider_calls]);
        self.assert_refusal_left_no_effects_or_retained_use(submitted, target_id, FARMER_NUMBER)
            .await;
        let job = self.application_job(submitted).await;
        assert_eq!(job.state, "blocked");
        assert_eq!(job.attempt_count, attempts);
        assert_eq!(job.last_error_code.as_deref(), code.as_str());
        assert_eq!(job.claim_token, None);
        assert_eq!(job.application_id, None);
        if attempts <= AUTOMATIC_MAXIMUM_ATTEMPTS {
            assert_eq!(job.maximum_attempts, AUTOMATIC_MAXIMUM_ATTEMPTS);
        }
        let current = self.read_proposal(submitted).await;
        assert_eq!(current.state(), BRegProposalState::Submitted);
        assert_eq!(current.blocked_reason(), code.as_str());
        assert!(current.application().is_none());
        assert_eq!(current.submission_version(), submitted.submission_version());
        assert_eq!(current.effect_digest(), submitted.effect_digest());
        assert_eq!(current.status(), Some(self.expected_outage_status));
        assert_eq!(current.turn(), Some(BRegProposalTurn::Official));
        assert_eq!(
            current.application_status(),
            Some(&BRegProposalApplicationStatus {
                state: BRegProposalApplicationState::Blocked,
                mode: BRegProposalApplicationMode::Automatic,
                reason: Some(reason),
                recovery: Some(BRegApplicationRecoveryHint::Retry),
                automatic_retry: Some(BRegProposalAutomaticRetry {
                    scheduled: false,
                    attempts: u16::try_from(attempts).unwrap(),
                    maximum_attempts: u16::try_from(job.maximum_attempts).unwrap(),
                }),
            })
        );
        self.assert_no_automatic_retry(submitted, target_id, &job)
            .await;
        current
    }

    pub async fn assert_no_automatic_retry(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        job: &AutomaticApplicationJob,
    ) {
        // Check both the immediate cycle and one past the retry delay.
        let calls = self.provider.calls();
        assert!(!self.run_automatic_once().await);
        assert_eq!(self.provider.calls(), calls);
        assert_eq!(&self.application_job(submitted).await, job);
        assert_eq!(self.application_count(submitted.id()).await, 0);
        assert_eq!(self.total_evidence_use_count().await, 0);

        self.make_application_job_due(submitted).await;
        assert!(!self.run_automatic_once().await);
        assert_eq!(self.provider.calls(), calls);
        assert_eq!(&self.application_job(submitted).await, job);
        self.assert_refusal_left_no_effects_or_retained_use(submitted, target_id, FARMER_NUMBER)
            .await;
    }

    /// Assert a refused automatic Apply left no effects or retained Evidence
    /// use, blocked the job with `application-rebase`, and exposes the blocked
    /// Rebase reading.
    pub async fn assert_automatic_blocked_for_rebase(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        expected_farmer_number: &str,
    ) -> (BRegProposal, AutomaticApplicationJob) {
        let (current, job) = self
            .assert_automatic_refusal_had_no_effect(submitted, target_id, expected_farmer_number)
            .await;
        assert_eq!(
            job,
            AutomaticApplicationJob {
                state: "blocked".into(),
                attempt_count: 1,
                maximum_attempts: AUTOMATIC_MAXIMUM_ATTEMPTS,
                last_error_code: Some("application-rebase".into()),
                claim_token: None,
                application_id: None,
            }
        );
        assert_eq!(current.status(), Some(BRegProposalStatus::AwaitingParty));
        assert_eq!(
            current.application_status(),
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
        let rebase_availability = current
            .link("rebase")
            .expect("blocked automatic proposal offers rebase link")
            .availability()
            .expect("rebase link reports availability");
        assert!(rebase_availability.available);
        assert_eq!(rebase_availability.reason, None);
        assert_eq!(rebase_availability.recovery, None);
        (current, job)
    }

    /// Assert a transient Evidence outage left no effects or retained Evidence
    /// use, requeued the automatic application job as `dependency-outage` with
    /// a 5 second retry delay, exposes the R3 pending retry reading, and does
    /// not re-claim on an immediate second worker cycle.
    pub async fn assert_automatic_requeued_for_dependency_outage(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        expected_farmer_number: &str,
        expected_provider_calls: usize,
    ) {
        let (current, job) = self
            .assert_automatic_refusal_had_no_effect(submitted, target_id, expected_farmer_number)
            .await;
        assert_eq!(
            job,
            AutomaticApplicationJob {
                state: "queued".into(),
                attempt_count: 1,
                maximum_attempts: AUTOMATIC_MAXIMUM_ATTEMPTS,
                last_error_code: Some("dependency-outage".into()),
                claim_token: None,
                application_id: None,
            }
        );
        assert!(
            self.application_job_retry_delay_is_five_seconds(submitted)
                .await,
            "requeued outage job must schedule its next attempt 5 seconds after update"
        );
        let blocked_reason: Option<String> = self
            .fixture
            .database
            .admin
            .query_one(
                "SELECT blocked_reason FROM registry_internal.registry_proposal_state
                  WHERE proposal_id=$1",
                &[&uuid::Uuid::parse_str(submitted.id()).unwrap()],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(blocked_reason, None, "an outage never blocks the Proposal");
        assert_eq!(current.status(), Some(self.expected_outage_status));
        assert_eq!(current.turn(), Some(BRegProposalTurn::Nobody));
        let expected_status = BRegProposalApplicationStatus {
            state: BRegProposalApplicationState::Pending,
            mode: BRegProposalApplicationMode::Automatic,
            reason: Some(BRegProposalApplicationReason::DependencyOutage),
            recovery: Some(BRegApplicationRecoveryHint::Retry),
            automatic_retry: Some(BRegProposalAutomaticRetry {
                scheduled: true,
                attempts: 1,
                maximum_attempts: u16::try_from(AUTOMATIC_MAXIMUM_ATTEMPTS).unwrap(),
            }),
        };
        assert_eq!(current.application_status(), Some(&expected_status));
        assert_eq!(
            serde_json::to_value(current.application_status().unwrap()).unwrap(),
            json!({
                "mode": "automatic",
                "state": "pending",
                "reason": "dependency-outage",
                "recovery": "retry",
                "automaticRetry": {
                    "scheduled": true,
                    "attempts": 1,
                    "maximumAttempts": AUTOMATIC_MAXIMUM_ATTEMPTS,
                }
            })
        );

        assert!(!self.run_automatic_once().await);
        assert_eq!(self.provider.calls(), expected_provider_calls);
        assert_eq!(self.application_job(submitted).await, job);
        assert_eq!(self.application_count(submitted.id()).await, 0);
        assert_eq!(self.total_evidence_use_count().await, 0);
    }

    /// Assert an automatic Proposal applied once after `expected_attempts`,
    /// retained one verified Evidence use without persisting the selector, and
    /// does not duplicate on a further worker cycle.
    pub async fn assert_automatic_applied_once(
        &self,
        submitted: &BRegProposal,
        target_id: &str,
        expected_farmer_number: &str,
        expected_attempts: i32,
        expected_provider_calls: usize,
    ) {
        let record = self.read_target(target_id).await;
        assert_eq!(record.domain_data["name"], "After");
        assert_eq!(record.domain_data["farmerNumber"], expected_farmer_number);
        assert_eq!(record.revision_id, "2");

        let applied = self.read_proposal(submitted).await;
        assert_eq!(applied.state(), BRegProposalState::Applied);
        assert_eq!(applied.status(), Some(BRegProposalStatus::Applied));
        assert_eq!(applied.turn(), Some(BRegProposalTurn::Nobody));
        assert_eq!(
            applied.application_status(),
            Some(&BRegProposalApplicationStatus {
                state: BRegProposalApplicationState::Applied,
                mode: BRegProposalApplicationMode::Automatic,
                reason: None,
                recovery: None,
                automatic_retry: None,
            })
        );

        let application = applied
            .application()
            .expect("applied automatic proposal exposes application receipt");
        assert_eq!(
            application.submission_version,
            submitted.submission_version()
        );
        let application_id = Uuid::parse_str(&application.application_id).unwrap();
        assert_eq!(application.result_links.len(), 1);
        assert_eq!(application.result_links[0].record_type, "target");
        assert_eq!(application.result_links[0].record_id, target_id);
        assert_eq!(application.result_links[0].revision, 2);

        let applied_job = AutomaticApplicationJob {
            state: "applied".into(),
            attempt_count: expected_attempts,
            maximum_attempts: AUTOMATIC_MAXIMUM_ATTEMPTS,
            last_error_code: None,
            claim_token: None,
            application_id: Some(application_id),
        };
        assert_eq!(self.application_job(submitted).await, applied_job);
        assert_eq!(self.application_count(applied.id()).await, 1);
        let uses = self.evidence_uses(applied.id()).await;
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].application_id, application_id);
        assert_eq!(uses[0].ordinal, 0);
        assert!(uses[0].expires_after_creation);
        Self::assert_retained_use_valid(&uses[0].retained, expected_farmer_number);
        assert_eq!(self.total_evidence_use_count().await, 1);

        self.provider.mode("unavailable");
        assert!(!self.run_automatic_once().await);
        assert_eq!(self.provider.calls(), expected_provider_calls);
        assert_eq!(self.application_job(submitted).await, applied_job);
        let record_after = self.read_target(target_id).await;
        assert_eq!(record_after.domain_data["name"], "After");
        assert_eq!(record_after.revision_id, "2");
        assert_eq!(self.application_count(applied.id()).await, 1);
        assert_eq!(self.total_evidence_use_count().await, 1);
    }

    /// Serve the same database without an Evidence evaluator to prove exact
    /// committed-receipt replay needs no provider binding.
    pub async fn client_without_evidence_evaluator(&self) -> ClientHttp {
        self.fixture
            .client_with_mutations(claims(), self.mutations_with_fresh_writer())
            .await
    }

    pub fn mutations_with_fresh_writer(&self) -> PostgresRecordMutationService {
        let lock_key = RegistryLockKey::derive(self.fixture.registry.registry_id()).unwrap();
        let audit = self
            .fixture
            .audit_capture
            .audit(AuditProfile::production_from_secret_bytes(vec![0x61; 32].into()).unwrap());
        PostgresRecordMutationService::new(
            self.fixture.pool.clone(),
            self.fixture.registry.clone(),
            self.fixture.identity.clone(),
            "client-capability-test",
            lock_key,
            Duration::from_secs(2),
            audit,
        )
    }

    pub async fn replay_apply_over_http(
        base_url: &str,
        submitted: &BRegProposal,
        key_name: &str,
    ) -> (u16, Value) {
        let (status, bytes) =
            Self::replay_apply_over_http_bytes(base_url, submitted, key_name).await;
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    pub async fn replay_apply_over_http_bytes(
        base_url: &str,
        submitted: &BRegProposal,
        key_name: &str,
    ) -> (u16, Vec<u8>) {
        let link = serde_json::to_value(submitted).unwrap()["links"]["apply"].clone();
        let response = registry_platform_httputil::reqwest_client()
            .post(format!("{base_url}{}", link["path"].as_str().unwrap()))
            .query(&[("accessProfile", link["accessProfile"].as_str().unwrap())])
            .header("idempotency-key", key_name)
            .header("if-match", link["ifMatch"].as_str().unwrap_or("*"))
            .json(&json!({
                "submissionVersion": submitted.submission_version(),
                "effectDigest": submitted.effect_digest().unwrap()
            }))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    }

    pub async fn finish(self) {
        drop(self.provider);
        self.fixture.finish().await;
    }
}
