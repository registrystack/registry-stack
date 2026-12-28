// SPDX-License-Identifier: Apache-2.0
//! Node.js binding for the canonical Registry Casework client.

#![deny(unsafe_code)]

use registry_casework_client::DirectoryTeamUpdateRequest;
use std::{sync::Arc, time::Duration};

use napi::{
    bindgen_prelude::{Buffer, Env, PromiseRaw},
    Error as NapiError, Result,
};
use napi_derive::napi;
use registry_casework_client::{
    AbsenceInput, AbsencesQuery, AssignmentRequest, BootstrapDirectoryRequest, CaseworkAuth,
    CaseworkClient as CoreClient, CaseworkClientConfig as CoreConfig, CaseworkClientError,
    CaseworkProblemCode, CompletionDeliveryQuery, CompletionRedeliveryRequest, DelegateRequest,
    DirectoryTargetsQuery, HolidaySetRevisionInput, OperatorReviewRequestQuery,
    OwnReviewDecisionQuery, ReviewCancelRequest, ReviewCaseloadApplyRequest,
    ReviewCaseloadMoveRequest, ReviewClockRecomputeApplyRequest, ReviewClockRecomputeRequest,
    ReviewCreateRequest, ReviewNoteRequest, ReviewPageQuery, ReviewRequestAccepted,
    ReviewResultFile, ReviewResultResponse, ReviewStaffingQuery, ReviewTaskAskRequest,
    ReviewTaskDecisionRequest, ReviewTaskDraftInput, SubmissionDigest, SupervisoryReviewTaskQuery,
};
use serde::Serialize;
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

const MAXIMUM_JAVASCRIPT_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Compute the canonical producer submission digest locally, without I/O.
#[napi(js_name = "submissionDigest")]
pub fn submission_digest(
    producer: String,
    source_namespace: String,
    request: Value,
) -> Result<String> {
    let request: ReviewCreateRequest = input(request)?;
    registry_casework_client::submission_digest(&producer, &source_namespace, &request)
        .map(|digest| digest.as_str().to_owned())
        .map_err(|_| binding_error("invalid-request", "Casework client arguments are invalid"))
}

#[napi(object)]
pub struct CaseworkClientConfig {
    pub base_url: String,
    pub refuse_development_peer: Option<bool>,
    pub attempt_timeout_milliseconds: Option<f64>,
    pub connect_timeout_milliseconds: Option<f64>,
    pub maximum_response_bytes: Option<f64>,
    pub user_agent: Option<String>,
    pub trusted_root_certificates: Option<String>,
    /// How many times a keyed mutation whose outcome is unknown is resent under
    /// the same idempotency key: 0 to 2, default 2, and 0 disables the resend.
    /// Completion redelivery always sends once.
    pub maximum_mutation_retries: Option<f64>,
}

/// Identify a human task grant read without positional string ambiguity.
#[napi(object)]
pub struct ReviewTaskGrantReadOptions {
    pub source_credential: Option<HumanSourceCredential>,
    pub task_id: String,
    pub source_profile: Option<String>,
}

#[napi(object)]
pub struct HumanSourceCredential {
    pub source_profile: String,
    pub token: String,
}

#[napi(object)]
pub struct CaseworkOutcome {
    pub kind: String,
    pub value: Value,
    pub trace_id: String,
}

/// The bytes of a file, released only after they match its reference.
#[napi(object)]
pub struct CaseworkFileOutcome {
    pub kind: String,
    pub value: Buffer,
    pub trace_id: String,
}

#[napi(js_name = "CaseworkClient")]
pub struct CaseworkClient {
    inner: Arc<CoreClient>,
}

#[napi]
impl CaseworkClient {
    #[napi]
    pub fn human_source_credential_contract(&self) -> String {
        registry_casework_client::HUMAN_SOURCE_CREDENTIAL_CONTRACT.to_owned()
    }

    #[napi(constructor)]
    pub fn new(config: CaseworkClientConfig) -> Result<Self> {
        let base_url = Url::parse(&config.base_url).map_err(|_| {
            binding_error("configuration", "Casework client configuration is invalid")
        })?;
        let peer_policy = if config.refuse_development_peer.unwrap_or(false) {
            registry_casework_client::PeerPolicy::RefuseDevelopmentPeer
        } else {
            registry_casework_client::PeerPolicy::AcceptDevelopmentPeer
        };
        let mut core = CoreConfig::new(base_url, peer_policy);
        if let Some(value) = config.attempt_timeout_milliseconds {
            let value = positive_u32(value)?;
            core = core.with_attempt_timeout(Duration::from_millis(u64::from(value)));
        }
        if let Some(value) = config.connect_timeout_milliseconds {
            let value = positive_u32(value)?;
            core = core.with_connect_timeout(Duration::from_millis(u64::from(value)));
        }
        if let Some(value) = config.maximum_response_bytes {
            core = core.with_maximum_response_bytes(u64::from(positive_u32(value)?));
        }
        if let Some(value) = config.user_agent {
            core = core.with_user_agent(value);
        }
        if let Some(value) = config.trusted_root_certificates {
            core = core.with_trusted_root_certificates(value.into_bytes());
        }
        if let Some(value) = config.maximum_mutation_retries {
            core = core.with_maximum_mutation_retries(mutation_retries(value)?);
        }
        CoreClient::new(core)
            .map(|inner| Self {
                inner: Arc::new(inner),
            })
            .map_err(client_error)
    }

    #[napi]
    pub async fn description(
        &self,
        token: String,
        profile: Option<String>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        outcome(
            self.inner
                .description(CaseworkAuth::with_optional_profile(
                    &token,
                    profile.as_deref(),
                ))
                .await,
        )
    }

    #[napi]
    pub async fn create_or_recover_review_request(
        &self,
        token: String,
        profile: Option<String>,
        idempotency_key: String,
        request: Value,
        expected_submission_digest: String,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let request: ReviewCreateRequest = input(request)?;
        let digest = SubmissionDigest::parse(&expected_submission_digest)
            .map_err(|_| binding_error("invalid-request", "the submission digest is invalid"))?;
        outcome(
            self.inner
                .create_or_recover_review_request(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    &idempotency_key,
                    &request,
                    &digest,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_request(
        &self,
        token: String,
        profile: Option<String>,
        request_id: String,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        outcome(
            self.inner
                .review_request(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    uuid(&request_id)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_result(
        &self,
        token: String,
        profile: Option<String>,
        accepted: Value,
    ) -> Result<CaseworkOutcome> {
        let accepted = registry_casework_client::accepted_binding(accepted).map_err(|error| NapiError::from_reason(json!({
            "kind":"invalid-request", "message":"the accepted review binding is invalid", "outcomeUnknown":false,
            "validation":{"path":error.path,"reason":error.reason,"allowed":[]}
        }).to_string()))?;
        let token = bearer(token)?;
        review_result_outcome(
            self.inner
                .review_result(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    &accepted,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_results(
        &self,
        token: String,
        profile: Option<String>,
        query: Option<Value>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let query: ReviewPageQuery = query.map(input).transpose()?.unwrap_or_default();
        outcome(
            self.inner
                .review_results(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    &query,
                )
                .await,
        )
    }

    #[napi]
    pub async fn cancel_review_request(
        &self,
        token: String,
        profile: Option<String>,
        accepted: Value,
        idempotency_key: String,
        request: Value,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let accepted: ReviewRequestAccepted = input(accepted)?;
        let request: ReviewCancelRequest = input(request)?;
        outcome(
            self.inner
                .cancel_review_request(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    &accepted,
                    &idempotency_key,
                    &request,
                )
                .await,
        )
    }

    #[napi]
    pub async fn operator_review_requests(
        &self,
        token: String,
        profile: Option<String>,
        query: Option<Value>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let query: OperatorReviewRequestQuery = query.map(input).transpose()?.unwrap_or_default();
        let auth = CaseworkAuth::with_optional_profile(&token, profile.as_deref());
        outcome(self.inner.operator_review_requests(auth, &query).await)
    }

    #[napi]
    pub async fn operator_review_request(
        &self,
        token: String,
        profile: Option<String>,
        request_id: String,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let request_id = uuid(&request_id)?;
        let auth = CaseworkAuth::with_optional_profile(&token, profile.as_deref());
        outcome(self.inner.operator_review_request(auth, request_id).await)
    }

    #[napi]
    pub async fn completion_deliveries(
        &self,
        token: String,
        profile: Option<String>,
        query: Option<Value>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let query: CompletionDeliveryQuery = query.map(input).transpose()?.unwrap_or_default();
        let auth = CaseworkAuth::with_optional_profile(&token, profile.as_deref());
        outcome(self.inner.completion_deliveries(auth, &query).await)
    }

    #[napi]
    pub async fn completion_delivery(
        &self,
        token: String,
        profile: Option<String>,
        event_id: String,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let event_id = uuid(&event_id)?;
        let auth = CaseworkAuth::with_optional_profile(&token, profile.as_deref());
        outcome(self.inner.completion_delivery(auth, event_id).await)
    }

    #[napi]
    pub async fn redeliver_completion(
        &self,
        token: String,
        profile: Option<String>,
        event_id: String,
        generation: Value,
        idempotency_key: String,
        request: Value,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let event_id = uuid(&event_id)?;
        let generation: i64 = input(generation)?;
        let request: CompletionRedeliveryRequest = input(request)?;
        let auth = CaseworkAuth::with_optional_profile(&token, profile.as_deref());
        outcome(
            self.inner
                .redeliver_completion(auth, event_id, generation, &idempotency_key, &request)
                .await,
        )
    }

    #[napi]
    pub async fn review_policies(
        &self,
        token: String,
        profile: Option<String>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        outcome(
            self.inner
                .review_policies(CaseworkAuth::with_optional_profile(
                    &token,
                    profile.as_deref(),
                ))
                .await,
        )
    }

    #[napi]
    pub async fn review_policy(
        &self,
        token: String,
        profile: Option<String>,
        policy_id: String,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        outcome(
            self.inner
                .review_policy(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    &policy_id,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_tasks(
        &self,
        token: String,
        profile: Option<String>,
        query: Option<Value>,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let query: ReviewStaffingQuery = query.map(input).transpose()?.unwrap_or_default();
        outcome(
            self.inner
                .review_tasks(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    &query,
                )
                .await,
        )
    }

    #[napi]
    pub async fn next_review_task(
        &self,
        token: String,
        profile: Option<String>,
        query: Option<Value>,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let query: ReviewStaffingQuery = query.map(input).transpose()?.unwrap_or_default();
        outcome(
            self.inner
                .next_review_task(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    &query,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_task_holdings(
        &self,
        token: String,
        profile: Option<String>,
        query: Option<Value>,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let query: ReviewStaffingQuery = query.map(input).transpose()?.unwrap_or_default();
        outcome(
            self.inner
                .review_task_holdings(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    &query,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_task(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .review_task(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn own_review_decisions(
        &self,
        token: String,
        profile: Option<String>,
        query: Option<Value>,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let query: OwnReviewDecisionQuery = query.map(input).transpose()?.unwrap_or_default();
        outcome(
            self.inner
                .own_review_decisions(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    &query,
                )
                .await,
        )
    }

    #[napi]
    pub async fn supervisory_review_tasks(
        &self,
        token: String,
        profile: Option<String>,
        query: Option<Value>,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let query: SupervisoryReviewTaskQuery = query.map(input).transpose()?.unwrap_or_default();
        outcome(
            self.inner
                .supervisory_review_tasks(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    &query,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_task_context(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .review_task_context(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn preview_review_task_templates(
        &self,
        token: String,
        profile: Option<String>,
        options: ReviewTaskGrantReadOptions,
    ) -> Result<CaseworkOutcome> {
        let task_id = uuid(&options.task_id)?;
        let token = bearer(token)?;
        let source_token = options
            .source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .preview_review_task_templates(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        options.source_profile.as_deref(),
                        options.source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    task_id,
                )
                .await,
        )
    }

    #[napi]
    pub async fn list_review_task_grants(
        &self,
        token: String,
        profile: Option<String>,
        options: ReviewTaskGrantReadOptions,
    ) -> Result<CaseworkOutcome> {
        let task_id = uuid(&options.task_id)?;
        let token = bearer(token)?;
        let source_token = options
            .source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .list_review_task_grants(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        options.source_profile.as_deref(),
                        options.source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    task_id,
                )
                .await,
        )
    }

    #[napi]
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_review_task_grant(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        expected_revision: f64,
        idempotency_key: String,
        approval: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let task_id = uuid(&task_id)?;
        let approval: registry_casework_client::TaskApprovalRequest = input(approval)?;
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .approve_review_task_grant(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    task_id,
                    expected_revision,
                    &idempotency_key,
                    &approval,
                )
                .await,
        )
    }

    #[napi]
    pub async fn revoke_review_task_grant(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        grant_id: String,
    ) -> Result<CaseworkOutcome> {
        let task_id = uuid(&task_id)?;
        let grant_id = uuid(&grant_id)?;
        let token = bearer(token)?;
        outcome(
            self.inner
                .revoke_review_task_grant(
                    optional_source_auth(&token, profile.as_deref(), None, None, None),
                    task_id,
                    grant_id,
                )
                .await,
        )
    }

    #[napi]
    // Preserve existing positional arguments with an explicit per-call credential.
    #[allow(clippy::too_many_arguments)]
    pub async fn claim_review_task(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        expected_revision: f64,
        idempotency_key: String,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .claim_review_task(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                    expected_revision,
                    &idempotency_key,
                )
                .await,
        )
    }

    #[napi]
    pub async fn release_review_task(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        expected_revision: f64,
        idempotency_key: String,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        outcome(
            self.inner
                .release_review_task(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    uuid(&task_id)?,
                    expected_revision,
                    &idempotency_key,
                )
                .await,
        )
    }

    #[napi]
    #[allow(clippy::too_many_arguments)] // The public binding keeps auth, revision, retry, and source context explicit.
    pub async fn assign_review_task(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        expected_revision: f64,
        idempotency_key: String,
        request: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let request: AssignmentRequest = input(request)?;
        outcome(
            self.inner
                .assign_review_task(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                    expected_revision,
                    &idempotency_key,
                    &request,
                )
                .await,
        )
    }

    #[napi]
    #[allow(clippy::too_many_arguments)] // The public binding keeps auth, revision, retry, and source context explicit.
    pub async fn delegate_review_task(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        expected_revision: f64,
        idempotency_key: String,
        request: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let request: DelegateRequest = input(request)?;
        outcome(
            self.inner
                .delegate_review_task(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                    expected_revision,
                    &idempotency_key,
                    &request,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_task_draft(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .review_task_draft(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                )
                .await,
        )
    }

    #[napi]
    #[allow(clippy::too_many_arguments)] // The public binding keeps auth, revision, retry, and source context explicit.
    pub async fn save_review_task_draft(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        expected_revision: f64,
        idempotency_key: String,
        draft: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let draft: ReviewTaskDraftInput = input(draft)?;
        outcome(
            self.inner
                .save_review_task_draft(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                    expected_revision,
                    &idempotency_key,
                    &draft,
                )
                .await,
        )
    }

    #[napi]
    // Preserve existing positional arguments with an explicit per-call credential.
    #[allow(clippy::too_many_arguments)]
    pub async fn delete_review_task_draft(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        expected_revision: f64,
        idempotency_key: String,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .delete_review_task_draft(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                    expected_revision,
                    &idempotency_key,
                )
                .await,
        )
    }

    // Take an owned snapshot before yielding to JS. The caller can reuse its
    // buffer immediately and no mutable JS memory crosses to the worker.
    #[napi(ts_return_type = "Promise<CaseworkOutcome>")]
    #[allow(clippy::too_many_arguments)] // The public binding keeps auth, content, and source context explicit.
    pub fn attach_review_task_file<'env>(
        &self,
        env: &'env Env,
        token: String,
        profile: Option<String>,
        task_id: String,
        media_type: String,
        content: Buffer,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<PromiseRaw<'env, CaseworkOutcome>> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let task_id = uuid(&task_id)?;
        let content = content.to_vec();
        let client = Arc::clone(&self.inner);
        env.spawn_future(async move {
            outcome(
                client
                    .attach_review_task_file(
                        optional_source_auth(
                            &token,
                            profile.as_deref(),
                            source_profile.as_deref(),
                            source_credential.as_ref(),
                            source_token.as_ref(),
                        ),
                        task_id,
                        &media_type,
                        content,
                    )
                    .await,
            )
        })
    }

    #[napi]
    pub async fn review_task_file(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .review_task_file(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn remove_review_task_file(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .remove_review_task_file(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn open_review_task_file(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        file: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkFileOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let file: ReviewResultFile = input(file)?;
        file_outcome(
            self.inner
                .open_review_task_file(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                    &file,
                )
                .await,
        )
    }

    #[napi]
    pub async fn open_review_task_context_file(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        file: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkFileOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let file: ReviewResultFile = input(file)?;
        file_outcome(
            self.inner
                .open_review_task_context_file(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                    &file,
                )
                .await,
        )
    }

    #[napi]
    pub async fn open_review_result_file(
        &self,
        token: String,
        profile: Option<String>,
        request_id: String,
        file: Value,
    ) -> Result<CaseworkFileOutcome> {
        let token = bearer(token)?;
        let file: ReviewResultFile = input(file)?;
        file_outcome(
            self.inner
                .open_review_result_file(
                    optional_source_auth(&token, profile.as_deref(), None, None, None),
                    uuid(&request_id)?,
                    &file,
                )
                .await,
        )
    }

    #[napi]
    #[allow(clippy::too_many_arguments)]
    pub async fn ask_applicant(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        expected_revision: f64,
        idempotency_key: String,
        ask: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let ask: ReviewTaskAskRequest = input(ask)?;
        outcome(
            self.inner
                .ask_applicant(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                    expected_revision,
                    &idempotency_key,
                    &ask,
                )
                .await,
        )
    }

    #[napi]
    #[allow(clippy::too_many_arguments)]
    pub async fn decide_review_task(
        &self,
        token: String,
        profile: Option<String>,
        task_id: String,
        expected_revision: f64,
        idempotency_key: String,
        decision: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let decision: ReviewTaskDecisionRequest = input(decision)?;
        outcome(
            self.inner
                .decide_review_task(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&task_id)?,
                    expected_revision,
                    &idempotency_key,
                    &decision,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_history(
        &self,
        token: String,
        profile: Option<String>,
        request_id: String,
        query: Option<Value>,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let query: ReviewPageQuery = query.map(input).transpose()?.unwrap_or_default();
        outcome(
            self.inner
                .review_history(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&request_id)?,
                    &query,
                )
                .await,
        )
    }

    #[napi]
    // Preserve existing positional arguments with an explicit per-call credential.
    #[allow(clippy::too_many_arguments)]
    pub async fn add_review_note(
        &self,
        token: String,
        profile: Option<String>,
        request_id: String,
        idempotency_key: String,
        note: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let note: ReviewNoteRequest = input(note)?;
        outcome(
            self.inner
                .add_review_note(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&request_id)?,
                    &idempotency_key,
                    &note,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_clocks(
        &self,
        token: String,
        profile: Option<String>,
        request_id: String,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        outcome(
            self.inner
                .review_clocks(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    uuid(&request_id)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn review_accountability(
        &self,
        token: String,
        profile: Option<String>,
        event_id: String,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        outcome(
            self.inner
                .review_accountability(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    uuid(&event_id)?,
                )
                .await,
        )
    }

    #[napi]
    pub async fn task_assertion(&self, token: String, grant_id: String) -> Result<CaseworkOutcome> {
        let grant_id = uuid(&grant_id)?;
        let token = bearer(token)?;
        outcome(self.inner.task_assertion(&token, grant_id).await)
    }
    #[napi]
    pub fn task_assertion_endpoint(&self, grant_id: String) -> Result<String> {
        self.inner
            .task_assertion_endpoint(uuid(&grant_id)?)
            .map(|value| value.to_string())
            .map_err(client_error)
    }
    #[napi]
    pub async fn task_grant_status(
        &self,
        token: String,
        grant_id: String,
    ) -> Result<CaseworkOutcome> {
        let grant_id = uuid(&grant_id)?;
        let token = bearer(token)?;
        outcome(self.inner.task_grant_status(&token, grant_id).await)
    }

    #[napi]
    pub async fn directory(
        &self,
        token: String,
        profile: Option<String>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        outcome(
            self.inner
                .directory(CaseworkAuth::with_optional_profile(
                    &token,
                    profile.as_deref(),
                ))
                .await,
        )
    }

    #[napi]
    pub async fn directory_targets(
        &self,
        token: String,
        profile: Option<String>,
        query: Value,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let query: DirectoryTargetsQuery = input(query)?;
        outcome(
            self.inner
                .directory_targets(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    &query,
                )
                .await,
        )
    }

    #[napi]
    pub async fn bootstrap_directory(
        &self,
        token: String,
        profile: Option<String>,
        expected_revision: f64,
        idempotency_key: String,
        bootstrap: Value,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let bootstrap: BootstrapDirectoryRequest = input(bootstrap)?;
        outcome(
            self.inner
                .bootstrap_directory(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    expected_revision,
                    &idempotency_key,
                    &bootstrap,
                )
                .await,
        )
    }
}

#[napi]
impl CaseworkClient {
    #[napi]
    pub async fn absences(
        &self,
        token: String,
        profile: Option<String>,
        query: Option<Value>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let query: AbsencesQuery = query.map(input).transpose()?.unwrap_or_default();
        outcome(
            self.inner
                .absences_page(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    &query,
                )
                .await,
        )
    }

    #[napi]
    pub async fn create_absence(
        &self,
        token: String,
        profile: Option<String>,
        expected_revision: f64,
        idempotency_key: String,
        request: Value,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let request: AbsenceInput = input(request)?;
        outcome(
            self.inner
                .create_absence(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    expected_revision,
                    &idempotency_key,
                    &request,
                )
                .await,
        )
    }

    #[napi]
    pub async fn update_absence(
        &self,
        token: String,
        profile: Option<String>,
        absence_id: String,
        expected_revision: f64,
        idempotency_key: String,
        request: Value,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let request: AbsenceInput = input(request)?;
        outcome(
            self.inner
                .update_absence(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    uuid(&absence_id)?,
                    expected_revision,
                    &idempotency_key,
                    &request,
                )
                .await,
        )
    }

    #[napi]
    pub async fn delete_absence(
        &self,
        token: String,
        profile: Option<String>,
        absence_id: String,
        expected_revision: f64,
        idempotency_key: String,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        outcome(
            self.inner
                .delete_absence(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    uuid(&absence_id)?,
                    expected_revision,
                    &idempotency_key,
                )
                .await,
        )
    }

    #[napi]
    pub async fn preview_caseload_move(
        &self,
        token: String,
        profile: Option<String>,
        movement: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let movement: ReviewCaseloadMoveRequest = input(movement)?;
        outcome(
            self.inner
                .preview_caseload_move(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    &movement,
                )
                .await,
        )
    }

    #[napi]
    pub async fn apply_caseload_move(
        &self,
        token: String,
        profile: Option<String>,
        idempotency_key: String,
        request: Value,
        source_profile: Option<String>,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let request: ReviewCaseloadApplyRequest = input(request)?;
        outcome(
            self.inner
                .apply_caseload_move(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        source_profile.as_deref(),
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    &idempotency_key,
                    &request,
                )
                .await,
        )
    }
}

#[napi]
impl CaseworkClient {
    #[napi]
    pub async fn update_directory_team(
        &self,
        token: String,
        profile: Option<String>,
        team_id: String,
        expected_revision: f64,
        idempotency_key: String,
        request: Value,
    ) -> Result<CaseworkOutcome> {
        let expected_revision = safe_revision(expected_revision)?;
        let token = bearer(token)?;
        let request: DirectoryTeamUpdateRequest = input(request)?;
        outcome(
            self.inner
                .update_directory_team(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    &team_id,
                    expected_revision,
                    &idempotency_key,
                    &request,
                )
                .await,
        )
    }

    #[napi]
    pub async fn holiday_revision(
        &self,
        token: String,
        profile: Option<String>,
        holiday_set: String,
        revision: f64,
    ) -> Result<CaseworkOutcome> {
        let revision = safe_revision(revision)?;
        let token = bearer(token)?;
        outcome(
            self.inner
                .holiday_revision(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    &holiday_set,
                    revision as u64,
                )
                .await,
        )
    }

    #[napi]
    pub async fn create_holiday_revision(
        &self,
        token: String,
        profile: Option<String>,
        idempotency_key: String,
        request: Value,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let request: HolidaySetRevisionInput = input(request)?;
        outcome(
            self.inner
                .create_holiday_revision(
                    CaseworkAuth::with_optional_profile(&token, profile.as_deref()),
                    &idempotency_key,
                    &request,
                )
                .await,
        )
    }

    #[napi]
    pub async fn preview_clock_recompute(
        &self,
        token: String,
        profile: Option<String>,
        request: Value,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let request: ReviewClockRecomputeRequest = input(request)?;
        outcome(
            self.inner
                .preview_clock_recompute(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        None,
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    &request,
                )
                .await,
        )
    }

    #[napi]
    pub async fn apply_clock_recompute(
        &self,
        token: String,
        profile: Option<String>,
        idempotency_key: String,
        request: Value,
        source_credential: Option<HumanSourceCredential>,
    ) -> Result<CaseworkOutcome> {
        let token = bearer(token)?;
        let source_token = source_credential
            .as_ref()
            .map(|source| bearer(source.token.clone()))
            .transpose()?;
        let request: ReviewClockRecomputeApplyRequest = input(request)?;
        outcome(
            self.inner
                .apply_clock_recompute(
                    optional_source_auth(
                        &token,
                        profile.as_deref(),
                        None,
                        source_credential.as_ref(),
                        source_token.as_ref(),
                    ),
                    &idempotency_key,
                    &request,
                )
                .await,
        )
    }
}

fn optional_source_auth<'a>(
    token: &'a registry_casework_client::BearerToken,
    profile: Option<&'a str>,
    source_profile: Option<&'a str>,
    source: Option<&'a HumanSourceCredential>,
    source_token: Option<&'a registry_casework_client::BearerToken>,
) -> CaseworkAuth<'a> {
    let auth = CaseworkAuth::with_optional_profile(token, profile);
    let auth = match source_profile {
        Some(source) => auth.with_source_profile(source),
        None => auth,
    };
    match (source, source_token) {
        (Some(source), Some(token)) => auth.with_source_credential(
            registry_casework_client::HumanSourceCredential::new(token, &source.source_profile),
        ),
        _ => auth,
    }
}

fn bearer(value: String) -> Result<registry_casework_client::BearerToken> {
    registry_casework_client::BearerToken::new(value)
        .map_err(|_| binding_error("invalid-request", "the bearer token is invalid"))
}

fn uuid(value: &str) -> Result<Uuid> {
    Uuid::parse_str(value).map_err(|_| binding_error("invalid-request", "the UUID is invalid"))
}

/// A revision as a JavaScript number. An integer argument would arrive truncated
/// or wrapped, so 1.5 would name revision 1; only an exact revision may match.
#[expect(
    clippy::cast_possible_truncation,
    reason = "only a whole number in range is converted"
)]
fn safe_revision(value: f64) -> Result<i64> {
    if value.fract() == 0.0 && (0.0..=MAXIMUM_JAVASCRIPT_SAFE_INTEGER as f64).contains(&value) {
        Ok(value as i64)
    } else {
        Err(binding_error(
            "invalid-request",
            "the revision is outside the JavaScript safe integer range",
        ))
    }
}

fn input<T: serde::de::DeserializeOwned>(value: Value) -> Result<T> {
    if contains_unsafe_integer(&value) {
        return Err(binding_error(
            "invalid-request",
            "Casework client arguments are invalid",
        ));
    }
    serde_json::from_value(value)
        .map_err(|_| binding_error("invalid-request", "Casework client arguments are invalid"))
}

fn outcome<T: Serialize>(
    value: std::result::Result<registry_casework_client::CaseworkComplete<T>, CaseworkClientError>,
) -> Result<CaseworkOutcome> {
    let value = value.map_err(client_error)?;
    let serialized = serde_json::to_value(value.value)
        .map_err(|_| binding_error("protocol", "Casework result is not representable"))?;
    ensure_safe_integers(&serialized)?;
    Ok(CaseworkOutcome {
        kind: "complete".into(),
        value: serialized,
        trace_id: value.trace_id,
    })
}

fn file_outcome(
    value: std::result::Result<
        registry_casework_client::CaseworkComplete<Vec<u8>>,
        CaseworkClientError,
    >,
) -> Result<CaseworkFileOutcome> {
    let value = value.map_err(client_error)?;
    Ok(CaseworkFileOutcome {
        kind: "complete".into(),
        value: value.value.into(),
        trace_id: value.trace_id,
    })
}

fn review_result_outcome(
    value: std::result::Result<ReviewResultResponse, CaseworkClientError>,
) -> Result<CaseworkOutcome> {
    let value = value.map_err(client_error)?;
    let (kind, value, trace_id) = match value {
        ReviewResultResponse::Available(complete) => (
            "available",
            serde_json::to_value(complete.value)
                .map_err(|_| binding_error("protocol", "Casework result is not representable"))?,
            complete.trace_id,
        ),
        ReviewResultResponse::Pending { trace_id } => ("pending", Value::Null, trace_id),
        ReviewResultResponse::ConcealedOrUnknown { trace_id } => {
            ("concealed_or_unknown", Value::Null, trace_id)
        }
        ReviewResultResponse::Expired { trace_id } => ("expired", Value::Null, trace_id),
    };
    ensure_safe_integers(&value)?;
    Ok(CaseworkOutcome {
        kind: kind.to_owned(),
        value,
        trace_id,
    })
}

fn ensure_safe_integers(value: &Value) -> Result<()> {
    if contains_unsafe_integer(value) {
        return Err(binding_error(
            "protocol",
            "Casework returned an integer outside the JavaScript safe range",
        ));
    }
    Ok(())
}

fn contains_unsafe_integer(value: &Value) -> bool {
    match value {
        Value::Number(number)
            if number.as_i64().is_some_and(|value| {
                value.unsigned_abs() > MAXIMUM_JAVASCRIPT_SAFE_INTEGER as u64
            }) || number
                .as_u64()
                .is_some_and(|value| value > MAXIMUM_JAVASCRIPT_SAFE_INTEGER as u64)
                || number.as_f64().is_some_and(|value| {
                    value.fract() == 0.0 && value.abs() > MAXIMUM_JAVASCRIPT_SAFE_INTEGER as f64
                }) =>
        {
            true
        }
        Value::Array(values) => values.iter().any(contains_unsafe_integer),
        Value::Object(values) => values.values().any(contains_unsafe_integer),
        _ => false,
    }
}

fn client_error(error: CaseworkClientError) -> NapiError {
    let outcome_unknown = error.is_outcome_unknown();
    let mut value = match error {
        CaseworkClientError::Configuration { .. } => json!({
            "kind": "configuration",
            "message": "Casework client configuration is invalid",
        }),
        CaseworkClientError::InvalidRequest { .. } => json!({
            "kind": "invalid-request",
            "message": "Casework client arguments are invalid",
        }),
        CaseworkClientError::Transport { kind } => json!({
            "kind": "transport",
            "transportKind": kind.kind(),
            "message": "Registry Casework exchange did not complete",
        }),
        CaseworkClientError::Problem {
            status,
            code,
            problem_type,
            detail,
            trace_id,
            validation,
        } => {
            let message = detail
                .clone()
                .unwrap_or_else(|| "Registry Casework refused the request".to_owned());
            json!({
                "kind": "problem",
                "status": status,
                "code": code.code(),
                "problemType": problem_type,
                "unknownProblemCode": matches!(code, CaseworkProblemCode::Unknown(_)),
                "traceId": trace_id,
                "validation": validation.map(|validation| json!({
                    "path": validation.path,
                    "reason": validation.reason,
                    "allowed": validation.allowed,
                })),
                "detail": detail,
                "message": message,
            })
        }
        CaseworkClientError::DevelopmentPeer => json!({
            "kind": "development-peer",
            "message": CaseworkClientError::DevelopmentPeer.to_string(),
        }),
        CaseworkClientError::Protocol {
            status,
            failure,
            trace_id,
        } => json!({
            "kind": "protocol",
            "status": status,
            "protocolFailure": protocol_failure(failure),
            "traceId": trace_id,
            "message": "Registry Casework returned an invalid response",
        }),
        _ => json!({
            "kind": "protocol",
            "message": "Registry Casework client failed",
        }),
    };
    value["outcomeUnknown"] = Value::Bool(outcome_unknown);
    NapiError::from_reason(serde_json::to_string(&value).unwrap_or_else(|_| {
        r#"{"kind":"protocol","message":"the failure could not be described","outcomeUnknown":true}"#.into()
    }))
}

fn protocol_failure(failure: registry_casework_client::CaseworkProtocolFailure) -> &'static str {
    use registry_casework_client::CaseworkProtocolFailure;

    match failure {
        CaseworkProtocolFailure::HeaderBounds => "header-bounds",
        CaseworkProtocolFailure::TraceContext => "trace-context",
        CaseworkProtocolFailure::MediaType => "media-type",
        CaseworkProtocolFailure::Body => "body",
        CaseworkProtocolFailure::Problem => "problem",
        CaseworkProtocolFailure::Status => "status",
        _ => "protocol",
    }
}

/// A failure the binding detects itself. Only a protocol failure follows an
/// exchange, a result the binding cannot represent, so only it leaves the
/// outcome unknown.
fn binding_error(kind: &'static str, message: &'static str) -> NapiError {
    NapiError::from_reason(
        json!({ "kind": kind, "message": message, "outcomeUnknown": kind == "protocol" })
            .to_string(),
    )
}

/// Validate a JavaScript number before narrowing it to the native millisecond
/// and byte-count representation.
#[expect(
    clippy::cast_possible_truncation,
    reason = "only a whole number in range is converted"
)]
fn positive_u32(value: f64) -> Result<u32> {
    if value.is_finite() && value.fract() == 0.0 && (1.0..=f64::from(u32::MAX)).contains(&value) {
        Ok(value as u32)
    } else {
        Err(binding_error(
            "configuration",
            "Casework client configuration is invalid",
        ))
    }
}

/// The retry ceiling as a JavaScript number. Only a whole number in the
/// `u8` range reaches the client, which refuses one above its own bound.
#[expect(
    clippy::cast_possible_truncation,
    reason = "only a whole number in range is converted"
)]
fn mutation_retries(value: f64) -> Result<u8> {
    if value.fract() == 0.0 && (0.0..=f64::from(u8::MAX)).contains(&value) {
        Ok(value as u8)
    } else {
        Err(binding_error(
            "configuration",
            "Casework client configuration is invalid",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_response_integer_is_refused() {
        assert!(ensure_safe_integers(&json!(9_007_199_254_740_992_u64)).is_err());
    }

    #[test]
    fn protocol_failures_use_the_public_snake_case_vocabulary() {
        use registry_casework_client::CaseworkProtocolFailure;

        assert_eq!(
            protocol_failure(CaseworkProtocolFailure::HeaderBounds),
            "header-bounds"
        );
        assert_eq!(
            protocol_failure(CaseworkProtocolFailure::TraceContext),
            "trace-context"
        );
        assert_eq!(
            protocol_failure(CaseworkProtocolFailure::MediaType),
            "media-type"
        );
        assert_eq!(protocol_failure(CaseworkProtocolFailure::Body), "body");
        assert_eq!(
            protocol_failure(CaseworkProtocolFailure::Problem),
            "problem"
        );
        assert_eq!(protocol_failure(CaseworkProtocolFailure::Status), "status");
    }
}
