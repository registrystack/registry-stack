// SPDX-License-Identifier: Apache-2.0
use super::*;

pub(crate) fn owner_error(error: CaseworkClientError) -> Error {
    match error {
        CaseworkClientError::Problem { status: 401, .. } => Error::Unauthenticated,
        CaseworkClientError::Problem {
            status: 403 | 404, ..
        } => Error::Denied,
        CaseworkClientError::Transport { .. }
        | CaseworkClientError::Problem {
            status: 408 | 429 | 500..=599,
            ..
        } => Error::Unavailable,
        _ if error.is_outcome_unknown() => Error::Unavailable,
        _ => Error::Invalid,
    }
}

/// Casework's own answer that it holds no receipt for this key. The client
/// checked the whole problem, so the page of a proxy never counts. Only a work
/// ID makes the answer a permission to send again.
pub(super) fn may_send_again(body: &Body, error: &CaseworkClientError) -> bool {
    matches!(body, Body::Work(_))
        && matches!(
            error,
            CaseworkClientError::Problem {
                status: 404,
                code: CaseworkProblemCode::RequestNotFound,
                ..
            }
        )
}

/// What a failed create proves. A refused connection carried nothing. Casework
/// checks the account before it opens a review, so its own refusal opened none.
/// It speaks for this request alone. Casework also reads the register before it
/// opens a review, and says itself when the register is away.
pub(super) fn unopened(error: CaseworkClientError) -> Result<Observation> {
    match error {
        CaseworkClientError::Transport {
            kind: TransportKind::Connect,
        }
        | CaseworkClientError::Problem {
            status: 503,
            code: CaseworkProblemCode::SourceUnavailable,
            ..
        } => Ok(Observation::NotDispatched),
        CaseworkClientError::Problem { status: 401, .. } => {
            Ok(crate::sign_in_refused(Observation::Refused))
        }
        CaseworkClientError::Problem { status: 403, .. } => Ok(Observation::Refused),
        error => Err(owner_error(error)),
    }
}

impl Office {
    async fn bearer(&self) -> Result<BearerToken> {
        self.token.bearer_token().await.map_err(crate::no_token)
    }

    fn auth<'a>(&'a self, bearer: &'a BearerToken) -> CaseworkAuth<'a> {
        CaseworkAuth::new(bearer, &self.profile)
    }

    /// The policy for a new question. The office must offer the pinned one.
    async fn live(&self) -> Result<ReviewPolicyClosure> {
        self.offered().await?.ok_or(Error::Denied)
    }

    /// The pinned policy, or None if the office says that it now offers
    /// another one or none under this ID. Any other answer is an error.
    async fn offered(&self) -> Result<Option<ReviewPolicyClosure>> {
        let bearer = self.bearer().await?;
        let id = self.config.policy.id.as_str();
        let response = if self.config.formal_return() {
            self.client
                .formal_return_policy(self.auth(&bearer), id)
                .await
        } else if self.group.is_some() {
            self.client
                .group_review_policy(self.auth(&bearer), id)
                .await
        } else if self.operation.recovery.settlement == Some(registry_flow_core::Settlement::ByKey)
        {
            self.client.work_review_policy(self.auth(&bearer), id).await
        } else if self.deadline.is_some() {
            self.client
                .timed_review_policy(self.auth(&bearer), id)
                .await
        } else {
            self.client.review_policy(self.auth(&bearer), id).await
        };
        let pin = self.config.binding()?;
        let policy = match response {
            Ok(present) => present.value,
            Err(CaseworkClientError::Problem {
                status: 404,
                code: CaseworkProblemCode::RequestNotFound,
                ..
            }) => return Ok(None),
            // Another policy need not support what the pinned one needs.
            Err(error @ CaseworkClientError::Protocol { .. }) => {
                let present = self.client.review_policy(self.auth(&bearer), id).await;
                return match present {
                    Ok(present) if present.value.binding() != pin => Ok(None),
                    _ => Err(owner_error(error)),
                };
            }
            Err(error) => return Err(owner_error(error)),
        };
        if policy.binding() != pin {
            return Ok(None);
        }
        self.check_policy(&policy)?;
        Ok(Some(policy))
    }

    /// The policy that the request was sent with. A question or a close about it
    /// must not depend on a policy that changed later. A request from before
    /// the policy was kept with it takes the present one, or None if the office
    /// has replaced it. The pin of the request then still binds the answer.
    async fn kept(&self, r: &Invocation) -> Result<Option<ReviewPolicyClosure>> {
        let Some(kept) = r.protected.get("prepared").and_then(|p| p.get("policy")) else {
            return self.offered().await;
        };
        let policy = serde_json::from_value(kept.clone())?;
        self.check_policy(&policy)?;
        Ok(Some(policy))
    }

    fn validate_display(
        &self,
        policy: Option<&ReviewPolicyClosure>,
        body: &Body,
        protected: &Value,
    ) -> Result<()> {
        // The office checked the display when it took the question.
        let Some(policy) = policy else {
            return Ok(());
        };
        if self.config.formal_return() {
            return returns::validate(policy, body, protected);
        }
        let ReviewContext::Submitted { snapshot } = &body.request().context else {
            return Err(Error::Invalid);
        };
        let display = if self.config.answers.is_empty() && self.group.is_none() {
            snapshot
        } else {
            &snapshot["display"]
        };
        policy
            .validate_display(display)
            .map_err(|_display_outside_policy| Error::Invalid)
    }

    fn acceptance(
        &self,
        r: &Invocation,
        body: &Body,
        receipt: &ReviewAcceptance,
    ) -> Result<Acceptance> {
        body.check(&self.config, receipt)?;
        Ok(Acceptance {
            binding: json!({"receipt":body.stable_receipt(receipt),"scope":digest(r)?}),
            created_at: receipt.created_at,
            due_at: receipt.due_at,
            available_until: receipt.recovery_deadline,
        })
    }

    async fn admission_bearer(
        &self,
        body: &Body,
        r: &Invocation,
        mode: Mode,
    ) -> Result<BearerToken> {
        let protected = &r.protected;
        let policy = if mode == Mode::Dispatch {
            Some(self.live().await?)
        } else {
            self.kept(r).await?
        };
        self.validate_display(policy.as_ref(), body, protected)?;
        let bearer = self.bearer().await?;
        // The owner may already have admitted the successor. A lookup or
        // close must remain possible after the previous result has expired.
        if mode == Mode::Dispatch && protected.get("returnPredecessor").is_some() {
            let policy = policy.ok_or(Error::Denied)?;
            if protected["returnPredecessor"].get("receipt").is_none() {
                // Legacy inline evidence was verified by validate_display.
                let until: chrono::DateTime<chrono::Utc> = serde_json::from_value(
                    protected["returnPredecessor"]["evidence"]["result"]["availableUntil"].clone(),
                )?;
                require(chrono::Utc::now() < until)?;
                return Ok(bearer);
            }
            let prior: returns::PredecessorProof =
                serde_json::from_value(protected["returnPredecessor"].clone())?;
            let auth = self.auth(&bearer);
            if let Some(timed) = prior.receipt.timed_binding() {
                let result = available(
                    self.client
                        .timed_review_result(auth, &timed)
                        .await
                        .map_err(owner_error)?,
                )?;
                prior.release(&self.config, &policy, &result, chrono::Utc::now())?;
            } else {
                let result = available(
                    self.client
                        .review_result(auth, &prior.receipt.accepted)
                        .await
                        .map_err(owner_error)?,
                )?;
                prior.release(&self.config, &policy, &result, chrono::Utc::now())?;
            }
        }
        Ok(bearer)
    }

    async fn admit(&self, r: &Invocation, body: &Body, mode: Mode) -> Result<Observation> {
        // Only a new dispatch can prove it stopped before submission. A
        // failed lookup cannot establish what happened to the original.
        let bearer = match self.admission_bearer(body, r, mode).await {
            Err(Error::Unavailable) if mode == Mode::Dispatch => {
                return Ok(Observation::NotDispatched)
            }
            Err(Error::Unauthenticated) if mode == Mode::Dispatch => {
                return Ok(crate::sign_in_refused(Observation::Refused))
            }
            Err(_no_verified_release)
                if mode == Mode::Dispatch && r.protected.get("returnPredecessor").is_some() =>
            {
                return Ok(Observation::ReturnUnavailable)
            }
            // The policy or the permission changed before anything was sent.
            Err(_refused_before_submission) if mode == Mode::Dispatch => {
                return Ok(Observation::Refused)
            }
            other => other?,
        };
        let auth = self.auth(&bearer);
        let key = &r.operation_key;
        let digest = body.digest(&self.config)?;
        if mode == Mode::Lookup {
            let response = match body {
                Body::Work(create) => {
                    self.client
                        .lookup_review_work_acceptance(auth, key, create, &digest)
                        .await
                }
                Body::Ordinary(create) => {
                    self.client
                        .lookup_review_acceptance(auth, key, create, &digest)
                        .await
                }
                Body::Timed(create) => {
                    self.client
                        .lookup_timed_review_acceptance(auth, key, create, &digest)
                        .await
                }
            };
            let receipt = match response {
                Ok(found) => found.value,
                // A concurrent create could still commit, or the owner could
                // conceal the receipt. The same submission with a work ID may
                // be sent again all the same: Casework keeps its key for good,
                // also after it erased the case, so it returns the first case
                // or refuses. It forgets any other key with its evidence.
                Err(error) if may_send_again(body, &error) => return Ok(Observation::NoReceipt),
                Err(CaseworkClientError::Problem { status: 404, .. }) => {
                    return Ok(Observation::Unknown)
                }
                Err(error) => return Err(owner_error(error)),
            };
            return Ok(Observation::Accepted(self.acceptance(r, body, &receipt)?));
        }
        require(mode == Mode::Dispatch)?;
        let created = match body {
            Body::Work(create) => {
                let receipt = match self
                    .client
                    .create_or_recover_review_work(auth, key, create, &digest)
                    .await
                {
                    Ok(r) => r.value,
                    Err(error) => return unopened(error),
                };
                return Ok(Observation::Accepted(self.acceptance(r, body, &receipt)?));
            }
            Body::Ordinary(create) => self
                .client
                .create_or_recover_review_request(auth, key, create, &digest)
                .await
                .map(|r| (r.value, None)),
            Body::Timed(create) => self
                .client
                .create_or_recover_timed_review_request(auth, key, create, &digest)
                .await
                .map(|r| (r.value.accepted.clone(), Some(r.value))),
        };
        let (accepted, timed) = match created {
            Ok(accepted) => accepted,
            Err(error) => return unopened(error),
        };
        require(
            !accepted.request_id.is_nil()
                && accepted.policy == self.config.binding()?
                && accepted.submission_digest == digest
                && accepted.subject == body.request().subject,
        )?;
        let bearer = self.bearer().await?;
        let receipt = self
            .client
            .review_acceptance(self.auth(&bearer), &accepted)
            .await
            .map_err(owner_error)?
            .value;
        require(receipt.accepted == accepted && receipt.timed_binding() == timed)?;
        Ok(Observation::Accepted(self.acceptance(r, body, &receipt)?))
    }

    fn result<S: Copy + Into<TimedReviewResultStatus> + Serialize>(
        &self,
        r: &Invocation,
        body: &Body,
        receipt: &ReviewAcceptance,
        response: ReviewResultResponse<ReviewResult<S>>,
        policy: Option<&ReviewPolicyClosure>,
    ) -> Result<Observation> {
        let result = match response {
            ReviewResultResponse::Available(result) => result.value,
            ReviewResultResponse::Pending { .. } => return Ok(Observation::Pending),
            ReviewResultResponse::ConcealedOrUnknown { .. } => return Err(Error::Denied),
            ReviewResultResponse::Expired { .. } => return Err(Error::Invalid),
        };
        self.project_result(r, body, receipt, &result, policy)
    }

    fn project_result<S: Copy + Into<TimedReviewResultStatus> + Serialize>(
        &self,
        r: &Invocation,
        body: &Body,
        receipt: &ReviewAcceptance,
        result: &ReviewResult<S>,
        policy: Option<&ReviewPolicyClosure>,
    ) -> Result<Observation> {
        self.released(policy, receipt, result)?;
        let evidence = json!({"request":body,"result":result});
        if result.status.into() == TimedReviewResultStatus::Expired {
            return Ok(Observation::Expired {
                evidence,
                expired_at: result.completed_at,
            });
        }
        let mut output = self.config.project(result, &self.operation.outputs)?;
        if result.status.into() != ReviewResultStatus::ChangesRequested {
            for (out, input) in &self.operation.correlates {
                output[out] = r.call["values"].get(input).ok_or(Error::Invalid)?.clone();
            }
        }
        // Never forward unexpected or misclassified fields. An optional
        // response outside its declared outcomes is withheld.
        for (key, field) in &self.operation.outputs {
            let active =
                field.on.is_empty() || field.on.iter().any(|id| id.as_str() == output["status"]);
            if !active {
                output.as_object_mut().ok_or(Error::Invalid)?.remove(key);
            } else {
                require(output.get(key).map_or(field.optional, |v| field.accepts(v)))?;
            }
        }
        Ok(Observation::Confirmed {
            output,
            evidence,
            completed_at: Some(result.completed_at),
        })
    }

    async fn close(
        &self,
        r: &Invocation,
        body: &Body,
        receipt: &ReviewAcceptance,
        policy: Option<&ReviewPolicyClosure>,
    ) -> Result<Observation> {
        let cancel = ReviewCancelRequest {
            subject: receipt.accepted.subject.clone(),
            reason: "withdrawn".into(),
        };
        let key = format!("{}.withdrawn", r.operation_key);
        let bearer = self.bearer().await?;
        let auth = self.auth(&bearer);
        if let Some(timed) = receipt.timed_binding() {
            let reply = self
                .client
                .cancel_timed_review_request(auth, &timed, &key, &cancel)
                .await
                .map_err(owner_error)?
                .value;
            self.closed(body, receipt, reply, policy)
        } else {
            let reply = self
                .client
                .cancel_review_request(auth, &receipt.accepted, &key, &cancel)
                .await
                .map_err(owner_error)?
                .value;
            self.closed(body, receipt, reply, policy)
        }
    }

    /// Whether the office released this result for this request. Without the
    /// policy, only an installation with an approval form takes a form, and
    /// `Config::project` checks every value that Flow takes from the result.
    fn released<S: Copy + Into<TimedReviewResultStatus>>(
        &self,
        policy: Option<&ReviewPolicyClosure>,
        receipt: &ReviewAcceptance,
        result: &ReviewResult<S>,
    ) -> Result<()> {
        match policy {
            Some(policy) => verify_release(policy, receipt, result),
            None => {
                let form = self.config.approval_form;
                check_result_form(receipt, result, form.then_some(&receipt.accepted.policy))
            }
        }
    }

    fn closed<S: Copy + Into<TimedReviewResultStatus> + Serialize>(
        &self,
        body: &Body,
        receipt: &ReviewAcceptance,
        reply: ReviewCancelResponse<S>,
        policy: Option<&ReviewPolicyClosure>,
    ) -> Result<Observation> {
        let result = match reply {
            ReviewCancelResponse::Cancelled { result } => {
                require(result.status.into() == ReviewResultStatus::Cancelled)?;
                result
            }
            ReviewCancelResponse::AlreadyTerminal { result } => result,
        };
        self.released(policy, receipt, &result)?;
        Ok(Observation::Closed {
            evidence: json!({"request":body,"result":result}),
        })
    }

    async fn close_work(
        &self,
        r: &Invocation,
        body: &Body,
        accepted: Option<&Acceptance>,
    ) -> Result<Observation> {
        let Body::Work(work) = body else {
            return Err(Error::Invalid);
        };
        // Reject corrupt local evidence before attempting a remote close.
        if let Some(saved) = accepted {
            let original: ReviewAcceptance =
                serde_json::from_value(saved.binding["receipt"].clone())?;
            require(self.acceptance(r, body, &original)? == *saved)?;
        }
        let policy = self.kept(r).await?;
        self.validate_display(policy.as_ref(), body, &r.protected)?;
        let bearer = self.bearer().await?;
        let closure = self
            .client
            .close_review_work(
                self.auth(&bearer),
                self.config.producer_id.as_str(),
                &r.operation_key,
                work,
                &body.digest(&self.config)?,
            )
            .await
            .map_err(owner_error)?
            .value;
        // The client has checked the owner response against the original
        // producer, creation key, work digest, subject, policy and timer.
        let (receipt, result) = match closure {
            ReviewSubmissionClosure::Prevented {
                key_digest,
                submission_digest,
            } => {
                require(accepted.is_none())?;
                return Ok(Observation::Closed {
                    evidence: json!({"prevented":true,
                    "keyDigest":key_digest,"submissionDigest":submission_digest}),
                });
            }
            ReviewSubmissionClosure::Cancelled {
                acceptance, result, ..
            }
            | ReviewSubmissionClosure::AlreadyTerminal {
                acceptance, result, ..
            } => (acceptance, result),
        };
        let observed = self.acceptance(r, body, &receipt)?;
        self.released(policy.as_ref(), &receipt, &result)?;
        if let Some(saved) = accepted {
            require(&observed == saved)?;
        } else {
            // Recover admission first. A repeated close is an observation of
            // this same settlement, never a new request.
            return Ok(Observation::Accepted(observed));
        }
        if result.status == ReviewResultStatus::Cancelled {
            return Ok(Observation::Closed {
                evidence: json!({"request":body,"result":result}),
            });
        }
        // A decision or an owner-clock expiry may have won the race.
        self.project_result(r, body, &receipt, &result, policy.as_ref())
    }

    async fn attempt(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Result<Observation> {
        require(mode != Mode::ResumeUpload)?;
        let body = self.submission(r)?;
        if mode == Mode::Close && matches!(body, Body::Work(_)) {
            return self.close_work(r, &body, accepted).await;
        }
        let receipt = if let Some(accepted) = accepted {
            let receipt: ReviewAcceptance =
                serde_json::from_value(accepted.binding["receipt"].clone())?;
            require(self.acceptance(r, &body, &receipt)? == *accepted)?;
            receipt
        } else {
            if mode == Mode::Close {
                return Ok(Observation::Unknown);
            }
            return self.admit(r, &body, mode).await;
        };
        let policy = self.kept(r).await?;
        if mode == Mode::Close {
            return self.close(r, &body, &receipt, policy.as_ref()).await;
        }
        let bearer = self.bearer().await?;
        let auth = self.auth(&bearer);
        if let Some(timed) = receipt.timed_binding() {
            let response = self
                .client
                .settle_review_expiry(auth, &timed)
                .await
                .map_err(owner_error)?;
            self.result(r, &body, &receipt, response, policy.as_ref())
        } else {
            let response = self
                .client
                .review_result(auth, &receipt.accepted)
                .await
                .map_err(owner_error)?;
            self.result(r, &body, &receipt, response, policy.as_ref())
        }
    }
}

fn available<T>(response: ReviewResultResponse<T>) -> Result<T> {
    match response {
        ReviewResultResponse::Available(result) => Ok(result.value),
        ReviewResultResponse::ConcealedOrUnknown { .. } => Err(Error::Denied),
        ReviewResultResponse::Expired { .. } | ReviewResultResponse::Pending { .. } => {
            Err(Error::Invalid)
        }
    }
}

pub(super) fn verify_release<S: Copy + Into<TimedReviewResultStatus>>(
    policy: &ReviewPolicyClosure,
    receipt: &ReviewAcceptance,
    result: &ReviewResult<S>,
) -> Result<()> {
    require(policy.binding() == receipt.accepted.policy)?;
    let pin = if result.status.into() == ReviewResultStatus::Approved {
        policy
            .validate_approval(
                result.outcome.as_deref().ok_or(Error::Invalid)?,
                result.public_reason.as_deref(),
                result.result.as_ref(),
                None,
            )
            .map_err(|_approval_outside_policy| Error::Invalid)?;
        Some(&receipt.accepted.policy)
    } else {
        None
    };
    check_result_form(receipt, result, pin)?;
    if result.status.into() == ReviewResultStatus::ChangesRequested
        && policy.formal_return().is_some()
    {
        policy
            .validate_return(
                result.outcome.as_deref(),
                result.public_reason.as_deref(),
                result.result.as_ref(),
            )
            .map_err(|_return_outside_policy| Error::Invalid)?;
    }
    Ok(())
}

#[async_trait::async_trait]
impl Owner for Office {
    fn completion_field(&self, _request: &Invocation) -> Option<&str> {
        self.config.completed_at.as_ref().map(|name| name.as_str())
    }

    fn asked_early(&self) -> bool {
        true
    }
    async fn preflight(&self) -> Result<()> {
        // An earlier installation starts nothing that needs the present policy.
        match self.offered().await? {
            None if !self.prior => Err(Error::Denied),
            _ => Ok(()),
        }
    }
    async fn preflight_finding(&self) -> Option<Diagnostic> {
        if self.offered().await.ok()?.is_some() {
            return None;
        }
        let (alias, name) = self.name.split_once('.')?;
        Some(Diagnostic::error(
            "flow.review.policy-replaced",
            format!("/providers/{alias}/operations/{name}"),
            "The office does not offer the pinned review policy now.",
            "Export the present policy from Casework, pin its version and digest here, and check the project against it.",
        ))
    }
    async fn access(&self, r: &Invocation) -> Result<()> {
        let body = self.submission(r)?;
        let policy = self.kept(r).await?;
        self.validate_display(policy.as_ref(), &body, &r.protected)
    }
    async fn permits(&self, r: &Invocation) -> bool {
        self.access(r).await.is_ok()
    }
    async fn prepare(&self, r: &Invocation) -> Result<Option<Value>> {
        self.submission(r)?;
        Ok(Some(json!({"policy": self.live().await?})))
    }
    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        self.attempt(r, mode, accepted)
            .await
            .unwrap_or_else(crate::failed_attempt)
    }
}
