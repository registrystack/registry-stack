// SPDX-License-Identifier: Apache-2.0
use super::*;

fn owner_error(error: CaseworkClientError) -> Error {
    match error {
        CaseworkClientError::Problem {
            status: 401 | 403 | 404,
            ..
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

impl Office {
    async fn bearer(&self) -> Result<BearerToken> {
        self.token.bearer_token().await.map_err(|e| match e {
            TokenError::Transport { .. } | TokenError::Unavailable => Error::Unavailable,
            _ => Error::Denied,
        })
    }

    fn auth<'a>(&'a self, bearer: &'a BearerToken) -> CaseworkAuth<'a> {
        CaseworkAuth::new(bearer, &self.profile)
    }

    async fn live(&self) -> Result<ReviewPolicyClosure> {
        let bearer = self.bearer().await?;
        let id = self.config.policy.id.as_str();
        let response = if self.deadline.is_some() {
            self.client
                .timed_review_policy(self.auth(&bearer), id)
                .await
        } else {
            self.client.review_policy(self.auth(&bearer), id).await
        };
        let policy = response.map_err(owner_error)?.value;
        self.check_policy(&policy)?;
        Ok(policy)
    }

    fn validate_display(&self, policy: &ReviewPolicyClosure, body: &Body) -> Result<()> {
        let ReviewContext::Submitted { snapshot } = &body.request().context else {
            return Err(Error::Invalid);
        };
        let display = if self.config.answers.is_empty() {
            snapshot
        } else {
            &snapshot["display"]
        };
        policy.validate_display(display).map_err(|_| Error::Invalid)
    }

    fn acceptance(
        &self,
        r: &Invocation,
        body: &Body,
        receipt: &ReviewAcceptance,
    ) -> Result<Acceptance> {
        body.check(&self.config, receipt)?;
        Ok(Acceptance {
            binding: json!({"receipt":receipt,"scope":digest(r)?}),
            created_at: receipt.created_at,
            due_at: receipt.due_at,
            available_until: receipt.recovery_deadline,
        })
    }

    async fn admission_bearer(&self, body: &Body) -> Result<BearerToken> {
        let policy = self.live().await?;
        self.validate_display(&policy, body)?;
        self.bearer().await
    }

    async fn admit(&self, r: &Invocation, body: &Body, mode: Mode) -> Result<Observation> {
        // Only a new dispatch can prove it stopped before submission. A
        // failed lookup cannot establish what happened to the original.
        let bearer = match self.admission_bearer(body).await {
            Err(Error::Unavailable) if mode == Mode::Dispatch => {
                return Ok(Observation::NotDispatched)
            }
            other => other?,
        };
        let auth = self.auth(&bearer);
        let key = &r.operation_key;
        let digest = body.digest(&self.config)?;
        if mode == Mode::Lookup {
            let response = match body {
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
                // conceal the receipt. Neither answer rearms dispatch.
                Err(CaseworkClientError::Problem { status: 404, .. }) => {
                    return Ok(Observation::Unknown)
                }
                Err(error) => return Err(owner_error(error)),
            };
            return Ok(Observation::Accepted(self.acceptance(r, body, &receipt)?));
        }
        require(mode == Mode::Dispatch)?;
        let created = match body {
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
            Err(CaseworkClientError::Transport {
                kind: TransportKind::Connect,
            }) => return Ok(Observation::NotDispatched),
            Err(error) => return Err(owner_error(error)),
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
        policy: &ReviewPolicyClosure,
    ) -> Result<Observation> {
        let result = match response {
            ReviewResultResponse::Available(result) => result.value,
            ReviewResultResponse::Pending { .. } => return Ok(Observation::Pending),
            ReviewResultResponse::ConcealedOrUnknown { .. } => return Err(Error::Denied),
            ReviewResultResponse::Expired { .. } => return Err(Error::Invalid),
        };
        verify_release(policy, receipt, &result)?;
        let evidence = json!({"request":body,"result":result});
        if result.status.into() == TimedReviewResultStatus::Expired {
            return Ok(Observation::Expired {
                evidence,
                expired_at: result.completed_at,
            });
        }
        let mut output = self.config.project(&result, &self.operation.outputs)?;
        for (out, input) in &self.operation.correlates {
            output[out] = r.call["values"].get(input).ok_or(Error::Invalid)?.clone();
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
        policy: &ReviewPolicyClosure,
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
            closed(body, receipt, reply, policy)
        } else {
            let reply = self
                .client
                .cancel_review_request(auth, &receipt.accepted, &key, &cancel)
                .await
                .map_err(owner_error)?
                .value;
            closed(body, receipt, reply, policy)
        }
    }

    async fn attempt(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Result<Observation> {
        require(mode != Mode::ResumeUpload)?;
        let body = self.submission(r)?;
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
        let policy = self.live().await?;
        if mode == Mode::Close {
            return self.close(r, &body, &receipt, &policy).await;
        }
        let bearer = self.bearer().await?;
        let auth = self.auth(&bearer);
        if let Some(timed) = receipt.timed_binding() {
            let response = self
                .client
                .settle_review_expiry(auth, &timed)
                .await
                .map_err(owner_error)?;
            self.result(r, &body, &receipt, response, &policy)
        } else {
            let response = self
                .client
                .review_result(auth, &receipt.accepted)
                .await
                .map_err(owner_error)?;
            self.result(r, &body, &receipt, response, &policy)
        }
    }
}

fn verify_release<S: Copy + Into<TimedReviewResultStatus>>(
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
            .map_err(|_| Error::Invalid)?;
        Some(&receipt.accepted.policy)
    } else {
        None
    };
    check_result_form(receipt, result, pin)
}

fn closed<S: Copy + Into<TimedReviewResultStatus> + Serialize>(
    body: &Body,
    receipt: &ReviewAcceptance,
    reply: ReviewCancelResponse<S>,
    policy: &ReviewPolicyClosure,
) -> Result<Observation> {
    let result = match reply {
        ReviewCancelResponse::Cancelled { result } => {
            require(result.status.into() == ReviewResultStatus::Cancelled)?;
            result
        }
        ReviewCancelResponse::AlreadyTerminal { result } => result,
    };
    verify_release(policy, receipt, &result)?;
    Ok(Observation::Closed {
        evidence: json!({"request":body,"result":result}),
    })
}

#[async_trait::async_trait]
impl Owner for Office {
    fn completion_field(&self, _request: &Invocation) -> Option<&str> {
        self.config.completed_at.as_ref().map(|name| name.as_str())
    }

    async fn preflight(&self) -> Result<()> {
        self.live().await.map(|_| ())
    }
    async fn access(&self, r: &Invocation) -> Result<()> {
        let body = self.submission(r)?;
        let policy = self.live().await?;
        self.validate_display(&policy, &body)
    }
    async fn permits(&self, r: &Invocation) -> bool {
        self.access(r).await.is_ok()
    }
    async fn prepare(&self, r: &Invocation) -> Result<Option<Value>> {
        self.submission(r)?;
        Ok(None)
    }
    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        match self.attempt(r, mode, accepted).await {
            Ok(observation) => observation,
            Err(Error::Denied | Error::Unauthenticated) => Observation::Denied,
            Err(Error::Unavailable) => Observation::Unknown,
            Err(_) => Observation::Invalid,
        }
    }
}
