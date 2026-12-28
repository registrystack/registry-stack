// SPDX-License-Identifier: Apache-2.0
//! Supplementary exchanges and corrections have independent request shapes.
//! Neither operation grants the authority to change a register.
use super::*;
use crate::{
    FollowUpReply, FollowUpRequest, ReviewCorrection, ReviewFollowUp, ReviewFollowUps,
    ReviewSuccessor,
};

fn matches_prompt(prompt: &ReviewFollowUp, request_id: Uuid) -> bool {
    !request_id.is_nil()
        && prompt.request_id == request_id
        && !prompt.followup_id.is_nil()
        && prompt.reply.is_some() == prompt.replied_at.is_some()
        && prompt.replied_at.is_none_or(|t| t >= prompt.asked_at)
        && prompt
            .reply
            .as_ref()
            .is_none_or(|reply| prompt.accepts(reply))
}

fn bad_prompt() -> CaseworkClientError {
    CaseworkClientError::invalid_request(
        "the supplementary answer does not match the open question",
    )
}

impl CaseworkClient {
    /// Ask one question declared for the held task. The prompt itself is
    /// authoritative at the owner and can never be supplied by the caller.
    pub async fn request_followup(
        &self,
        auth: CaseworkAuth<'_>,
        task: &ReviewTask,
        key: &str,
        question: &FollowUpRequest,
    ) -> Result<CaseworkComplete<ReviewFollowUp>, CaseworkClientError> {
        reject_source_profile(&auth)?;
        validate_mutation(task.revision, key)?;
        let url = self.url(&[
            "v1",
            "review-tasks",
            &task.task_id.to_string(),
            "follow-ups",
        ])?;
        let request = self.mutation_headers(
            self.authorized(self.http.post(url).json(question), &auth)?,
            task.revision,
            key,
        )?;
        let answer: CaseworkComplete<ReviewFollowUp> =
            self.send_json(request, StatusCode::OK).await?;
        if !matches_prompt(&answer.value, task.request_id)
            || answer.value.question != question.question
            || answer.value.reply.is_some()
        {
            return Err(protocol(
                StatusCode::OK,
                CaseworkProtocolFailure::Body,
                Some(answer.trace_id),
            ));
        }
        Ok(answer)
    }

    /// The questions on a task currently held by the reviewer.
    pub async fn task_followups(
        &self,
        auth: CaseworkAuth<'_>,
        task: &ReviewTask,
    ) -> Result<CaseworkComplete<ReviewFollowUps>, CaseworkClientError> {
        self.read_followups(auth, task.request_id, "review-tasks", task.task_id)
            .await
    }

    /// The active questions addressed to the verified filing initiator.
    pub async fn applicant_followups(
        &self,
        auth: CaseworkAuth<'_>,
        request_id: Uuid,
    ) -> Result<CaseworkComplete<ReviewFollowUps>, CaseworkClientError> {
        self.read_followups(auth, request_id, "review-requests", request_id)
            .await
    }

    async fn read_followups(
        &self,
        auth: CaseworkAuth<'_>,
        request_id: Uuid,
        kind: &str,
        id: Uuid,
    ) -> Result<CaseworkComplete<ReviewFollowUps>, CaseworkClientError> {
        reject_source_profile(&auth)?;
        let page: CaseworkComplete<ReviewFollowUps> = self
            .get_json(&auth, &["v1", kind, &id.to_string(), "follow-ups"], &[])
            .await?;
        let mut ids = std::collections::BTreeSet::new();
        let mut keys = std::collections::BTreeSet::new();
        if page.value.items.len() > 16
            || page.value.items.iter().any(|q| {
                !matches_prompt(q, request_id)
                    || !ids.insert(q.followup_id)
                    || !keys.insert(&q.question)
            })
        {
            return Err(protocol(
                StatusCode::OK,
                CaseworkProtocolFailure::Body,
                Some(page.trace_id),
            ));
        }
        Ok(page)
    }

    /// Supply exactly one reply or decline an optional prompt.
    pub async fn reply_followup(
        &self,
        auth: CaseworkAuth<'_>,
        prompt: &ReviewFollowUp,
        key: &str,
        reply: &FollowUpReply,
    ) -> Result<CaseworkComplete<ReviewFollowUp>, CaseworkClientError> {
        reject_source_profile(&auth)?;
        validate_idempotency_key(key)?;
        if !matches_prompt(prompt, prompt.request_id)
            || prompt.reply.is_some()
            || !prompt.accepts(reply)
        {
            return Err(bad_prompt());
        }
        let url = self.url(&[
            "v1",
            "review-requests",
            &prompt.request_id.to_string(),
            "follow-ups",
            &prompt.followup_id.to_string(),
            "reply",
        ])?;
        let request = self
            .authorized(self.http.post(url).json(reply), &auth)?
            .header(HeaderName::from_static(IDEMPOTENCY_KEY_HEADER), key);
        let answer: CaseworkComplete<ReviewFollowUp> =
            self.send_json(request, StatusCode::OK).await?;
        let mut expected = prompt.clone();
        expected.reply = Some(reply.clone());
        expected.replied_at = answer.value.replied_at;
        if answer.value != expected || !matches_prompt(&answer.value, prompt.request_id) {
            return Err(protocol(
                StatusCode::OK,
                CaseworkProtocolFailure::Body,
                Some(answer.trace_id),
            ));
        }
        Ok(answer)
    }

    /// Upload or replace a draft. Only an explicit reply offers it to staff.
    pub async fn attach_supplement(
        &self,
        auth: CaseworkAuth<'_>,
        prompt: &ReviewFollowUp,
        media_type: &str,
        content: Vec<u8>,
    ) -> Result<CaseworkComplete<ReviewTaskFile>, CaseworkClientError> {
        reject_source_profile(&auth)?;
        if !matches_prompt(prompt, prompt.request_id)
            || prompt.reply.is_some()
            || !prompt.input.accepts_file(media_type, content.len() as u64)
        {
            return Err(bad_prompt());
        }
        let url = self.url(&[
            "v1",
            "review-requests",
            &prompt.request_id.to_string(),
            "follow-ups",
            &prompt.followup_id.to_string(),
            "file",
        ])?;
        self.upload_review_file(auth, url, None, media_type, content)
            .await
    }

    /// Download the exact offered file under current staff authority.
    pub async fn open_supplement(
        &self,
        auth: CaseworkAuth<'_>,
        task: &ReviewTask,
        prompt: &ReviewFollowUp,
    ) -> Result<CaseworkComplete<Vec<u8>>, CaseworkClientError> {
        reject_source_profile(&auth)?;
        let Some(FollowUpReply::File { file }) = &prompt.reply else {
            return Err(bad_prompt());
        };
        if !matches_prompt(prompt, task.request_id) {
            return Err(bad_prompt());
        }
        let url = self.url(&[
            "v1",
            "review-tasks",
            &task.task_id.to_string(),
            "follow-ups",
            &prompt.followup_id.to_string(),
            "file",
        ])?;
        self.open_file(auth, url, file).await
    }

    /// Submit or recover one explicit correction. Verify the parent as well
    /// as the new digest, policy, subject, and authenticated producer header.
    /// For timed requests, read the immutable deadline with review_acceptance.
    pub async fn create_or_recover_successor(
        &self,
        auth: CaseworkAuth<'_>,
        parent: Uuid,
        key: &str,
        correction: &ReviewCorrection,
        expected_digest: &ContentDigest,
    ) -> Result<CaseworkComplete<ReviewSuccessor>, CaseworkClientError> {
        reject_source_profile(&auth)?;
        validate_idempotency_key(key)?;
        let request = &correction.request;
        let timed = correction
            .expires_after_seconds
            .map(|expires_after_seconds| TimedReviewCreateRequest {
                request: request.clone(),
                expires_after_seconds,
            });
        if parent.is_nil()
            || correction.previous.result_id.is_nil()
            || request.work.as_ref().is_none_or(|w| w.round < 2)
            || request.first_submitted_at.is_none()
            || request.initiator.is_none()
            || request.changed_inputs.is_some()
            || request.compared_submission_digest.is_some()
            || request.check().is_err()
            || timed.as_ref().is_some_and(|t| t.check().is_err())
        {
            return Err(CaseworkClientError::invalid_request(
                "the material correction is invalid",
            ));
        }
        let url = self.url(&["v1", "review-requests", &parent.to_string(), "successors"])?;
        let post = self
            .authorized(self.http.post(url).json(correction), &auth)?
            .header(HeaderName::from_static(IDEMPOTENCY_KEY_HEADER), key);
        let response = self.send(post).await?;
        let status = response.status();
        if !matches!(status, StatusCode::CREATED | StatusCode::OK) {
            return Err(self.problem_or_status(response).await);
        }
        let mut producers = response
            .headers()
            .get_all("registry-review-producer")
            .iter();
        let producer = producers
            .next()
            .and_then(|h| h.to_str().ok())
            .filter(|_| producers.next().is_none());
        let digest = producer.and_then(|producer| match timed.as_ref() {
            Some(timed) => registry_casework_core::timed_submission_digest(
                producer,
                &request.subject.source,
                timed,
            )
            .ok(),
            None => registry_casework_core::submission_digest(
                producer,
                &request.subject.source,
                request,
            )
            .ok(),
        });
        let receipt: CaseworkComplete<ReviewSuccessor> = self.json_answer(response, status).await?;
        let accepted = &receipt.value.accepted;
        let prior = &receipt.value.previous;
        if digest.as_ref() != Some(expected_digest)
            || &accepted.submission_digest != expected_digest
            || prior.request_id != parent
            || prior.result_id != correction.previous.result_id
            || prior.submission_digest != correction.previous.submission_digest
            || accepted.request_id.is_nil()
            || accepted.request_id == parent
            || accepted.subject != request.subject
            || request.policy != accepted.policy.clone().into()
        {
            return Err(protocol(
                status,
                CaseworkProtocolFailure::Body,
                Some(receipt.trace_id),
            ));
        }
        Ok(receipt)
    }
}
