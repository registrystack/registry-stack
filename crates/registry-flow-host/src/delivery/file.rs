// SPDX-License-Identifier: Apache-2.0
//! Archive the one file authorized by a confirmed Casework result. Use an
//! exact result field and stable version reference, never a row position.
use super::*;
use registry_casework_client::{
    CaseworkAuth, CaseworkClient, CaseworkClientConfig, CaseworkClientError, ReviewResultFile,
};
use registry_review_protocol::{ReviewAcceptance, ReviewResult, ReviewResultStatus};

pub(super) struct Office {
    connection: Connection,
    client: CaseworkClient,
    field: String,
}

impl Office {
    pub fn new(ctx: &Context<'_>, source: &Source, field: &ExternalId) -> Result<Self> {
        let connection = ctx
            .connections
            .get(&source.operation)
            .ok_or(Error::Incompatible)?
            .clone();
        require(source.fields.contains_key("content"))?;
        let client = CaseworkClient::new(
            CaseworkClientConfig::new(connection.endpoint.clone(), ctx.peer)
                .with_maximum_mutation_retries(0),
        )
        .map_err(|_invalid_casework_connection| Error::Incompatible)?;
        Ok(Self {
            connection,
            client,
            field: field.to_string(),
        })
    }

    pub fn reference(
        &self,
        entry: &Value,
        r: &Invocation,
        scope: &str,
    ) -> Result<(ContentRef, uuid::Uuid, ReviewResultFile)> {
        let accepted: ReviewAcceptance =
            serde_json::from_value(entry["acceptance"]["binding"]["receipt"].clone())?;
        accepted.check().map_err(crate::invalid_review)?;
        let result: ReviewResult = serde_json::from_value(entry["evidence"]["result"].clone())?;
        let id = &accepted.accepted;
        // The human owner checks the original policy, approval form and
        // submission. Recheck the file against the exact accepted result.
        require(
            !result.result_id.is_nil()
                && result.request_id == id.request_id
                && result.subject == id.subject
                && result.policy == id.policy
                && result.submission_digest == id.submission_digest
                && result.completed_at >= accepted.created_at
                && accepted.due_at.is_none_or(|t| result.completed_at < t)
                && result.completed_at < result.available_until
                && accepted
                    .available_until
                    .is_none_or(|until| until == result.available_until)
                && matches!(
                    result.status,
                    ReviewResultStatus::Answered | ReviewResultStatus::Approved
                ),
        )?;
        let values = result.result.as_ref().ok_or(Error::Invalid)?;
        let candidate = values.get(&self.field).ok_or(Error::Invalid)?;
        let handle = text(&r.call["values"], "content")?;
        let files: Vec<ReviewResultFile> = if candidate.is_array() {
            serde_json::from_value(candidate.clone())?
        } else {
            vec![serde_json::from_value(candidate.clone())?]
        };
        let mut valid = files
            .into_iter()
            .filter(|f| f.version_id.to_string() == handle);
        let file = valid.next().ok_or(Error::Denied)?;
        require(valid.next().is_none() && !file.document_id.is_nil() && !file.version_id.is_nil())?;
        let source = digest(&(scope, &self.field, &result, &file))?;
        let reference = ContentRef::file(
            scope,
            &source,
            file.digest.as_str(),
            file.byte_size,
            &file.media_type,
        )
        .map_err(failure)?;
        Ok((reference, id.request_id, file))
    }

    pub async fn read(&self, id: uuid::Uuid, file: &ReviewResultFile) -> Result<Vec<u8>> {
        let bearer = token(&self.connection.token).await?;
        let auth = CaseworkAuth::new(&bearer, &self.connection.profile);
        self.client
            .open_review_result_file(auth, id, file)
            .await
            .map(|response| response.value)
            .map_err(unreadable)
    }
}

/// Only a problem with a code of Casework is its own word. Any other answer can
/// come from something in front of it, so the read goes again.
pub(crate) fn unreadable(error: CaseworkClientError) -> Error {
    match error {
        CaseworkClientError::Problem { status: 401, .. } => Error::Unauthenticated,
        CaseworkClientError::Problem {
            status: 403 | 404 | 410,
            ..
        } => Error::Denied,
        CaseworkClientError::InvalidRequest { .. } => Error::Invalid,
        CaseworkClientError::Protocol { status, .. } => crate::foreign_answer(status),
        _ => Error::Unavailable,
    }
}
